//! HTTPS to the applications (`https://` targets, ADR G0018), against real
//! TLS servers.

mod common;

use common::*;
use http::{Method, StatusCode};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Ca {
    pem: String,
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

fn ca(name: &str) -> Ca {
    let mut p = CertificateParams::new(Vec::new()).expect("params");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().expect("key");
    let cert = p.self_signed(&key).expect("authority");
    Ca {
        pem: cert.pem(),
        der: cert.der().clone(),
        issuer: Issuer::new(p, key),
    }
}

struct Leaf {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    cert_pem: String,
    key_pem: String,
}

/// A certificate for `names`; `days`: valid from and until, from today.
fn leaf(ca: Option<&Ca>, names: &[&str], days: (i64, i64)) -> Leaf {
    let mut p = CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
        .expect("params");
    p.distinguished_name
        .push(DnType::CommonName, names.first().copied().unwrap_or("x"));
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now + time::Duration::days(days.0);
    p.not_after = now + time::Duration::days(days.1);
    let key = KeyPair::generate().expect("key");
    let cert = match ca {
        Some(ca) => p.signed_by(&key, &ca.issuer),
        None => p.self_signed(&key),
    }
    .expect("certificate");
    Leaf {
        cert: cert.der().clone(),
        key: PrivateKeyDer::try_from(key.serialize_der()).expect("key"),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

const NOW: (i64, i64) = (-1, 30);

/// What a GET gets when its only target cannot be connected to: a second
/// attempt finds no other.
const UNREACHED: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

fn fingerprint(l: &Leaf) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, &l.cert);
    let hex: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// The name asked for in a handshake, and whether the client showed a
/// certificate.
type Seen = (Option<String>, bool);

/// An application behind TLS, and what its handshakes saw.
struct App {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    healthy: Arc<AtomicBool>,
    handshakes: Arc<Mutex<Vec<Seen>>>,
    config: Arc<Mutex<Arc<rustls::ServerConfig>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for App {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn server_config(l: &Leaf, alpn: &[&[u8]], clients: Option<&Ca>) -> Arc<rustls::ServerConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("versions");
    let b = match clients {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der.clone()).expect("root");
            b.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .expect("verifier"),
            )
        }
        None => b.with_no_client_auth(),
    };
    let mut cfg = b
        .with_single_cert(vec![l.cert.clone()], l.key.clone_key())
        .expect("certificate");
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

async fn app(name: &'static str, cfg: Arc<rustls::ServerConfig>, h2: bool) -> App {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let hits = Arc::new(AtomicUsize::new(0));
    let healthy = Arc::new(AtomicBool::new(true));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let handshakes = Arc::new(Mutex::new(Vec::new()));
    let config = Arc::new(Mutex::new(cfg));
    let (h, he, hs, c) = (
        hits.clone(),
        healthy.clone(),
        handshakes.clone(),
        config.clone(),
    );
    let task = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = tokio_rustls::TlsAcceptor::from(c.lock().expect("lock").clone());
            let (h, he, hs, p) = (h.clone(), he.clone(), hs.clone(), paths.clone());
            tokio::spawn(async move {
                let Ok(s) = acceptor.accept(s).await else {
                    return;
                };
                {
                    let tls = s.get_ref().1;
                    hs.lock().expect("lock").push((
                        tls.server_name().map(str::to_owned),
                        tls.peer_certificates().is_some(),
                    ));
                }
                let svc =
                    service_fn(move |req| backend(name, req, h.clone(), he.clone(), p.clone()));
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .with_upgrades()
                        .await;
                }
            });
        }
    });
    App {
        addr,
        hits,
        healthy,
        handshakes,
        config,
        task,
    }
}

const H1: &[&[u8]] = &[b"http/1.1"];

fn doc(upstream: Value) -> Value {
    let mut up = json!({"id": "app", "tenant": "t"});
    up.as_object_mut()
        .expect("object")
        .extend(upstream.as_object().expect("object").clone());
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [up],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "app"}}],
    })
}

/// A gateway in front of `upstream`, whose names all resolve to this host.
async fn gateway(upstream: Value) -> (Arc<Gateway>, HttpClient, SocketAddr) {
    let gw = Gateway::with_lookup(None, local_names());
    gw.apply(config(doc(upstream))).await.expect("applies");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, HttpClient::new(addr), addr)
}

fn local_names() -> ployrix_gateway::resolve::Lookup {
    ployrix_gateway::resolve::Lookup::new(|_, port| {
        Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
    })
}

fn at(host: &str, app: &App) -> Value {
    json!([{"address": format!("https://{host}:{}", app.addr.port())}])
}

async fn status(c: &HttpClient) -> StatusCode {
    c.get("h.test", "/").await.0
}

/// Requests of every kind go over TLS, on kept connections, with the name
/// of the address asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_bodies_and_upgrades_reach_an_https_application() {
    let authority = ca("tls-app-ca");
    let l = leaf(Some(&authority), &["app.internal"], NOW);
    let app = app("secure", server_config(&l, H1, None), false).await;
    let (_gw, c, addr) = gateway(json!({
        "targets": at("app.internal", &app), "tls": {"ca": authority.pem}
    }))
    .await;
    for _ in 0..20 {
        let (s, body, _) = c.get("h.test", "/x?y=1").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "secure"));
    }
    let big = bytes::Bytes::from(vec![b'a'; 3 * 1024 * 1024]);
    let (s, body, _) = c.send("h.test", Method::POST, "/up", big, &[]).await;
    assert_eq!((s, body.as_str()), (StatusCode::OK, "secure"));
    // The host the visitor asked for is what the application is told.
    let (_, headers, _) = c.get("h.test", "/headers").await;
    assert!(headers.contains("host: h.test"), "{headers}");
    let seen = app.handshakes.lock().expect("lock").clone();
    assert!(
        (1..=3).contains(&seen.len()),
        "connections are kept: {seen:?}"
    );
    assert!(
        seen.iter()
            .all(|(name, _)| name.as_deref() == Some("app.internal")),
        "{seen:?}"
    );

    // An upgraded connection carries bytes both ways, small ones at once.
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .expect("request");
    let mut buf = vec![0u8; 4096];
    let n = s.read(&mut buf).await.expect("switch");
    assert!(buf[..n].starts_with(b"HTTP/1.1 101"));
    for part in [b"ping" as &[u8], b"pong", &[7u8; 100_000]] {
        s.write_all(part).await.expect("send");
        let mut back = vec![0u8; part.len()];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut back))
            .await
            .expect("in time")
            .expect("echo");
        assert_eq!(back, part);
    }
}

/// An application that closes a connection it has kept just when the next
/// request comes on it, with the end that TLS has for it or without: the
/// request goes out again, as it does in clear text (`tests/failures.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_lost_with_a_kept_connection_is_answered() {
    let authority = ca("lost-ca");
    let l = leaf(Some(&authority), &["app.internal"], NOW);
    let tls = tokio_rustls::TlsAcceptor::from(server_config(&l, H1, None));
    for told in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let (all, tls) = (seen.clone(), tls.clone());
        let app = tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let (seen, tls) = (all.clone(), tls.clone());
                tokio::spawn(async move {
                    let mut s = tls.accept(s).await.expect("handshake");
                    for kept in [false, true] {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            if s.read_buf(&mut head).await.unwrap_or(0) == 0 {
                                return;
                            }
                        }
                        seen.fetch_add(1, Ordering::SeqCst);
                        if !kept {
                            let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                            s.write_all(ok).await.expect("answer");
                            s.flush().await.expect("answer");
                        }
                    }
                    if told {
                        let _ = s.shutdown().await;
                    }
                });
            }
        });
        let (_gw, c, _) = gateway(json!({
            "targets": [{"address": format!("https://app.internal:{port}")}],
            "tls": {"ca": authority.pem}
        }))
        .await;
        // All but the first are sent on the connection the one before them
        // was answered on. `OPTIONS` is sent by hyper.
        let methods = [Method::GET, Method::GET, Method::HEAD, Method::OPTIONS];
        for (n, m) in methods.into_iter().enumerate() {
            let what = format!("{n}: {m}, told: {told}");
            let (s, _, _) = c.send("h.test", m, "/", bytes::Bytes::new(), &[]).await;
            assert_eq!(s, StatusCode::OK, "{what}");
            assert_eq!(seen.load(Ordering::SeqCst), 2 * n + 1, "{what}");
        }
        app.abort();
    }
}

/// Whatever is wrong with the certificate, no request gets through, and the
/// visitor is not told why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_that_does_not_check_out_ends_the_request() {
    let good = ca("good-ca");
    let other = ca("other-ca");
    let cases = [
        ("expired", leaf(Some(&good), &["app.internal"], (-30, -1))),
        (
            "not valid yet",
            leaf(Some(&good), &["app.internal"], (1, 30)),
        ),
        ("another name", leaf(Some(&good), &["other.internal"], NOW)),
        (
            "another authority",
            leaf(Some(&other), &["app.internal"], NOW),
        ),
        ("self-signed", leaf(None, &["app.internal"], NOW)),
    ];
    for (case, l) in cases {
        let app = app("x", server_config(&l, H1, None), false).await;
        let (_gw, c, _) = gateway(json!({
            "targets": at("app.internal", &app), "tls": {"ca": good.pem}
        }))
        .await;
        let (s, body, _) = c.get("h.test", "/").await;
        assert_eq!(s, UNREACHED, "{case}");
        assert!(
            !body.to_lowercase().contains("certificate"),
            "{case}: {body}"
        );
        assert_eq!(app.hits.load(Ordering::SeqCst), 0, "{case}");
    }
    // The system's authorities do not know a private one.
    let l = leaf(Some(&good), &["app.internal"], NOW);
    let app = app("x", server_config(&l, H1, None), false).await;
    let (_gw, c, _) = gateway(json!({"targets": at("app.internal", &app)})).await;
    assert_eq!(status(&c).await, UNREACHED);
    assert_eq!(app.hits.load(Ordering::SeqCst), 0);
}

/// An IP address has to be in the certificate; `server_name` names another
/// identity to look for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_name_looked_for_is_the_address_or_server_name() {
    let authority = ca("names-ca");
    let by_ip = leaf(Some(&authority), &["127.0.0.1"], NOW);
    let by_name = leaf(Some(&authority), &["app.internal"], NOW);
    let ip_app = app("ip", server_config(&by_ip, H1, None), false).await;
    let name_app = app("name", server_config(&by_name, H1, None), false).await;
    let cases = [
        (&ip_app, json!({}), StatusCode::OK),
        (&name_app, json!({}), UNREACHED),
        (
            &name_app,
            json!({"server_name": "app.internal"}),
            StatusCode::OK,
        ),
        (&ip_app, json!({"server_name": "app.internal"}), UNREACHED),
    ];
    for (app, mut tls, want) in cases {
        tls["ca"] = json!(authority.pem);
        let (_gw, c, _) = gateway(json!({
            "targets": at("127.0.0.1", app), "tls": tls.clone()
        }))
        .await;
        assert_eq!(status(&c).await, want, "{tls}");
    }
}

/// A pinned certificate is accepted whatever its name and dates, and no
/// other one is, not even from the same key holder's authority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_certificate_and_no_other_is_accepted() {
    let pinned = leaf(None, &["nobody"], (-30, -1));
    let other = leaf(None, &["app.internal"], NOW);
    let app = app("pinned", server_config(&pinned, H1, None), false).await;
    let mut up = json!({
        "targets": at("app.internal", &app), "tls": {"pins": [fingerprint(&pinned)]}
    });
    let (_gw, c, _) = gateway(up.clone()).await;
    assert_eq!(status(&c).await, StatusCode::OK);
    *app.config.lock().expect("lock") = server_config(&other, H1, None);
    let (_gw, c, _) = gateway(up.clone()).await;
    assert_eq!(status(&c).await, UNREACHED);
    // Who sets this up is told what was shown, in plain words.
    up["health_check"] = json!({"path": "/health", "interval_ms": 5000, "timeout_ms": 5000});
    let (gw, _, _) = gateway(up).await;
    let st = serde_json::to_string(&gw.status().await).expect("status");
    let told = format!(
        "TLS: the certificate shown, {}, is not one of tls.pins",
        fingerprint(&other)
    );
    assert!(st.contains(&told), "{st}");
}

/// A certificate may hold any number of names; why it was refused stays
/// short.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reason_shown_is_short_whatever_the_certificate_says() {
    let authority = ca("many-ca");
    let names: Vec<String> = (0..500).map(|i| format!("site-{i}.internal")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let l = leaf(Some(&authority), &names, NOW);
    let app = app("many", server_config(&l, H1, None), false).await;
    let (gw, _, _) = gateway(json!({
        "targets": at("app.internal", &app), "tls": {"ca": authority.pem},
        "health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 5000}
    }))
    .await;
    let st = serde_json::to_string(&gw.status().await).expect("status");
    assert!(st.contains("not valid for name"), "{st}");
    assert!(st.len() < 4000, "{} bytes", st.len());
}

/// Whoever shows the pinned certificate without its key is refused: the
/// certificate is public.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_certificate_without_its_key_is_refused() {
    let pinned = leaf(None, &["app.internal"], NOW);
    let thief = leaf(None, &["app.internal"], NOW);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = provider
        .key_provider
        .load_private_key(thief.key.clone_key())
        .expect("key");
    let shown = Arc::new(rustls::sign::CertifiedKey::new(
        vec![pinned.cert.clone()],
        key,
    ));
    for versions in [&[&rustls::version::TLS13][..], &[&rustls::version::TLS12]] {
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                shown.clone(),
            )));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let app = app("thief", Arc::new(cfg), false).await;
        let (_gw, c, _) = gateway(json!({
            "targets": at("app.internal", &app), "tls": {"pins": [fingerprint(&pinned)]}
        }))
        .await;
        assert_eq!(status(&c).await, UNREACHED);
        assert_eq!(app.hits.load(Ordering::SeqCst), 0);
    }
}

/// HTTP/2 over TLS, and not with an application that does not speak it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_is_agreed_on_in_the_handshake() {
    let authority = ca("h2-ca");
    let l = leaf(Some(&authority), &["app.internal"], NOW);
    let speaks = app("two", server_config(&l, &[b"h2"], None), true).await;
    let up = |app: &App| json!({"targets": at("app.internal", app), "protocol": "h2", "tls": {"ca": authority.pem}});
    let (_gw, c, _) = gateway(up(&speaks)).await;
    for _ in 0..10 {
        let (s, body, _) = c.get("h.test", "/").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "two"));
    }
    assert_eq!(speaks.handshakes.lock().expect("lock").len(), 1);
    for alpn in [&[][..], H1] {
        let one = app("one", server_config(&l, alpn, None), false).await;
        let (_gw, c, _) = gateway(up(&one)).await;
        assert_eq!(status(&c).await, UNREACHED);
        assert_eq!(one.hits.load(Ordering::SeqCst), 0);
    }
}

/// The gateway shows its certificate where it is asked for, and picks up a
/// renewed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gateways_own_certificate_is_shown_and_renewed() {
    let authority = ca("app-ca");
    let clients = ca("clients-ca");
    let l = leaf(Some(&authority), &["app.internal"], NOW);
    let app = app("mutual", server_config(&l, H1, Some(&clients)), false).await;
    let dir = TempDir::new("upstream-tls");
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    let write = |l: &Leaf| {
        std::fs::write(&cert, &l.cert_pem).expect("cert");
        std::fs::write(&key, &l.key_pem).expect("key");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
    };
    let up = |own: bool| {
        let mut tls = json!({"ca": authority.pem});
        if own {
            tls["client_certificate"] = json!({"cert_path": cert, "key_path": key});
        }
        json!({"targets": at("app.internal", &app), "tls": tls})
    };
    let (_gw, c, _) = gateway(up(false)).await;
    assert_eq!(status(&c).await, StatusCode::BAD_GATEWAY, "none shown");

    // One the application does not know, then a good one in the same files.
    write(&leaf(Some(&authority), &["gateway"], NOW));
    let (gw, c, _) = gateway(up(true)).await;
    assert_eq!(status(&c).await, StatusCode::BAD_GATEWAY, "a stranger's");
    write(&leaf(Some(&clients), &["gateway"], NOW));
    assert!(gw.check_certificate_files().await, "noticed");
    assert_eq!(status(&c).await, StatusCode::OK);
    assert!(
        app.handshakes
            .lock()
            .expect("lock")
            .iter()
            .all(|(_, own)| *own)
    );

    // The same files read again are the same client: the connections stay.
    let before = app.handshakes.lock().expect("lock").len();
    for _ in 0..3 {
        gw.apply(config(doc(up(true)))).await.expect("applies");
        assert_eq!(status(&c).await, StatusCode::OK);
    }
    assert_eq!(app.handshakes.lock().expect("lock").len(), before);

    // A pair that does not fit is refused when the document is applied.
    std::fs::write(&key, &leaf(None, &["x"], NOW).key_pem).expect("key");
    let e = gw.apply(config(doc(up(true)))).await.expect_err("refused");
    assert!(e.to_string().contains("upstream app"), "{e}");
}

/// Two names on one address: a connection checked for one of them never
/// carries a request for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_are_not_shared_between_names() {
    let authority = ca("shared-ca");
    let l = leaf(Some(&authority), &["one.internal"], NOW);
    let app = app("one", server_config(&l, H1, None), false).await;
    let mut d = doc(json!({"targets": at("one.internal", &app), "tls": {"ca": authority.pem}}));
    d["upstreams"].as_array_mut().expect("list").push(json!({
        "id": "two", "tenant": "t",
        "targets": at("two.internal", &app), "tls": {"ca": authority.pem}
    }));
    d["routes"].as_array_mut().expect("list").push(json!({
        "id": "r2", "tenant": "t", "listeners": ["web"], "hosts": ["two.test"],
        "action": {"type": "forward", "upstream": "two"}
    }));
    let gw = Gateway::with_lookup(None, local_names());
    gw.apply(config(d)).await.expect("applies");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("listener"));
    for _ in 0..3 {
        assert_eq!(c.get("h.test", "/").await.0, StatusCode::OK);
        assert_eq!(c.get("two.test", "/").await.0, UNREACHED);
    }
}

/// Health checks look at the certificate every time: a target whose
/// certificate stops being good leaves the rotation, with a word on why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_go_over_tls_and_notice_a_bad_certificate() {
    let authority = ca("check-ca");
    let good = leaf(Some(&authority), &["app.internal"], NOW);
    let app = app("checked", server_config(&good, H1, None), false).await;
    let (gw, c, _) = gateway(json!({
        "targets": at("app.internal", &app), "tls": {"ca": authority.pem},
        "health_check": {"path": "/health", "interval_ms": 500, "timeout_ms": 500,
                         "healthy_threshold": 1, "unhealthy_threshold": 1}
    }))
    .await;
    let settle = |want: StatusCode| {
        let c = c.clone();
        async move {
            for _ in 0..200 {
                if status(&c).await == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("never answered {want}");
        }
    };
    // (A busy computer may need more than one check for the first answer.)
    settle(StatusCode::OK).await;
    app.healthy.store(false, Ordering::SeqCst);
    settle(StatusCode::SERVICE_UNAVAILABLE).await;
    app.healthy.store(true, Ordering::SeqCst);
    settle(StatusCode::OK).await;
    *app.config.lock().expect("lock") = server_config(
        &leaf(Some(&authority), &["app.internal"], (-30, -1)),
        H1,
        None,
    );
    settle(StatusCode::SERVICE_UNAVAILABLE).await;
    let st = serde_json::to_string(&gw.status().await).expect("status");
    assert!(st.contains("expired"), "{st}");
}

/// A failed handshake sent nothing: the request goes on to the next target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_handshake_moves_on_to_the_next_target() {
    let authority = ca("retry-ca");
    let good = leaf(Some(&authority), &["app.internal"], NOW);
    let bad = leaf(Some(&authority), &["app.internal"], (-30, -1));
    let a = app("bad", server_config(&bad, H1, None), false).await;
    let b = app("good", server_config(&good, H1, None), false).await;
    let (_gw, c, _) = gateway(json!({
        "targets": [
            {"address": format!("https://app.internal:{}", a.addr.port())},
            {"address": format!("https://app.internal:{}", b.addr.port())},
        ],
        "tls": {"ca": authority.pem}
    }))
    .await;
    for _ in 0..6 {
        let (s, body, _) = c.get("h.test", "/").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "good"));
    }
    assert_eq!(a.hits.load(Ordering::SeqCst), 0);
}

/// A server that takes the connection and then says nothing is given up
/// after the connect timeout, not after the time for an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connect_timeout_covers_the_handshake() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("address").port();
    let held = tokio::spawn(async move {
        let mut all = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            all.push(s);
        }
    });
    let (_gw, c, _) = gateway(json!({
        "targets": [{"address": format!("https://app.internal:{port}")}],
        "timeouts": {"connect_ms": 300}
    }))
    .await;
    let started = std::time::Instant::now();
    assert_eq!(status(&c).await, UNREACHED);
    assert!(started.elapsed() < Duration::from_secs(3));
    held.abort();
}
