//! `client_certificate` through real TLS connections: who gets in, who does
//! not however they connect, and what the application is told.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose as Eku, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn ca(name: &str) -> Ca {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = p.self_signed(&key).expect("ca");
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(p, key),
    }
}

#[derive(Clone)]
struct Leaf {
    chain: Vec<CertificateDer<'static>>,
    key: Arc<PrivateKeyDer<'static>>,
}

fn leaf(ca: &Ca, cn: &str, change: impl FnOnce(&mut CertificateParams)) -> Leaf {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.extended_key_usages = vec![Eku::ClientAuth];
    change(&mut p);
    let cert = p.signed_by(&key, &ca.issuer).expect("sign");
    Leaf {
        chain: vec![cert.der().clone()],
        key: Arc::new(PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).expect("key")),
    }
}

fn fingerprint(l: &Leaf) -> String {
    ring::digest::digest(&ring::digest::SHA256, l.chain[0].as_ref())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Answers with the request's head as its body.
async fn application() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    while let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: Vec<u8> = got.drain(..i + 4).collect();
                        seen.fetch_add(1, Ordering::SeqCst);
                        let mut a =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", head.len())
                                .into_bytes();
                        a.extend_from_slice(&head);
                        if s.write_all(&a).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, hits)
}

struct Lab {
    gw: Arc<Gateway>,
    addr: SocketAddr,
    server: TestCert,
    hits: Arc<AtomicUsize>,
    app: SocketAddr,
    _dir: TempDir,
}

fn document(l: &Lab, routes: &[(&str, Value)]) -> Value {
    let routes: Vec<Value> = routes
        .iter()
        .enumerate()
        .map(|(i, (host, mw))| {
            json!({"id": format!("r{i}"), "tenant": "t", "listeners": ["web"], "hosts": [host],
                   "middlewares": mw, "action": {"type": "forward", "upstream": "u"}})
        })
        .collect();
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "c", "hosts": ["open.test", "guarded.test", "other.test", "*.wild.test"],
            "cert_path": l.server.cert_path, "key_path": l.server.key_path, "default": true}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": l.app.to_string()}]}],
        "routes": routes
    })
}

impl Lab {
    async fn new(tag: &str, flat: bool, routes: &[(&str, Value)]) -> Self {
        let dir = TempDir::new(tag);
        let server = self_signed(
            dir.path(),
            "server",
            &["open.test", "guarded.test", "other.test", "*.wild.test"],
        );
        let (app, hits) = application().await;
        let gw = Gateway::new(None);
        gw.set_http1_flat(flat);
        let mut l = Self {
            gw,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            server,
            hits,
            app,
            _dir: dir,
        };
        l.apply(routes).await;
        l.addr = l.gw.listener_addr("web").await.expect("addr");
        l
    }

    async fn apply(&self, routes: &[(&str, Value)]) {
        self.gw
            .apply(config(document(self, routes)))
            .await
            .expect("apply");
    }

    fn client(&self, who: Option<&Leaf>, tls12: bool) -> (Arc<rustls::ClientConfig>, Arc<Asked>) {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.server.der.clone()).expect("root");
        let provider = ployrix_gateway::tls::provider();
        let asked = Arc::new(Asked {
            times: AtomicUsize::new(0),
            named: AtomicUsize::new(0),
            with: who.map(|l| {
                Arc::new(
                    rustls::sign::CertifiedKey::from_der(
                        l.chain.clone(),
                        l.key.clone_key(),
                        &provider,
                    )
                    .expect("key"),
                )
            }),
        });
        let version = if tls12 {
            &rustls::version::TLS12
        } else {
            &rustls::version::TLS13
        };
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .expect("version")
            .with_root_certificates(roots)
            .with_client_cert_resolver(asked.clone());
        (Arc::new(cfg), asked)
    }

    async fn connect(&self, cfg: &Arc<rustls::ClientConfig>, sni: &str) -> Conn {
        let tcp = TcpStream::connect(self.addr).await.expect("connect");
        let name = ServerName::try_from(sni.to_owned()).expect("name");
        Conn(
            tokio_rustls::TlsConnector::from(cfg.clone())
                .connect(name, tcp)
                .await
                .expect("handshake"),
        )
    }

    /// One request on a connection of its own.
    async fn get(&self, who: Option<&Leaf>, sni: &str, host: &str) -> (u16, String) {
        let (cfg, _) = self.client(who, false);
        self.connect(&cfg, sni).await.get(host, "").await
    }
}

/// The client's certificate, and how often it was asked for one.
#[derive(Debug)]
struct Asked {
    times: AtomicUsize,
    /// How many authorities the last question named.
    named: AtomicUsize,
    with: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl ResolvesClientCert for Asked {
    fn resolve(
        &self,
        hints: &[&[u8]],
        _: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.named.store(hints.len(), Ordering::SeqCst);
        self.times.fetch_add(1, Ordering::SeqCst);
        self.with.clone()
    }
    fn has_certs(&self) -> bool {
        true
    }
}

struct Conn(tokio_rustls::client::TlsStream<TcpStream>);

impl Conn {
    async fn get(&mut self, host: &str, more: &str) -> (u16, String) {
        self.0
            .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n{more}\r\n").as_bytes())
            .await
            .expect("write");
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = self.0.read(&mut buf).await.expect("read");
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let head = head.to_ascii_lowercase();
                let want: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.trim().parse().expect("length"));
                if body.len() >= want {
                    let code = head.split(' ').nth(1).expect("status").parse();
                    return (code.expect("number"), body.to_owned());
                }
            }
            assert!(n > 0, "closed early: {text}");
        }
    }
}

fn wants(ca: &Ca, more: Value) -> Value {
    let mut c = json!({"ca": ca.pem});
    if let (Some(a), Some(b)) = (c.as_object_mut(), more.as_object()) {
        a.extend(b.clone());
    }
    json!({"client_certificate": c})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_valid_certificate_of_the_authority_gets_in() {
    let ours = ca("ours");
    let good = leaf(&ours, "alice", |_| {});
    let bad = [
        ("stranger", leaf(&ca("ours"), "alice", |_| {})),
        (
            "expired",
            leaf(&ours, "alice", |p| {
                p.not_after = rcgen::date_time_ymd(2020, 1, 1)
            }),
        ),
        (
            "early",
            leaf(&ours, "alice", |p| {
                p.not_before = rcgen::date_time_ymd(2090, 1, 1)
            }),
        ),
        (
            "for servers",
            leaf(&ours, "alice", |p| {
                p.extended_key_usages = vec![Eku::ServerAuth]
            }),
        ),
    ];
    for flat in [true, false] {
        let l = Lab::new(
            "mtls-who",
            flat,
            &[
                ("guarded.test", wants(&ours, json!({}))),
                ("open.test", json!({})),
            ],
        )
        .await;
        for tls12 in [false, true] {
            let (cfg, asked) = l.client(None, tls12);
            let mut c = l.connect(&cfg, "guarded.test").await;
            assert_eq!(c.get("guarded.test", "").await.0, 403, "none");
            assert_eq!(asked.times.load(Ordering::SeqCst), 1);
            for (what, who) in &bad {
                let (cfg, _) = l.client(Some(who), tls12);
                let mut c = l.connect(&cfg, "guarded.test").await;
                assert_eq!(c.get("guarded.test", "").await.0, 403, "{what}");
            }
            assert_eq!(l.hits.load(Ordering::SeqCst), 0, "the application saw one");
            let (cfg, _) = l.client(Some(&good), tls12);
            // The second connection may resume the first one's session.
            for _ in 0..2 {
                let mut c = l.connect(&cfg, "guarded.test").await;
                assert_eq!(c.get("guarded.test", "").await.0, 200);
                assert_eq!(c.get("guarded.test", "").await.0, 200);
            }
            l.hits.store(0, Ordering::SeqCst);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_made_for_another_name_is_no_way_in() {
    let ours = ca("ours");
    let good = leaf(&ours, "alice", |_| {});
    let l = Lab::new(
        "mtls-sni",
        true,
        &[
            ("guarded.test", wants(&ours, json!({}))),
            ("*.wild.test", wants(&ours, json!({}))),
            ("open.test", json!({})),
        ],
    )
    .await;
    // Nobody is asked where no route wants to know.
    let (cfg, asked) = l.client(Some(&good), false);
    let mut c = l.connect(&cfg, "open.test").await;
    assert_eq!(c.get("open.test", "").await.0, 200);
    assert_eq!(asked.times.load(Ordering::SeqCst), 0);
    // The same connection for the guarded name: come back on another.
    assert_eq!(c.get("guarded.test", "").await.0, 421);
    assert_eq!(c.get("a.wild.test", "").await.0, 421);
    assert_eq!(l.hits.load(Ordering::SeqCst), 1);
    // Asked for one name, used for another that wants the same.
    assert_eq!(
        l.get(Some(&good), "a.wild.test", "guarded.test").await.0,
        200
    );
    // Refused on a connection for another name: one of its own may do.
    assert_eq!(l.get(None, "a.wild.test", "guarded.test").await.0, 421);
    assert_eq!(l.get(None, "guarded.test", "open.test").await.0, 200);
    // Without a name in the handshake.
    let (mut cfg, asked) = l.client(Some(&good), false);
    Arc::get_mut(&mut cfg).expect("sole").enable_sni = false;
    let mut c = l.connect(&cfg, "guarded.test").await;
    assert_eq!(asked.times.load(Ordering::SeqCst), 1);
    assert_eq!(c.get("guarded.test", "").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_allow_list_names_people_or_certificates() {
    let ours = ca("ours");
    let alice = leaf(&ours, "alice", |_| {});
    let bob = leaf(&ours, "bob", |p| {
        p.subject_alt_names = vec![
            SanType::Rfc822Name("bob@a.test".try_into().expect("mail")),
            SanType::URI("spiffe://a.test/bob".try_into().expect("uri")),
        ];
    });
    let l = Lab::new("mtls-allow", true, &[]).await;
    for (allow, a, b) in [
        (json!(["alice"]), 200, 403),
        (json!(["Alice", "ali", "alicex"]), 403, 403),
        (json!(["bob@a.test"]), 403, 200),
        (json!(["spiffe://a.test/bob"]), 403, 200),
        (json!([format!("sha256:{}", fingerprint(&alice))]), 200, 403),
        (
            json!([
                format!("sha256:{}", fingerprint(&alice).to_uppercase()),
                "bob"
            ]),
            200,
            200,
        ),
    ] {
        l.apply(&[("guarded.test", wants(&ours, json!({"allow": allow})))])
            .await;
        for (who, code) in [(&alice, a), (&bob, b)] {
            let got = l.get(Some(who), "guarded.test", "guarded.test").await.0;
            assert_eq!(got, code, "{allow}");
        }
    }
}

/// A revocation list of `ca` that names `serials` and was due `next_year`.
fn crl(ca: &Ca, serials: &[u64], next_year: i32) -> String {
    issued_crl(ca, serials, next_year, 1, 1, None)
}

/// The same, issued on a day of January 2025 with this number.
fn issued_crl(
    ca: &Ca,
    serials: &[u64],
    next_year: i32,
    day: u8,
    number: u64,
    part: Option<&str>,
) -> String {
    let at = rcgen::date_time_ymd(2025, 1, day);
    rcgen::CertificateRevocationListParams {
        this_update: at,
        next_update: rcgen::date_time_ymd(next_year, 1, 1),
        crl_number: number.into(),
        issuing_distribution_point: part.map(|uri| rcgen::CrlIssuingDistributionPoint {
            distribution_point: rcgen::CrlDistributionPoint {
                uris: vec![uri.into()],
            },
            scope: None,
        }),
        revoked_certs: serials
            .iter()
            .map(|s| rcgen::RevokedCertParams {
                serial_number: (*s).into(),
                revocation_time: at,
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&ca.issuer)
    .expect("list")
    .pem()
    .expect("pem")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_certificate_is_refused_also_on_an_open_connection() {
    let (ours, theirs) = (ca("ours"), ca("theirs"));
    let numbered = |n: u64| move |p: &mut CertificateParams| p.serial_number = Some(n.into());
    let alice = leaf(&ours, "alice", numbered(7));
    let bob = leaf(&ours, "bob", numbered(8));
    let l = Lab::new(
        "mtls-crl",
        true,
        &[("guarded.test", wants(&ours, json!({})))],
    )
    .await;
    let (cfg, _) = l.client(Some(&alice), false);
    let mut open = l.connect(&cfg, "guarded.test").await;
    assert_eq!(open.get("guarded.test", "").await.0, 200);
    let forged = {
        let same_name = ca("ours");
        crl(&same_name, &[], 2090)
    };
    let old = issued_crl(&ours, &[], 2090, 1, 255, None);
    let new = issued_crl(&ours, &[7], 2090, 2, 256, None);
    let next = issued_crl(&ours, &[7], 2090, 1, 1 << 40, None);
    let part = |uri, serials: &[u64]| issued_crl(&ours, serials, 2090, 3, 300, Some(uri));
    let (one, two) = (part("http://a.test/1", &[]), part("http://a.test/2", &[7]));
    for (list, a, b) in [
        (crl(&ours, &[7], 2090), 403, 200),
        // Late, but what it names stays revoked.
        (crl(&ours, &[7], 2026), 403, 200),
        // Covers neither: nothing is known of them.
        (crl(&theirs, &[], 2090), 403, 403),
        (forged, 403, 403),
        (crl(&ours, &[], 2090), 200, 200),
        (crl(&theirs, &[], 2090) + &crl(&ours, &[8], 2090), 200, 403),
        // Two of one issuer: the newer one counts, wherever it stands.
        (old.clone() + &new, 403, 200),
        (new.clone() + &old, 403, 200),
        (old.clone() + &next, 403, 200),
        (next + &old, 403, 200),
        // A newer one for a part of the certificates replaces neither the
        // full one nor another part.
        (new.clone() + &one, 403, 200),
        (one.clone() + &new, 403, 200),
        (one.clone() + &two, 403, 200),
        (two + &one, 403, 200),
    ] {
        l.apply(&[("guarded.test", wants(&ours, json!({"crl": list})))])
            .await;
        assert_eq!(open.get("guarded.test", "").await.0, a);
        for (who, code) in [(&alice, a), (&bob, b)] {
            assert_eq!(
                l.get(Some(who), "guarded.test", "guarded.test").await.0,
                code
            );
        }
    }
    let broken = "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n";
    let bad = [("guarded.test", wants(&ours, json!({"crl": broken})))];
    let e =
        l.gw.apply(config(document(&l, &bad)))
            .await
            .expect_err("refused");
    assert!(e.to_string().contains("client_certificate.crl"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_is_stronger_than_allow_and_sees_every_name() {
    let ours = ca("ours");
    let alice = leaf(&ours, "alice", |_| {});
    let two = leaf(&ours, "x", |p| {
        let mut n = rcgen::DistinguishedName::new();
        n.push(DnType::CommonName, "bob");
        n.push(DnType::CustomDnType(vec![2, 5, 4, 3]), "alice");
        p.distinguished_name = n;
        p.subject_alt_names = vec![SanType::Rfc822Name("bob@a.test".try_into().expect("mail"))];
    });
    // An e-mail name that is no text: whom it means, nobody can say.
    let garbled = leaf(&ours, "carol", |p| {
        let san = vec![0x30, 3, 0x81, 1, 0xe9];
        p.custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                san,
            ));
    });
    let l = Lab::new("mtls-deny", true, &[]).await;
    let print = format!("sha256:{}", fingerprint(&alice));
    for (more, a, b) in [
        (json!({"deny": ["alice"]}), 403, 403),
        (json!({"deny": ["bob"]}), 200, 403),
        (json!({"deny": ["bob@a.test"]}), 200, 403),
        (json!({"deny": [print]}), 403, 200),
        (json!({"deny": [print], "allow": ["alice"]}), 403, 403),
        (json!({"deny": ["Alice"]}), 200, 200),
    ] {
        l.apply(&[("guarded.test", wants(&ours, more.clone()))])
            .await;
        for (who, code) in [(&alice, a), (&two, b)] {
            let got = l.get(Some(who), "guarded.test", "guarded.test").await.0;
            assert_eq!(got, code, "{more}");
        }
        let by_name = !more["deny"][0].as_str().expect("name").contains("sha256");
        let got = l
            .get(Some(&garbled), "guarded.test", "guarded.test")
            .await
            .0;
        assert_eq!(
            got,
            if by_name || more["allow"].is_array() {
                403
            } else {
                200
            },
            "{more}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_application_is_told_only_what_was_checked() {
    let ours = ca("ours");
    let who = leaf(&ours, "Ann, CN=root", |_| {});
    let nameless = leaf(&ours, "x", |p| {
        p.distinguished_name = rcgen::DistinguishedName::new();
    });
    let told = json!({"name_header": "X-Client-Name", "fingerprint_header": "X-Client-Print"});
    for flat in [true, false] {
        let l = Lab::new(
            "mtls-told",
            flat,
            &[("guarded.test", wants(&ours, told.clone()))],
        )
        .await;
        let forged = "X-Client-Name: root\r\nx_client_name: root\r\nX-Client.Name: root\r\n\
            X-Client-Print: 00\r\nConnection: x-client-name, x-client-print\r\n";
        let (cfg, _) = l.client(Some(&who), false);
        let mut c = l.connect(&cfg, "guarded.test").await;
        let (code, head) = c.get("guarded.test", forged).await;
        assert_eq!(code, 200);
        let head = head.to_ascii_lowercase();
        assert!(
            head.contains("x-client-name: ann%2c%20cn%3droot\r\n"),
            "{head}"
        );
        let print = format!("x-client-print: {}\r\n", fingerprint(&who));
        assert!(head.contains(&print), "{head}");
        assert_eq!(head.matches("client").count(), 2, "{head}");
        // No name in the certificate: none, rather than the client's.
        let (cfg, _) = l.client(Some(&nameless), false);
        let mut c = l.connect(&cfg, "guarded.test").await;
        let (code, head) = c.get("guarded.test", forged).await;
        assert_eq!(code, 200);
        assert!(!head.contains("root"), "{head}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_name_is_asked_for_its_own_authorities_and_long_ones_break_nothing() {
    let (ours, theirs) = (ca("ours"), ca("theirs"));
    let good = leaf(&ours, "alice", |_| {});
    let long = |i: usize| {
        let key = KeyPair::generate().expect("key");
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::OrganizationName, format!("{i}").repeat(19_000));
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let cert = p.self_signed(&key).expect("ca");
        let pem = cert.pem();
        (pem, Issuer::new(p, key))
    };
    let long: Vec<Ca> = (0..5)
        .map(long)
        .map(|(pem, issuer)| Ca { pem, issuer })
        .collect();
    let theirs_too = leaf(&long[0], "bob", |_| {});
    let mut routes = vec![
        ("guarded.test", wants(&ours, json!({}))),
        ("other.test", wants(&theirs, json!({}))),
        ("*.wild.test", wants(&theirs, json!({}))),
        ("a.wild.test", wants(&ours, json!({}))),
    ];
    let names: Vec<String> = (0..5).map(|i| format!("long{i}.test")).collect();
    for (n, c) in names.iter().zip(&long) {
        routes.push((n, wants(c, json!({}))));
    }
    let l = Lab::new("mtls-names", true, &routes).await;
    for tls12 in [false, true] {
        for (sni, named) in [
            ("guarded.test", 1),
            ("other.test", 1),
            ("b.wild.test", 1),
            // For the exact route or the wildcard's: the path decides.
            ("a.wild.test", 0),
        ] {
            let (cfg, asked) = l.client(Some(&good), tls12);
            let mut c = l.connect(&cfg, sni).await;
            assert_eq!(c.get("guarded.test", "").await.0, 200, "{sni}");
            assert_eq!(asked.named.load(Ordering::SeqCst), named, "{sni}");
        }
        let (mut cfg, asked) = l.client(Some(&good), tls12);
        Arc::get_mut(&mut cfg).expect("sole").enable_sni = false;
        let mut c = l.connect(&cfg, "guarded.test").await;
        assert_eq!(c.get("guarded.test", "").await.0, 200, "no name");
        assert_eq!(asked.named.load(Ordering::SeqCst), 0);
    }
    // Too long to be named, still the one that decides. The server's
    // certificate covers no such name: the handshake has a covered one.
    let (cfg, _) = l.client(Some(&theirs_too), false);
    let mut c = l.connect(&cfg, "guarded.test").await;
    assert_eq!(c.get("guarded.test", "").await.0, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_document_counts_on_open_connections() {
    let (ours, theirs) = (ca("ours"), ca("theirs"));
    let good = leaf(&ours, "alice", |_| {});
    let l = Lab::new("mtls-change", true, &[("guarded.test", json!({}))]).await;
    let (cfg, _) = l.client(Some(&good), false);
    let mut before = l.connect(&cfg, "guarded.test").await;
    assert_eq!(before.get("guarded.test", "").await.0, 200);
    l.apply(&[
        ("guarded.test", wants(&ours, json!({}))),
        ("other.test", wants(&theirs, json!({}))),
    ])
    .await;
    assert_eq!(before.get("guarded.test", "").await.0, 421);
    // One connection, two routes, each with its own authority.
    let mut after = l.connect(&cfg, "guarded.test").await;
    for _ in 0..2 {
        assert_eq!(after.get("guarded.test", "").await.0, 200);
        assert_eq!(after.get("other.test", "").await.0, 421);
    }
    l.apply(&[("guarded.test", wants(&theirs, json!({})))])
        .await;
    assert_eq!(after.get("guarded.test", "").await.0, 403);
    // An authority that does not load never replaces one that does.
    let broken = json!({"client_certificate": {"ca":
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}});
    let e =
        l.gw.apply(config(document(&l, &[("guarded.test", broken)])))
            .await
            .expect_err("refused");
    assert!(e.to_string().contains("client_certificate.ca"), "{e}");
    assert_eq!(after.get("guarded.test", "").await.0, 403);
}
