//! The admin API's mutual TLS (ADR-G0013) and the pushed sequence: only a
//! client certificate from the client CA with `clientAuth` gets in, and a
//! controller's sequence never goes backwards, also across a restart.

use std::sync::Arc;
use std::time::Duration;

use ployrix_gateway::admin::AdminToken;
use ployrix_gateway::admin_tls::{AdminTls, AdminTlsFiles};
use ployrix_gateway::control::{ApplyError, Gateway, Pushed};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "admin-mtls-test-token-0123456789abcdef";

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "ployrix-gw-mtls-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&d).expect("dir");
    d
}

struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn ca() -> Ca {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::default();
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let cert = p.self_signed(&key).expect("ca");
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(p, key),
    }
}

/// A leaf for `name` with only `eku`; `(cert_pem, key_pem)`.
fn leaf(ca: &Ca, name: &str, eku: ExtendedKeyUsagePurpose) -> (String, String) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec![name.to_owned()]).expect("params");
    p.extended_key_usages = vec![eku];
    let cert = p.signed_by(&key, &ca.issuer).expect("sign");
    (cert.pem(), key.serialize_pem())
}

async fn gateway() -> Arc<Gateway> {
    let gw = Gateway::new(None);
    gw.apply(ployrix_gateway_config::GatewayConfig::from_json(br#"{"version":1}"#).expect("doc"))
        .await
        .expect("apply");
    gw
}

/// `GET /healthz` over TLS with an optional client identity: the status
/// line, or the error.
async fn healthz(
    addr: std::net::SocketAddr,
    ca_pem: &str,
    client: Option<&(String, String)>,
) -> Result<String, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.expect("pem")).expect("root");
    }
    let provider = ployrix_gateway::tls::provider();
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots);
    let cfg = match client {
        Some((cert, key)) => b
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .expect("chain"),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key"),
            )
            .expect("client auth"),
        None => b.with_no_client_auth(),
    };
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("node.test").expect("name"), tcp)
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: node.test\r\nconnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .map_err(|_| "timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out).into_owned();
    text.lines()
        .next()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "no answer".to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_client_auth_certificates_from_the_client_ca_get_in() {
    let node_ca = ca();
    let other_ca = ca();
    let dir = tmp("files");
    let (cert, key) = leaf(&node_ca, "node.test", ExtendedKeyUsagePurpose::ServerAuth);
    std::fs::write(dir.join("cert.pem"), &cert).expect("w");
    std::fs::write(dir.join("key.pem"), &key).expect("w");
    std::fs::write(dir.join("ca.pem"), &node_ca.pem).expect("w");
    let files = AdminTlsFiles {
        cert: dir.join("cert.pem"),
        key: dir.join("key.pem"),
        client_ca: dir.join("ca.pem"),
    };
    let tls = Arc::new(AdminTls::load(files.clone()).expect("load"));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(ployrix_gateway::admin_tls::serve(
        l,
        tls,
        gateway().await,
        Some(AdminToken::new(TOKEN).expect("token")),
    ));

    let panel = leaf(&node_ca, "panel.test", ExtendedKeyUsagePurpose::ClientAuth);
    let ok = healthz(addr, &node_ca.pem, Some(&panel)).await;
    assert_eq!(ok.as_deref(), Ok("HTTP/1.1 200 OK"), "{ok:?}");
    // No certificate, a certificate from another CA, and a node's own
    // certificate (serverAuth only) are all refused.
    assert!(healthz(addr, &node_ca.pem, None).await.is_err());
    let stranger = leaf(&other_ca, "panel.test", ExtendedKeyUsagePurpose::ClientAuth);
    assert!(healthz(addr, &node_ca.pem, Some(&stranger)).await.is_err());
    let sibling = leaf(&node_ca, "other.test", ExtendedKeyUsagePurpose::ServerAuth);
    assert!(healthz(addr, &node_ca.pem, Some(&sibling)).await.is_err());

    // A broken replacement keeps the loaded pair; a good one is used for
    // new connections without a restart.
    std::fs::write(dir.join("cert.pem"), "not a certificate").expect("w");
    assert!(healthz(addr, &node_ca.pem, Some(&panel)).await.is_ok());
    let (cert2, key2) = leaf(&node_ca, "node.test", ExtendedKeyUsagePurpose::ServerAuth);
    std::fs::write(dir.join("key.pem"), &key2).expect("w");
    std::fs::write(dir.join("cert.pem"), &cert2).expect("w");
    assert!(healthz(addr, &node_ca.pem, Some(&panel)).await.is_ok());

    // Loading refuses missing or mismatched files with the file's name.
    let mut bad = files;
    bad.client_ca = dir.join("missing.pem");
    let e = AdminTls::load(bad).expect_err("missing");
    assert!(e.contains("missing.pem"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pushed_sequences_never_go_back_also_after_a_restart() {
    let state = tmp("state");
    let doc =
        || ployrix_gateway_config::GatewayConfig::from_json(br#"{"version":1}"#).expect("doc");
    let pushed = |n: u64| Pushed {
        sequence: Some(n),
        digest: Some(format!("sha256:{n:064x}")),
    };
    let gw = Gateway::new(Some(state.clone()));
    gw.apply_versioned(doc(), None, Some(pushed(5)))
        .await
        .expect("5");
    // The same sequence again is a re-push, allowed.
    gw.apply_versioned(doc(), None, Some(pushed(5)))
        .await
        .expect("5 again");
    // Another document under the running sequence: a second writer.
    let other = Pushed {
        sequence: Some(5),
        digest: Some("sha256:another-document".to_owned()),
    };
    let e = gw
        .apply_versioned(doc(), None, Some(other))
        .await
        .expect_err("conflicting");
    assert!(
        matches!(e, ApplyError::ConflictingSequence { sequence: 5 }),
        "{e}"
    );
    let e = gw
        .apply_versioned(doc(), None, Some(pushed(4)))
        .await
        .expect_err("older");
    assert!(
        matches!(
            e,
            ApplyError::StaleSequence {
                given: 4,
                current: 5
            }
        ),
        "{e}"
    );
    let s = gw.status().await;
    assert_eq!(
        (s.sequence, s.config_digest.as_deref()),
        (Some(5), pushed(5).digest.as_deref())
    );
    // A local reload keeps the high-water mark and forgets the digest.
    gw.apply(doc()).await.expect("local");
    assert_eq!(gw.status().await.sequence, Some(5));
    assert_eq!(gw.status().await.config_digest, None);
    drop(gw);

    let again = Gateway::new(Some(state));
    let e = again
        .apply_versioned(doc(), None, Some(pushed(3)))
        .await
        .expect_err("still older after a restart");
    assert!(matches!(e, ApplyError::StaleSequence { .. }), "{e}");
    again
        .apply_versioned(doc(), None, Some(pushed(6)))
        .await
        .expect("newer");
}
