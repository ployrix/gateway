//! Mutual TLS for the admin API (ADR-G0013): `--admin-tls-cert`,
//! `--admin-tls-key` and `--admin-client-ca`. With them the TCP admin
//! listener speaks TLS 1.3 only and accepts a connection only when the
//! client shows a certificate that chains to the client CA and is meant
//! for client authentication (extended key usage `clientAuth`); the bearer
//! token is still required on top.
//!
//! The three files are read again when one of them changes (checked at
//! each new connection, which is rare on the admin port), so a renewed
//! certificate is used without a restart. A changed file that cannot be
//! loaded is reported and the previous configuration stays in use.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};

/// How long a client may take to finish the TLS handshake.
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// The three files of the admin API's mutual TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminTlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: PathBuf,
}

type Stamp = [Option<(SystemTime, u64)>; 3];

/// The admin API's TLS settings, reloaded when the files change.
pub struct AdminTls {
    files: AdminTlsFiles,
    current: Mutex<(Stamp, Arc<ServerConfig>)>,
}

impl std::fmt::Debug for AdminTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminTls")
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

fn stamp_of(p: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}

impl AdminTls {
    /// Loads the files; any problem is an error naming the file (never
    /// its contents).
    pub fn load(files: AdminTlsFiles) -> Result<Self, String> {
        let stamp = stamps(&files);
        let cfg = build(&files)?;
        Ok(Self {
            files,
            current: Mutex::new((stamp, Arc::new(cfg))),
        })
    }

    /// The configuration for a new connection.
    pub fn config(&self) -> Arc<ServerConfig> {
        let now = stamps(&self.files);
        let mut cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if now != cur.0 {
            match build(&self.files) {
                Ok(cfg) => {
                    tracing::info!("admin API TLS files changed; new connections use them");
                    *cur = (now, Arc::new(cfg));
                }
                Err(e) => {
                    // Remember the stamp so the warning is logged once per change.
                    tracing::warn!(error = %e, "admin API TLS files changed but cannot be used; the previous ones stay");
                    cur.0 = now;
                }
            }
        }
        cur.1.clone()
    }
}

fn stamps(f: &AdminTlsFiles) -> Stamp {
    [stamp_of(&f.cert), stamp_of(&f.key), stamp_of(&f.client_ca)]
}

fn build(f: &AdminTlsFiles) -> Result<ServerConfig, String> {
    // As the data plane's certificates: a regular file of bounded size,
    // the key's bytes wiped after use.
    let read = |p: &Path, what: &str| {
        crate::tls::read_pem_file(p, what == "TLS key")
            .map(|r| r.0)
            .map_err(|e| format!("cannot read the admin {what} {}: {e}", p.display()))
    };
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&read(&f.cert, "TLS certificate")?)
            .collect::<Result<_, _>>()
            .map_err(|_| format!("{}: not a PEM certificate chain", f.cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: holds no certificate", f.cert.display()));
    }
    let key = PrivateKeyDer::from_pem_slice(&read(&f.key, "TLS key")?)
        .map_err(|_| format!("{}: not a PEM private key", f.key.display()))?;
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&read(&f.client_ca, "client CA")?) {
        let c = c.map_err(|_| format!("{}: not a PEM certificate", f.client_ca.display()))?;
        roots
            .add(c)
            .map_err(|e| format!("{}: {e}", f.client_ca.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: holds no certificate", f.client_ca.display()));
    }
    let provider = crate::tls::provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("{}: {e}", f.client_ca.display()))?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| format!("{} / {}: {e}", f.cert.display(), f.key.display()))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Accepts connections on `listener`, finishes the TLS handshake (bounded)
/// and hands each to the admin API.
pub async fn serve(
    listener: tokio::net::TcpListener,
    tls: Arc<AdminTls>,
    gateway: Arc<crate::control::Gateway>,
    token: Option<crate::admin::AdminToken>,
) {
    let places = crate::admin::Places::new();
    // Anybody who reaches the port can bring these about.
    let told = Arc::new(crate::seldom::Seldom::default());
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Some(place) = places.take(Some(peer.ip())) else {
            continue;
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(tls.config());
        let (gw, token, told) = (gateway.clone(), token.clone(), told.clone());
        tokio::spawn(async move {
            match tokio::time::timeout(HANDSHAKE_WITHIN, acceptor.accept(stream)).await {
                Ok(Ok(s)) => {
                    crate::admin::connection(s, gw, token, crate::admin::Channel::MutualTls, place)
                        .await
                }
                Ok(Err(e)) => told.say(|not_logged| {
                    tracing::warn!(peer = %peer, error = %e, not_logged, "admin API: TLS handshake refused");
                }),
                Err(_) => told.say(|not_logged| {
                    tracing::warn!(peer = %peer, not_logged, "admin API: TLS handshake timed out");
                }),
            }
        });
    }
}
