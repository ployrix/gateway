//! TLS toward the applications (ADR G0018): who is trusted at the other
//! end of an `https://` target and what the gateway shows there. The
//! certificate is checked on every handshake; nothing here can turn that
//! off.

use crate::endpoint::TlsTarget;
use ployrix_gateway_config::{
    Certificate, ConfigError, GatewayConfig, HttpsHost, TargetAddress, Upstream, UpstreamProtocol,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, Resumption, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;

/// The TLS side of one upstream's connections.
#[derive(Debug)]
pub struct UpstreamTls {
    /// Resumes sessions, which are forgotten after [`SESSIONS`].
    requests: Mutex<(Arc<ClientConfig>, Instant)>,
    /// Without resumption: a resumed session does not look at the
    /// certificate again, and a check is there to notice that it expired.
    checks: Arc<ClientConfig>,
    h2: bool,
}

/// How long sessions are resumed before a handshake looks at the
/// certificate again. A resumed one does not, and brings new tickets: on
/// its own it would go on after the certificate has expired.
const SESSIONS: Duration = Duration::from_secs(3600);

/// What a connection is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Requests,
    Checks,
}

impl UpstreamTls {
    /// The TLS client for `u`, which shows `key` to an application that
    /// asks. An error names the field of `tls` that is wrong.
    fn new(
        u: &Upstream,
        key: Option<&Arc<CertifiedKey>>,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Self, (&'static str, String)> {
        let verifier = verifier(u, provider)?;
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ("", e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut requests = match key {
            Some(k) => {
                builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(k.clone())))
            }
            None => builder.with_no_client_auth(),
        };
        let h2 = u.protocol == UpstreamProtocol::H2;
        let mut checks = requests.clone();
        checks.resumption = Resumption::disabled();
        // One protocol is offered, so an application that speaks another
        // one fails in the handshake and not in the middle of a request.
        requests.alpn_protocols = vec![if h2 { b"h2" as &[u8] } else { b"http/1.1" }.to_vec()];
        checks.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            requests: Mutex::new((Arc::new(requests), Instant::now())),
            checks: Arc::new(checks),
            h2,
        })
    }

    fn requests(&self) -> Arc<ClientConfig> {
        let mut r = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        if r.1.elapsed() >= SESSIONS {
            let mut fresh = ClientConfig::clone(&r.0);
            fresh.resumption = Resumption::default();
            *r = (Arc::new(fresh), Instant::now());
        }
        r.0.clone()
    }

    /// The handshake with `target` on a fresh connection to it.
    pub(crate) async fn handshake(
        &self,
        target: &TlsTarget,
        socket: TcpStream,
        purpose: Purpose,
    ) -> io::Result<TlsStream<TcpStream>> {
        let config = match purpose {
            Purpose::Requests => self.requests(),
            Purpose::Checks => self.checks.clone(),
        };
        let stream = tokio_rustls::TlsConnector::from(config)
            .connect(target.name().clone(), socket)
            .await
            .map_err(|e| io::Error::new(e.kind(), explain(&e)))?;
        if self.h2
            && purpose == Purpose::Requests
            && stream.get_ref().1.alpn_protocol() != Some(b"h2")
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS: the application did not agree on HTTP/2 (protocol h2)",
            ));
        }
        Ok(stream)
    }

    /// The handshake for a relayed connection. `alpn`: what was agreed on
    /// with the client, if anything; the application is asked for the same.
    pub(crate) async fn relayed(
        &self,
        target: &TlsTarget,
        socket: TcpStream,
        alpn: Option<&[u8]>,
    ) -> io::Result<TlsStream<TcpStream>> {
        let mut config = ClientConfig::clone(&self.checks);
        config.alpn_protocols = alpn.map(<[u8]>::to_vec).into_iter().collect();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(target.name().clone(), socket)
            .await
            .map_err(|e| io::Error::new(e.kind(), explain(&e)))
    }
}

/// Why a handshake failed, with what to do about the two failures that a
/// private certificate brings.
fn explain(e: &io::Error) -> String {
    let tls = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
    let hint = match tls {
        Some(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)) => {
            "; if the application's certificate is a private one, give its authority in tls.ca or its fingerprint in tls.pins"
        }
        Some(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        )) => "; tls.server_name says which name to expect",
        // Ours, in our own words.
        Some(rustls::Error::InvalidCertificate(CertificateError::Other(own))) => {
            return format!("TLS: {}", own.0);
        }
        _ => "",
    };
    format!("TLS: {e}{hint}")
}

fn verifier(
    u: &Upstream,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, (&'static str, String)> {
    let none = ployrix_gateway_config::UpstreamTls::default();
    let tls = u.tls.as_ref().unwrap_or(&none);
    if !tls.pins.is_empty() {
        let pins = tls
            .pins
            .iter()
            .map(|p| match ployrix_gateway_config::fingerprint_entry(p) {
                Some(Ok(f)) => Ok(f),
                Some(Err(why)) => Err(("pins", why.to_owned())),
                None => Err(("pins", format!("'{p}' is not a fingerprint"))),
            })
            .collect::<Result<_, _>>()?;
        return Ok(Arc::new(Pinned {
            pins,
            algorithms: provider.signature_verification_algorithms,
        }));
    }
    let Some(ca) = &tls.ca else {
        return rustls_platform_verifier::Verifier::new(provider.clone())
            .map(|v| Arc::new(v) as Arc<dyn ServerCertVerifier>)
            .map_err(|e| {
                (
                    "",
                    format!("the system's certificate authorities cannot be read: {e}"),
                )
            });
    };
    private(ca, provider)
}

/// Whether `pem` can be an upstream's `tls.ca`.
#[cfg(feature = "kubernetes")]
pub(crate) fn authority_ok(pem: &str, provider: &Arc<CryptoProvider>) -> bool {
    !pem.contains("PRIVATE KEY-----") && private(pem, provider).is_ok()
}

/// Trust in the authorities in `ca` alone.
fn private(
    ca: &str,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, (&'static str, String)> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca.as_bytes()) {
        let c = c.map_err(|e| ("ca", e.to_string()))?;
        roots
            .add(c)
            .map_err(|e| ("ca", format!("not an authority's certificate: {e}")))?;
    }
    if roots.is_empty() {
        return Err(("ca", "no certificate in it".to_owned()));
    }
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map(|v| v as Arc<dyn ServerCertVerifier>)
        .map_err(|e| ("ca", e.to_string()))
}

/// Accepts exactly the certificates with these fingerprints, from whoever
/// proves in the handshake to hold their key.
#[derive(Debug)]
struct Pinned {
    pins: Vec<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

#[derive(Debug, thiserror::Error)]
#[error("the certificate shown, sha256:{0}, is not one of tls.pins")]
struct NotPinned(String);

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let shown = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if self.pins.iter().any(|p| p[..] == *shown.as_ref()) {
            return Ok(ServerCertVerified::assertion());
        }
        let hex = shown.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        Err(rustls::Error::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::new(NotPinned(hex))),
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The files of the document's certificates and then those the gateway
/// shows to applications, as one list for loading and for the file watch.
/// The latter serve no host.
pub(crate) fn certificate_files(cfg: &GatewayConfig) -> Vec<Certificate> {
    let shown = cfg.upstreams.iter().filter_map(|u| {
        let c = u.tls.as_ref()?.client_certificate.as_ref()?;
        Some(Certificate {
            name: format!("upstream {}", u.id),
            hosts: Vec::new(),
            cert_path: c.cert_path.clone(),
            key_path: c.key_path.clone(),
            default: false,
        })
    });
    cfg.certificates.iter().cloned().chain(shown).collect()
}

/// What two upstreams must have in common to share a TLS client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Kind {
    ca: Option<String>,
    pins: Vec<String>,
    /// The SHA-256 of the certificates shown. Their key belongs to them (a
    /// pair that does not match is refused), so files read again without a
    /// change keep the connections.
    key: Option<[u8; 32]>,
    h2: bool,
}

fn chain_digest(key: &CertifiedKey) -> [u8; 32] {
    let mut d = ring::digest::Context::new(&ring::digest::SHA256);
    for c in &key.cert {
        // (Each with its length: where one ends is part of it.)
        d.update(&(c.len() as u64).to_be_bytes());
        d.update(c);
    }
    let mut out = [0; 32];
    out.copy_from_slice(d.finish().as_ref());
    out
}

/// The TLS clients in use. They outlive a document that keeps their
/// settings, and with them the kept connections.
#[derive(Debug, Default)]
pub(crate) struct Registry(HashMap<Kind, Arc<UpstreamTls>>);

impl Registry {
    /// The TLS client of every `https://` upstream of `cfg`, by id. `keys`
    /// belong to [`certificate_files`]. An upstream whose client cannot be
    /// made (the document was checked, so: no system authorities) is left
    /// out, and its connections fail.
    pub(crate) fn refresh(
        &mut self,
        cfg: &GatewayConfig,
        keys: &[Arc<CertifiedKey>],
        provider: &Arc<CryptoProvider>,
    ) -> HashMap<Arc<str>, Arc<UpstreamTls>> {
        let mut shown = keys.iter().skip(cfg.certificates.len());
        let mut used = HashMap::new();
        let mut out = HashMap::new();
        for u in &cfg.upstreams {
            let key = u
                .tls
                .as_ref()
                .and_then(|t| t.client_certificate.as_ref())
                .and_then(|_| shown.next());
            if !u.is_https() {
                continue;
            }
            let kind = Kind {
                ca: u.tls.as_ref().and_then(|t| t.ca.clone()),
                pins: u.tls.as_ref().map(|t| t.pins.clone()).unwrap_or_default(),
                key: key.map(|k| chain_digest(k)),
                h2: u.protocol == UpstreamProtocol::H2,
            };
            let kept = used.get(&kind).or_else(|| self.0.get(&kind)).cloned();
            let entry = match kept {
                Some(e) => e,
                None => match UpstreamTls::new(u, key, provider) {
                    Ok(t) => Arc::new(t),
                    Err((_, why)) => {
                        tracing::error!(upstream = %u.id, error = %why, "no TLS toward this upstream: its requests fail");
                        continue;
                    }
                },
            };
            out.insert(Arc::from(u.id.as_str()), entry.clone());
            used.insert(kind, entry);
        }
        self.0 = used;
        out
    }
}

/// Refuses a document whose `tls` blocks do not work, or with a target that
/// TLS cannot ask for, before it is applied.
pub(crate) fn check_document(cfg: &GatewayConfig) -> Result<(), ConfigError> {
    for (i, u) in cfg.upstreams.iter().enumerate() {
        let named = u.tls.as_ref().is_some_and(|t| t.server_name.is_some());
        for (t, target) in u.targets.iter().enumerate() {
            if let TargetAddress::Https(a) = &target.address
                && let HttpsHost::Name(host) = &a.host
                && !named
                && ServerName::try_from(host.as_str()).is_err()
            {
                return Err(ConfigError {
                    path: format!("upstreams[{i}].targets[{t}].address"),
                    message: format!("'{host}' cannot be asked for in TLS"),
                });
            }
        }
        let Some(tls) = u.tls.as_ref().filter(|_| u.is_https()) else {
            continue;
        };
        let at = |field: &str| format!("upstreams[{i}].tls.{field}");
        if tls.ca.is_some() || !tls.pins.is_empty() {
            verifier(u, &crate::tls::provider()).map_err(|(field, message)| ConfigError {
                path: at(field),
                message,
            })?;
        }
        if let Some(name) = &tls.server_name
            && ServerName::try_from(name.as_str()).is_err()
        {
            return Err(ConfigError {
                path: at("server_name"),
                message: format!("'{name}' cannot be asked for in TLS"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(address: &str) -> GatewayConfig {
        serde_json::from_value(serde_json::json!({
            "version": 1, "listeners": [], "routes": [],
            "upstreams": [{"id": "a", "tenant": "t", "targets": [{"address": address}],
                "tls": {"pins": [format!("sha256:{}", "ab".repeat(32))]}}]
        }))
        .expect("document")
    }

    /// Sessions are resumed for an hour, all that time from one store, and
    /// then not from it again; the rest of the client stays as it is.
    #[tokio::test(start_paused = true)]
    async fn sessions_are_forgotten_after_an_hour() {
        let cfg = upstream("https://app.internal");
        let tls = UpstreamTls::new(&cfg.upstreams[0], None, &crate::tls::provider()).expect("tls");
        let first = tls.requests();
        tokio::time::advance(SESSIONS - Duration::from_secs(1)).await;
        assert!(Arc::ptr_eq(&first, &tls.requests()));
        tokio::time::advance(Duration::from_secs(1)).await;
        let next = tls.requests();
        assert!(!Arc::ptr_eq(&first, &next));
        assert!(Arc::ptr_eq(&next, &tls.requests()));
        assert_eq!(first.alpn_protocols, next.alpn_protocols);
    }

    /// Names that no certificate can be asked for: refused when they are
    /// written, not when a visitor comes.
    #[test]
    fn a_target_that_tls_cannot_ask_for_is_refused() {
        for bad in ["https://app.5", "https://127.1", "https://0x7f.1:8443"] {
            let e = check_document(&upstream(bad)).expect_err(bad);
            assert_eq!(e.path, "upstreams[0].targets[0].address", "{bad}");
        }
        let mut named = upstream("https://app.5");
        named.upstreams[0].tls.as_mut().expect("tls").server_name = Some("app.internal".into());
        for ok in [
            named,
            upstream("https://app_1.internal"),
            upstream("https://10.0.0.1"),
        ] {
            check_document(&ok).expect("taken");
        }
    }
}
