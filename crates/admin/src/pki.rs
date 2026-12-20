//! The panel's node CA and the enrollment of remote gateway nodes
//! (ADR-G0013).
//!
//! - The panel keeps one ECDSA P-256 CA used only for node management
//!   (never for websites). Its key and the panel's client key are sealed
//!   in the database like other secrets.
//! - A node is enrolled with a single-use invite: the node makes its own
//!   key and sends a certificate request; the panel signs it for
//!   `<name>.nodes.ployrix-gateway.invalid`, extended key usage
//!   `serverAuth` only. The panel's client certificate has `clientAuth`
//!   only, so a node's certificate cannot be used to call another node.
//! - The invite secret never crosses the network: both sides prove they
//!   hold it with HMAC-SHA256, and the node's admin token and renewal
//!   secret are derived from it on both sides. The channel may therefore
//!   be plain HTTP without exposing a credential, and a tampered answer is
//!   refused by the node.
//! - The panel accepts from a node only the certificate it issued last
//!   (and the one before, while a renewal is being installed): removing a
//!   node revokes its certificates at once.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use ring::hmac;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};

use crate::store::{Result, Store, StoreError};

/// Names in node certificates end with this (a reserved top-level domain:
/// it can never be a public website's name).
pub const NODE_DOMAIN: &str = "nodes.ployrix-gateway.invalid";
/// The panel's client certificate's name.
pub const PANEL_NAME: &str = "panel.ployrix-gateway.invalid";
/// Lifetime of node and panel certificates.
pub const CERT_DAYS: i64 = 90;
/// A certificate is renewed when fewer days than this are left.
pub const RENEW_WITHIN_DAYS: i64 = 30;
/// How long an invite may be used.
pub const INVITE_SECONDS: i64 = 30 * 60;
const CA_DAYS: i64 = 3650;
const SCOPE: &str = "node-pki";

/// `<name>.nodes.ployrix-gateway.invalid`.
pub fn node_dns(name: &str) -> String {
    format!("{name}.{NODE_DOMAIN}")
}

/// Remote node names are also DNS labels: lowercase letters, digits, `-`.
pub fn check_remote_name(n: &str) -> std::result::Result<(), String> {
    crate::nodes::check_name(n)?;
    if !n
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || n.starts_with('-')
        || n.ends_with('-')
    {
        return Err(format!(
            "{n:?}: a remote node's name is lowercase letters, digits and '-' (it becomes part of its certificate's name)"
        ));
    }
    Ok(())
}

fn other(e: impl std::fmt::Display) -> StoreError {
    StoreError::Other(e.to_string())
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| other("no randomness available"))?;
    Ok(b)
}

/// A positive 16-byte serial whose DER encoding is the bytes themselves.
fn serial() -> Result<Vec<u8>> {
    let mut b = random::<16>()?;
    b[0] = (b[0] & 0x7f) | 0x40;
    Ok(b.to_vec())
}

fn validity(p: &mut CertificateParams, days: i64) {
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::minutes(5);
    p.not_after = now + time::Duration::days(days);
}

fn framed(parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Vec::with_capacity(parts.iter().map(|p| p.len() + 8).sum());
    for p in parts {
        m.extend_from_slice(&(p.len() as u64).to_be_bytes());
        m.extend_from_slice(p);
    }
    m
}

/// HMAC-SHA256 over length-prefixed parts (no two different part lists
/// give the same input).
pub fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &framed(parts));
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time check of a hex MAC.
pub fn mac_ok(key: &[u8], parts: &[&[u8]], given_hex: &str) -> bool {
    let Ok(given) = hex::decode(given_hex) else {
        return false;
    };
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        &framed(parts),
        &given,
    )
    .is_ok()
}

/// What the enrollment derives from the invite secret: the node's admin
/// token (hex, 64 characters) and its renewal secret.
pub fn derive(secret: &[u8], nonce: &str) -> (String, Vec<u8>) {
    let token = hex::encode(mac(secret, &[b"admin-token", nonce.as_bytes()]));
    let renew = mac(secret, &[b"renew-secret", nonce.as_bytes()]).to_vec();
    (token, renew)
}

/// An invite code: `<name>.<base64url secret>`.
pub fn invite_code(name: &str, secret: &[u8]) -> String {
    use base64::Engine;
    format!(
        "{name}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
    )
}

/// Splits an invite code; the secret is 32 bytes.
pub fn parse_invite(code: &str) -> std::result::Result<(String, Vec<u8>), String> {
    use base64::Engine;
    let bad = || "not an invite code (expected <name>.<secret>)".to_owned();
    let (name, s) = code.trim().split_once('.').ok_or_else(bad)?;
    check_remote_name(name)?;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| bad())?;
    if secret.len() != 32 {
        return Err(bad());
    }
    Ok((name.to_owned(), secret))
}

/// A certificate the panel issued.
#[derive(Debug, Clone)]
pub struct Issued {
    pub cert_pem: String,
    pub serial: String,
    pub not_after: i64,
}

/// The CA that signs node and panel certificates.
pub struct Ca {
    pub cert_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ca(..)")
    }
}

impl Ca {
    fn create() -> Result<(Self, String)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(other)?;
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Ployrix Gateway node CA");
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.serial_number = Some(SerialNumber::from_slice(&serial()?));
        validity(&mut p, CA_DAYS);
        let cert = p.self_signed(&key).map_err(other)?;
        let key_pem = key.serialize_pem();
        let cert_pem = cert.pem();
        let issuer = Issuer::new(p, key);
        Ok((Self { cert_pem, issuer }, key_pem))
    }

    fn load(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let key = KeyPair::from_pem(key_pem).map_err(other)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(other)?;
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            issuer,
        })
    }

    /// Signs a node's request for `node_dns(name)`, `serverAuth` only.
    /// Only the request's public key is used (P-256 or Ed25519); its other
    /// contents are ignored.
    pub fn issue_node(&self, name: &str, csr_pem: &str) -> std::result::Result<Issued, String> {
        if csr_pem.len() > 8 * 1024 {
            return Err("the certificate request is too large".into());
        }
        let csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|_| "not a valid, self-signed certificate request".to_owned())?;
        let alg = csr.public_key.algorithm();
        if alg != &rcgen::PKCS_ECDSA_P256_SHA256 && alg != &rcgen::PKCS_ED25519 {
            return Err("the node's key must be ECDSA P-256 or Ed25519".into());
        }
        let mut p = CertificateParams::new(vec![node_dns(name)]).map_err(|e| e.to_string())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        p.distinguished_name = dn;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        self.sign(p, &csr.public_key)
    }

    fn sign(
        &self,
        mut p: CertificateParams,
        key: &impl rcgen::PublicKeyData,
    ) -> std::result::Result<Issued, String> {
        let s = serial().map_err(|e| e.to_string())?;
        p.serial_number = Some(SerialNumber::from_slice(&s));
        validity(&mut p, CERT_DAYS);
        let not_after = p.not_after.unix_timestamp();
        let cert = p.signed_by(key, &self.issuer).map_err(|e| e.to_string())?;
        Ok(Issued {
            cert_pem: cert.pem(),
            serial: hex::encode(s),
            not_after,
        })
    }

    /// A new client key and certificate for the panel (`clientAuth` only).
    fn issue_panel(&self) -> Result<(Issued, String)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(other)?;
        let mut p = CertificateParams::new(vec![PANEL_NAME.to_owned()]).map_err(other)?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "ployrix-gateway-panel");
        p.distinguished_name = dn;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.use_authority_key_identifier_extension = true;
        let issued = self.sign(p, &key).map_err(other)?;
        Ok((issued, key.serialize_pem()))
    }
}

/// The panel's side of node TLS: its CA and its client identity.
#[derive(Clone)]
pub struct PanelIdentity {
    pub ca_pem: String,
    pub client_cert_pem: String,
    client_key_pem: Arc<str>,
    pub client_not_after: i64,
}

impl std::fmt::Debug for PanelIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelIdentity")
            .field("client_not_after", &self.client_not_after)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// The node CA, made at first use.
    pub async fn node_ca(&self) -> Result<Ca> {
        if let Some((cert, key)) = self.ca_row().await? {
            let key = self.open_sealed(SCOPE, "ca-key", &key)?;
            return Ca::load(&cert, &String::from_utf8(key).map_err(other)?);
        }
        let (ca, key_pem) = Ca::create()?;
        let sealed = self.seal(SCOPE, "ca-key", key_pem.as_bytes())?;
        // Two first uses at once: the first insert wins, both read it back.
        sqlx::query(
            "INSERT OR IGNORE INTO node_pki (id, ca_cert, ca_key_sealed, created_at) VALUES (1, ?, ?, ?)",
        )
        .bind(&ca.cert_pem)
        .bind(&sealed)
        .bind(crate::store::now())
        .execute(&self.pool)
        .await?;
        let (cert, key) = self
            .ca_row()
            .await?
            .ok_or_else(|| other("the node CA was not saved"))?;
        let key = self.open_sealed(SCOPE, "ca-key", &key)?;
        Ca::load(&cert, &String::from_utf8(key).map_err(other)?)
    }

    async fn ca_row(&self) -> Result<Option<(String, String)>> {
        Ok(
            sqlx::query_as("SELECT ca_cert, ca_key_sealed FROM node_pki WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The panel's client identity, issued at first use and renewed when
    /// fewer than [`RENEW_WITHIN_DAYS`] are left.
    pub async fn panel_identity(&self) -> Result<PanelIdentity> {
        let ca = self.node_ca().await?;
        let row: Option<(Option<String>, Option<String>, Option<i64>)> = sqlx::query_as(
            "SELECT client_cert, client_key_sealed, client_not_after FROM node_pki WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        if let Some((Some(cert), Some(key), Some(not_after))) = row
            && not_after - crate::store::now() > RENEW_WITHIN_DAYS * 86_400
        {
            let key = self.open_sealed(SCOPE, "panel-client-key", &key)?;
            return Ok(PanelIdentity {
                ca_pem: ca.cert_pem,
                client_cert_pem: cert,
                client_key_pem: String::from_utf8(key).map_err(other)?.into(),
                client_not_after: not_after,
            });
        }
        let (issued, key_pem) = ca.issue_panel()?;
        let sealed = self.seal(SCOPE, "panel-client-key", key_pem.as_bytes())?;
        sqlx::query(
            "UPDATE node_pki SET client_cert = ?, client_key_sealed = ?, client_not_after = ? WHERE id = 1",
        )
        .bind(&issued.cert_pem)
        .bind(&sealed)
        .bind(issued.not_after)
        .execute(&self.pool)
        .await?;
        tracing::info!(
            not_after = issued.not_after,
            "issued the panel's node client certificate"
        );
        Ok(PanelIdentity {
            ca_pem: ca.cert_pem,
            client_cert_pem: issued.cert_pem,
            client_key_pem: key_pem.into(),
            client_not_after: issued.not_after,
        })
    }
}

/// Client TLS settings for one remote node: TLS 1.3, the panel's client
/// certificate, and a server check that accepts only a certificate from
/// the node CA, for `node_dns(name)`, whose serial is one of `serials`.
pub fn client_config(
    id: &PanelIdentity,
    serials: Vec<String>,
) -> std::result::Result<Arc<rustls::ClientConfig>, String> {
    #[allow(deprecated)] // ring: the provider the rest of the panel uses
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(id.ca_pem.as_bytes()) {
        roots
            .add(c.map_err(|_| "the node CA is damaged")?)
            .map_err(|e| e.to_string())?;
    }
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| e.to_string())?;
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(id.client_cert_pem.as_bytes())
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| "the panel's client certificate is damaged")?;
    let key = PrivateKeyDer::from_pem_slice(id.client_key_pem.as_bytes())
        .map_err(|_| "the panel's client key is damaged")?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedSerials { inner, serials }))
        .with_client_auth_cert(chain, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(cfg))
}

/// Full WebPKI verification against the node CA, then the serial pin.
#[derive(Debug)]
struct PinnedSerials {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    serials: Vec<String>,
}

/// The serial of a DER certificate, lowercase hex.
pub fn serial_of(der: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(hex::encode(c.raw_serial()))
}

impl rustls::client::danger::ServerCertVerifier for PinnedSerials {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let ok =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        match serial_of(end_entity) {
            Some(s) if self.serials.contains(&s) => Ok(ok),
            _ => Err(rustls::Error::General(
                "the node's certificate was revoked or replaced; enroll the node again".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A new key and certificate request for a node (its key stays on the
/// node). Returns `(key_pem, csr_pem)`.
pub fn node_request(name: &str) -> std::result::Result<(String, String), String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut p = CertificateParams::new(vec![node_dns(name)]).map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    p.distinguished_name = dn;
    let csr = p.serialize_request(&key).map_err(|e| e.to_string())?;
    Ok((key.serialize_pem(), csr.pem().map_err(|e| e.to_string())?))
}

/// Seconds from the PEM certificate's `notAfter` to the epoch.
pub fn not_after_of(cert_pem: &str) -> Option<i64> {
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).ok()?;
    let (_, c) = x509_parser::parse_x509_certificate(&der).ok()?;
    Some(c.validity().not_after.timestamp())
}

/// A SAN check used by tests and Doctor: the certificate names `dns`.
pub fn names(cert_pem: &str) -> Vec<String> {
    let Ok(der) = CertificateDer::from_pem_slice(cert_pem.as_bytes()) else {
        return Vec::new();
    };
    let Ok((_, c)) = x509_parser::parse_x509_certificate(&der) else {
        return Vec::new();
    };
    c.subject_alternative_name()
        .ok()
        .flatten()
        .map(|s| {
            s.value
                .general_names
                .iter()
                .filter_map(|g| match g {
                    x509_parser::extensions::GeneralName::DNSName(d) => Some((*d).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}
