//! ACME TLS-ALPN-01 (RFC 8737): the CA connects to the HTTPS port, offers
//! the protocol `acme-tls/1` alone and names the host it validates. The
//! answer is a self-signed certificate for that host with the challenge in
//! an extension, made when the order is placed and gone when it ends.
//!
//! Nothing is ever served on such a connection, and a client that offers
//! this protocol alone never gets a site's own certificate.

pub(crate) use crate::tcp::{ACME_TLS as PROTOCOL, validates};
use rustls::sign::CertifiedKey;
use std::sync::Arc;

/// The certificate that answers a challenge for `host`; `digest` is the
/// SHA-256 of its key authorization.
pub(crate) fn answer(host: &str, digest: &[u8]) -> Result<Arc<CertifiedKey>, String> {
    if digest.len() != 32 {
        return Err("not a SHA-256 digest".into());
    }
    let mut params =
        rcgen::CertificateParams::new(vec![host.to_owned()]).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest));
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    // Not `CertifiedKey::from_der`: it refuses a critical extension it does
    // not know, which this one has to be.
    let key = crate::tls::provider()
        .key_provider
        .load_private_key(key.into())
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(CertifiedKey::new(vec![cert.into()], key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8737 section 3: the host as the only name, and the digest in a
    /// critical extension.
    #[test]
    fn the_answer_names_the_host_and_carries_the_digest() {
        let digest: Vec<u8> = (0..32).collect();
        let answer = answer("shop.example", &digest).expect("certificate");
        let (_, cert) = x509_parser::parse_x509_certificate(&answer.cert[0]).expect("parse");
        let san = cert
            .subject_alternative_name()
            .expect("readable")
            .expect("present");
        let names = &san.value.general_names;
        assert!(
            matches!(names[..], [x509_parser::extensions::GeneralName::DNSName(n)] if n == "shop.example"),
            "{names:?}"
        );
        let acme = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier");
        assert!(acme.critical);
        assert_eq!(acme.value, [&[4, 32], &digest[..]].concat());
        assert!(super::answer("shop.example", b"short").is_err());
    }
}
