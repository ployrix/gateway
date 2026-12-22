//! `middlewares.client_certificate`: only clients with a certificate of a
//! named authority reach the route (mutual TLS). See ADR G0016.

use crate::{GatewayConfig, ListenerProtocol, MiddlewareKind, Middlewares};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Largest `ca`, in bytes.
pub const MAX_CLIENT_CA_BYTES: usize = 64 * 1024;
/// Most entries of `allow`.
pub const MAX_CLIENT_CERTIFICATES: usize = 256;
/// Most bytes of `crl`.
pub const MAX_CLIENT_CRL_BYTES: usize = 256 * 1024;

/// Lets a request on only when the client proved, on this connection, that
/// it holds a certificate which chains to `ca`, is in its validity period
/// and is meant for clients. Everyone else gets 403.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientCertificate {
    /// The authorities' certificates (PEM, one or more; no private key).
    pub ca: String,
    /// Which of their certificates are let in: `sha256:<64 hex digits>`
    /// (the certificate's fingerprint), or a name that is the subject's
    /// common name or one of the DNS, e-mail or URI alternative names,
    /// compared whole and by case. Empty: every one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Certificates refused although the authority issued them, written
    /// like `allow` and stronger than it: a lost device is shut out at once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    /// The authorities' revocation lists (PEM, one or more). With it a
    /// certificate gets in only if a list of its issuer covers it and does
    /// not name it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<String>,
    /// Request header that tells the application the certificate's common
    /// name, percent-encoded. The client's own is always removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_header: Option<String>,
    /// Request header that tells the application the certificate's SHA-256
    /// fingerprint (64 lower-case hex digits). The client's own is always
    /// removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_header: Option<String>,
}

/// The fingerprint an `allow` entry names; `None` for a name.
pub fn fingerprint_entry(e: &str) -> Option<Result<[u8; 32], &'static str>> {
    let hex = e.strip_prefix("sha256:")?;
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    if b.len() != 64 {
        return Some(Err("a fingerprint is sha256: and 64 hex digits"));
    }
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        match (digit(pair[0]), digit(pair[1])) {
            (Some(h), Some(l)) => *o = h << 4 | l,
            _ => return Some(Err("a fingerprint is sha256: and 64 hex digits")),
        }
    }
    Some(Ok(out))
}

impl crate::Validator {
    pub(crate) fn client_certificate(&mut self, p: &str, m: &Middlewares) {
        let Some(c) = &m.client_certificate else {
            return;
        };
        let q = format!("{p}.client_certificate");
        if c.ca.len() > MAX_CLIENT_CA_BYTES {
            self.err(
                format!("{q}.ca"),
                format!("larger than {MAX_CLIENT_CA_BYTES} bytes"),
            );
        } else if c.ca.contains("PRIVATE KEY-----") {
            self.err(
                format!("{q}.ca"),
                "holds a private key: paste only the authority's certificate",
            );
        } else if !c.ca.contains("-----BEGIN CERTIFICATE-----") {
            self.err(format!("{q}.ca"), "must be a PEM certificate");
        }
        if let Some(crl) = &c.crl {
            let at = format!("{q}.crl");
            if crl.len() > MAX_CLIENT_CRL_BYTES {
                self.err(at, format!("larger than {MAX_CLIENT_CRL_BYTES} bytes"));
            } else if crl.contains("PRIVATE KEY-----") {
                self.err(at, "holds a private key: paste only the revocation list");
            } else if !crl.contains("-----BEGIN X509 CRL-----") {
                self.err(at, "must be a PEM revocation list (BEGIN X509 CRL)");
            }
        }
        for (field, list) in [("allow", &c.allow), ("deny", &c.deny)] {
            if list.len() > MAX_CLIENT_CERTIFICATES {
                self.err(
                    format!("{q}.{field}"),
                    format!("more than {MAX_CLIENT_CERTIFICATES} entries"),
                );
            }
        }
        let entries = |field, list: &'_ [String]| {
            let at = |(i, e): (usize, &String)| (format!("{q}.{field}[{i}]"), e.clone());
            list.iter().enumerate().map(at).collect::<Vec<_>>()
        };
        for (at, e) in entries("allow", &c.allow)
            .into_iter()
            .chain(entries("deny", &c.deny))
        {
            match fingerprint_entry(&e) {
                Some(Ok(_)) => {}
                Some(Err(why)) => self.err(at, why),
                None if e.trim() != e || e.is_empty() || e.len() > 512 => {
                    self.err(at, "must be 1-512 bytes without spaces around it")
                }
                None if e.chars().any(char::is_control) => {
                    self.err(at, "must not hold control characters")
                }
                None => {}
            }
        }
        let mut seen = BTreeSet::new();
        for (field, h) in [
            ("name_header", &c.name_header),
            ("fingerprint_header", &c.fingerprint_header),
        ] {
            let Some(h) = h else { continue };
            let folded = h.to_ascii_lowercase().replace('_', "-");
            let at = format!("{q}.{field}");
            if !crate::api_gateway::header_name_ok(h) {
                self.err(at, "must be an HTTP header name");
            } else if folded == "authorization"
                || crate::forward_auth::owned_by_the_gateway(&folded)
            {
                self.err(at, format!("'{h}' cannot carry it"));
            } else if !seen.insert(folded) {
                self.err(at, "the same header twice");
            }
        }
    }

    /// Only TLS over TCP can ask for a certificate: a route that would be
    /// reachable another way is refused rather than closed there silently.
    pub(crate) fn client_certificate_listeners(&mut self, c: &GatewayConfig) {
        for (i, r) in c.routes.iter().enumerate() {
            if !r.middlewares.runs(MiddlewareKind::ClientCertificate) {
                continue;
            }
            let at = format!("routes[{i}].middlewares.client_certificate");
            for l in c.listeners.iter().filter(|l| r.listeners.contains(&l.name)) {
                if l.protocol != ListenerProtocol::Https {
                    self.err(
                        &at,
                        format!(
                            "listener '{}' is not https: no client can show a certificate there",
                            l.name
                        ),
                    );
                } else if l.http3.is_some() {
                    self.err(
                        &at,
                        format!(
                            "listener '{}' serves HTTP/3, which does not ask for client certificates; use one without http3",
                            l.name
                        ),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::GatewayConfig;
    use serde_json::{Value, json};

    const CA: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";

    fn doc(listener: Value, more: Value) -> GatewayConfig {
        let mut m = json!({"ca": CA});
        if let (Some(a), Some(b)) = (m.as_object_mut(), more.as_object()) {
            a.extend(b.clone());
        }
        serde_json::from_value(json!({
            "version": 1,
            "listeners": [listener],
            "certificates": [{"name": "c", "hosts": ["a.test"], "cert_path": "/c.pem", "key_path": "/k.pem"}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["l"], "hosts": ["a.test"],
                        "middlewares": {"client_certificate": m},
                        "action": {"type": "respond", "status": 200}}]
        }))
        .expect("parses")
    }

    fn https() -> Value {
        json!({"name": "l", "address": "127.0.0.1:443", "protocol": "https"})
    }

    fn refused(c: &GatewayConfig, path: &str) {
        let e = c.validate().expect_err(path);
        assert!(e.0.iter().any(|x| x.path.ends_with(path)), "{path}: {e:?}");
    }

    #[test]
    fn names_fingerprints_and_headers_are_checked() {
        let print = format!("sha256:{}", "aB".repeat(32));
        doc(
            https(),
            json!({"allow": [print, "Büro 7", "spiffe://a/b"], "name_header": "X-Client-Name",
                   "fingerprint_header": "X-Client-Fingerprint"}),
        )
        .validate()
        .expect("valid");
        refused(&doc(https(), json!({"ca": "no"})), "client_certificate.ca");
        let key = format!("{CA}-----BEGIN PRIVATE KEY-----\n");
        refused(&doc(https(), json!({"ca": key})), "client_certificate.ca");
        for bad in ["", CA, &key, &"-----BEGIN X509 CRL-----".repeat(20_000)] {
            refused(&doc(https(), json!({"crl": bad})), "client_certificate.crl");
        }
        for bad in ["", " a", "a\nb", "sha256:12", "sha256:"] {
            refused(&doc(https(), json!({"allow": [bad]})), "allow[0]");
            refused(&doc(https(), json!({"deny": [bad]})), "deny[0]");
        }
        for bad in ["Host", "X-Forwarded-For", "Authorization", "a b"] {
            refused(&doc(https(), json!({"name_header": bad})), "name_header");
        }
        refused(
            &doc(
                https(),
                json!({"name_header": "X-A", "fingerprint_header": "x_a"}),
            ),
            "fingerprint_header",
        );
    }

    #[test]
    fn only_https_without_http3_can_ask() {
        let plain = json!({"name": "l", "address": "127.0.0.1:80", "protocol": "http"});
        refused(&doc(plain, json!({})), "client_certificate");
        let mut h3 = https();
        h3["http3"] = json!({});
        refused(&doc(h3, json!({})), "client_certificate");
    }
}
