//! HTTPS to the applications: targets written `https://host:port` and what
//! the gateway needs to recognize them (`upstreams[].tls`). See ADR G0018.

use crate::{Upstream, UpstreamProtocol};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Largest `tls.ca`, in bytes.
pub const MAX_UPSTREAM_CA_BYTES: usize = 64 * 1024;
/// Most entries of `tls.pins`.
pub const MAX_UPSTREAM_PINS: usize = 16;

/// `https://host:port`: the host is a DNS name or an IP address, and the
/// name its certificate has to be for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HttpsAddress {
    pub host: HttpsHost,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HttpsHost {
    Ip(IpAddr),
    Name(String),
}

impl HttpsAddress {
    /// Reads what follows `https://`. Only an authority: a path would be
    /// dropped without a word (`rewrite` is for that), and credentials do
    /// not belong here.
    pub(crate) fn parse(rest: &str) -> Result<Self, String> {
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let bad = |why: &str| Err(format!("'https://{rest}': {why}"));
        if rest.contains(['/', '?', '#']) {
            return bad("only a host and a port, without a path");
        }
        if rest.contains('@') {
            return bad("must not hold a user name or password");
        }
        if let Ok(a) = rest.parse::<SocketAddr>() {
            return Ok(Self {
                host: HttpsHost::Ip(a.ip()),
                port: a.port(),
            });
        }
        if let Some(v6) = rest.strip_prefix('[') {
            return match v6.strip_suffix(']').map(str::parse) {
                Some(Ok(ip)) => Ok(Self {
                    host: HttpsHost::Ip(IpAddr::V6(ip)),
                    port: 443,
                }),
                _ => bad("not a valid IPv6 address"),
            };
        }
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => return bad("write an IPv6 address in [ ]"),
            Some((h, p)) => match crate::port_number(p) {
                Some(p) => (h, p),
                None => return bad("invalid port"),
            },
            None => (rest, 443),
        };
        if host.is_empty() {
            return bad("no host");
        }
        Ok(Self {
            host: match host.parse::<IpAddr>() {
                Ok(ip) => HttpsHost::Ip(ip),
                Err(_) => HttpsHost::Name(host.to_owned()),
            },
            port,
        })
    }
}

impl fmt::Display for HttpsAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            HttpsHost::Ip(ip) => write!(f, "https://{}", SocketAddr::new(*ip, self.port)),
            HttpsHost::Name(host) => write!(f, "https://{host}:{}", self.port),
        }
    }
}

/// How the gateway recognizes the applications behind `https://` targets
/// and what it shows them. The certificate is always checked; there is no
/// setting that turns that off. Without this block it has to come from an
/// authority the system trusts and be for the host in the address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// The authorities that sign the applications' certificates (PEM, one
    /// or more; no private key), trusted in place of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    /// The name to ask for and to find in the certificate, when it is not
    /// the host in the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// SHA-256 fingerprints (`sha256:<64 hex digits>`) of the only
    /// certificates accepted, whatever their names and dates: for a
    /// self-signed one, which no authority vouches for. Not together with
    /// `ca`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pins: Vec<String>,
    /// What the gateway shows to an application that asks who it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<UpstreamClientCertificate>,
}

/// The gateway's own certificate for its applications. Changed files are
/// picked up like those of `certificates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpstreamClientCertificate {
    /// PEM certificate chain, leaf first.
    pub cert_path: PathBuf,
    /// PEM private key.
    pub key_path: PathBuf,
}

impl Upstream {
    /// Whether its targets are reached over TLS.
    pub fn is_https(&self) -> bool {
        self.targets
            .iter()
            .any(|t| matches!(t.address, crate::TargetAddress::Https(_)))
    }
}

impl crate::Validator {
    pub(crate) fn upstream_tls(&mut self, p: &str, u: &Upstream) {
        let https = u.is_https();
        if https
            && let Some(i) = u
                .targets
                .iter()
                .position(|t| !matches!(t.address, crate::TargetAddress::Https(_)))
        {
            self.err(
                format!("{p}.targets[{i}].address"),
                "the other targets are https://: all targets of an upstream must be, or none",
            );
        }
        match (u.protocol, https) {
            (UpstreamProtocol::H2c, true) => self.err(
                format!("{p}.protocol"),
                "h2c is HTTP/2 without TLS; use h2 with https:// targets",
            ),
            (UpstreamProtocol::H2, false) => self.err(
                format!("{p}.protocol"),
                "h2 is HTTP/2 over TLS and needs https:// targets; use h2c without TLS",
            ),
            _ => {}
        }
        for (i, t) in u.targets.iter().enumerate() {
            let crate::TargetAddress::Https(a) = &t.address else {
                continue;
            };
            let at = format!("{p}.targets[{i}].address");
            match &a.host {
                HttpsHost::Ip(ip) if ip.is_unspecified() || ip.is_multicast() => {
                    self.err(at, "must be a unicast address");
                }
                HttpsHost::Name(host) if !crate::is_dns_name(host) || host.starts_with('*') => {
                    self.err(at, format!("'{host}' is not a valid host name"));
                }
                _ => {}
            }
        }
        let Some(tls) = &u.tls else { return };
        let q = format!("{p}.tls");
        if !https {
            self.err(&q, "no target is https://, so nothing would use it");
        }
        if let Some(ca) = &tls.ca {
            let at = format!("{q}.ca");
            if ca.len() > MAX_UPSTREAM_CA_BYTES {
                self.err(at, format!("larger than {MAX_UPSTREAM_CA_BYTES} bytes"));
            } else if ca.contains("PRIVATE KEY-----") {
                self.err(
                    at,
                    "holds a private key: paste only the authority's certificate",
                );
            } else if !ca.contains("-----BEGIN CERTIFICATE-----") {
                self.err(at, "must be a PEM certificate");
            }
            if !tls.pins.is_empty() {
                self.err(
                    format!("{q}.pins"),
                    "decides alone which certificate is accepted; remove `ca` or `pins`",
                );
            }
        }
        if let Some(name) = &tls.server_name
            && name.parse::<IpAddr>().is_err()
            && (!crate::is_dns_name(name) || name.starts_with('*'))
        {
            self.err(
                format!("{q}.server_name"),
                format!("'{name}' is not a valid host name"),
            );
        }
        if tls.pins.len() > MAX_UPSTREAM_PINS {
            self.err(
                format!("{q}.pins"),
                format!("more than {MAX_UPSTREAM_PINS} entries"),
            );
        }
        for (i, pin) in tls.pins.iter().enumerate() {
            if !matches!(crate::fingerprint_entry(pin), Some(Ok(_))) {
                self.err(
                    format!("{q}.pins[{i}]"),
                    "a fingerprint is sha256: and 64 hex digits",
                );
            }
        }
        if let Some(c) = &tls.client_certificate {
            for (field, path) in [("cert_path", &c.cert_path), ("key_path", &c.key_path)] {
                if !path.is_absolute() {
                    self.err(
                        format!("{q}.client_certificate.{field}"),
                        "must be an absolute path",
                    );
                }
            }
        }
    }
}
