//! Where a request to an upstream goes: a TCP socket address, the same
//! with TLS for a name, or a Unix domain socket.
//!
//! The clients keep connections by endpoint. What tells two endpoints apart
//! therefore decides which requests may share a connection: for TLS that
//! includes the name the certificate was checked for.

use http::uri::Authority;
use rustls::pki_types::ServerName;
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One concrete upstream endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EndpointAddr {
    Tcp(SocketAddr),
    Unix(Arc<UnixTarget>),
    /// Reached over TLS.
    Tls(Arc<TlsTarget>),
}

/// A TLS target: where to connect, and the name to ask for and to find in
/// the certificate.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct TlsTarget {
    addr: SocketAddr,
    name: ServerName<'static>,
    /// The name (and port, unless 443) as a URI authority, built once.
    authority: Authority,
}

impl TlsTarget {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn name(&self) -> &ServerName<'static> {
        &self.name
    }
}

impl PartialOrd for TlsTarget {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for TlsTarget {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.addr, self.name.to_str()).cmp(&(other.addr, other.name.to_str()))
    }
}

/// A Unix socket target. Equality, hashing and order follow the path.
#[derive(Debug)]
pub struct UnixTarget {
    path: PathBuf,
    /// The path as a URI authority, built once.
    authority: Authority,
}

impl PartialEq for UnixTarget {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}
impl Eq for UnixTarget {}
impl std::hash::Hash for UnixTarget {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.path.hash(state);
    }
}
impl PartialOrd for UnixTarget {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for UnixTarget {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.path.cmp(&other.path)
    }
}

impl UnixTarget {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl EndpointAddr {
    /// A Unix socket endpoint; `None` when the path cannot be a URI
    /// authority (the configuration limits paths to 107 bytes, so a
    /// validated path always works).
    pub fn unix(path: &Path) -> Option<Self> {
        let authority = Authority::try_from(hex(path.as_os_str().as_bytes())).ok()?;
        Some(Self::Unix(Arc::new(UnixTarget {
            path: path.to_path_buf(),
            authority,
        })))
    }

    /// A TLS endpoint at `addr` for `name`, a DNS name or an IP address;
    /// `None` when it is neither.
    pub fn tls(addr: SocketAddr, name: &str) -> Option<Self> {
        let server = ServerName::try_from(name).ok()?.to_owned();
        let host = match &server {
            ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)) => format!("[{name}]"),
            _ => name.to_owned(),
        };
        let authority = match addr.port() {
            443 => host,
            port => format!("{host}:{port}"),
        };
        Some(Self::Tls(Arc::new(TlsTarget {
            addr,
            name: server,
            authority: Authority::try_from(authority).ok()?,
        })))
    }

    /// The socket address of a cleartext TCP endpoint. Not of a TLS one:
    /// whoever would connect by it would send in the clear.
    pub fn tcp(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(a) => Some(*a),
            Self::Unix(_) | Self::Tls(_) => None,
        }
    }

    /// The port, unless it is a Unix socket.
    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Tcp(a) => Some(a.port()),
            Self::Tls(t) => Some(t.addr.port()),
            Self::Unix(_) => None,
        }
    }

    /// Whether both are the same socket, whatever is spoken there.
    pub fn same_socket(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Tls(a), Self::Tls(b)) => a.addr == b.addr,
            (Self::Tls(t), Self::Tcp(a)) | (Self::Tcp(a), Self::Tls(t)) => t.addr == *a,
            _ => self == other,
        }
    }

    /// The same endpoint at another port; a Unix socket has none.
    pub fn at_port(&self, port: u16) -> Self {
        match self {
            Self::Tcp(a) => Self::Tcp(SocketAddr::new(a.ip(), port)),
            Self::Tls(t) => Self::tls(SocketAddr::new(t.addr.ip(), port), &t.name.to_str())
                .unwrap_or_else(|| self.clone()),
            Self::Unix(_) => self.clone(),
        }
    }

    /// The authority an HTTP/2 request names when the visitor's own host is
    /// not known, and what a service called for its own sake is called.
    pub fn authority(&self) -> Option<Authority> {
        match self {
            Self::Tcp(a) => Authority::try_from(a.to_string()).ok(),
            Self::Unix(u) => Some(u.authority.clone()),
            Self::Tls(t) => Some(t.authority.clone()),
        }
    }
}

impl fmt::Display for EndpointAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(a) => a.fmt(f),
            Self::Unix(u) => write!(f, "unix:{}", u.path.display()),
            Self::Tls(t) => write!(f, "https://{}", t.addr),
        }
    }
}

impl serde::Serialize for EndpointAddr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl From<SocketAddr> for EndpointAddr {
    fn from(a: SocketAddr) -> Self {
        Self::Tcp(a)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_say_what_they_are() {
        let unix = EndpointAddr::unix(Path::new("/run/app/app.sock")).expect("endpoint");
        assert_eq!(unix.to_string(), "unix:/run/app/app.sock");
        for s in ["10.0.0.1:80", "[2001:db8::1]:8080"] {
            let a: SocketAddr = s.parse().expect("addr");
            assert_eq!(EndpointAddr::Tcp(a).to_string(), s);
            assert_eq!(EndpointAddr::Tcp(a).authority().expect("authority"), s);
        }
        let at = |port| SocketAddr::from(([10, 0, 0, 1], port));
        for (addr, name, authority) in [
            (at(443), "app.internal", "app.internal"),
            (at(8443), "app.internal", "app.internal:8443"),
            (at(8443), "10.0.0.1", "10.0.0.1:8443"),
            (at(443), "2001:db8::1", "[2001:db8::1]"),
        ] {
            let e = EndpointAddr::tls(addr, name).expect("endpoint");
            assert_eq!(e.authority().expect("authority"), authority);
            assert_eq!(e.to_string(), format!("https://{addr}"));
            assert_eq!(e.tcp(), None, "never connected to in the clear");
        }
        assert!(EndpointAddr::tls(at(443), "a b").is_none());
    }

    #[test]
    fn tls_endpoints_of_two_names_differ_and_share_a_socket() {
        let at = SocketAddr::from(([10, 0, 0, 1], 443));
        let one = EndpointAddr::tls(at, "one.internal").expect("endpoint");
        let two = EndpointAddr::tls(at, "two.internal").expect("endpoint");
        assert_ne!(one, two);
        assert_ne!(one, EndpointAddr::Tcp(at));
        assert!(one.same_socket(&two) && one.same_socket(&EndpointAddr::Tcp(at)));
        let checks = one.at_port(8443);
        assert_eq!(checks.to_string(), "https://10.0.0.1:8443");
        assert!(!one.same_socket(&checks));
    }

    #[test]
    fn the_longest_allowed_path_fits_an_authority() {
        let path = format!("/{}", "a".repeat(106));
        assert!(EndpointAddr::unix(Path::new(&path)).is_some());
    }
}
