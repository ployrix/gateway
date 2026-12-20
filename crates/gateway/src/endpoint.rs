//! Where a request to an upstream goes: a TCP socket address or a Unix
//! domain socket.
//!
//! The HTTP client pools connections by URI authority. A Unix target is
//! therefore written into the upstream URI as the hex of its path (a name
//! no IP literal can collide with); the connector reads it back. Only the
//! gateway builds these URIs, from targets in the configuration, so a
//! client can never choose a socket.

use http::Uri;
use http::uri::Authority;
use std::ffi::OsStr;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One concrete upstream endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EndpointAddr {
    Tcp(SocketAddr),
    Unix(Arc<UnixTarget>),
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

    pub fn tcp(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(a) => Some(*a),
            Self::Unix(_) => None,
        }
    }

    /// The TCP port, if this is a TCP endpoint.
    pub fn port(&self) -> Option<u16> {
        self.tcp().map(|a| a.port())
    }

    /// The URI authority the client pools and connects by.
    pub fn authority(&self) -> Option<Authority> {
        match self {
            Self::Tcp(a) => Authority::try_from(a.to_string()).ok(),
            Self::Unix(u) => Some(u.authority.clone()),
        }
    }

    /// The endpoint a URI built from [`Self::authority`] names.
    pub fn from_uri(uri: &Uri) -> Option<Self> {
        let host = uri.host()?;
        if host.starts_with('[') || host.parse::<Ipv4Addr>().is_ok() {
            return uri.authority()?.as_str().parse().ok().map(Self::Tcp);
        }
        let bytes = unhex(host)?;
        Self::unix(Path::new(OsStr::from_bytes(&bytes)))
    }
}

impl fmt::Display for EndpointAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(a) => a.fmt(f),
            Self::Unix(u) => write!(f, "unix:{}", u.path.display()),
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

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|[hi, lo]| Some(digit(*hi)? << 4 | digit(*lo)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unix_endpoint_round_trips_through_its_uri() {
        let e = EndpointAddr::unix(Path::new("/run/app/app.sock")).expect("endpoint");
        assert_eq!(e.to_string(), "unix:/run/app/app.sock");
        let uri = Uri::builder()
            .scheme("http")
            .authority(e.authority().expect("authority"))
            .path_and_query("/x?y=1")
            .build()
            .expect("uri");
        assert_eq!(EndpointAddr::from_uri(&uri), Some(e));
    }

    #[test]
    fn tcp_endpoints_round_trip_and_never_read_as_unix() {
        for s in ["10.0.0.1:80", "[2001:db8::1]:8080"] {
            let a: SocketAddr = s.parse().expect("addr");
            let e = EndpointAddr::Tcp(a);
            let uri: Uri = format!("http://{s}/").parse().expect("uri");
            assert_eq!(EndpointAddr::from_uri(&uri), Some(e.clone()));
            assert_eq!(e.to_string(), s);
        }
        let junk: Uri = "http://zz/".parse().expect("uri");
        assert_eq!(EndpointAddr::from_uri(&junk), None);
    }

    #[test]
    fn the_longest_allowed_path_fits_an_authority() {
        let path = format!("/{}", "a".repeat(106));
        assert!(EndpointAddr::unix(Path::new(&path)).is_some());
    }
}
