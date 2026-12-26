//! Request host and path checks applied before routing.
//!
//! The host decides which tenant's route runs, so it is parsed strictly:
//! a request whose authority and Host header disagree, or whose host is not
//! a valid name, is refused with 400 instead of being routed by a guess
//! (Host-header and request-routing confusion attacks).

use http::Request;
use http::header::{HOST, HeaderValue};
use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    Missing,
    Invalid,
    Conflicting,
}

/// Returns the normalized host (lower case, no port, no trailing dot) of a
/// request, taking the URI authority (HTTP/2 `:authority`, HTTP/1
/// absolute-form) or the Host header. When both are present they must name
/// the same host.
pub fn request_host<B>(req: &Request<B>) -> Result<String, HostError> {
    request_host_cow(req).map(Cow::into_owned)
}

/// Like [`request_host`], borrowing directly from the request without
/// allocating when the host is already normalized lower-case ASCII.
pub fn request_host_cow<B>(req: &Request<B>) -> Result<Cow<'_, str>, HostError> {
    let mut headers = req.headers().get_all(HOST).iter();
    let header_one = match (headers.next(), headers.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => return Err(HostError::Conflicting),
        (Some(v), None) => Some(v),
    };
    request_host_parts(req.uri().authority(), header_one)
}

/// Normalized host from pre-extracted authority and single `Host` header
/// (reject requests with multiple `Host` headers before calling this).
pub fn request_host_parts<'a>(
    authority: Option<&'a http::uri::Authority>,
    host_header: Option<&'a HeaderValue>,
) -> Result<Cow<'a, str>, HostError> {
    let from_uri = authority.map(|a| normalize_cow(a.as_str())).transpose()?;
    let from_header = match host_header {
        None => None,
        Some(v) => Some(normalize_cow(v.to_str().map_err(|_| HostError::Invalid)?)?),
    };
    match (from_uri, from_header) {
        (Some(u), Some(h)) if u != h => Err(HostError::Conflicting),
        (Some(u), _) => Ok(u),
        (None, Some(h)) => Ok(h),
        (None, None) => Err(HostError::Missing),
    }
}

/// Fast single-pass check for an already lower-case ASCII DNS name without a
/// trailing dot (covers the overwhelming majority of HTTP `Host` headers
/// with zero heap allocation and without attempting `Ipv4Addr::from_str`).
#[inline]
fn is_lower_ascii_dns(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 253 || b[b.len() - 1] == b'.' {
        return false;
    }
    let mut label_len = 0usize;
    let mut prev_hyphen = false;
    let mut has_alpha = false;
    for &c in b {
        match c {
            b'a'..=b'z' => {
                has_alpha = true;
                label_len += 1;
                prev_hyphen = false;
                if label_len > 63 {
                    return false;
                }
            }
            b'0'..=b'9' => {
                label_len += 1;
                prev_hyphen = false;
                if label_len > 63 {
                    return false;
                }
            }
            b'-' => {
                if label_len == 0 {
                    return false;
                }
                label_len += 1;
                prev_hyphen = true;
                if label_len > 63 {
                    return false;
                }
            }
            b'.' => {
                if label_len == 0 || prev_hyphen {
                    return false;
                }
                label_len = 0;
                prev_hyphen = false;
            }
            _ => return false,
        }
    }
    has_alpha && label_len > 0 && !prev_hyphen && ployrix_gateway_config::is_dns_name(s)
}

/// Normalizes `host[:port]` and checks its syntax, borrowing `raw` when it is
/// already in canonical lower-case form.
pub fn normalize_cow(raw: &str) -> Result<Cow<'_, str>, HostError> {
    if !raw.starts_with('[') && !raw.as_bytes().contains(&b'@') {
        let candidate = match raw.rsplit_once(':') {
            Some((h, port)) => {
                if !valid_port(port) {
                    return Err(HostError::Invalid);
                }
                h
            }
            None => raw,
        };
        if is_lower_ascii_dns(candidate) {
            return Ok(Cow::Borrowed(candidate));
        }
    }
    normalize_owned(raw).map(Cow::Owned)
}

/// Normalizes `host[:port]` and checks its syntax.
pub fn normalize(raw: &str) -> Result<String, HostError> {
    normalize_owned(raw)
}

fn normalize_owned(raw: &str) -> Result<String, HostError> {
    if raw.contains('@') {
        return Err(HostError::Invalid);
    }
    let host = if let Some(rest) = raw.strip_prefix('[') {
        // IPv6 literal, optionally followed by :port.
        let end = rest.find(']').ok_or(HostError::Invalid)?;
        let (inner, after) = rest.split_at(end);
        let after = &after[1..];
        if !(after.is_empty() || valid_port(after.strip_prefix(':').ok_or(HostError::Invalid)?)) {
            return Err(HostError::Invalid);
        }
        // In the one spelling the configuration has.
        let ip: std::net::Ipv6Addr = inner.parse().map_err(|_| HostError::Invalid)?;
        return Ok(format!("[{ip}]"));
    } else {
        match raw.rsplit_once(':') {
            Some((h, port)) if valid_port(port) => h,
            Some(_) => return Err(HostError::Invalid),
            None => raw,
        }
    };
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() || ployrix_gateway_config::is_dns_name(&host) {
        Ok(host)
    } else {
        Err(HostError::Invalid)
    }
}

fn valid_port(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 5
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u16>().is_ok()
}

/// Refuses request paths that could be read differently by the gateway and
/// the backend: dot segments (also percent-encoded, and with a `;`
/// parameter as servlet containers read them: `..;`, `.;x`), encoded
/// slashes and backslashes, percent-encoded unreserved characters
/// (`%61dmin` is `admin` to nearly every application, RFC 3986 6.2.2.2, but
/// would not match a route for `/admin`), an encoded `;` (routes read a
/// segment without its `;params`; an origin that decodes first would drop
/// what follows `%3b` too, so `/private%3bx` could pass by the route for
/// `/private`), NUL and other control bytes.
/// Encodings of other characters (`%20`, `%25`, `%3F`, UTF-8) go to the
/// backend as they are; routes are matched with them read
/// ([`crate::router::read_escapes`]).
pub fn path_is_safe(path: &str) -> bool {
    let b = path.as_bytes();
    // A target that starts with `//` is a network-path reference to
    // whoever parses it as a URL (`//host/path`): never handed on.
    if b.first() != Some(&b'/') || b.get(1) == Some(&b'/') {
        return false;
    }
    // Single-pass zero-allocation scan for the common clean-path case: no
    // control bytes, no backslashes, no percent-encoding, and no segment
    // starting with `.` right after `/`.
    let mut has_pct = false;
    let mut has_slash_dot = false;
    let mut prev_slash = true;
    for &c in &b[1..] {
        if c < 0x20 || c == 0x7f || c == b'\\' {
            return false;
        }
        if c == b'%' {
            has_pct = true;
        } else if prev_slash && c == b'.' {
            has_slash_dot = true;
        }
        prev_slash = c == b'/';
    }
    if !has_pct && !has_slash_dot {
        return true;
    }
    if !has_pct {
        return !path.split('/').any(|seg| {
            let name = seg.split(';').next().unwrap_or(seg);
            matches!(name, "." | "..")
        });
    }
    if encodes_unreserved(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%3b")
    {
        return false;
    }
    !lower.split('/').any(|seg| {
        // A servlet container drops `;params` from a segment before it
        // resolves dot segments: `/api/..;/login` is `/login` to it.
        let name = seg.split(';').next().unwrap_or(seg);
        matches!(name, "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e.")
    })
}

/// Whether `path` has a percent-encoded unreserved character (ALPHA, DIGIT,
/// `-`, `.`, `_`, `~`), which a client never needs to encode.
fn encodes_unreserved(path: &str) -> bool {
    let b = path.as_bytes();
    b.windows(3).any(|w| {
        w[0] == b'%'
            && match (hex(w[1]), hex(w[2])) {
                (Some(h), Some(l)) => {
                    let c = h << 4 | l;
                    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
                }
                _ => false,
            }
    })
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn req(uri: &str, hosts: &[&str]) -> Request<()> {
        let mut b = Request::builder().uri(uri);
        for h in hosts {
            b = b.header(HOST, *h);
        }
        b.body(()).expect("request")
    }

    #[test]
    fn host_header_is_normalized() {
        assert_eq!(
            request_host(&req("/", &["App.Example.com:8443"])),
            Ok("app.example.com".into())
        );
        assert_eq!(
            request_host(&req("/", &["example.com."])),
            Ok("example.com".into())
        );
        assert_eq!(request_host(&req("/", &["[::1]:80"])), Ok("[::1]".into()));
        // As a document spells it.
        let long = req("/", &["[2001:0DB8:0::0.0.0.1]"]);
        assert_eq!(request_host(&long), Ok("[2001:db8::1]".into()));
        assert_eq!(
            request_host(&req("/", &["10.0.0.1"])),
            Ok("10.0.0.1".into())
        );
    }

    #[test]
    fn bad_hosts_are_refused() {
        for h in [
            "",
            "a b",
            "evil.com@good.com",
            "x:99999",
            "x:",
            "a..b",
            "-a.com",
            "[zz]",
        ] {
            assert!(request_host(&req("/", &[h])).is_err(), "{h}");
        }
        assert_eq!(request_host(&req("/", &[])), Err(HostError::Missing));
        assert_eq!(
            request_host(&req("/", &["a.com", "b.com"])),
            Err(HostError::Conflicting)
        );
    }

    #[test]
    fn authority_and_host_header_must_agree() {
        assert_eq!(
            request_host(&req("http://a.com/x", &["a.com"])),
            Ok("a.com".into())
        );
        assert_eq!(
            request_host(&req("http://a.com/x", &[])),
            Ok("a.com".into())
        );
        assert_eq!(
            request_host(&req("http://a.com/x", &["b.com"])),
            Err(HostError::Conflicting)
        );
    }

    #[test]
    fn unsafe_paths_are_detected() {
        for p in [
            "/a/../b",
            "/a/%2e%2e/b",
            "/a/.%2E/b",
            "/a%2fb",
            "/a%5Cb",
            "/a\\b",
            "/./",
            "x",
            "/%00",
            "/a/%\u{1}\0b",
            "/a\tb",
            "/a\u{7f}",
            // Encoded unreserved characters would pick another route.
            "/%61dmin",
            "/%41dmin/users",
            "/adm%69n",
            "/a/%7euser",
            "/a/%2Dx",
            "/a/%5f",
            "/a/%30",
            "/wp-login%2ephp",
            // Dot segments with a servlet path parameter.
            "/api/..;/login",
            "/api/..;jsessionid=1/login",
            "/api/.;/x",
            "/api/%2e%2e;/login",
            // An encoded `;` is a parameter separator to an origin that
            // decodes before it drops parameters.
            "/private%3bx/secret.txt",
            "/private%3Bx/secret.txt",
            "/%3b/private",
            "/a/b%3B",
        ] {
            assert!(!path_is_safe(p), "{p}");
        }
        for p in [
            "/",
            "/a/b",
            "/a..b/c",
            "/.well-known/acme-challenge/x",
            "/a%20b",
            // Encodings of reserved and other characters stay allowed.
            "/wp-content/uploads/2026/12/My%20Photo.jpg",
            "/search/caf%C3%A9",
            "/a%25b",
            "/a%3Fb%23c",
            "/a%2Bb%26c%3Dd",
            "/a;jsessionid=1",
            "/a..;b/c",
            "/%",
            "/%zz",
        ] {
            assert!(path_is_safe(p), "{p}");
        }
    }

    fn reference_path_is_safe(path: &str) -> bool {
        if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
            return false;
        }
        if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        if encodes_unreserved(path) {
            return false;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("%2f")
            || lower.contains("%5c")
            || lower.contains("%00")
            || lower.contains("%3b")
        {
            return false;
        }
        !lower.split('/').any(|seg| {
            let name = seg.split(';').next().unwrap_or(seg);
            matches!(name, "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e.")
        })
    }

    proptest! {
        #[test]
        fn normalize_never_panics_and_is_idempotent(s in "\\PC{0,80}") {
            let owned = normalize_owned(&s);
            let cow = normalize_cow(&s).map(Cow::into_owned);
            prop_assert_eq!(&owned, &cow);
            if let Ok(h) = owned {
                prop_assert_eq!(normalize(&h), Ok(h.clone()));
                prop_assert_eq!(normalize_cow(&h).map(Cow::into_owned), Ok(h.clone()));
                prop_assert!(!h.contains(':') || h.starts_with('['));
            }
        }

        #[test]
        fn fast_path_is_safe_matches_reference(
            s in prop_oneof![
                "\\PC{0,80}",
                "/[a-zA-Z0-9._~%;/\\\\-]{0,64}",
            ]
        ) {
            prop_assert_eq!(path_is_safe(&s), reference_path_is_safe(&s), "path: {:?}", s);
        }
    }
}
