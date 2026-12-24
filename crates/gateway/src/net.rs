//! Address ranges (allow lists, trusted proxies) and the client address
//! behind trusted proxies.

use ployrix_gateway_config::parse_cidr;
use std::net::IpAddr;

/// A list of address ranges, compared in canonical form (an IPv4-mapped
/// IPv6 address is its IPv4 address).
#[derive(Debug, Clone, Default)]
pub struct Networks(Box<[(IpAddr, u8)]>);

impl Networks {
    /// Parses validated entries (`a.b.c.d`, `a.b.c.d/n`, IPv6 likewise).
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        entries
            .iter()
            .map(|e| parse_cidr(e.as_ref()))
            .collect::<Result<Box<[_]>, _>>()
            .map(Self)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|(net, bits)| in_network(ip, *net, *bits))
    }
}

pub fn in_network(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let Some(shift) = 32u32.checked_sub(u32::from(bits)) else {
                return false;
            };
            let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let Some(shift) = 128u32.checked_sub(u32::from(bits)) else {
                return false;
            };
            let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Most `X-Forwarded-For` entries looked at.
const MAX_HOPS: usize = 32;

/// The client behind trusted proxies: `X-Forwarded-For` read right to
/// left, skipping trusted proxies; the first entry that is not trusted is
/// the client. An entry that is not an address stops the walk (everything
/// to its left was written by someone untrusted). With no usable entry the
/// peer is the client. The values are taken as bytes: a client's own part
/// of a line may be anything, and must not take the rest of the line, which
/// its proxy added, with it.
pub fn client_behind<'a>(
    peer: IpAddr,
    trusted: &Networks,
    forwarded_for: impl Iterator<Item = &'a [u8]>,
) -> IpAddr {
    let values: Vec<&[u8]> = forwarded_for.collect();
    let mut client = peer;
    let mut hops = 0;
    for entry in values.iter().rev().flat_map(|v| v.rsplit(|c| *c == b',')) {
        hops += 1;
        if hops > MAX_HOPS || !trusted.contains(client) {
            break;
        }
        match std::str::from_utf8(entry)
            .ok()
            .and_then(|e| parse_entry(e.trim()))
        {
            Some(ip) => client = ip,
            None => break,
        }
    }
    client.to_canonical()
}

/// An `X-Forwarded-For` entry: an address, an `ip:port`, or `[v6]:port`.
fn parse_entry(e: &str) -> Option<IpAddr> {
    if let Ok(ip) = e.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sa) = e.parse::<std::net::SocketAddr>() {
        return Some(sa.ip());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_client_is_the_first_untrusted_entry_from_the_right() {
        let t = Networks::parse(&["10.0.0.0/8", "192.0.2.1"]).unwrap();
        let c =
            |peer: &str, h: &[&str]| client_behind(ip(peer), &t, h.iter().map(|v| v.as_bytes()));
        // Untrusted peer: headers are ignored.
        assert_eq!(c("203.0.113.9", &["1.2.3.4"]), ip("203.0.113.9"));
        // Trusted peer: the entry it added.
        assert_eq!(c("10.0.0.5", &["198.51.100.7"]), ip("198.51.100.7"));
        // A forged entry left of the real client is not reached.
        assert_eq!(
            c("10.0.0.5", &["6.6.6.6, 198.51.100.7, 192.0.2.1"]),
            ip("198.51.100.7")
        );
        // Several header lines are one list.
        assert_eq!(
            c("10.0.0.5", &["6.6.6.6", "198.51.100.7"]),
            ip("198.51.100.7")
        );
        // Garbage stops the walk at the last trusted hop.
        assert_eq!(c("10.0.0.5", &["198.51.100.7, junk"]), ip("10.0.0.5"));
        // What a client wrote before it, in whatever bytes, hides nothing.
        for junk in [&b"\xe9"[..], b"\xff\xfe,\x80", b"\"", b""] {
            let line = [junk, b", 198.51.100.7"].concat();
            assert_eq!(
                client_behind(ip("10.0.0.5"), &t, std::iter::once(&line[..])),
                ip("198.51.100.7"),
                "{junk:?}"
            );
        }
        // Ports and IPv4-mapped forms.
        assert_eq!(c("10.0.0.5", &["198.51.100.7:443"]), ip("198.51.100.7"));
        assert_eq!(
            c("::ffff:10.0.0.5", &["[2001:db8::1]:80"]),
            ip("2001:db8::1")
        );
        // All trusted: the leftmost.
        assert_eq!(c("10.0.0.5", &["10.1.1.1"]), ip("10.1.1.1"));
        // No header.
        assert_eq!(c("10.0.0.5", &[]), ip("10.0.0.5"));
    }

    #[test]
    fn long_chains_are_cut() {
        let t = Networks::parse(&["10.0.0.0/8"]).unwrap();
        let chain = vec!["10.0.0.1"; 100].join(",");
        let got = client_behind(ip("10.0.0.5"), &t, std::iter::once(chain.as_bytes()));
        assert!(t.contains(got));
    }
}
