//! PROXY protocol v1 (text) and v2 (binary) headers, as sent by load
//! balancers in front of the gateway (HAProxy's specification). Only read
//! from peers in a listener's `trusted_proxies`.
//!
//! The header is peeked first and then consumed exactly, so the bytes after
//! it (HTTP or a TLS ClientHello) stay in the socket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// v1 headers are at most 107 bytes; v2 headers are 16 bytes plus their
/// stated length, which we bound (addresses and a few TLVs).
const MAX_HEADER: usize = 16 + 512;

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not a PROXY header: the connection is plain.
    Absent,
    /// More bytes are needed.
    Incomplete,
    /// A header of `len` bytes; `source` is `None` for LOCAL/UNKNOWN (the
    /// balancer's own connection, such as a health check).
    Header {
        len: usize,
        source: Option<SocketAddr>,
    },
    Invalid(&'static str),
}

/// The header the gateway sends to an upstream to name the client
/// (`source`) and the address it connected to (`destination`). Mixed
/// families are written as IPv6, with IPv4 mapped.
pub fn encode(v2: bool, source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let (src, dst) = match (source.ip(), destination.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (IpAddr::V4(s), IpAddr::V4(d)),
        (s, d) => (IpAddr::V6(to_v6(s)), IpAddr::V6(to_v6(d))),
    };
    let (sp, dp) = (source.port(), destination.port());
    if !v2 {
        let fam = if src.is_ipv4() { "TCP4" } else { "TCP6" };
        return format!("PROXY {fam} {src} {dst} {sp} {dp}\r\n").into_bytes();
    }
    let mut out = Vec::with_capacity(16 + 36);
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(0x21); // version 2, PROXY
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.push(0x11); // TCP over IPv4
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        (s, d) => {
            out.push(0x21); // TCP over IPv6
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&to_v6(s).octets());
            out.extend_from_slice(&to_v6(d).octets());
        }
    }
    out.extend_from_slice(&sp.to_be_bytes());
    out.extend_from_slice(&dp.to_be_bytes());
    out
}

fn to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    }
}

/// Parses the start of a connection.
pub fn parse(buf: &[u8]) -> Parsed {
    if buf.starts_with(b"PROXY ") {
        return parse_v1(buf);
    }
    if b"PROXY ".starts_with(&buf[..buf.len().min(6)]) && buf.len() < 6 {
        return Parsed::Incomplete;
    }
    let n = buf.len().min(12);
    if buf[..n] != V2_SIGNATURE[..n] {
        return Parsed::Absent;
    }
    if buf.len() < 16 {
        return Parsed::Incomplete;
    }
    parse_v2(buf)
}

fn parse_v1(buf: &[u8]) -> Parsed {
    let Some(end) = buf.windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= 107 {
            Parsed::Invalid("PROXY v1 header too long")
        } else {
            Parsed::Incomplete
        };
    };
    if end + 2 > 107 {
        return Parsed::Invalid("PROXY v1 header too long");
    }
    let Ok(line) = std::str::from_utf8(&buf[6..end]) else {
        return Parsed::Invalid("PROXY v1 header is not text");
    };
    let len = end + 2;
    let parts: Vec<&str> = line.split(' ').collect();
    match parts.as_slice() {
        ["UNKNOWN", ..] => Parsed::Header { len, source: None },
        [fam @ ("TCP4" | "TCP6"), src, _dst, sport, _dport] => {
            let Ok(ip) = src.parse::<IpAddr>() else {
                return Parsed::Invalid("PROXY v1 source address");
            };
            if (*fam == "TCP4") != ip.is_ipv4() {
                return Parsed::Invalid("PROXY v1 family and address differ");
            }
            let Some(port) = sport
                .parse::<u16>()
                .ok()
                .filter(|_| !sport.starts_with('0') || *sport == "0")
            else {
                return Parsed::Invalid("PROXY v1 source port");
            };
            Parsed::Header {
                len,
                source: Some(SocketAddr::new(ip, port)),
            }
        }
        _ => Parsed::Invalid("PROXY v1 header malformed"),
    }
}

fn parse_v2(buf: &[u8]) -> Parsed {
    let ver_cmd = buf[12];
    if ver_cmd >> 4 != 2 {
        return Parsed::Invalid("PROXY v2 version");
    }
    let fam = buf[13];
    let body = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let len = 16 + body;
    if len > MAX_HEADER {
        return Parsed::Invalid("PROXY v2 header too long");
    }
    if buf.len() < len {
        return Parsed::Incomplete;
    }
    let addr = &buf[16..len];
    match ver_cmd & 0x0f {
        // LOCAL: the balancer speaking for itself.
        0x0 => return Parsed::Header { len, source: None },
        0x1 => {}
        _ => return Parsed::Invalid("PROXY v2 command"),
    }
    let source = match fam {
        // TCP over IPv4: src(4) dst(4) sport(2) dport(2).
        0x11 if addr.len() >= 12 => {
            let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
            Some(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([addr[8], addr[9]]),
            ))
        }
        // TCP over IPv6: src(16) dst(16) sport(2) dport(2).
        0x21 if addr.len() >= 36 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&addr[..16]);
            Some(SocketAddr::new(
                Ipv6Addr::from(o).into(),
                u16::from_be_bytes([addr[32], addr[33]]),
            ))
        }
        0x11 | 0x21 => return Parsed::Invalid("PROXY v2 address block too short"),
        // UNSPEC or a family the gateway does not serve: keep the peer.
        _ => None,
    };
    Parsed::Header { len, source }
}

/// Reads a PROXY header from `stream` if one is there. `Ok(Some(source))`
/// is the client it names; `Ok(None)` keeps the peer (no header, or a
/// LOCAL header). An invalid or late header is an error and the connection
/// should be closed.
pub async fn read(stream: &mut TcpStream, limit: Duration) -> std::io::Result<Option<SocketAddr>> {
    use tokio::io::AsyncReadExt;
    let deadline = tokio::time::Instant::now() + limit;
    let mut buf = vec![0u8; MAX_HEADER];
    loop {
        let n = tokio::time::timeout_at(deadline, stream.peek(&mut buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "PROXY header"))??;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        match parse(&buf[..n]) {
            Parsed::Absent => return Ok(None),
            Parsed::Invalid(why) => {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, why));
            }
            Parsed::Header { len, source } => {
                let mut consumed = vec![0u8; len];
                stream.read_exact(&mut consumed).await?;
                return Ok(source);
            }
            Parsed::Incomplete => {
                // peek returns what has arrived; wait for more without
                // spinning.
                if n == buf.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "PROXY header too long",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "PROXY header",
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> Option<SocketAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn v1_headers() {
        let h = b"PROXY TCP4 198.51.100.7 10.0.0.1 51234 443\r\nGET / HTTP/1.1\r\n";
        assert_eq!(
            parse(h),
            Parsed::Header {
                len: 44,
                source: sa("198.51.100.7:51234")
            }
        );
        assert_eq!(
            parse(b"PROXY TCP6 2001:db8::1 2001:db8::2 80 443\r\n"),
            Parsed::Header {
                len: 43,
                source: sa("[2001:db8::1]:80")
            }
        );
        assert_eq!(
            parse(b"PROXY UNKNOWN\r\n"),
            Parsed::Header {
                len: 15,
                source: None
            }
        );
        assert_eq!(parse(b"PROXY TCP4 1.2.3.4 5"), Parsed::Incomplete);
        assert_eq!(parse(b"PRO"), Parsed::Incomplete);
        assert!(matches!(
            parse(b"PROXY TCP4 2001:db8::1 1.2.3.4 1 2\r\n"),
            Parsed::Invalid(_)
        ));
        assert!(matches!(
            parse(b"PROXY TCP4 1.2.3.4 1.2.3.4 0080 2\r\n"),
            Parsed::Invalid(_)
        ));
        let mut long = b"PROXY ".to_vec();
        long.extend([b'a'; 200]);
        assert!(matches!(parse(&long), Parsed::Invalid(_)));
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Parsed::Absent);
        assert_eq!(
            parse(&[0x16, 0x03, 0x01]),
            Parsed::Absent,
            "TLS ClientHello"
        );
    }

    fn v2(cmd: u8, fam: u8, addr: &[u8]) -> Vec<u8> {
        let mut v = V2_SIGNATURE.to_vec();
        v.push(0x20 | cmd);
        v.push(fam);
        v.extend_from_slice(&u16::try_from(addr.len()).unwrap().to_be_bytes());
        v.extend_from_slice(addr);
        v
    }

    #[test]
    fn v2_headers() {
        let mut a4 = vec![198, 51, 100, 7, 10, 0, 0, 1];
        a4.extend_from_slice(&51234u16.to_be_bytes());
        a4.extend_from_slice(&443u16.to_be_bytes());
        let h = v2(1, 0x11, &a4);
        assert_eq!(
            parse(&h),
            Parsed::Header {
                len: 28,
                source: sa("198.51.100.7:51234")
            }
        );
        assert_eq!(parse(&h[..20]), Parsed::Incomplete);
        assert_eq!(parse(&h[..5]), Parsed::Incomplete);
        let mut a6 = vec![0u8; 36];
        a6[..16].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        a6[32..34].copy_from_slice(&80u16.to_be_bytes());
        assert_eq!(
            parse(&v2(1, 0x21, &a6)),
            Parsed::Header {
                len: 52,
                source: sa("[2001:db8::1]:80")
            }
        );
        assert_eq!(
            parse(&v2(0, 0x00, &[])),
            Parsed::Header {
                len: 16,
                source: None
            },
            "LOCAL"
        );
        assert!(matches!(parse(&v2(1, 0x11, &a4[..6])), Parsed::Invalid(_)));
        assert!(matches!(parse(&v2(5, 0x11, &a4)), Parsed::Invalid(_)));
        let mut long = v2(1, 0x11, &a4);
        long[14..16].copy_from_slice(&2000u16.to_be_bytes());
        assert!(matches!(parse(&long), Parsed::Invalid(_)));
    }

    #[test]
    fn encoded_headers_parse_back() {
        let v4: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        let d4: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:5000".parse().unwrap();
        for v2 in [false, true] {
            let h = encode(v2, v4, d4);
            assert_eq!(
                parse(&h),
                Parsed::Header {
                    len: h.len(),
                    source: Some(v4)
                }
            );
            let h = encode(v2, v6, d4);
            assert_eq!(
                parse(&h),
                Parsed::Header {
                    len: h.len(),
                    source: Some(v6)
                }
            );
        }
        assert_eq!(
            encode(false, v4, d4),
            b"PROXY TCP4 203.0.113.9 10.0.0.1 40000 443\r\n"
        );
    }
}
