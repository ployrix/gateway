//! The FastCGI wire format (responder role), as PHP-FPM speaks it.
//!
//! Only what a web server needs: `BEGIN_REQUEST`, `PARAMS` and `STDIN`
//! out; `STDOUT`, `STDERR` and `END_REQUEST` in. Every length is checked
//! against the record it came in, and the reader never buffers more than
//! one record (64 KiB plus padding).

use bytes::{Buf, BufMut, Bytes, BytesMut};

pub const VERSION: u8 = 1;
const BEGIN_REQUEST: u8 = 1;
pub const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
pub const STDOUT: u8 = 6;
pub const STDERR: u8 = 7;
const RESPONDER: u16 = 1;
/// The one request id used per connection.
pub const REQUEST_ID: u16 = 1;
pub const MAX_CONTENT: usize = 65_535;
const HEADER_LEN: usize = 8;

fn header(out: &mut BytesMut, kind: u8, len: usize) {
    debug_assert!(len <= MAX_CONTENT);
    out.put_u8(VERSION);
    out.put_u8(kind);
    out.put_u16(REQUEST_ID);
    out.put_u16(len as u16);
    // Padding to a multiple of 8 is optional; none is sent.
    out.put_u8(0);
    out.put_u8(0);
}

/// `BEGIN_REQUEST` (responder, connection closed after the request).
/// `keep`: FCGI_KEEP_CONN, the server leaves the connection open after
/// the request.
pub fn begin_request(out: &mut BytesMut, keep: bool) {
    header(out, BEGIN_REQUEST, 8);
    out.put_u16(RESPONDER);
    out.put_u8(u8::from(keep));
    out.put_bytes(0, 5);
}

fn put_len(out: &mut BytesMut, n: usize) {
    if n < 128 {
        out.put_u8(n as u8);
    } else {
        out.put_u32(n as u32 | 0x8000_0000);
    }
}

/// Name-value pairs as `PARAMS` records, then the empty one that ends
/// them. Pairs that do not fit one record (64 KiB) are dropped: no CGI
/// variable a web server sends needs more.
pub fn params<'a>(out: &mut BytesMut, pairs: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) {
    let mut content = BytesMut::new();
    for (k, v) in pairs {
        let size = k.len() + v.len() + 8;
        if size > MAX_CONTENT {
            continue;
        }
        if content.len() + size > MAX_CONTENT {
            header(out, PARAMS, content.len());
            out.extend_from_slice(&content);
            content.clear();
        }
        put_len(&mut content, k.len());
        put_len(&mut content, v.len());
        content.extend_from_slice(k);
        content.extend_from_slice(v);
    }
    if !content.is_empty() {
        header(out, PARAMS, content.len());
        out.extend_from_slice(&content);
    }
    header(out, PARAMS, 0);
}

/// `data` as `STDIN` records; an empty `data` writes the record that ends
/// the stream.
pub fn stdin(out: &mut BytesMut, data: &[u8]) {
    if data.is_empty() {
        header(out, STDIN, 0);
        return;
    }
    for chunk in data.chunks(MAX_CONTENT) {
        header(out, STDIN, chunk.len());
        out.extend_from_slice(chunk);
    }
}

/// One record read from PHP-FPM.
#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    Stdout(Bytes),
    Stderr(Bytes),
    /// The application's exit status and the protocol status (0: request
    /// complete; 1: cannot multiplex; 2: overloaded; 3: unknown role).
    End {
        app: u32,
        protocol: u8,
    },
    /// A record type a responder ignores.
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Version(u8),
    RequestId(u16),
    ShortEnd,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(v) => write!(f, "FastCGI version {v}"),
            Self::RequestId(id) => write!(f, "FastCGI record for request {id}"),
            Self::ShortEnd => f.write_str("FastCGI END_REQUEST shorter than 8 bytes"),
        }
    }
}

/// Takes one complete record off the front of `buf`; `Ok(None)` when more
/// bytes are needed.
pub fn parse(buf: &mut BytesMut) -> Result<Option<Record>, ParseError> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    if buf[0] != VERSION {
        return Err(ParseError::Version(buf[0]));
    }
    let kind = buf[1];
    let id = u16::from_be_bytes([buf[2], buf[3]]);
    let len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    let pad = usize::from(buf[6]);
    if buf.len() < HEADER_LEN + len + pad {
        return Ok(None);
    }
    // Management records (id 0) carry nothing for a responder.
    if id != REQUEST_ID && id != 0 {
        return Err(ParseError::RequestId(id));
    }
    buf.advance(HEADER_LEN);
    let content = buf.split_to(len).freeze();
    buf.advance(pad);
    if id == 0 {
        return Ok(Some(Record::Other));
    }
    Ok(Some(match kind {
        STDOUT => Record::Stdout(content),
        STDERR => Record::Stderr(content),
        END_REQUEST => {
            if content.len() < 8 {
                return Err(ParseError::ShortEnd);
            }
            Record::End {
                app: u32::from_be_bytes([content[0], content[1], content[2], content[3]]),
                protocol: content[4],
            }
        }
        _ => Record::Other,
    }))
}

/// Space the reader may need: one maximal record.
pub const MAX_RECORD: usize = HEADER_LEN + MAX_CONTENT + 255;

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes PARAMS records back into pairs (the FPM side).
    fn decode_params(mut b: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut content = Vec::new();
        loop {
            assert_eq!(b[0], VERSION);
            assert_eq!(b[1], PARAMS);
            let len = usize::from(u16::from_be_bytes([b[4], b[5]]));
            if len == 0 {
                break;
            }
            content.extend_from_slice(&b[8..8 + len]);
            b = &b[8 + len..];
        }
        let mut out = Vec::new();
        let mut c = &content[..];
        let take_len = |c: &mut &[u8]| {
            if c[0] < 128 {
                let n = usize::from(c[0]);
                *c = &c[1..];
                n
            } else {
                let n = (u32::from_be_bytes([c[0], c[1], c[2], c[3]]) & 0x7fff_ffff) as usize;
                *c = &c[4..];
                n
            }
        };
        while !c.is_empty() {
            let k = take_len(&mut c);
            let v = take_len(&mut c);
            out.push((c[..k].to_vec(), c[k..k + v].to_vec()));
            c = &c[k + v..];
        }
        out
    }

    #[test]
    fn params_round_trip_and_split() {
        let long = vec![b'x'; 300];
        let many: Vec<(Vec<u8>, Vec<u8>)> = (0..400)
            .map(|i| (format!("K{i}").into_bytes(), long.clone()))
            .collect();
        let mut out = BytesMut::new();
        params(
            &mut out,
            many.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        );
        assert_eq!(decode_params(&out), many);
        // Too large for any record: dropped.
        let mut out = BytesMut::new();
        let huge = vec![b'y'; 70_000];
        params(&mut out, [(&b"A"[..], &huge[..]), (&b"B"[..], &b"1"[..])]);
        assert_eq!(decode_params(&out), vec![(b"B".to_vec(), b"1".to_vec())]);
    }

    #[test]
    fn stdin_records() {
        let mut out = BytesMut::new();
        stdin(&mut out, &vec![1u8; 70_000]);
        assert_eq!(u16::from_be_bytes([out[4], out[5]]), 65_535);
        assert_eq!(out.len(), 8 + 65_535 + 8 + (70_000 - 65_535));
        let mut end = BytesMut::new();
        stdin(&mut end, &[]);
        assert_eq!(&end[..], &[1, STDIN, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn parsing() {
        let mut b =
            BytesMut::from(&[1, STDOUT, 0, 1, 0, 3, 5, 0, b'a', b'b', b'c', 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b), Ok(None), "padding not here yet");
        b.extend_from_slice(&[0]);
        assert_eq!(
            parse(&mut b),
            Ok(Some(Record::Stdout(Bytes::from_static(b"abc"))))
        );
        assert!(b.is_empty());
        let mut b = BytesMut::from(&[1, END_REQUEST, 0, 1, 0, 8, 0, 0, 0, 0, 0, 7, 2, 0, 0, 0][..]);
        assert_eq!(
            parse(&mut b),
            Ok(Some(Record::End {
                app: 7,
                protocol: 2
            }))
        );
        let mut b = BytesMut::from(&[1, END_REQUEST, 0, 1, 0, 2, 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b), Err(ParseError::ShortEnd));
        let mut b = BytesMut::from(&[2, STDOUT, 0, 1, 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b), Err(ParseError::Version(2)));
        let mut b = BytesMut::from(&[1, STDOUT, 0, 9, 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b), Err(ParseError::RequestId(9)));
        let mut b = BytesMut::from(&[1, 11, 0, 0, 0, 1, 0, 0, 9][..]);
        assert_eq!(parse(&mut b), Ok(Some(Record::Other)));
    }
}
