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
/// The number a request is written with, and that of the first one on a
/// connection ([`number`]).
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

/// Writes name-value pairs as `PARAMS` records, each straight to its place,
/// then the empty record that ends them. A pair that does not fit one record
/// (64 KiB) is dropped: no CGI variable a web server sends needs more.
#[derive(Debug)]
pub struct Params<'a> {
    out: &'a mut BytesMut,
    /// Where the content of the record under way begins.
    from: usize,
}

impl<'a> Params<'a> {
    pub fn new(out: &'a mut BytesMut) -> Self {
        header(out, PARAMS, 0);
        let from = out.len();
        Self { out, from }
    }

    /// Announces a pair of these lengths, whose bytes are to follow.
    /// `false`: it is dropped.
    fn announce(&mut self, name: usize, value: usize) -> bool {
        let size = name.saturating_add(value).saturating_add(8);
        if size > MAX_CONTENT {
            return false;
        }
        if self.out.len() - self.from + size > MAX_CONTENT {
            self.close();
            header(self.out, PARAMS, 0);
            self.from = self.out.len();
        }
        put_len(self.out, name);
        put_len(self.out, value);
        true
    }

    pub fn put(&mut self, name: &[u8], value: &[u8]) {
        self.put_parts(name, &[value]);
    }

    /// A pair whose value is in several parts.
    pub fn put_parts(&mut self, name: &[u8], value: &[&[u8]]) {
        if self.announce(name.len(), value.iter().map(|v| v.len()).sum()) {
            self.out.extend_from_slice(name);
            for part in value {
                self.out.extend_from_slice(part);
            }
        }
    }

    /// A request header, by the name CGI has for it (`HTTP_USER_AGENT`), its
    /// values joined by `between`.
    pub fn put_header<'v, V>(&mut self, name: &str, values: impl Fn() -> V, between: &[u8])
    where
        V: Iterator<Item = &'v [u8]>,
    {
        const HTTP: &[u8] = b"HTTP_";
        let len = values().map(|v| v.len() + between.len()).sum::<usize>();
        let len = len.saturating_sub(between.len());
        if !self.announce(HTTP.len() + name.len(), len) {
            return;
        }
        self.out.extend_from_slice(HTTP);
        let at = self.out.len();
        self.out.extend_from_slice(name.as_bytes());
        for b in &mut self.out[at..] {
            *b = if *b == b'-' {
                b'_'
            } else {
                b.to_ascii_uppercase()
            };
        }
        for (i, v) in values().enumerate() {
            if i > 0 {
                self.out.extend_from_slice(between);
            }
            self.out.extend_from_slice(v);
        }
    }

    /// Writes the length of the record that ends here into its header.
    fn close(&mut self) {
        let len = self.out.len() - self.from;
        debug_assert!(len <= MAX_CONTENT);
        let at = self.from - HEADER_LEN + 4;
        self.out[at..at + 2].copy_from_slice(&(len as u16).to_be_bytes());
    }

    pub fn end(mut self) {
        // (A record with nothing in it is the end already.)
        if self.out.len() > self.from {
            self.close();
            header(self.out, PARAMS, 0);
        }
    }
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

/// Gives the request written in `records` the number `id`. Each request on
/// a connection has its own: what belongs to an earlier one can then never
/// be taken for an answer to it.
pub fn number(records: &mut [u8], id: u16) {
    let mut rest = records;
    while let Some((head, tail)) = rest.split_first_chunk_mut::<HEADER_LEN>() {
        [head[2], head[3]] = id.to_be_bytes();
        let len = usize::from(u16::from_be_bytes([head[4], head[5]])) + usize::from(head[6]);
        rest = tail.get_mut(len..).unwrap_or_default();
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

/// Takes one complete record of the request `ours` off the front of `buf`;
/// `Ok(None)` when more bytes are needed.
pub fn parse(buf: &mut BytesMut, ours: u16) -> Result<Option<Record>, ParseError> {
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
    if id != ours && id != 0 {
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

/// How many bytes the record at the front of `buf` still lacks, as far as
/// its header is there to say.
pub fn lacks(buf: &[u8]) -> usize {
    let Some(head) = buf.first_chunk::<HEADER_LEN>() else {
        return HEADER_LEN - buf.len();
    };
    let len = usize::from(u16::from_be_bytes([head[4], head[5]])) + usize::from(head[6]);
    (HEADER_LEN + len).saturating_sub(buf.len())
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
        let mut out = BytesMut::from(&b"before"[..]);
        let mut p = Params::new(&mut out);
        for (k, v) in &many {
            p.put_parts(k, &[&v[..100], &[], &v[100..]]);
        }
        p.end();
        assert_eq!(decode_params(&out[6..]), many);
        // Records of the largest size, and pairs that fill one to the byte.
        for len in [65_535 - 9, 65_535 - 10, 40_000, 127, 128, 0] {
            let pairs = vec![(b"A".to_vec(), vec![b'z'; len]); 3];
            let mut out = BytesMut::new();
            let mut p = Params::new(&mut out);
            for (k, v) in &pairs {
                p.put(k, v);
            }
            p.end();
            assert_eq!(decode_params(&out), pairs, "{len}");
        }
        // Too large for any record: dropped.
        let mut out = BytesMut::new();
        let mut p = Params::new(&mut out);
        p.put(b"A", &[b'y'; 70_000]);
        p.put(b"A", &[b'y'; 65_535 - 8]);
        p.put_header("a", || [&[b'y'; 70_000][..]].into_iter(), b", ");
        p.put(b"B", b"1");
        p.end();
        assert_eq!(decode_params(&out), vec![(b"B".to_vec(), b"1".to_vec())]);
        // None at all.
        let mut out = BytesMut::new();
        Params::new(&mut out).end();
        assert_eq!(&out[..], &[1, PARAMS, 0, 1, 0, 0, 0, 0]);
    }

    /// Whatever the lengths, what is written is what is read.
    #[test]
    fn params_of_any_length_round_trip() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        for _ in 0..300 {
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..random(40))
                .map(|_| {
                    let most = [3, 140, 9_000, 70_000][random(4)];
                    let name = vec![b'N'; 1 + random(most.min(200))];
                    (name, vec![random(256) as u8; random(most)])
                })
                .collect();
            let mut out = BytesMut::new();
            let mut p = Params::new(&mut out);
            for (k, v) in &pairs {
                let (a, b) = v.split_at(random(v.len() + 1));
                p.put_parts(k, &[a, b]);
            }
            p.end();
            let fits: Vec<_> = pairs
                .into_iter()
                .filter(|(k, v)| k.len() + v.len() + 8 <= MAX_CONTENT)
                .collect();
            assert_eq!(decode_params(&out), fits);
        }
    }

    #[test]
    fn headers_have_cgi_names() {
        let mut out = BytesMut::new();
        let mut p = Params::new(&mut out);
        p.put_header("accept-language", || [&b"de"[..]].into_iter(), b", ");
        p.put_header("x-a", || [&b"1"[..], b"", b"3"].into_iter(), b", ");
        p.put_header("cookie", || [&b"a=1"[..], b"b=2"].into_iter(), b"; ");
        p.put_header("x-none", std::iter::empty, b", ");
        p.end();
        let pairs: Vec<(String, String)> = decode_params(&out)
            .into_iter()
            .map(|(k, v)| {
                let text = |b: Vec<u8>| String::from_utf8(b).expect("text");
                (text(k), text(v))
            })
            .collect();
        let expected = [
            ("HTTP_ACCEPT_LANGUAGE", "de"),
            ("HTTP_X_A", "1, , 3"),
            ("HTTP_COOKIE", "a=1; b=2"),
            ("HTTP_X_NONE", ""),
        ];
        assert_eq!(pairs, expected.map(|(k, v)| (k.to_owned(), v.to_owned())));
    }

    #[test]
    fn what_a_record_lacks() {
        let whole = [1, STDOUT, 0, 1, 1, 4, 3, 0];
        assert_eq!(lacks(&[]), 8);
        assert_eq!(lacks(&whole[..5]), 3);
        assert_eq!(lacks(&whole), 260 + 3);
        let mut b = BytesMut::from(&whole[..]);
        b.extend_from_slice(&[0; 262]);
        assert_eq!((lacks(&b), parse(&mut b, REQUEST_ID)), (1, Ok(None)));
        b.extend_from_slice(&[0; 1]);
        assert_eq!(lacks(&b), 0);
        assert!(matches!(parse(&mut b, REQUEST_ID), Ok(Some(Record::Stdout(d))) if d.len() == 260));
        b.extend_from_slice(&[0; 9]);
        assert_eq!(lacks(&b), 0, "whatever it is, it is here");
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
        assert_eq!(parse(&mut b, REQUEST_ID), Ok(None), "padding not here yet");
        b.extend_from_slice(&[0]);
        assert_eq!(
            parse(&mut b, REQUEST_ID),
            Ok(Some(Record::Stdout(Bytes::from_static(b"abc"))))
        );
        assert!(b.is_empty());
        let mut b = BytesMut::from(&[1, END_REQUEST, 0, 1, 0, 8, 0, 0, 0, 0, 0, 7, 2, 0, 0, 0][..]);
        assert_eq!(
            parse(&mut b, REQUEST_ID),
            Ok(Some(Record::End {
                app: 7,
                protocol: 2
            }))
        );
        let mut b = BytesMut::from(&[1, END_REQUEST, 0, 1, 0, 2, 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b, REQUEST_ID), Err(ParseError::ShortEnd));
        let mut b = BytesMut::from(&[2, STDOUT, 0, 1, 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b, REQUEST_ID), Err(ParseError::Version(2)));
        let mut b = BytesMut::from(&[1, STDOUT, 0, 9, 0, 0, 0, 0][..]);
        assert_eq!(parse(&mut b, REQUEST_ID), Err(ParseError::RequestId(9)));
        let mut b = BytesMut::from(&[1, 11, 0, 0, 0, 1, 0, 0, 9][..]);
        assert_eq!(parse(&mut b, REQUEST_ID), Ok(Some(Record::Other)));
    }

    /// All records of a request get its number, and nothing else changes; an
    /// answer with another one is none.
    #[test]
    fn a_request_is_numbered() {
        let mut out = BytesMut::new();
        begin_request(&mut out, true);
        let mut p = Params::new(&mut out);
        for i in 0..40u8 {
            p.put(&[b'A' + i % 26; 20], &vec![1; 4_000]);
        }
        p.end();
        stdin(&mut out, &vec![1; 70_000]);
        stdin(&mut out, &[]);
        let mut as_written = out.clone();
        let numbers = |mut b: &[u8]| {
            let (mut all, mut kinds) = (std::collections::BTreeSet::new(), Vec::new());
            while !b.is_empty() {
                all.insert(u16::from_be_bytes([b[2], b[3]]));
                kinds.push(b[1]);
                b = &b[8 + usize::from(u16::from_be_bytes([b[4], b[5]]))..];
            }
            (all.into_iter().collect::<Vec<_>>(), kinds)
        };
        for id in [2, 0x1234, u16::MAX, REQUEST_ID] {
            number(&mut out, id);
            let (all, kinds) = numbers(&out);
            assert_eq!(all, [id]);
            assert_eq!(kinds, [1, 4, 4, 4, 4, 5, 5, 5]);
        }
        assert_eq!(out, as_written);

        let answer = |id: u16| {
            let mut b = BytesMut::new();
            header(&mut b, STDOUT, 2);
            b.extend_from_slice(b"ok");
            number(&mut b, id);
            b
        };
        assert!(matches!(
            parse(&mut answer(7), 7),
            Ok(Some(Record::Stdout(_)))
        ));
        assert_eq!(parse(&mut answer(6), 7), Err(ParseError::RequestId(6)));
        // (A length that says more than there is.)
        let mut cut = as_written.split_to(as_written.len() - 9);
        number(&mut cut, 5);
        number(&mut cut[..5], 5);
    }
}
