//! The gateway's own HTTP/1.1 client exchange for upstream requests
//! without a body (experimental, with `crate::http1_server`).
//!
//! The request head is written as it stands; the response head is parsed
//! with `httparse`, the parser hyper uses, and the body's framing is
//! decided by hyper's rules (RFC 9112 §6.3): no body for HEAD, 204 and
//! 304; `Transfer-Encoding` before `Content-Length`, chunked only as the
//! final coding and never on HTTP/1.0; every `Content-Length` value equal;
//! otherwise the body runs to the end of the connection. A connection is
//! kept only when the response was delimited, was read to its end, said
//! nothing about closing and left no byte behind.

use bytes::{Buf, Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, TRANSFER_ENCODING};
use http::uri::PathAndQuery;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use std::mem::MaybeUninit;

/// Most headers in a response head, as hyper's default.
const MAX_HEADERS: usize = 100;
/// Most bytes of a response head, as hyper's default buffer bound.
pub const MAX_HEAD: usize = 8192 + 4096 * 100;
/// Most bytes of chunk extensions in one body, as hyper.
const EXTENSIONS_LIMIT: u32 = 16 * 1024;
/// Most bytes of trailer fields (they are read, checked and dropped).
const TRAILERS_LIMIT: usize = 16 * 1024;

/// Why a response cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    Head,
    HeadTooLarge,
    Status,
    Header,
    ContentLength,
    TransferEncoding,
    /// A protocol switch nobody asked for.
    Upgrade,
    ChunkSize,
    ChunkExtension,
    ChunkEnd,
    Trailers,
    /// The connection ended inside the response.
    Incomplete,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Head => "invalid response head",
            Self::HeadTooLarge => "response head too large",
            Self::Status => "invalid status code",
            Self::Header => "invalid response header",
            Self::ContentLength => "invalid Content-Length",
            Self::TransferEncoding => "unexpected Transfer-Encoding",
            Self::Upgrade => "unrequested protocol switch",
            Self::ChunkSize => "invalid chunk size",
            Self::ChunkExtension => "invalid chunk extension",
            Self::ChunkEnd => "invalid chunk end",
            Self::Trailers => "invalid trailers",
            Self::Incomplete => "connection closed before the response ended",
        })
    }
}

impl std::error::Error for Invalid {}

/// Request headers this exchange does not send: with any of them a
/// request is hyper's. (`TE`: trailers are read and dropped here, so a
/// client that asks for them gets hyper's exchange.) Whoever adds headers
/// to a request already found sendable must not add one of these; see
/// `CompiledMiddlewares::flat_ok`.
pub(crate) static UNSENDABLE: [http::HeaderName; 5] = [
    TRANSFER_ENCODING,
    CONTENT_LENGTH,
    http::header::EXPECT,
    http::header::UPGRADE,
    http::header::TE,
];

/// Whether `req` (without a body) is of the shape this exchange sends.
pub fn sends<B>(req: &Request<B>) -> bool {
    (req.method() == Method::GET || req.method() == Method::HEAD)
        && req.version() == Version::HTTP_11
        && !UNSENDABLE
            .iter()
            .any(|name| req.headers().contains_key(name))
}

/// Writes the head of `req` into `out`.
pub fn encode_request<B>(out: &mut Vec<u8>, req: &Request<B>) {
    out.extend_from_slice(req.method().as_str().as_bytes());
    out.push(b' ');
    // As `Uri` displays it: a path always, `/` where there is none.
    out.extend_from_slice(req.uri().path().as_bytes());
    if let Some(query) = req.uri().query() {
        out.push(b'?');
        out.extend_from_slice(query.as_bytes());
    }
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for (name, value) in req.headers() {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

/// The request whose head [`encode_request`] wrote: made anew for the rare
/// one that goes out again, so that none is held while it waits for its
/// answer.
pub(crate) fn decode_request(head: Vec<u8>) -> Option<Request<()>> {
    // No value holds a CR or an LF (`HeaderValue`), no name a colon.
    fn split(from: &mut Bytes, at: &[u8; 2]) -> Option<Bytes> {
        let end = from.windows(2).position(|w| w == at)?;
        let before = from.split_to(end);
        from.advance(2);
        Some(before)
    }
    let mut rest = Bytes::from(head);
    let first = split(&mut rest, b"\r\n")?;
    let mut words = first.split(|b| *b == b' ');
    let method = Method::from_bytes(words.next()?).ok()?;
    let path = PathAndQuery::from_maybe_shared(first.slice_ref(words.next()?)).ok()?;
    let mut req = Request::new(());
    *req.method_mut() = method;
    *req.uri_mut() = Uri::from(path);
    loop {
        let mut value = split(&mut rest, b"\r\n")?;
        if value.is_empty() {
            return Some(req);
        }
        let name = HeaderName::from_bytes(&split(&mut value, b": ")?).ok()?;
        let value = HeaderValue::from_maybe_shared(value).ok()?;
        req.headers_mut().try_append(name, value).ok()?;
    }
}

fn digits(b: &[u8]) -> Option<u64> {
    if b.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(n)
}

/// The one length all `Content-Length` values (and list members) give.
fn content_length(headers: &HeaderMap) -> Option<u64> {
    let mut length = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        for part in value.as_bytes().split(|b| *b == b',') {
            let n = digits(part.trim_ascii())?;
            if length.is_some_and(|l| l != n) {
                return None;
            }
            length = Some(n);
        }
    }
    length
}

/// Whether the final transfer coding is `chunked`.
fn chunked_last(headers: &HeaderMap) -> bool {
    headers
        .get_all(TRANSFER_ENCODING)
        .iter()
        .next_back()
        .and_then(|v| v.as_bytes().rsplit(|b| *b == b',').next())
        .is_some_and(|last| last.trim_ascii().eq_ignore_ascii_case(b"chunked"))
}

fn has_token(headers: &HeaderMap, token: &[u8]) -> bool {
    headers.get_all(CONNECTION).iter().any(|v| {
        v.as_bytes()
            .split(|b| *b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
    })
}

/// A parsed response head: the response, how its body is read and whether
/// the connection may be used again after it.
#[derive(Debug)]
pub struct Head {
    pub response: Response<()>,
    pub body: Decoder,
    pub keep: bool,
}

/// Takes one final response head off the front of `buf` (interim 1xx
/// heads before it are dropped). `Ok(None)`: more bytes are needed.
pub fn parse_response(buf: &mut BytesMut, head_request: bool) -> Result<Option<Head>, Invalid> {
    loop {
        let mut slots = [const { MaybeUninit::<httparse::Header<'_>>::uninit() }; MAX_HEADERS];
        let mut ranges = crate::http1_server::HeaderRanges::take();
        let (len, code, minor, count) = {
            let bytes: &[u8] = buf.as_ref();
            let start = bytes.as_ptr() as usize;
            let mut res = httparse::Response::new(&mut []);
            let status = httparse::ParserConfig::default()
                .parse_response_with_uninit_headers(&mut res, bytes, &mut slots)
                .map_err(|_| Invalid::Head)?;
            let httparse::Status::Complete(len) = status else {
                return if buf.len() >= MAX_HEAD {
                    Err(Invalid::HeadTooLarge)
                } else {
                    Ok(None)
                };
            };
            for h in res.headers.iter() {
                ranges.note(start, h.name.as_bytes(), h.value);
            }
            (
                len,
                res.code.ok_or(Invalid::Head)?,
                res.version.ok_or(Invalid::Head)?,
                res.headers.len(),
            )
        };
        let status = StatusCode::from_u16(code).map_err(|_| Invalid::Status)?;
        if status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(Invalid::Upgrade);
        }
        let head: Bytes = buf.split_to(len).freeze();
        if status.is_informational() {
            // An interim response: the final one follows.
            if buf.is_empty() {
                return Ok(None);
            }
            continue;
        }
        let mut headers = HeaderMap::with_capacity(count);
        for &(n0, n1, v0, v1) in &ranges[..count] {
            let name = HeaderName::from_bytes(&head[n0..n1]).map_err(|_| Invalid::Header)?;
            let value =
                HeaderValue::from_maybe_shared(head.slice(v0..v1)).map_err(|_| Invalid::Header)?;
            headers.append(name, value);
        }
        let version = if minor == 1 {
            Version::HTTP_11
        } else {
            Version::HTTP_10
        };
        let mut keep = if minor == 1 {
            !has_token(&headers, b"close")
        } else {
            has_token(&headers, b"keep-alive") && !has_token(&headers, b"close")
        };
        let body = if head_request
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
        {
            // A response to HEAD that names a body has none, but a server
            // that sends one anyway would leave it on the connection for
            // the next request to read as its answer. Such a connection is
            // not kept: nothing that arrives late can be taken for another
            // request's response.
            if head_request
                && (headers.contains_key(TRANSFER_ENCODING)
                    || content_length(&headers) != Some(0) && headers.contains_key(CONTENT_LENGTH))
            {
                keep = false;
            }
            if headers.contains_key(TRANSFER_ENCODING) {
                headers.remove(CONTENT_LENGTH);
            }
            Decoder::length(0)
        } else if headers.contains_key(TRANSFER_ENCODING) {
            // A coding list that is not plain text is not guessed at
            // (hyper would read such a body to the connection's end).
            if minor != 1
                || headers
                    .get_all(TRANSFER_ENCODING)
                    .iter()
                    .any(|v| v.to_str().is_err())
            {
                return Err(Invalid::TransferEncoding);
            }
            // The length is the coding's: a `Content-Length` beside it
            // must not reach anyone who would trust it.
            headers.remove(CONTENT_LENGTH);
            if chunked_last(&headers) {
                Decoder::chunked()
            } else {
                Decoder::until_close()
            }
        } else if let Some(n) = content_length(&headers) {
            Decoder::length(n)
        } else if headers.contains_key(CONTENT_LENGTH) {
            return Err(Invalid::ContentLength);
        } else {
            Decoder::until_close()
        };
        if matches!(body.state, State::UntilClose) {
            keep = false;
        }
        let mut response = Response::new(());
        *response.status_mut() = status;
        *response.version_mut() = version;
        *response.headers_mut() = headers;
        return Ok(Some(Head {
            response,
            body,
            keep,
        }));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Length(u64),
    UntilClose,
    /// Before a chunk's size: no digit seen yet.
    SizeStart,
    Size(u64),
    SizeSpace(u64),
    Extension(u64),
    SizeLf(u64),
    Data(u64),
    DataCr,
    DataLf,
    /// After the last chunk: a CR ends the body, anything else starts a
    /// trailer field.
    EndCr,
    EndLf,
    Trailer,
    TrailerLf,
    Done,
}

/// What a decoder found in the bytes it was given.
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A piece of the body.
    Data(Bytes),
    /// The body is complete.
    End,
    /// Nothing more can be said without more bytes.
    More,
}

/// Reads a response body out of the connection's bytes.
#[derive(Debug, Clone)]
pub struct Decoder {
    state: State,
    extensions: u32,
    /// The trailer section so far: checked as header fields at its end,
    /// as hyper does, though nothing is made of them.
    trailers: Vec<u8>,
}

impl Decoder {
    fn new(state: State) -> Self {
        Self {
            state,
            extensions: 0,
            trailers: Vec::new(),
        }
    }

    pub fn length(n: u64) -> Self {
        Self::new(if n == 0 {
            State::Done
        } else {
            State::Length(n)
        })
    }

    pub fn chunked() -> Self {
        Self::new(State::SizeStart)
    }

    pub fn until_close() -> Self {
        Self::new(State::UntilClose)
    }

    /// The body has been read to its end.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Bytes still to come, when the body has a length.
    pub fn remaining(&self) -> Option<u64> {
        match self.state {
            State::Length(n) => Some(n),
            State::Done => Some(0),
            _ => None,
        }
    }

    /// The connection ended: fine only for a body that runs until then.
    pub fn end_of_stream(&mut self) -> Result<(), Invalid> {
        match self.state {
            State::UntilClose | State::Done => {
                self.state = State::Done;
                Ok(())
            }
            _ => Err(Invalid::Incomplete),
        }
    }

    /// Takes the next piece of the body from the front of `buf`.
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Decoded, Invalid> {
        loop {
            match self.state {
                State::Done => return Ok(Decoded::End),
                State::Length(left) | State::Data(left) => {
                    if buf.is_empty() {
                        return Ok(Decoded::More);
                    }
                    let take = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
                    let data = buf.split_to(take).freeze();
                    let left = left - take as u64;
                    self.state = match (self.state, left) {
                        (State::Length(_), 0) => State::Done,
                        (State::Length(_), n) => State::Length(n),
                        (_, 0) => State::DataCr,
                        (_, n) => State::Data(n),
                    };
                    return Ok(Decoded::Data(data));
                }
                State::UntilClose => {
                    if buf.is_empty() {
                        return Ok(Decoded::More);
                    }
                    return Ok(Decoded::Data(buf.split().freeze()));
                }
                _ => {}
            }
            let Some(&b) = buf.first() else {
                return Ok(Decoded::More);
            };
            buf.advance(1);
            self.state = match self.state {
                State::SizeStart | State::Size(_) => {
                    let n = match self.state {
                        State::Size(n) => Some(n),
                        _ => None,
                    };
                    match (b, n) {
                        (b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F', _) => {
                            let digit = u64::from((b as char).to_digit(16).unwrap_or(0));
                            let n = n
                                .unwrap_or(0)
                                .checked_mul(16)
                                .and_then(|n| n.checked_add(digit))
                                .ok_or(Invalid::ChunkSize)?;
                            State::Size(n)
                        }
                        (b'\t' | b' ', Some(n)) => State::SizeSpace(n),
                        (b';', Some(n)) => State::Extension(n),
                        (b'\r', Some(n)) => State::SizeLf(n),
                        _ => return Err(Invalid::ChunkSize),
                    }
                }
                State::SizeSpace(n) => match b {
                    b'\t' | b' ' => State::SizeSpace(n),
                    b';' => State::Extension(n),
                    b'\r' => State::SizeLf(n),
                    _ => return Err(Invalid::ChunkSize),
                },
                State::Extension(n) => match b {
                    b'\r' => State::SizeLf(n),
                    b'\n' => return Err(Invalid::ChunkExtension),
                    _ => {
                        self.extensions += 1;
                        if self.extensions > EXTENSIONS_LIMIT {
                            return Err(Invalid::ChunkExtension);
                        }
                        State::Extension(n)
                    }
                },
                State::SizeLf(n) => match (b, n) {
                    (b'\n', 0) => State::EndCr,
                    (b'\n', n) => State::Data(n),
                    _ => return Err(Invalid::ChunkSize),
                },
                State::DataCr => match b {
                    b'\r' => State::DataLf,
                    _ => return Err(Invalid::ChunkEnd),
                },
                State::DataLf => match b {
                    b'\n' => State::SizeStart,
                    _ => return Err(Invalid::ChunkEnd),
                },
                State::EndCr => match b {
                    b'\r' => State::EndLf,
                    b'\n' => return Err(Invalid::Trailers),
                    _ => {
                        self.trailer_byte(b)?;
                        State::Trailer
                    }
                },
                State::EndLf => match b {
                    b'\n' => {
                        self.check_trailers()?;
                        State::Done
                    }
                    _ => return Err(Invalid::ChunkEnd),
                },
                State::Trailer => match b {
                    b'\r' => State::TrailerLf,
                    b'\n' => return Err(Invalid::Trailers),
                    _ => {
                        self.trailer_byte(b)?;
                        State::Trailer
                    }
                },
                State::TrailerLf => match b {
                    b'\n' => {
                        self.trailers.extend_from_slice(b"\r\n");
                        State::EndCr
                    }
                    _ => return Err(Invalid::Trailers),
                },
                State::Done | State::Length(_) | State::Data(_) | State::UntilClose => self.state,
            };
        }
    }

    fn trailer_byte(&mut self, b: u8) -> Result<(), Invalid> {
        if self.trailers.len() >= TRAILERS_LIMIT {
            return Err(Invalid::Trailers);
        }
        self.trailers.push(b);
        Ok(())
    }

    /// The trailer section is over: its lines must be header fields.
    fn check_trailers(&mut self) -> Result<(), Invalid> {
        if self.trailers.is_empty() {
            return Ok(());
        }
        let mut section = std::mem::take(&mut self.trailers);
        section.extend_from_slice(b"\r\n");
        let mut slots = [httparse::EMPTY_HEADER; MAX_HEADERS];
        match httparse::parse_headers(&section, &mut slots) {
            Ok(httparse::Status::Complete((used, fields))) if used == section.len() => {
                for field in fields {
                    HeaderName::from_bytes(field.name.as_bytes()).map_err(|_| Invalid::Trailers)?;
                    HeaderValue::from_bytes(field.value).map_err(|_| Invalid::Trailers)?;
                }
                Ok(())
            }
            _ => Err(Invalid::Trailers),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(s: &str, head_request: bool) -> Result<Option<(Head, usize)>, Invalid> {
        let mut buf = BytesMut::from(s.as_bytes());
        Ok(parse_response(&mut buf, head_request)?.map(|h| (h, buf.len())))
    }

    fn body(decoder: &mut Decoder, s: &[u8]) -> Result<(Vec<u8>, bool, usize), Invalid> {
        // Fed byte by byte and all at once: the same body either way.
        let mut whole = decoder.clone();
        let mut buf = BytesMut::from(s);
        let mut all = Vec::new();
        let done = loop {
            match whole.decode(&mut buf)? {
                Decoded::Data(d) => all.extend_from_slice(&d),
                Decoded::End => break true,
                Decoded::More => break false,
            }
        };
        let left = buf.len();
        let mut single = Vec::new();
        let mut buf = BytesMut::new();
        let mut ended = false;
        'feed: for &b in s {
            if ended {
                break;
            }
            buf.extend_from_slice(&[b]);
            loop {
                match decoder.decode(&mut buf)? {
                    Decoded::Data(d) => single.extend_from_slice(&d),
                    Decoded::End => {
                        ended = true;
                        continue 'feed;
                    }
                    Decoded::More => break,
                }
            }
        }
        if s.is_empty() {
            ended = decoder.is_done();
        }
        assert_eq!(all, single, "same bytes however they arrive");
        assert_eq!(done, ended || decoder.is_done());
        Ok((all, done, left))
    }

    #[test]
    fn a_request_is_made_anew_from_its_head() {
        let mut many = Request::get("/many").body(()).expect("request");
        for n in 0..300 {
            let name = HeaderName::try_from(format!("x-{}", n % 200)).expect("name");
            many.headers_mut().append(name, HeaderValue::from(n));
        }
        let odd = HeaderValue::from_bytes(b" a: b\t\xe9: \xff ").expect("value");
        for req in [
            Request::get("/").body(()),
            Request::head("/a/b;c?d=e&f=%20?").body(()),
            Request::get("//h.test//a:b").body(()),
            Request::get("/caf\u{e9}?\u{e9}").body(()),
            Request::get("/?").header("x-empty", "").body(()),
            Request::get("/")
                .header("cookie", "a=b")
                .header("x-odd", odd)
                .header("cookie", "c=d; e=f")
                .body(()),
            Ok(many),
        ] {
            let req = req.expect("request");
            let mut out = Vec::new();
            encode_request(&mut out, &req);
            let again = decode_request(out.clone()).expect("a request");
            assert_eq!(again.method(), req.method());
            assert_eq!(again.uri(), req.uri());
            assert_eq!(again.version(), Version::HTTP_11);
            assert_eq!(again.headers(), req.headers());
            // And in the same order.
            let mut twice = Vec::new();
            encode_request(&mut twice, &again);
            assert_eq!(out, twice);
            // One that is not whole is none.
            for end in 0..out.len() {
                assert!(decode_request(out[..end].to_vec()).is_none(), "{end}");
            }
        }
    }

    #[test]
    fn a_connection_is_not_kept_after_a_head_response_that_names_a_body() {
        for (s, keep) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", false),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                false,
            ),
            ("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true),
            ("HTTP/1.1 200 OK\r\n\r\n", true),
        ] {
            let (h, _) = head(s, true).expect("valid").expect("complete");
            assert_eq!(h.body.remaining(), Some(0), "{s:?}");
            assert_eq!(h.keep, keep, "{s:?}");
        }
        // The same heads to GET keep the connection where the body has a length.
        let (h, _) = head("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", false)
            .expect("valid")
            .expect("complete");
        assert!(h.keep);
        // 204 and 304 carry no body whatever they name: kept as before.
        let (h, _) = head(
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 3\r\n\r\n",
            false,
        )
        .expect("valid")
        .expect("complete");
        assert!(h.keep);
    }

    #[test]
    fn the_framing_follows_the_head() {
        let (h, left) = head("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcX", false)
            .expect("valid")
            .expect("complete");
        assert_eq!(h.response.status(), 200);
        assert_eq!(h.body.remaining(), Some(3));
        assert!(h.keep);
        assert_eq!(left, 4);

        let (h, _) = head(
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            false,
        )
        .expect("valid")
        .expect("complete");
        assert_eq!(h.body.remaining(), None);
        assert!(!h.response.headers().contains_key(CONTENT_LENGTH));
        assert!(h.keep);

        // Chunked, but not last: the body runs to the end of the connection.
        let (h, _) = head(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            false,
        )
        .expect("valid")
        .expect("complete");
        assert!(matches!(h.body.state, State::UntilClose));
        assert!(!h.keep);

        let (h, _) = head("HTTP/1.1 200 OK\r\n\r\n", false)
            .expect("valid")
            .expect("complete");
        assert!(matches!(h.body.state, State::UntilClose));
        assert!(!h.keep);

        for (s, head_request) in [
            (
                "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
                false,
            ),
            (
                "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
                false,
            ),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", true),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                true,
            ),
        ] {
            let (h, _) = head(s, head_request).expect("valid").expect("complete");
            assert!(h.body.is_done(), "{s:?}");
            // (After HEAD the connection is not kept: see the test above.)
            assert_eq!(h.keep, !head_request, "{s:?}");
        }
    }

    #[test]
    fn closing_and_old_versions_end_the_connection() {
        let keep = |s: &str| head(s, false).expect("valid").expect("complete").0.keep;
        assert!(!keep(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive, Close\r\n\r\n"
        ));
        assert!(!keep("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"));
        assert!(keep(
            "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
        ));
    }

    #[test]
    fn interim_responses_are_skipped_and_partial_heads_wait() {
        let (h, left) = head(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            false,
        )
        .expect("valid")
        .expect("complete");
        assert_eq!((h.response.status().as_u16(), left), (200, 0));
        assert!(
            head("HTTP/1.1 100 Continue\r\n\r\n", false)
                .expect("valid")
                .is_none()
        );
        assert!(
            head("HTTP/1.1 200 OK\r\nContent-Le", false)
                .expect("valid")
                .is_none()
        );
    }

    #[test]
    fn heads_that_cannot_be_trusted_are_refused() {
        for (s, why) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
                Invalid::ContentLength,
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 3, 4\r\n\r\n",
                Invalid::ContentLength,
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\n",
                Invalid::ContentLength,
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n",
                Invalid::ContentLength,
            ),
            (
                "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                Invalid::TransferEncoding,
            ),
            (
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
                Invalid::Upgrade,
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: g\u{e9}, chunked\r\n\r\n",
                Invalid::TransferEncoding,
            ),
            ("HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n", Invalid::Head),
            ("HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n", Invalid::Head),
            ("HTTP/1.1 99 Low\r\n\r\n", Invalid::Head),
            ("HTTP/2 200 OK\r\n\r\n", Invalid::Head),
        ] {
            assert_eq!(head(s, false).err(), Some(why), "{s:?}");
        }
        let (h, _) = head(
            "HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\nContent-Length: 3\r\n\r\n",
            false,
        )
        .expect("equal lengths")
        .expect("complete");
        assert_eq!(h.body.remaining(), Some(3));
        let big = format!("HTTP/1.1 200 OK\r\nX: {}", "a".repeat(MAX_HEAD));
        assert_eq!(head(&big, false).err(), Some(Invalid::HeadTooLarge));
    }

    #[test]
    fn chunked_bodies_are_decoded() {
        let mut d = Decoder::chunked();
        let (data, done, left) = body(
            &mut d,
            b"3\r\nabc\r\nA;ext=\"1\"\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\nNEXT",
        )
        .expect("valid");
        assert_eq!((&data[..], done, left), (&b"abc0123456789"[..], true, 4));
        let mut d = Decoder::chunked();
        let (data, done, _) = body(&mut d, b"1 \t\r\nx\r\n00\r\n\r\n").expect("valid");
        assert_eq!((&data[..], done), (&b"x"[..], true));
        let mut d = Decoder::chunked();
        let (data, done, _) = body(&mut d, b"2\r\nab\r\n1\r\n").expect("valid so far");
        assert_eq!((&data[..], done), (&b"ab"[..], false));
        assert_eq!(d.end_of_stream(), Err(Invalid::Incomplete));
    }

    #[test]
    fn broken_chunking_is_refused() {
        for (s, why) in [
            (&b"\r\n"[..], Invalid::ChunkSize),
            (b"g\r\n", Invalid::ChunkSize),
            (b"-1\r\n", Invalid::ChunkSize),
            (b"1\nx", Invalid::ChunkSize),
            (b"1 1\r\n", Invalid::ChunkSize),
            (b"11111111111111111\r\n", Invalid::ChunkSize),
            (b"1;a\nb\r\n", Invalid::ChunkExtension),
            (b"1\r\nxy", Invalid::ChunkEnd),
            (b"1\r\nx\rx", Invalid::ChunkEnd),
            (b"0\r\n\rx", Invalid::ChunkEnd),
            (b"0\r\n\n", Invalid::Trailers),
            (b"0\r\nA: b\n", Invalid::Trailers),
            (b"0\r\nA: b\rx", Invalid::Trailers),
            (b"0\r\nno colon\r\n\r\n", Invalid::Trailers),
            (b"0\r\nBad Name: b\r\n\r\n", Invalid::Trailers),
            (b"0\r\nA: b\r\n folded\r\n\r\n", Invalid::Trailers),
        ] {
            let mut d = Decoder::chunked();
            assert_eq!(
                body(&mut d, s).err(),
                Some(why),
                "{:?}",
                String::from_utf8_lossy(s)
            );
        }
        let mut long = b"1;".to_vec();
        long.extend(std::iter::repeat_n(b'e', EXTENSIONS_LIMIT as usize + 1));
        long.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        assert_eq!(
            body(&mut Decoder::chunked(), &long).err(),
            Some(Invalid::ChunkExtension)
        );
        let mut long = b"0\r\n".to_vec();
        long.extend(std::iter::repeat_n(b't', TRAILERS_LIMIT + 1));
        assert_eq!(
            body(&mut Decoder::chunked(), &long).err(),
            Some(Invalid::Trailers)
        );
    }

    #[test]
    fn lengths_and_open_ends() {
        let mut d = Decoder::length(5);
        let (data, done, left) = body(&mut d, b"helloNEXT").expect("valid");
        assert_eq!((&data[..], done, left), (&b"hello"[..], true, 4));
        let mut d = Decoder::length(5);
        let (_, done, _) = body(&mut d, b"hel").expect("valid");
        assert!(!done);
        assert_eq!(d.end_of_stream(), Err(Invalid::Incomplete));
        let mut d = Decoder::until_close();
        let (data, done, _) = body(&mut d, b"anything").expect("valid");
        assert_eq!((&data[..], done), (&b"anything"[..], false));
        assert_eq!(d.end_of_stream(), Ok(()));
        assert!(d.is_done());
    }

    #[test]
    fn a_request_head_is_written_as_it_stands() {
        let req = Request::builder()
            .uri("/a?b=1")
            .header("host", "h.test")
            .header("x-a", "1")
            .body(())
            .expect("request");
        assert!(sends(&req));
        let mut out = Vec::new();
        encode_request(&mut out, &req);
        assert_eq!(
            out,
            b"GET /a?b=1 HTTP/1.1\r\nhost: h.test\r\nx-a: 1\r\n\r\n"
        );
        let req = Request::builder()
            .method("POST")
            .uri("/")
            .body(())
            .expect("request");
        assert!(!sends(&req));
        let req = Request::builder()
            .uri("http://h.test?x=1")
            .body(())
            .expect("request");
        let mut out = Vec::new();
        encode_request(&mut out, &req);
        assert!(out.starts_with(b"GET /?x=1 HTTP/1.1\r\n"), "{out:?}");
        let mut req = Request::new(());
        *req.uri_mut() = http::Uri::default();
        let mut out = Vec::new();
        encode_request(&mut out, &req);
        assert!(out.starts_with(b"GET / HTTP/1.1\r\n"));
    }
}
