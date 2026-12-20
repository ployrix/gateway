//! Response compression (Brotli, Zstandard and gzip), opt-in per route.
//!
//! Only complete (200) responses of compressible media types are
//! compressed, never ranges, HEAD answers, already encoded bodies, event
//! streams, `no-transform` responses or bodies known to be under 1 KiB.
//! The encoder streams: whatever it holds is flushed whenever the inner
//! body has nothing ready, so streamed HTML still arrives in pieces.
//!
//! Compressing a response that mixes a secret with attacker-reflected
//! input can leak the secret through its size (BREACH); compression is
//! therefore off unless a route asks for it.

use crate::client::{Body, BoxError};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Response, StatusCode};
use http_body::{Body as _, Frame, SizeHint};
use std::io::Write;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Bodies shorter than this are not compressed.
pub const MIN_BYTES: u64 = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// Only offered by builds with the `brotli` feature.
    Brotli,
    /// Only offered by builds with the `zstd` feature.
    Zstd,
    Gzip,
}

impl Coding {
    pub(crate) fn token(self) -> &'static str {
        match self {
            Self::Brotli => "br",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }

    /// Preference at equal weight: higher wins.
    fn rank(self) -> u8 {
        match self {
            Self::Brotli => 3,
            Self::Zstd => 2,
            Self::Gzip => 1,
        }
    }

    /// Position in a per-entry table of encoded bodies.
    pub fn index(self) -> usize {
        match self {
            Self::Brotli => 0,
            Self::Zstd => 1,
            Self::Gzip => 2,
        }
    }

    /// How many codings [`Coding::index`] distinguishes.
    pub const COUNT: usize = 3;
}

/// The best coding the client accepts (Brotli, then Zstandard, then gzip at
/// equal weight); `None` for identity.
pub fn negotiate(req: &HeaderMap) -> Option<Coding> {
    let mut best: Option<(u16, Coding)> = None;
    let mut star = None;
    let mut seen_br = false;
    let mut seen_zstd = false;
    let mut seen_gzip = false;
    for v in req.get_all(header::ACCEPT_ENCODING) {
        let Ok(v) = v.to_str() else { continue };
        for item in v.split(',') {
            let mut parts = item.split(';');
            let name = parts.next().unwrap_or("").trim();
            let q = parts
                .find_map(|p| p.trim().strip_prefix("q=").map(quality))
                .unwrap_or(Some(1000));
            let Some(q) = q else { continue };
            let coding = if name.eq_ignore_ascii_case("br") && cfg!(feature = "brotli") {
                seen_br = true;
                Coding::Brotli
            } else if name.eq_ignore_ascii_case("zstd") && cfg!(feature = "zstd") {
                seen_zstd = true;
                Coding::Zstd
            } else if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                seen_gzip = true;
                Coding::Gzip
            } else if name == "*" {
                star = Some(q);
                continue;
            } else {
                continue;
            };
            if q > 0 && best.is_none_or(|(bq, bc)| q > bq || (q == bq && coding.rank() > bc.rank()))
            {
                best = Some((q, coding));
            }
        }
    }
    // `*` stands for the codings not named.
    if best.is_none() && star.is_some_and(|q| q > 0) {
        if !seen_br && cfg!(feature = "brotli") {
            return Some(Coding::Brotli);
        }
        if !seen_zstd && cfg!(feature = "zstd") {
            return Some(Coding::Zstd);
        }
        if !seen_gzip {
            return Some(Coding::Gzip);
        }
    }
    best.map(|(_, c)| c)
}

/// A q-value in thousandths; `None` if malformed.
fn quality(s: &str) -> Option<u16> {
    let s = s.trim();
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = match int {
        "0" => 0,
        "1" => 1000,
        _ => return None,
    };
    let mut f = 0u16;
    for (i, b) in frac.bytes().enumerate() {
        f += u16::from(b - b'0') * [100, 10, 1][i];
    }
    let q = base + f;
    (q <= 1000).then_some(q)
}

fn compressible(content_type: &str) -> bool {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ct == "text/event-stream" {
        return false;
    }
    ct.starts_with("text/")
        || ct.ends_with("+json")
        || ct.ends_with("+xml")
        || matches!(
            ct.as_str(),
            "application/json"
                | "application/javascript"
                | "application/xml"
                | "application/wasm"
                | "application/manifest+json"
                | "image/svg+xml"
                | "image/x-icon"
                | "font/ttf"
                | "font/otf"
        )
}

/// Whether a response with these headers may be compressed, whatever its
/// size: a complete (200) answer of a compressible type that is not
/// encoded already, not a range and not `no-transform`.
fn transformable(status: StatusCode, h: &HeaderMap) -> bool {
    status == StatusCode::OK
        && !h.contains_key(header::CONTENT_ENCODING)
        && !h.contains_key(header::CONTENT_RANGE)
        && h.get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(compressible)
        && !h
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("no-transform"))
}

/// Whether a stored identity response of `len` bytes is worth encoding
/// once for the clients that accept a coding.
pub fn cacheable_encoding(status: StatusCode, h: &HeaderMap, len: usize) -> bool {
    len as u64 >= MIN_BYTES && transformable(status, h)
}

/// Whether the upstream encoded the body itself (`Content-Encoding` other
/// than `identity`).
pub fn upstream_encoded(h: &HeaderMap) -> bool {
    h.get_all(header::CONTENT_ENCODING).iter().any(|v| {
        v.to_str()
            .map_or(true, |v| !v.trim().eq_ignore_ascii_case("identity"))
    })
}

/// Compresses a whole body at the cache's quality (Brotli 6 with a 4 MiB
/// window, Zstandard 6, gzip 6). Blocking: run it off the async threads.
pub fn encode_whole(coding: Coding, body: &[u8]) -> std::io::Result<Bytes> {
    let mut enc = Encoder::with_level(coding, true);
    enc.write(body)?;
    enc.finish()
}

/// Compresses `resp` with `coding` if it qualifies.
pub fn apply(resp: Response<Body>, coding: Option<Coding>, head: bool) -> Response<Body> {
    let mut resp = resp;
    let h = resp.headers();
    let ok = !head
        && transformable(resp.status(), h)
        && resp
            .body()
            .size_hint()
            .exact()
            .is_none_or(|n| n >= MIN_BYTES);
    // Whether or not this answer is compressed, it depends on the request's
    // Accept-Encoding for every compressible response.
    if resp.status() == StatusCode::OK
        && h.get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(compressible)
    {
        vary_on_accept_encoding(resp.headers_mut());
    }
    let Some(coding) = coding.filter(|_| ok) else {
        return resp;
    };
    let (mut parts, body) = resp.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::ACCEPT_RANGES);
    parts.headers.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(coding.token()),
    );
    // A strong validator names exact bytes; these are different ones.
    if let Some(tag) = parts
        .headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        && !tag.starts_with("W/")
        && let Ok(weak) = HeaderValue::try_from(format!("W/{tag}"))
    {
        parts.headers.insert(header::ETAG, weak);
    }
    let body = Body::wrap(Encoded {
        inner: body,
        enc: Some(Encoder::new(coding)),
        pending: false,
    });
    Response::from_parts(parts, body)
}

pub(crate) fn vary_on_accept_encoding(h: &mut HeaderMap) {
    let already = h.get_all(header::VARY).iter().any(|v| {
        v.to_str().is_ok_and(|v| {
            v.split(',')
                .any(|t| t.trim() == "*" || t.trim().eq_ignore_ascii_case("accept-encoding"))
        })
    });
    if !already {
        h.append(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
}

enum Encoder {
    #[cfg(feature = "brotli")]
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    #[cfg(feature = "zstd")]
    Zstd(Box<zstd::stream::write::Encoder<'static, Vec<u8>>>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
}

impl Encoder {
    /// For streaming responses: fast, and a bounded amount of memory.
    fn new(c: Coding) -> Self {
        Self::with_level(c, false)
    }

    /// `whole`: the cache's slower, denser settings for a body compressed
    /// once and served many times.
    fn with_level(c: Coding, whole: bool) -> Self {
        let gzip = |level| {
            Self::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(level),
            ))
        };
        match c {
            #[cfg(feature = "brotli")]
            // Streaming: quality 4 with a 256 KiB window. Cached: quality 6,
            // 4 MiB window.
            Coding::Brotli => Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                16 * 1024,
                if whole { 6 } else { 4 },
                if whole { 22 } else { 18 },
            ))),
            #[cfg(not(feature = "brotli"))]
            Coding::Brotli => gzip(if whole { 6 } else { 5 }),
            #[cfg(feature = "zstd")]
            Coding::Zstd => {
                match zstd::stream::write::Encoder::new(Vec::new(), if whole { 6 } else { 3 }) {
                    Ok(e) => Self::Zstd(Box::new(e)),
                    Err(_) => gzip(if whole { 6 } else { 5 }),
                }
            }
            #[cfg(not(feature = "zstd"))]
            Coding::Zstd => gzip(if whole { 6 } else { 5 }),
            Coding::Gzip => gzip(if whole { 6 } else { 5 }),
        }
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            #[cfg(feature = "brotli")]
            Self::Brotli(w) => w.write_all(data),
            #[cfg(feature = "zstd")]
            Self::Zstd(w) => w.write_all(data),
            Self::Gzip(w) => w.write_all(data),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(feature = "brotli")]
            Self::Brotli(w) => w.flush(),
            #[cfg(feature = "zstd")]
            Self::Zstd(w) => w.flush(),
            Self::Gzip(w) => w.flush(),
        }
    }

    /// The compressed bytes produced so far.
    fn take(&mut self) -> Bytes {
        let buf = match self {
            #[cfg(feature = "brotli")]
            Self::Brotli(w) => w.get_mut(),
            #[cfg(feature = "zstd")]
            Self::Zstd(w) => w.get_mut(),
            Self::Gzip(w) => w.get_mut(),
        };
        Bytes::from(std::mem::take(buf))
    }

    fn finish(self) -> std::io::Result<Bytes> {
        match self {
            #[cfg(feature = "brotli")]
            Self::Brotli(w) => Ok(Bytes::from(w.into_inner())),
            #[cfg(feature = "zstd")]
            Self::Zstd(w) => w.finish().map(Bytes::from),
            Self::Gzip(w) => w.finish().map(Bytes::from),
        }
    }
}

struct Encoded {
    inner: Body,
    /// `None` once finished.
    enc: Option<Encoder>,
    /// Input written since the last flush.
    pending: bool,
}

impl http_body::Body for Encoded {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            let Some(enc) = this.enc.as_mut() else {
                return Poll::Ready(None);
            };
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => {
                    if this.pending {
                        this.pending = false;
                        if let Err(e) = enc.flush() {
                            return Poll::Ready(Some(Err(e.into())));
                        }
                        let out = enc.take();
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(out))));
                        }
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Some(Ok(frame))) => {
                    // Trailers cannot follow a re-encoded body; they are
                    // dropped like any other non-data frame.
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    if let Err(e) = enc.write(&data) {
                        return Poll::Ready(Some(Err(e.into())));
                    }
                    this.pending = true;
                    let out = enc.take();
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(out))));
                    }
                }
                Poll::Ready(None) => {
                    let Some(enc) = this.enc.take() else {
                        return Poll::Ready(None);
                    };
                    return match enc.finish() {
                        Ok(out) if out.is_empty() => Poll::Ready(None),
                        Ok(out) => Poll::Ready(Some(Ok(Frame::data(out)))),
                        Err(e) => Poll::Ready(Some(Err(e.into()))),
                    };
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.enc.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ae(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_str(v).expect("value"),
        );
        h
    }

    #[test]
    #[cfg(not(feature = "brotli"))]
    fn without_brotli_gzip_is_chosen() {
        assert_eq!(negotiate(&ae("gzip, deflate, br")), Some(Coding::Gzip));
        assert_eq!(negotiate(&ae("br")), None);
        assert_eq!(negotiate(&ae("*")), Some(Coding::Gzip));
    }

    #[test]
    #[cfg(feature = "brotli")]
    fn negotiation() {
        assert_eq!(negotiate(&HeaderMap::new()), None);
        assert_eq!(negotiate(&ae("gzip, deflate, br")), Some(Coding::Brotli));
        assert_eq!(negotiate(&ae("gzip")), Some(Coding::Gzip));
        assert_eq!(negotiate(&ae("br;q=0.5, gzip;q=0.8")), Some(Coding::Gzip));
        assert_eq!(negotiate(&ae("br;q=0, gzip;q=0")), None);
        assert_eq!(negotiate(&ae("identity")), None);
        assert_eq!(negotiate(&ae("*")), Some(Coding::Brotli));
        assert_eq!(negotiate(&ae("br;q=0, zstd;q=0, *")), Some(Coding::Gzip));
        assert_eq!(negotiate(&ae("br;q=2")), None, "malformed weight");
        assert_eq!(negotiate(&ae("BR;Q=1.000")), Some(Coding::Brotli));
        assert_eq!(quality("0.001"), Some(1));
        assert_eq!(quality("1.001"), None);
        assert_eq!(quality("0.0001"), None);
    }

    #[test]
    #[cfg(feature = "zstd")]
    fn zstd_ranks_between_brotli_and_gzip() {
        assert_eq!(negotiate(&ae("gzip, zstd")), Some(Coding::Zstd));
        assert_eq!(negotiate(&ae("zstd")), Some(Coding::Zstd));
        assert_eq!(negotiate(&ae("gzip;q=0.5, zstd;q=0.4")), Some(Coding::Gzip));
        assert_eq!(negotiate(&ae("zstd;q=0")), None);
        assert_eq!(negotiate(&ae("br;q=0, *")), Some(Coding::Zstd));
        assert_eq!(negotiate(&ae("zstd;q=0, gzip;q=0, *;q=0")), None);
        #[cfg(feature = "brotli")]
        {
            assert_eq!(negotiate(&ae("zstd, br, gzip")), Some(Coding::Brotli));
            assert_eq!(negotiate(&ae("*")), Some(Coding::Brotli));
        }
    }

    #[test]
    #[cfg(not(feature = "zstd"))]
    fn without_zstd_it_is_never_chosen() {
        assert_ne!(negotiate(&ae("zstd")), Some(Coding::Zstd));
        assert_ne!(negotiate(&ae("*")), Some(Coding::Zstd));
    }

    #[test]
    fn whole_bodies_round_trip() {
        use std::io::Read;
        let body = "<p>hello hello hello</p>\n".repeat(500).into_bytes();
        let gz = encode_whole(Coding::Gzip, &body).expect("gzip");
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut out)
            .expect("decode");
        assert_eq!(out, body);
        assert!(gz.len() < body.len() / 4);
        #[cfg(feature = "zstd")]
        {
            let z = encode_whole(Coding::Zstd, &body).expect("zstd");
            assert_eq!(zstd::decode_all(&z[..]).expect("decode"), body);
            assert!(z.len() < body.len() / 4);
        }
        #[cfg(feature = "brotli")]
        {
            let b = encode_whole(Coding::Brotli, &body).expect("brotli");
            let mut out = Vec::new();
            brotli::Decompressor::new(&b[..], 4096)
                .read_to_end(&mut out)
                .expect("decode");
            assert_eq!(out, body);
        }
    }

    #[test]
    fn upstream_encodings_are_told_from_identity() {
        let mut h = HeaderMap::new();
        assert!(!upstream_encoded(&h));
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        assert!(!upstream_encoded(&h));
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(upstream_encoded(&h));
    }

    #[test]
    fn media_types() {
        assert!(compressible("text/html; charset=utf-8"));
        assert!(compressible("application/ld+json"));
        assert!(!compressible("text/event-stream"));
        assert!(!compressible("image/png"));
        assert!(!compressible("application/octet-stream"));
    }
}
