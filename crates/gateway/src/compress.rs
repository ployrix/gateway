//! Response compression (Brotli, Zstandard and gzip), opt-in per route.
//!
//! Only complete (200) responses of compressible media types are
//! compressed, never ranges, HEAD answers, already encoded bodies, event
//! streams, `no-transform` responses or bodies known to be under 1 KiB.
//! The encoder streams: whatever it holds is flushed whenever the inner
//! body has nothing ready, so streamed HTML still arrives in pieces.
//!
//! What is compressed for one client while it passes is compressed cheaply,
//! and cheaper still by a thread that does little else ([`Effort`]); what
//! is compressed once and kept (the cache, files asked for all the time) is
//! compressed well.
//!
//! What is being compressed holds memory until its client has taken it, and
//! a client may take nothing: all of it together has a bound ([`Rooms`]),
//! and what finds no room is sent as it is.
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
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use crate::limits::{ClientCounter, Slot};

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

    /// Whether this build has it.
    fn built(self) -> bool {
        match self {
            Self::Brotli => cfg!(feature = "brotli"),
            Self::Zstd => cfg!(feature = "zstd"),
            Self::Gzip => true,
        }
    }

    fn named(name: &str) -> Option<Self> {
        let is = |token: &str| name.eq_ignore_ascii_case(token);
        if is("br") {
            Some(Self::Brotli)
        } else if is("zstd") {
            Some(Self::Zstd)
        } else if is("gzip") || is("x-gzip") {
            Some(Self::Gzip)
        } else {
            None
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

    /// The most memory an encoder takes for a body that passes (measured,
    /// and rounded up).
    fn bytes(self) -> usize {
        match self {
            Self::Brotli => 2048 * 1024,
            Self::Zstd => 1280 * 1024,
            Self::Gzip => 384 * 1024,
        }
    }
}

/// The memory of all answers that are being compressed while they pass.
///
/// An encoder lives until its client has taken the whole answer. Most do so
/// at once; but one client can ask for thousands of large answers and read
/// none, and a megabyte for each would be the end of the process.
#[derive(Debug)]
struct Rooms {
    held: AtomicUsize,
    /// What single clients hold in [`ROOM_UNIT`]s, whichever codings it is
    /// for; counted only while room is scarce.
    clients: OnceLock<Arc<ClientCounter>>,
}

/// Every encoder's memory is a multiple of it.
const ROOM_UNIT: usize = 128 * 1024;

static ROOMS: Rooms = Rooms::new();

/// The room of one encoder, given back when dropped.
#[derive(Debug)]
struct Room {
    of: &'static Rooms,
    bytes: usize,
    _client: Option<Slot>,
}

impl Drop for Room {
    fn drop(&mut self) {
        self.of.held.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

impl Rooms {
    const fn new() -> Self {
        Self {
            held: AtomicUsize::new(0),
            clients: OnceLock::new(),
        }
    }

    /// Room for an encoder of `coding` within `most` bytes for all. The
    /// first quarter is for whoever comes; of the rest a client gets no more
    /// than a quarter of all, so that one alone never takes it from others.
    fn take(&'static self, coding: Coding, client: IpAddr, most: usize) -> Option<Room> {
        let bytes = coding.bytes();
        let held = self.held.fetch_add(bytes, Ordering::Relaxed);
        // (Dropped on the way out, it gives the bytes back.)
        let mut room = Room {
            of: self,
            bytes,
            _client: None,
        };
        if held.saturating_add(bytes) > most {
            return None;
        }
        if held >= most / 4 {
            let clients = self.clients.get_or_init(Arc::default);
            let units = |bytes: usize| u32::try_from(bytes.div_ceil(ROOM_UNIT)).unwrap_or(u32::MAX);
            let (own, share) = (units(bytes), units(most / 4));
            room._client = clients.acquire_many(client, own, share.max(own)).ok()?;
        }
        Some(room)
    }
}

/// An eighth of the memory this process may use, within 16 MiB and 1 GiB.
fn most_room() -> usize {
    static MOST: OnceLock<usize> = OnceLock::new();
    *MOST.get_or_init(|| {
        let share = crate::memory::limit().unwrap_or(0) / 8;
        let share = usize::try_from(share).unwrap_or(usize::MAX);
        share.clamp(16 * 1024 * 1024, 1024 * 1024 * 1024)
    })
}

/// The coding a client gets, for each way a body is compressed; `None` for
/// identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Accepted {
    /// While it passes, for this client alone. At equal weight Zstandard
    /// comes first: it makes about the same size of a body as Brotli in a
    /// quarter of the time or less.
    pub passing: Option<Coding>,
    /// Once, and kept for many clients. At equal weight the densest comes
    /// first: Brotli, then Zstandard.
    pub kept: Option<Coding>,
}

/// The codings a request names, with their weights.
fn asked(req: &HeaderMap) -> impl Iterator<Item = (&str, u16)> {
    let values = req.get_all(header::ACCEPT_ENCODING).iter();
    let items = values.filter_map(|v| v.to_str().ok());
    items.flat_map(|v| v.split(',')).filter_map(|item| {
        let mut parts = item.split(';');
        let name = parts.next().unwrap_or("").trim();
        let q = parts
            .find_map(|p| p.trim().strip_prefix("q=").map(quality))
            .unwrap_or(Some(1000))?;
        Some((name, q))
    })
}

/// Whether the client takes a body in the coding called `name`, whoever
/// made it.
#[cfg(feature = "cache")]
fn takes(req: &HeaderMap, name: &str) -> bool {
    // (Two names for one thing.)
    let plain = |name: &str| match name {
        n if n.eq_ignore_ascii_case("x-gzip") => "gzip".into(),
        n => n.to_ascii_lowercase(),
    };
    let name = plain(name);
    let (mut own, mut star) = (None, None);
    for (n, q) in asked(req) {
        if n == "*" {
            star = Some(q);
        } else if plain(n) == name {
            own = own.max(Some(q));
        }
    }
    own.or(star).is_some_and(|q| q > 0)
}

/// Whether the client takes a body that an application encoded as `h` says.
#[cfg(feature = "cache")]
pub(crate) fn takes_encoded(req: &HeaderMap, h: &HeaderMap) -> bool {
    h.get_all(header::CONTENT_ENCODING).iter().all(|v| {
        v.to_str().is_ok_and(|v| {
            let mut names = v.split(',').map(str::trim);
            names.all(|n| n.is_empty() || n.eq_ignore_ascii_case("identity") || takes(req, n))
        })
    })
}

/// The usual codings as the bits of a set: `br` 1, `zstd` 2, `gzip` 4.
#[cfg(feature = "cache")]
pub(crate) const SETS_OF_CODINGS: u8 = 8;

/// Which of the usual codings the client takes, as a set: what an
/// application chooses by. (Not all that a client may name: every other
/// list would be stored apart.)
#[cfg(feature = "cache")]
pub(crate) fn codings(req: &HeaderMap) -> u8 {
    u8::from(takes(req, "br"))
        | u8::from(takes(req, "zstd")) << 1
        | u8::from(takes(req, "gzip")) << 2
}

/// [`codings`] as a header value that asks for the same; `None` without any.
#[cfg(feature = "cache")]
pub(crate) fn choice(req: &HeaderMap) -> Option<&'static str> {
    [
        None,
        Some("br"),
        Some("zstd"),
        Some("br, zstd"),
        Some("gzip"),
        Some("gzip, br"),
        Some("gzip, zstd"),
        Some("gzip, br, zstd"),
    ][usize::from(codings(req) % SETS_OF_CODINGS)]
}

/// The sets of codings whose clients an answer is for that was given to one
/// who takes `asked`: a bit for each set.
///
/// An application that chose a coding out of several also chooses it out of
/// fewer that have it, and what it left as it is for one who takes much it
/// leaves for all who take less.
#[cfg(feature = "cache")]
pub(crate) fn answers(asked: u8, h: &HeaderMap) -> u8 {
    let own = 1 << asked;
    let mut codings = h.get_all(header::CONTENT_ENCODING).iter();
    let chosen = match (codings.next().map(HeaderValue::as_bytes), codings.next()) {
        (None, _) => 0,
        (Some(c), None) if c.eq_ignore_ascii_case(b"identity") => 0,
        (Some(c), None) if c.eq_ignore_ascii_case(b"br") => 1,
        (Some(c), None) if c.eq_ignore_ascii_case(b"zstd") => 2,
        (Some(c), None) if c.eq_ignore_ascii_case(b"gzip") => 4,
        // Anything else is for those who ask as this one did.
        _ => return own,
    };
    (0..SETS_OF_CODINGS)
        .filter(|set| set & !asked == 0 && set & chosen == chosen)
        .fold(own, |all, set| all | 1 << set)
}

/// The best codings the client accepts.
pub fn negotiate(req: &HeaderMap) -> Accepted {
    let mut weights: [Option<u16>; Coding::COUNT] = [None; Coding::COUNT];
    let mut star = None;
    for (name, q) in asked(req) {
        if name == "*" {
            star = Some(q);
        } else if let Some(coding) = Coding::named(name).filter(|c| c.built()) {
            let weight = &mut weights[coding.index()];
            *weight = Some(weight.map_or(q, |w| w.max(q)));
        }
    }
    let best = |order: [Coding; Coding::COUNT]| {
        let weight = |c: &Coding| weights[c.index()].filter(|q| *q > 0);
        let named = order
            .into_iter()
            .filter_map(|c| weight(&c).map(|q| (q, c)))
            .reduce(|best, next| if next.0 > best.0 { next } else { best });
        match named {
            Some((_, coding)) => Some(coding),
            // `*` stands for the codings not named.
            None if star.is_some_and(|q| q > 0) => order
                .into_iter()
                .find(|c| c.built() && weights[c.index()].is_none()),
            None => None,
        }
    };
    Accepted {
        passing: best([Coding::Zstd, Coding::Brotli, Coding::Gzip]),
        kept: best([Coding::Brotli, Coding::Zstd, Coding::Gzip]),
    }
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
    // gRPC compresses its messages itself.
    if ct == "text/event-stream" || ct.starts_with("application/grpc") {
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
    let mut enc = Encoder::new(coding, Level::Whole, None);
    enc.write(body)?;
    enc.finish()
}

/// Compresses `resp` for `client`, which accepts `accepted`, if it qualifies
/// and there is room.
pub fn apply(
    resp: Response<Body>,
    accepted: Accepted,
    head: bool,
    client: IpAddr,
) -> Response<Body> {
    let mut resp = resp;
    // (No look at all on answers that carry nothing.)
    #[cfg(feature = "hosting")]
    let kept = (!resp.extensions().is_empty())
        .then(|| {
            resp.extensions_mut()
                .remove::<crate::static_files::KeptForm>()
        })
        .flatten();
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
    if !ok {
        return resp;
    }
    // A file that is asked for all the time is compressed once.
    #[cfg(feature = "hosting")]
    let once = kept
        .zip(accepted.kept)
        .and_then(|(file, coding)| Some((coding, file.0.encoded(coding)?)));
    #[cfg(not(feature = "hosting"))]
    let once: Option<(Coding, Bytes)> = None;
    let Some(coding) = once.as_ref().map(|(c, _)| *c).or(accepted.passing) else {
        return resp;
    };
    let room = match once {
        Some(_) => None,
        None => match ROOMS.take(coding, client, most_room()) {
            Some(room) => Some(room),
            None => return resp,
        },
    };
    let size = resp.body().size_hint().exact();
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
    if let Some((_, data)) = once {
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(data.len()));
        return Response::from_parts(parts, crate::client::full(data));
    }
    let body = Body::wrap(Encoded {
        inner: body,
        enc: Some(Encoder::new(
            coding,
            if crowded() {
                Level::Light
            } else {
                Level::Passing
            },
            size,
        )),
        room,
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

/// How well a body is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// While it passes: fast, and in a bounded amount of memory.
    Passing,
    /// The same by a thread that does little else: about half the time for a
    /// twentieth to an eighth more bytes.
    Light,
    /// Once for many clients: slower and denser.
    Whole,
}

/// How much of its time a thread spends compressing what passes. Over half
/// of it, bodies are compressed lightly until it is less than a fifth: then
/// a thread that has more to compress than it can do answers more clients
/// instead of letting them wait for a few bytes less.
#[derive(Debug, Default, Clone, Copy)]
struct Effort {
    since_ms: u64,
    spent: std::time::Duration,
    crowded: bool,
}

impl Effort {
    /// What is looked at together.
    const WINDOW_MS: u64 = 50;

    fn crowded(&mut self, now_ms: u64) -> bool {
        let passed = now_ms.saturating_sub(self.since_ms);
        if passed >= Self::WINDOW_MS {
            // Microseconds of each millisecond.
            let share = self.spent.as_micros() / u128::from(passed);
            *self = Self {
                since_ms: now_ms,
                spent: std::time::Duration::ZERO,
                crowded: share >= if self.crowded { 200 } else { 500 },
            };
        }
        self.crowded
    }
}

thread_local! {
    static EFFORT: std::cell::Cell<Effort> = const {
        std::cell::Cell::new(Effort {
            since_ms: 0,
            spent: std::time::Duration::ZERO,
            crowded: false,
        })
    };
}

fn crowded() -> bool {
    let mut effort = EFFORT.get();
    let crowded = effort.crowded(crate::clock::coarse_ms());
    EFFORT.set(effort);
    crowded
}

/// Does `work` and counts its time as this thread's [`Effort`].
fn counted<T>(work: impl FnOnce() -> T) -> T {
    let began = std::time::Instant::now();
    let done = work();
    let mut effort = EFFORT.get();
    effort.spent += began.elapsed();
    EFFORT.set(effort);
    done
}

enum Encoder {
    #[cfg(feature = "brotli")]
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    #[cfg(feature = "zstd")]
    Zstd(Box<crate::zstd_kept::Frame>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
}

impl Encoder {
    /// `size`: all it is going to be given, if that is known.
    fn new(c: Coding, level: Level, size: Option<u64>) -> Self {
        fn pick<T>(level: Level, [passing, light, whole]: [T; 3]) -> T {
            match level {
                Level::Passing => passing,
                Level::Light => light,
                Level::Whole => whole,
            }
        }
        let _ = size;
        let gzip = || {
            Self::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(pick(level, [5, 2, 6])),
            ))
        };
        match c {
            // Windows of 256 KiB while passing, 4 MiB once.
            #[cfg(feature = "brotli")]
            Coding::Brotli => Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                16 * 1024,
                pick(level, [4, 2, 6]),
                pick(level, [18, 18, 22]),
            ))),
            #[cfg(feature = "zstd")]
            Coding::Zstd => {
                let frame = match level {
                    Level::Whole => crate::zstd_kept::Frame::alone(6),
                    Level::Passing | Level::Light => {
                        crate::zstd_kept::Frame::passing(pick(level, [3, 1, 6]), size)
                    }
                };
                match frame {
                    Ok(frame) => Self::Zstd(Box::new(frame)),
                    // (Never chosen without its library: out of memory.)
                    Err(_) => gzip(),
                }
            }
            // Never negotiated without its feature.
            #[cfg(not(feature = "brotli"))]
            Coding::Brotli => gzip(),
            #[cfg(not(feature = "zstd"))]
            Coding::Zstd => gzip(),
            Coding::Gzip => gzip(),
        }
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            #[cfg(feature = "brotli")]
            Self::Brotli(w) => w.write_all(data),
            #[cfg(feature = "zstd")]
            Self::Zstd(w) => w.write(data),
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
            Self::Zstd(w) => w.made(),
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
    /// Kept as long as `enc`.
    room: Option<Room>,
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
                        if let Err(e) = counted(|| enc.flush()) {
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
                    if let Err(e) = counted(|| enc.write(&data)) {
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
                    let made = counted(|| enc.finish());
                    this.room = None;
                    return match made {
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

    /// What passes, and what is kept.
    fn chosen(accept: &str) -> [Option<Coding>; 2] {
        let a = negotiate(&ae(accept));
        [a.passing, a.kept]
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate(&HeaderMap::new()), Accepted::default());
        let gzip = [Some(Coding::Gzip); 2];
        assert_eq!(chosen("gzip"), gzip);
        assert_eq!(chosen("X-GZIP;q=1.000"), gzip);
        assert_eq!(chosen("br;q=0, zstd;q=0, gzip;q=0"), [None; 2]);
        assert_eq!(chosen("identity"), [None; 2]);
        assert_eq!(chosen("gzip;q=2"), [None; 2], "malformed weight");
        assert_eq!(chosen("br;q=0, zstd;q=0, *"), gzip);
        assert_eq!(chosen("br;q=0, zstd;q=0, gzip;q=0, *"), [None; 2]);
        assert_eq!(chosen("*;q=0"), [None; 2]);
        assert_eq!(quality("0.001"), Some(1));
        assert_eq!(quality("1.001"), None);
        assert_eq!(quality("0.0001"), None);
    }

    /// The client's weights go first; at equal weight what passes is
    /// compressed cheaply, and what is kept densely.
    #[test]
    #[cfg(all(feature = "brotli", feature = "zstd"))]
    fn what_passes_and_what_is_kept_are_chosen_apart() {
        use Coding::{Brotli, Gzip, Zstd};
        assert_eq!(
            chosen("gzip, deflate, br, zstd"),
            [Some(Zstd), Some(Brotli)]
        );
        assert_eq!(chosen("*"), [Some(Zstd), Some(Brotli)]);
        assert_eq!(chosen("gzip, deflate, br"), [Some(Brotli); 2]);
        assert_eq!(chosen("gzip, zstd"), [Some(Zstd); 2]);
        assert_eq!(
            chosen("zstd;q=0.5, br;q=0.8, gzip;q=0.1"),
            [Some(Brotli); 2]
        );
        assert_eq!(chosen("zstd;q=0.8, br;q=0.5"), [Some(Zstd); 2]);
        assert_eq!(chosen("br;q=0.5, zstd;q=0.5, gzip;q=0.8"), [Some(Gzip); 2]);
        assert_eq!(chosen("br;q=0, *"), [Some(Zstd); 2]);
        assert_eq!(chosen("zstd;q=0, br"), [Some(Brotli); 2]);
    }

    /// The clients an answer is for, by what the first of them takes.
    #[cfg(feature = "cache")]
    #[test]
    fn an_answer_goes_to_the_sets_it_was_chosen_from() {
        let sets = |asked: &str, coding: &str| -> Vec<&'static str> {
            let mut h = HeaderMap::new();
            for c in coding.split('+').filter(|c| !c.is_empty()) {
                h.append(header::CONTENT_ENCODING, c.parse().expect("value"));
            }
            let all = [
                "",
                "br",
                "zstd",
                "br, zstd",
                "gzip",
                "gzip, br",
                "gzip, zstd",
                "gzip, br, zstd",
            ];
            let mask = super::answers(super::codings(&ae(asked)), &h);
            all.into_iter()
                .filter(|s| mask & 1 << super::codings(&ae(s)) != 0)
                .collect()
        };
        assert_eq!(sets("gzip, br", "br"), ["br", "gzip, br"]);
        assert_eq!(sets("gzip, br", "BR"), ["br", "gzip, br"]);
        assert_eq!(sets("gzip, br", ""), ["", "br", "gzip", "gzip, br"]);
        assert_eq!(sets("gzip, br", "identity"), ["", "br", "gzip", "gzip, br"]);
        assert_eq!(sets("*", "gzip").len(), 4);
        assert_eq!(sets("", ""), [""]);
        // Not one of the usual, more than one, or one that was not asked for.
        for other in ["deflate", "gzip, br", "gzip+br", "zstd"] {
            assert_eq!(sets("gzip, br", other), ["gzip, br"], "{other}");
        }
    }

    /// What an application may choose by, in few ways to say it.
    #[cfg(feature = "cache")]
    #[test]
    fn many_lists_of_codings_ask_for_the_same() {
        for (accept, choice) in [
            ("", None),
            ("identity", None),
            ("deflate", None),
            ("gzip;q=0", None),
            ("gzip;q=2", None),
            ("gzip", Some("gzip")),
            ("x-gzip", Some("gzip")),
            ("deflate, GZIP;q=0.1", Some("gzip")),
            ("br", Some("br")),
            ("gzip, deflate, br", Some("gzip, br")),
            ("br;q=1.0, gzip;q=0.8, *;q=0.1", Some("gzip, br, zstd")),
            ("gzip, deflate, br, zstd", Some("gzip, br, zstd")),
            ("*", Some("gzip, br, zstd")),
            ("*, br;q=0", Some("gzip, zstd")),
            ("*;q=0, zstd", Some("zstd")),
            ("br, zstd, gzip;q=0", Some("br, zstd")),
        ] {
            let got = super::choice(&ae(accept));
            assert_eq!(got, choice, "{accept}");
            // The gateway asks with it for its own refreshes.
            if let Some(same) = got {
                assert_eq!(super::choice(&ae(same)), got, "{accept}");
            }
        }
    }

    #[cfg(feature = "cache")]
    #[test]
    fn a_body_is_only_for_who_takes_all_of_its_codings() {
        let coded = |values: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for v in values {
                let v = HeaderValue::from_bytes(v).expect("value");
                h.append(header::CONTENT_ENCODING, v);
            }
            h
        };
        for (accept, values, takes) in [
            ("", &[] as &[&[u8]], true),
            ("", &[b"identity"], true),
            ("", &[b""], true),
            ("", &[b"gzip"], false),
            ("gzip", &[b"gzip"], true),
            ("gzip", &[b"x-gzip"], true),
            ("x-gzip", &[b"GZIP"], true),
            ("gzip", &[b"br"], false),
            ("gzip, br;q=0", &[b"br"], false),
            ("deflate", &[b"deflate"], true),
            ("gzip", &[b"deflate"], false),
            ("*", &[b"deflate"], true),
            ("*;q=0", &[b"gzip"], false),
            ("gzip, br", &[b"br, gzip"], true),
            ("gzip", &[b"br, gzip"], false),
            ("gzip", &[b"gzip", b"br"], false),
            ("gzip, br", &[b"gzip", b"br"], true),
            ("*", &[b"\xff"], false),
        ] {
            let got = takes_encoded(&ae(accept), &coded(values));
            assert_eq!(got, takes, "{accept:?} {values:?}");
        }
    }

    #[test]
    fn a_coding_this_build_does_not_have_is_never_chosen() {
        for coding in [Coding::Brotli, Coding::Zstd] {
            if coding.built() {
                continue;
            }
            assert_eq!(chosen(coding.token()), [None; 2]);
            assert!(!chosen("*").contains(&Some(coding)));
            assert!(!chosen("gzip, deflate, br, zstd").contains(&Some(coding)));
        }
    }

    /// Lightly from half of the time, until it is less than a fifth.
    #[test]
    fn a_thread_that_does_little_else_compresses_lightly() {
        let mut effort = Effort::default();
        let mut now = 1_000_000;
        let mut after = |ms: u64, spent_us: u64| {
            now += ms;
            effort.spent += std::time::Duration::from_micros(spent_us);
            effort.crowded(now)
        };
        assert!(!after(0, 0), "the first of all");
        assert!(!after(50, 24_900), "just under half");
        assert!(!after(20, 20_000), "not yet looked at");
        assert!(after(30, 5_000), "half");
        assert!(after(50, 10_000), "a fifth");
        assert!(after(10, 0), "not yet looked at");
        assert!(!after(40, 9_900), "less");
        // A thread that rested after a burst starts afresh.
        assert!(!after(3_600_000, 45_000));
        assert!(!after(10, 0));
    }

    /// Nobody gets all the room there is, and what is given back is there
    /// for the next.
    #[test]
    fn one_client_never_takes_the_room_of_others() {
        static ROOMS: Rooms = Rooms::new();
        const MOST: usize = 16 * 1024 * 1024;
        let client = |n: u8| IpAddr::from([192, 0, 2, n]);
        let bytes = Coding::Zstd.bytes();
        let held = || ROOMS.held.load(Ordering::Relaxed);
        let take = |who: IpAddr| ROOMS.take(Coding::Zstd, who, MOST);

        let mut greedy: Vec<Room> = std::iter::from_fn(|| take(client(1))).collect();
        assert!(
            (6..=8).contains(&greedy.len()),
            "a quarter for whoever comes and a quarter of its own: {}",
            greedy.len()
        );
        assert_eq!(
            held(),
            greedy.len() * bytes,
            "the refused one holds nothing"
        );
        // Others still find room, each no more than a quarter.
        let others: Vec<Vec<Room>> = (2..40)
            .map(|n| std::iter::from_fn(|| take(client(n))).collect())
            .collect();
        assert!(!others[0].is_empty());
        assert!(others.iter().all(|o| o.len() * bytes <= MOST / 4));
        assert!(held() <= MOST, "never more than there is");
        assert!(take(client(200)).is_none(), "full");
        // Neither the order of its codings nor an address that a client
        // changes within its IPv6 network helps.
        drop(others);
        let mixed: Vec<Room> = [Coding::Brotli, Coding::Zstd, Coding::Gzip]
            .into_iter()
            .cycle()
            .take(60)
            .filter_map(|c| ROOMS.take(c, client(201), MOST))
            .collect();
        let held_by_one: usize = mixed.iter().map(|r| r.bytes).sum();
        assert!(mixed.len() > 2, "{mixed:?}");
        assert!(held_by_one <= MOST / 4, "{held_by_one}");
        drop(mixed);
        let v6 = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 0, n, 0, 0, 1]);
        let same: Vec<Room> = (1..200).filter_map(|n| take(v6(n))).collect();
        assert!(same.len() * bytes <= MOST / 4, "{}", same.len());

        drop(same);
        greedy.truncate(1);
        assert_eq!(held(), bytes);
        assert!(take(client(1)).is_some());
        greedy.clear();
        assert_eq!(held(), 0);
        let clients = ROOMS.clients.get().expect("counted");
        assert_eq!(clients.clients(), 0, "nobody is remembered");
    }

    /// All a body goes through on its way, at every level.
    #[test]
    fn what_passes_arrives_whole() {
        use std::io::Read;
        let body = (0..9_000)
            .map(|i| format!("<li>{} {}</li>\n", i * 7919 % 1000, i % 97))
            .collect::<String>()
            .into_bytes();
        let mut sizes = std::collections::HashMap::new();
        for level in [Level::Passing, Level::Light, Level::Whole] {
            for coding in [Coding::Brotli, Coding::Zstd, Coding::Gzip] {
                if !coding.built() {
                    continue;
                }
                let mut enc = Encoder::new(coding, level, None);
                let mut sent = Vec::new();
                for (i, part) in body.chunks(7_001).enumerate() {
                    enc.write(part).expect("write");
                    if i % 5 == 0 {
                        enc.flush().expect("flush");
                    }
                    sent.extend_from_slice(&enc.take());
                }
                sent.extend_from_slice(&enc.finish().expect("finish"));
                let mut got = Vec::new();
                match coding {
                    #[cfg(feature = "brotli")]
                    Coding::Brotli => {
                        brotli::Decompressor::new(&sent[..], 4096)
                            .read_to_end(&mut got)
                            .expect("brotli");
                    }
                    #[cfg(feature = "zstd")]
                    Coding::Zstd => got = zstd::decode_all(&sent[..]).expect("zstd"),
                    _ => {
                        flate2::read::GzDecoder::new(&sent[..])
                            .read_to_end(&mut got)
                            .expect("gzip");
                    }
                }
                assert!(got == body, "{coding:?} {level:?}");
                sizes.insert((coding.token(), format!("{level:?}")), sent.len());
            }
        }
        println!("{} bytes: {sizes:?}", body.len());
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
        assert!(!compressible("application/grpc-web+json"));
    }
}
