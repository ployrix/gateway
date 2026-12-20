//! The gateway's own HTTP/1.1 exchange loop for the plainest requests
//! (experimental, off unless `GATEWAY_HTTP1_FAST=1`).
//!
//! It serves a request only when its whole head is already in the buffer
//! and it is of the simplest shape: HTTP/1.1, no body (no `Content-Length`,
//! no `Transfer-Encoding`), no `Connection`, `Expect` or `Upgrade` header,
//! not `CONNECT`. The head is parsed with `httparse`, the parser hyper
//! uses, with hyper's settings. Everything else (a partial head, a parse
//! error, any other shape) is not judged here: the bytes read so far are
//! given back and hyper serves the connection from them, so what is
//! refused, and how, stays hyper's decision.
//!
//! Between requests the loop holds no buffer: it waits on the socket's
//! readiness.

use crate::conn_watch::Expiry;
use crate::park::ParkIo;
use bytes::{Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, DATE, EXPECT, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::Body;
use std::future::{Future, poll_fn};
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::pin::{Pin, pin};
use std::sync::OnceLock;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;

/// Whether new gateways use the loop: they do, unless the process was
/// started with `GATEWAY_HTTP1_FAST=0` (or `false`), which leaves every
/// HTTP/1 connection and upstream request to hyper.
pub(crate) fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| !std::env::var("GATEWAY_HTTP1_FAST").is_ok_and(|v| v == "0" || v == "false"))
}

static CLIENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether upstream requests without a body go out by the gateway's own
/// exchange (`crate::http1_upstream`): process-wide, as upstream clients are shared.
pub(crate) fn client_enabled() -> bool {
    CLIENT.load(std::sync::atomic::Ordering::Relaxed) || enabled()
}

pub(crate) fn enable_client() {
    CLIENT.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Most headers looked at here; a head with more is hyper's.
const MAX_HEADERS: usize = 100;
/// hyper's bound on a request target.
const MAX_URI_LEN: usize = (u16::MAX - 1) as usize;
/// Bytes asked of the socket at a time.
const READ_SIZE: usize = 4096;
/// The least asked of a read. A connection's reads are sized to the heads
/// it has sent ([`read_size_after`]): most are far smaller than
/// [`READ_SIZE`], and the buffer is held for as long as a request is.
const READ_MIN: usize = 1024;

/// What to ask of the next read on a connection whose last head (with a
/// body that came with it) took `used` bytes: twice that, so that a head
/// that grows still comes whole, within the two bounds.
pub(crate) fn read_size_after(used: usize) -> usize {
    used.saturating_mul(2)
        .next_power_of_two()
        .clamp(READ_MIN, READ_SIZE)
}
/// Up to this size a response piece is copied behind its head where the
/// stream cannot write several buffers at once (TLS).
const COPY_MAX: usize = 16 * 1024;

thread_local! {
    static RANGES: std::cell::RefCell<Vec<(usize, usize, usize, usize)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Where a head's header names and values lie (name start and end, value
/// start and end): the thread's one list, taken for a parse and given
/// back after it, so that a parse neither allocates nor clears a table of
/// the most headers there could be.
pub(crate) struct HeaderRanges(Vec<(usize, usize, usize, usize)>);

impl HeaderRanges {
    pub(crate) fn take() -> Self {
        let mut ranges = RANGES.take();
        ranges.clear();
        Self(ranges)
    }

    /// Notes the place of `name` and `value` in the bytes starting at
    /// address `start`.
    pub(crate) fn note(&mut self, start: usize, name: &[u8], value: &[u8]) {
        let n0 = name.as_ptr() as usize - start;
        let v0 = value.as_ptr() as usize - start;
        self.0.push((n0, n0 + name.len(), v0, v0 + value.len()));
    }
}

impl std::ops::Deref for HeaderRanges {
    type Target = [(usize, usize, usize, usize)];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for HeaderRanges {
    fn drop(&mut self) {
        RANGES.set(std::mem::take(&mut self.0));
    }
}

/// Takes one request head off the front of `buf` if it is complete and of
/// the shape this loop serves; otherwise leaves `buf` untouched.
pub fn parse_simple(buf: &mut BytesMut, max_headers: usize) -> Option<Request<Bytes>> {
    let mut slots = [const { MaybeUninit::<httparse::Header<'_>>::uninit() }; MAX_HEADERS];
    let slots = &mut slots[..max_headers.min(MAX_HEADERS)];
    let mut ranges = HeaderRanges::take();
    let (len, method, target, count) = {
        let bytes: &[u8] = buf.as_ref();
        let start = bytes.as_ptr() as usize;
        let mut req = httparse::Request::new(&mut []);
        let status = httparse::ParserConfig::default()
            .parse_request_with_uninit_headers(&mut req, bytes, slots)
            .ok()?;
        let httparse::Status::Complete(len) = status else {
            return None;
        };
        if req.version? != 1 {
            return None;
        }
        let target = req.path?;
        if target.len() > MAX_URI_LEN {
            return None;
        }
        let method = Method::from_bytes(req.method?.as_bytes()).ok()?;
        if method == Method::CONNECT {
            return None;
        }
        let at = |s: &[u8]| {
            let from = s.as_ptr() as usize - start;
            (from, from + s.len())
        };
        for h in req.headers.iter() {
            ranges.note(start, h.name.as_bytes(), h.value);
        }
        (len, method, at(target.as_bytes()), req.headers.len())
    };
    // The whole message: the head, and a body when one `Content-Length`
    // gives its size and all of it is already here.
    let mut end = len;
    {
        // Shapes that are hyper's, seen before anything is taken.
        let bytes: &[u8] = buf.as_ref();
        let mut sized = false;
        for &(n0, n1, v0, v1) in &ranges[..count] {
            let name = &bytes[n0..n1];
            if [TRANSFER_ENCODING, CONNECTION, EXPECT, UPGRADE]
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h.as_str().as_bytes()))
            {
                return None;
            }
            if name.eq_ignore_ascii_case(CONTENT_LENGTH.as_str().as_bytes()) {
                // One header, digits only: anything else is hyper's to
                // judge. A body not yet here whole is hyper's to read.
                if sized {
                    return None;
                }
                sized = true;
                let value = &bytes[v0..v1];
                if value.is_empty() || value.len() > 9 || !value.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let size = value
                    .iter()
                    .fold(0usize, |n, d| n * 10 + usize::from(d - b'0'));
                end = len.checked_add(size).filter(|end| *end <= bytes.len())?;
            }
        }
    }
    // The head is shared from here: the target and the header values are
    // slices of it. Should a part not be valid after all, the bytes go
    // back as they were.
    // (Split, not taken: `buf` keeps the allocation and has it back once
    // the request is gone.)
    let all: Bytes = buf.split().freeze();
    let built = (|| {
        let mut req = Request::new(all.slice(len..end));
        *req.uri_mut() = http::Uri::from_maybe_shared(all.slice(target.0..target.1)).ok()?;
        let headers = req.headers_mut();
        headers.reserve(count);
        for &(n0, n1, v0, v1) in &ranges[..count] {
            let name = HeaderName::from_bytes(&all[n0..n1]).ok()?;
            let value = HeaderValue::from_maybe_shared(all.slice(v0..v1)).ok()?;
            headers.append(name, value);
        }
        Some(req)
    })();
    match built {
        Some(mut req) => {
            *req.method_mut() = method;
            *req.version_mut() = Version::HTTP_11;
            if all.len() > end {
                buf.extend_from_slice(&all[end..]);
            }
            Some(req)
        }
        None => {
            buf.extend_from_slice(&all);
            None
        }
    }
}

/// How a response's body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body is sent (HEAD, 1xx, 204, 304).
    None,
    /// `Content-Length`: this many bytes are still to send.
    Length(u64),
    Chunked,
}

fn digits(v: &HeaderValue) -> Option<u64> {
    let b = v.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

fn says_close(v: &HeaderValue) -> bool {
    v.as_bytes()
        .split(|b| *b == b',')
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"))
}

fn date_now(out: &mut Vec<u8>) {
    thread_local! {
        static DATE_LINE: std::cell::RefCell<(u64, String)> = const { std::cell::RefCell::new((0, String::new())) };
    }
    let now = std::time::SystemTime::now();
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DATE_LINE.with_borrow_mut(|(at, line)| {
        if *at != secs || line.is_empty() {
            *at = secs;
            *line = httpdate::fmt_http_date(now);
        }
        out.extend_from_slice(line.as_bytes());
    });
}

/// Writes the status line and headers of `parts` into `out` and decides
/// the framing. `exact` is the body's exact size when known. Returns the
/// framing and whether the connection may be kept.
pub fn encode_head(
    out: &mut Vec<u8>,
    parts: &http::response::Parts,
    head_request: bool,
    exact: Option<u64>,
    must_close: bool,
) -> (Framing, bool) {
    let status = parts.status;
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(status.canonical_reason().unwrap_or("<none>").as_bytes());
    out.extend_from_slice(b"\r\n");
    let bodiless = status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;
    let mut length = None;
    let mut close = must_close || status.is_informational() || parts.version == Version::HTTP_10;
    let (mut said_close, mut dated) = (false, false);
    for (name, value) in &parts.headers {
        if name == CONTENT_LENGTH {
            // One length, and only where a body (or its size, for HEAD
            // and 304) may be announced.
            let Some(n) = digits(value) else { continue };
            if length.is_some() || status.is_informational() || status == StatusCode::NO_CONTENT {
                continue;
            }
            length = Some(n);
        } else if name == TRANSFER_ENCODING {
            // The framing is decided here, not by the service.
            continue;
        } else if name == CONNECTION {
            if says_close(value) {
                close = true;
                said_close = true;
            }
        } else if name == DATE {
            dated = true;
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let framing = if head_request || bodiless {
        Framing::None
    } else if let Some(n) = length {
        Framing::Length(n)
    } else if let Some(n) = exact {
        out.extend_from_slice(b"content-length: ");
        out.extend_from_slice(n.to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
        Framing::Length(n)
    } else {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
        Framing::Chunked
    };
    if close && !said_close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    if !dated {
        out.extend_from_slice(b"date: ");
        date_now(out);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    (framing, !close)
}

/// How the loop ended.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The connection is over (closed here, or by the client).
    Closed,
    /// Not for this loop: these bytes were read and not served; `due` is
    /// when the head they start is due.
    Handoff { buf: BytesMut, due: Instant },
    /// The connection's watch fired during an exchange.
    Expired(Expiry),
}

async fn write_all<IO: AsyncWrite + Unpin>(io: &mut IO, parts: &[&[u8]]) -> std::io::Result<()> {
    if parts.len() == 1 || !io.is_write_vectored() {
        for p in parts {
            io.write_all(p).await?;
        }
        return Ok(());
    }
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut done = 0;
    while done < total {
        // The slices still to send, from `done`.
        let mut skip = done;
        let mut slices = [IoSlice::new(&[]); 3];
        let mut n = 0;
        for p in parts {
            if skip >= p.len() {
                skip -= p.len();
                continue;
            }
            slices[n] = IoSlice::new(&p[skip..]);
            skip = 0;
            n += 1;
        }
        let wrote = poll_fn(|cx| Pin::new(&mut *io).poll_write_vectored(cx, &slices[..n])).await?;
        if wrote == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        done += wrote;
    }
    Ok(())
}

/// Reads once without waiting: `None` when nothing is there yet.
fn read_now<IO: AsyncRead + Unpin>(
    io: &mut IO,
    buf: &mut BytesMut,
    cx: &mut std::task::Context<'_>,
    want: usize,
) -> Option<std::io::Result<usize>> {
    buf.reserve(want);
    // Dropping this read when it has to wait loses nothing.
    let read = pin!(tokio::io::AsyncReadExt::read_buf(io, buf));
    match read.poll(cx) {
        Poll::Pending => None,
        Poll::Ready(r) => Some(r),
    }
}

/// Whether the client went away, looked at while its request is served
/// and nothing of its is waiting to be read: the socket is watched as
/// hyper watches it, so that a request does not outlive who asked.
#[inline]
pub(crate) fn client_gone<IO>(
    io: &mut IO,
    buf: &mut BytesMut,
    cx: &mut std::task::Context<'_>,
) -> bool
where
    IO: AsyncRead + Unpin + ParkIo,
{
    buf.is_empty()
        && match io.poll_park(cx) {
            Poll::Pending => false,
            // A broken stream is a client that is gone.
            Poll::Ready(Err(_)) => true,
            Poll::Ready(Ok(())) => {
                matches!(read_now(io, buf, cx, READ_SIZE), Some(Ok(0) | Err(_)))
            }
        }
}

/// [`ParkIo::poll_park`], asked once without waiting: `None` when a read
/// would have to wait.
async fn park_now<IO: ParkIo>(io: &mut IO) -> Option<std::io::Result<()>> {
    poll_fn(|cx| {
        Poll::Ready(match io.poll_park(cx) {
            Poll::Ready(r) => Some(r),
            Poll::Pending => None,
        })
    })
    .await
}

/// The body's next piece; `None` when the client went away while it was
/// waited for (the socket is watched as it is while the service works, so
/// a response that is slow to come does not outlive its reader).
async fn next_piece<IO, B>(
    io: &mut IO,
    buf: &mut BytesMut,
    mut body: Pin<&mut B>,
) -> Option<Option<Result<http_body::Frame<Bytes>, B::Error>>>
where
    IO: AsyncRead + Unpin + ParkIo,
    B: Body<Data = Bytes>,
{
    poll_fn(|cx| {
        if let Poll::Ready(frame) = body.as_mut().poll_frame(cx) {
            return Poll::Ready(Some(frame));
        }
        if client_gone(io, buf, cx) {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

/// Most idle request slots a thread keeps.
const FREE_SLOTS: usize = 256;

thread_local! {
    /// Idle request slots of this thread, last used first: a
    /// `Vec<Pin<Box<Option<Fut>>>>` for the service's future type.
    static SLOTS: std::cell::RefCell<Option<Box<dyn std::any::Any>>> =
        const { std::cell::RefCell::new(None) };
}

type Slot<Fut> = Pin<Box<Option<Fut>>>;

/// Where a request's future lives while it is served. Slots are shared by
/// the thread's connections and the one used last is taken first: with
/// many connections open, a request then starts in memory that is still
/// in the processor's cache, not in its connection's own, long cold.
fn take_slot<Fut: 'static>() -> Slot<Fut> {
    SLOTS
        .with(|slots| {
            slots
                .borrow_mut()
                .as_mut()
                .and_then(|all| all.downcast_mut::<Vec<Slot<Fut>>>())
                .and_then(Vec::pop)
        })
        .unwrap_or_else(|| Box::pin(None))
}

/// A connection has idled for a while: one idle slot of the thread goes
/// with it, so that what a burst left behind is not kept for good.
fn drop_slot<Fut: 'static>() {
    let slot = SLOTS.with(|slots| {
        slots
            .borrow_mut()
            .as_mut()
            .and_then(|all| all.downcast_mut::<Vec<Slot<Fut>>>())
            .and_then(Vec::pop)
    });
    drop(slot);
}

/// Gives an emptied slot back to the thread.
///
/// The thread keeps slots of one future type: the service's, which is the
/// same for plain and TLS connections. Slots of another type would take
/// the list over (the ones dropped are empty), which is safe but would
/// make the list useless: a second kind of caller needs a list per type.
fn give_slot<Fut: 'static>(mut slot: Slot<Fut>) {
    slot.set(None);
    SLOTS.with(|slots| {
        let mut slots = slots.borrow_mut();
        match slots
            .as_mut()
            .and_then(|all| all.downcast_mut::<Vec<Slot<Fut>>>())
        {
            Some(all) if all.len() < FREE_SLOTS => all.push(slot),
            Some(_) => {}
            None => *slots = Some(Box::new(vec![slot])),
        }
    });
}

/// A write of what is left once a response's body is gone, within `limit`.
async fn within<T>(
    limit: Option<Duration>,
    write: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, write)
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
        None => write.await,
    }
}

/// A small value aligned like a pointer. An `async fn` keeps an argument
/// of a smaller alignment behind all its other state, and calling it then
/// copies everything in between.
#[derive(Clone, Copy)]
#[repr(align(8))]
struct Wide<T>(T);

/// Where a request's answer comes from: the flat path has it ready, the
/// handler's future gives it from a slot.
enum From<B, Fut> {
    Ready(Response<B>),
    Slot(Slot<Fut>),
}

/// One exchange: the answer to `req`, written to `io`: `ready`, or else
/// what the service's future in `answer` gives. `Ok(true)` when the
/// connection may serve another request.
///
/// The body is dropped as soon as it has given its last piece, before
/// that piece is written: what the body holds (the request's place in
/// the limits, its watch on a slow reader) ends there, as it does when
/// hyper drops a finished body, and the writes that remain are bounded
/// by `last_write`.
#[allow(clippy::too_many_arguments)]
async fn exchange<IO, Fut, B>(
    io: &mut IO,
    buf: &mut BytesMut,
    out: &mut Vec<u8>,
    head_request: Wide<bool>,
    ready: Option<Response<B>>,
    answer: Option<Pin<&mut Option<Fut>>>,
    draining: &watch::Receiver<bool>,
    last_write: Option<Duration>,
) -> std::io::Result<bool>
where
    IO: AsyncRead + AsyncWrite + Unpin + ParkIo,
    Fut: Future<Output = Response<B>>,
    B: Body<Data = Bytes>,
{
    let resp = match (ready, answer) {
        (Some(resp), _) => Some(resp),
        (None, None) => None,
        (None, Some(mut answer)) => {
            // While the service works the socket is watched, as hyper
            // does: a client that goes away cancels its request. (Read
            // only once the socket has something: the buffer is still the
            // request's.)
            let resp = poll_fn(|cx| {
                let Some(fut) = answer.as_mut().as_pin_mut() else {
                    return Poll::Ready(None);
                };
                if let Poll::Ready(r) = fut.poll(cx) {
                    return Poll::Ready(Some(r));
                }
                if client_gone(io, buf, cx) {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await;
            // The service's future is dropped where it lies.
            answer.set(None);
            resp
        }
    };
    let Some(resp) = resp else {
        return Ok(false);
    };
    let (parts, body) = resp.into_parts();
    out.clear();
    let (mut framing, mut keep) = encode_head(
        out,
        &parts,
        head_request.0,
        body.size_hint().exact(),
        *draining.borrow(),
    );
    let mut body = pin!(Some(body));
    drop(parts);
    // The head goes out with the first piece when that is there already.
    let mut first = true;
    loop {
        if matches!(framing, Framing::None | Framing::Length(0)) {
            break;
        }
        let Some(mut piece) = body.as_mut().as_pin_mut() else {
            break;
        };
        let frame = if first {
            first = false;
            match poll_fn(|cx| Poll::Ready(piece.as_mut().poll_frame(cx))).await {
                Poll::Ready(f) => f,
                Poll::Pending => {
                    io.write_all(out).await?;
                    io.flush().await?;
                    out.clear();
                    match next_piece(io, buf, piece.as_mut()).await {
                        Some(f) => f,
                        None => return Ok(false),
                    }
                }
            }
        } else {
            match next_piece(io, buf, piece.as_mut()).await {
                Some(f) => f,
                None => return Ok(false),
            }
        };
        // Its last piece given, the body goes before the piece is written.
        let last = frame.is_none() || piece.is_end_stream();
        if last {
            body.set(None);
        }
        let limit = if last { last_write } else { None };
        let data = match frame {
            None => break,
            // The body failed: what was promised cannot be sent.
            Some(Err(_)) => return Ok(false),
            Some(Ok(f)) => match f.into_data() {
                Ok(d) if !d.is_empty() => d,
                // Trailers are not sent; empty pieces say nothing.
                _ => continue,
            },
        };
        let mut data = &data[..];
        let mut tail: &[u8] = b"";
        match &mut framing {
            Framing::Length(left) => {
                let len = data.len() as u64;
                if len > *left {
                    // More than announced: the announced part, then close.
                    data = &data[..usize::try_from(*left).unwrap_or(usize::MAX)];
                    keep = false;
                }
                *left -= data.len() as u64;
            }
            Framing::Chunked => {
                let mut size = [0u8; 18];
                let mut at = size.len();
                size[at - 2..].copy_from_slice(b"\r\n");
                at -= 2;
                let mut n = data.len();
                loop {
                    at -= 1;
                    size[at] = b"0123456789abcdef"[n & 15];
                    n >>= 4;
                    if n == 0 {
                        break;
                    }
                }
                out.extend_from_slice(&size[at..]);
                tail = if last {
                    framing = Framing::None;
                    b"\r\n0\r\n\r\n"
                } else {
                    b"\r\n"
                };
            }
            Framing::None => {}
        }
        if !io.is_write_vectored() && data.len() <= COPY_MAX {
            out.extend_from_slice(data);
            out.extend_from_slice(tail);
            within(limit, io.write_all(out)).await?;
        } else if out.is_empty() && tail.is_empty() {
            within(limit, io.write_all(data)).await?;
        } else {
            within(limit, write_all(io, &[out, data, tail])).await?;
        }
        out.clear();
        if !keep {
            break;
        }
    }
    body.set(None);
    match framing {
        Framing::Chunked => out.extend_from_slice(b"0\r\n\r\n"),
        // Fewer bytes than announced: the client must not take the next
        // response for the rest of this one.
        Framing::Length(left) if left > 0 => keep = false,
        _ => {}
    }
    if !out.is_empty() {
        within(last_write, io.write_all(out)).await?;
        out.clear();
    }
    within(last_write, io.flush()).await?;
    Ok(keep)
}

/// An orderly close (TLS close_notify, FIN), bounded.
async fn close<IO: AsyncWrite + Unpin>(io: &mut IO) -> Outcome {
    let _ = tokio::time::timeout(Duration::from_secs(1), io.shutdown()).await;
    Outcome::Closed
}

/// Serves requests on `io` until the connection ends or something arrives
/// that is hyper's to serve. `buf` holds bytes already read; `first_due`
/// is when the first head is due if the wait for it began earlier.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<IO, H, Fut, B, E>(
    io: &mut IO,
    mut buf: BytesMut,
    first_due: Option<Instant>,
    head_timeout: Duration,
    last_write: Option<Duration>,
    max_headers: usize,
    handler: H,
    // The flat path's view of the connection, when that path is on.
    flat: Option<crate::http1_flat::Ctx<'_, B>>,
    park: &std::sync::Arc<crate::park::ParkState>,
    draining: &mut watch::Receiver<bool>,
    mut expiry: Pin<&mut E>,
) -> Outcome
where
    IO: AsyncRead + AsyncWrite + Unpin + ParkIo,
    H: Fn(Request<Bytes>) -> Fut,
    Fut: Future<Output = Response<B>> + 'static,
    B: Body<Data = Bytes>,
    E: Future<Output = Expiry>,
{
    let mut out = Vec::new();
    let mut due = first_due;
    // Small until the connection shows larger heads (a read that fills
    // what it asked for is followed by a full-sized one at once).
    let mut read_size = READ_MIN;
    // The waits of the whole connection: set up once, not per request.
    let mut drain_wait = draining.clone();
    let drained = drain_wait.changed();
    tokio::pin!(drained);
    // The head timer is armed once and moved on only when it fires early:
    // a busy connection costs the timer wheel nothing per request.
    let mut timer: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let nudged = park.nudged();
    tokio::pin!(nudged);
    let mut back_off = crate::http1_flat::BackOff::default();
    loop {
        if *draining.borrow() {
            // A request that had already arrived is still answered (the
            // exchange closes the connection after it): closing over its
            // unread bytes would reset the connection under the client.
            let arrived = !buf.is_empty()
                || (matches!(park_now(io).await, Some(Ok(())))
                    && matches!(
                        poll_fn(|cx| Poll::Ready(read_now(io, &mut buf, cx, read_size))).await,
                        Some(Ok(n)) if n > 0
                    ));
            if !arrived {
                return close(io).await;
            }
        }
        while buf.is_empty() {
            let ready = match park_now(io).await {
                // The stream broke (a TLS record that cannot be read):
                // closed now, not at the head timeout.
                Some(Err(_)) => return close(io).await,
                Some(Ok(())) => true,
                None => false,
            };
            if ready {
                match poll_fn(|cx| Poll::Ready(read_now(io, &mut buf, cx, read_size))).await {
                    Some(Ok(0) | Err(_)) => return close(io).await,
                    Some(Ok(n)) => {
                        if n >= read_size && read_size < READ_SIZE {
                            // The head may be longer than was asked for:
                            // the rest of what is there, before parsing.
                            let _ =
                                poll_fn(|cx| Poll::Ready(read_now(io, &mut buf, cx, READ_SIZE)))
                                    .await;
                        }
                        break;
                    }
                    None => {}
                }
            }
            park.rests();
            let until = *due.get_or_insert_with(|| Instant::now() + head_timeout);
            let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(until)));
            let woke = loop {
                tokio::select! {
                    biased;
                    // A broken stream is closed now.
                    r = poll_fn(|cx| io.poll_park(cx)) => break r.is_ok(),
                    _ = drained.as_mut() => break false,
                    _ = expiry.as_mut() => break false,
                    () = nudged.as_mut() => {
                        nudged.set(park.nudged());
                        if park.idle_long() {
                            // Idle for a while: nothing is held but the
                            // socket.
                            if buf.capacity() > 0 {
                                crate::park::parked();
                                drop_slot::<Fut>();
                            }
                            buf = BytesMut::new();
                            out = Vec::new();
                        }
                    }
                    () = timer.as_mut() => {
                        if Instant::now() >= until {
                            break false;
                        }
                        timer.as_mut().reset(until);
                    }
                }
            };
            park.works();
            if !woke {
                return close(io).await;
            }
        }
        let had = buf.len();
        let Some(req) = parse_simple(&mut buf, max_headers) else {
            let due = due.unwrap_or_else(|| Instant::now() + head_timeout);
            return Outcome::Handoff { buf, due };
        };
        read_size = read_size_after(had - buf.len());
        due = None;
        let head_request = req.method() == Method::HEAD;
        // A plain forward is answered by the flat path; anything else is
        // the handler's, untouched: asking whose a request is has no
        // effect and sets nothing up.
        let from = 'whose: {
            if let Some(ctx) = &flat
                && back_off.asks()
            {
                use crate::http1_flat::Claimed;
                // Let go of before the answer is sent.
                let snap = ctx.snapshot.load();
                match crate::http1_flat::claim(&req, ctx.info, &snap) {
                    Claimed::Shape => {}
                    Claimed::Route => back_off.missed(),
                    Claimed::Mine(claim) => {
                        back_off.served();
                        // Boxed: a request's state lives in memory the
                        // allocator just had back from the request
                        // before, not in this connection's own, long cold.
                        let served = tokio::select! {
                            biased;
                            f = Box::pin(crate::http1_flat::serve_claimed(
                                io, &mut buf, req, claim, ctx, &snap,
                            )) => f,
                            e = expiry.as_mut() => return Outcome::Expired(e),
                        };
                        match served {
                            Some(resp) => break 'whose From::Ready(resp),
                            // The client left.
                            None => return close(io).await,
                        }
                    }
                }
            }
            let mut answer = take_slot::<Fut>();
            answer.as_mut().set(Some(handler(req)));
            From::Slot(answer)
        };
        // One place sends every answer.
        let (ready, mut answer) = match from {
            From::Ready(resp) => (Some(resp), None),
            From::Slot(answer) => (None, Some(answer)),
        };
        let kept = tokio::select! {
            biased;
            k = exchange(
                io,
                &mut buf,
                &mut out,
                Wide(head_request),
                ready,
                answer.as_mut().map(|a| a.as_mut()),
                draining,
                last_write,
            ) => k,
            e = expiry.as_mut() => return Outcome::Expired(e),
        };
        if let Some(answer) = answer {
            give_slot(answer);
        }
        if !matches!(kept, Ok(true)) {
            return close(io).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> (Option<Request<Bytes>>, usize) {
        let mut buf = BytesMut::from(s.as_bytes());
        let req = parse_simple(&mut buf, 100);
        (req, buf.len())
    }

    #[test]
    fn a_plain_request_is_taken_and_the_rest_left() {
        let (req, left) =
            parse("GET /a?b=1 HTTP/1.1\r\nHost: h.test\r\nX-A: 1\r\nx-a: 2\r\n\r\nGET /next");
        let req = req.expect("simple");
        assert_eq!(req.method(), Method::GET);
        assert_eq!(req.uri(), "/a?b=1");
        assert_eq!(req.headers()["host"], "h.test");
        let all: Vec<_> = req.headers().get_all("x-a").iter().collect();
        assert_eq!(all, ["1", "2"]);
        assert_eq!(left, "GET /next".len());
    }

    #[test]
    fn everything_else_is_left_untouched() {
        for s in [
            "GET / HTTP/1.1\r\nHost: h.test\r\n",
            "GET / HTTP/1.0\r\nHost: h.test\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 4\r\n\r\nabc",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1, 1\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: +1\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 0x1\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length:\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 99999999999999999999\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\na",
            "POST / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nUpgrade: websocket\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nExpect: 100-continue\r\n\r\n",
            "CONNECT h.test:443 HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : h.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\n folded\r\n\r\n",
            "GET /\u{1} HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "GET / HTTP/1.1\nHost: h.test\r\nX: a\rb\r\n\r\n",
            "G@T / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        ] {
            let (req, left) = parse(s);
            assert!(req.is_none(), "{s:?}");
            assert_eq!(left, s.len(), "{s:?}");
        }
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n"[..]);
        assert!(
            parse_simple(&mut buf, 1).is_none(),
            "more headers than allowed"
        );
    }

    #[test]
    fn a_body_that_is_here_whole_is_taken_with_its_head() {
        let (req, left) = parse(
            "POST /p HTTP/1.1\r\nHost: h.test\r\ncontent-length: 3\r\n\r\nabcGET /next HTTP/1.1\r\n",
        );
        let req = req.expect("simple");
        assert_eq!(req.method(), Method::POST);
        assert_eq!(req.body(), "abc");
        assert_eq!(req.headers()["content-length"], "3");
        assert_eq!(left, "GET /next HTTP/1.1\r\n".len());

        let (req, left) = parse("POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 0\r\n\r\nX");
        assert!(req.expect("simple").body().is_empty());
        assert_eq!(left, 1);

        let (req, left) = parse("GET / HTTP/1.1\r\nHost: h.test\r\n\r\nabc");
        assert!(req.expect("simple").body().is_empty());
        assert_eq!(
            left, 3,
            "bytes after a head without a length are the next request's"
        );
    }

    /// A body that says when it is dropped.
    struct Flagged(Option<Bytes>, std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Body for Flagged {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|d| Ok(http_body::Frame::data(d))))
        }
        fn is_end_stream(&self) -> bool {
            self.0.is_none()
        }
        fn size_hint(&self) -> http_body::SizeHint {
            http_body::SizeHint::with_exact(self.0.as_ref().map_or(0, |d| d.len() as u64))
        }
    }
    impl Drop for Flagged {
        fn drop(&mut self) {
            self.1.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// What a connection keeps for its whole life: the loop's own state.
    /// (Every byte here is paid by every open connection, idle ones
    /// included; a request's state lives elsewhere, for as long as the
    /// request.)
    #[tokio::test]
    async fn the_state_of_a_connection_is_small() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut io, _) = listener.accept().await.expect("accept");
        let park = crate::park::ParkState::new(std::sync::Arc::default());
        let (_tx, mut draining) = watch::channel(false);
        let expiry = pin!(std::future::pending::<Expiry>());
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler = move |_req: Request<Bytes>| {
            let flag = dropped.clone();
            async move { Response::new(Flagged(None, flag)) }
        };
        let fut = serve(
            &mut io,
            BytesMut::new(),
            None,
            Duration::from_secs(1),
            None,
            100,
            handler,
            None,
            &park,
            &mut draining,
            expiry,
        );
        let size = std::mem::size_of_val(&fut);
        println!("connection loop: {size} bytes");
        // What it was before the loop asked the flat path about a
        // request itself (an unoptimized build; less when optimized).
        assert!(size <= 2104, "{size} bytes");
    }

    /// A client that stops reading does not hold a finished response's
    /// last write open: the body is gone before that write and the write
    /// is bounded.
    #[tokio::test]
    async fn the_last_write_is_bounded_and_made_without_the_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut io, _) = listener.accept().await.expect("accept");
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = dropped.clone();
        // Far more than the socket buffers of a reader that never reads.
        let big = Bytes::from(vec![b'x'; 64 << 20]);
        let answer = async move { Response::new(Flagged(Some(big), flag)) };
        let mut slot = Box::pin(Some(answer));
        let (_tx, draining) = watch::channel(false);
        let (mut buf, mut out) = (BytesMut::new(), Vec::new());
        let started = Instant::now();
        let seen = dropped.clone();
        let watch = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            seen.load(std::sync::atomic::Ordering::SeqCst)
        };
        let (done, gone_early) = tokio::join!(
            exchange(
                &mut io,
                &mut buf,
                &mut out,
                Wide(false),
                None,
                Some(slot.as_mut()),
                &draining,
                Some(Duration::from_millis(300)),
            ),
            watch
        );
        assert!(
            gone_early,
            "the body is dropped before its last piece is written"
        );
        assert_eq!(
            done.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::TimedOut)
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    fn head(
        resp: Response<()>,
        head_request: bool,
        exact: Option<u64>,
        must_close: bool,
    ) -> (String, Framing, bool) {
        let (parts, ()) = resp.into_parts();
        let mut out = Vec::new();
        let (framing, keep) = encode_head(&mut out, &parts, head_request, exact, must_close);
        (String::from_utf8(out).expect("ascii"), framing, keep)
    }

    #[test]
    fn framing_follows_the_body_and_the_status() {
        let (text, framing, keep) = head(Response::new(()), false, Some(5), false);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("content-length: 5\r\n") && text.contains("\r\ndate: "));
        assert!(text.ends_with("\r\n\r\n"));
        assert_eq!((framing, keep), (Framing::Length(5), true));

        let (text, framing, _) = head(Response::new(()), false, None, false);
        assert!(text.contains("transfer-encoding: chunked\r\n"));
        assert_eq!(framing, Framing::Chunked);

        let mut r = Response::new(());
        r.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
        r.headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        let (text, framing, _) = head(r, false, None, false);
        assert!(!text.contains("transfer-encoding"), "{text}");
        assert_eq!(framing, Framing::Length(7));

        let mut r = Response::new(());
        *r.status_mut() = StatusCode::NO_CONTENT;
        r.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
        let (text, framing, _) = head(r, false, Some(0), false);
        assert!(!text.contains("content-length"), "{text}");
        assert_eq!(framing, Framing::None);

        let (text, framing, _) = head(Response::new(()), true, Some(9), false);
        assert!(!text.contains("content-length"), "{text}");
        assert_eq!(framing, Framing::None);
    }

    #[test]
    fn a_close_is_announced_once() {
        let (text, _, keep) = head(Response::new(()), false, Some(0), true);
        assert_eq!(text.matches("connection: close").count(), 1);
        assert!(!keep);
        let mut r = Response::new(());
        r.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("keep-alive, Close"));
        let (text, _, keep) = head(r, false, Some(0), true);
        assert_eq!(text.to_ascii_lowercase().matches("close").count(), 1);
        assert!(!keep);
    }
}
