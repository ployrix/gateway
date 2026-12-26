//! The gateway's own HTTP/1.1 exchange loop for the plainest requests
//! (`GATEWAY_HTTP1_FAST=0` turns it off).
//!
//! It serves a request only when all of it is already in the buffer and it
//! is of the simplest shape: HTTP/1.1, no body or one with a plain
//! `Content-Length`, no `Transfer-Encoding`, `Expect` or `Upgrade` header,
//! no `Connection` but a plain `close` or `keep-alive`, not `CONNECT`. The head is parsed with `httparse`, the parser hyper
//! uses, with hyper's settings. Everything else (a partial head, a parse
//! error, any other shape) is not judged here: the bytes read so far are
//! given back and hyper serves the connection from them, so what is
//! refused, and how, stays hyper's decision.
//!
//! Between requests the loop holds no buffer: it waits on the socket's
//! readiness.

use crate::conn_watch::{ConnWatch, Ending, Expiry, Parts, written};
use crate::file_body::FileParts;
use crate::park::ParkIo;
use bytes::{Buf, Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, DATE, EXPECT, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::Body;
use std::future::{Future, poll_fn};
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::pin::{Pin, pin};
use std::sync::{Arc, OnceLock};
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
pub(crate) const READ_MIN: usize = 1024;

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
/// Up to this many bytes of an answer sent in chunks are gathered for one
/// write, when they are there at once.
const GATHER_MAX: usize = 16 * 1024;
/// The most room for an answer's gathered chunks a connection keeps.
const GATHER_KEEP: usize = 4 * 1024;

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
/// the shape this loop serves, with whether the client asks for the
/// connection to be closed after it; otherwise leaves `buf` untouched.
pub fn parse_simple(buf: &mut BytesMut, max_headers: usize) -> Option<(Request<Bytes>, bool)> {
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
    let mut close = false;
    {
        // Shapes that are hyper's, seen before anything is taken.
        let bytes: &[u8] = buf.as_ref();
        let (mut sized, mut said) = (false, false);
        for &(n0, n1, v0, v1) in &ranges[..count] {
            let name = &bytes[n0..n1];
            if [TRANSFER_ENCODING, EXPECT, UPGRADE]
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h.as_str().as_bytes()))
            {
                return None;
            }
            if name.eq_ignore_ascii_case(CONNECTION.as_str().as_bytes()) {
                // One header with one of the two plain words. Any other
                // (`Upgrade`, names of headers) is hyper's to judge.
                let value = &bytes[v0..v1];
                close = value.eq_ignore_ascii_case(b"close");
                if said || !(close || value.eq_ignore_ascii_case(b"keep-alive")) {
                    return None;
                }
                said = true;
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
            Some((req, close))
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
    let secs = crate::clock::coarse_unix_secs();
    DATE_LINE.with_borrow_mut(|(at, line)| {
        if *at != secs || line.is_empty() {
            *at = secs;
            *line = httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(secs));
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

/// A write for which no piece of the body is out, so that the body does
/// not watch how the client takes it: the end of an answer, or pieces after
/// which the body was asked for the next one. What watches it instead is
/// made with the first wait for the client.
struct End<'a> {
    watch: Option<&'a Arc<ConnWatch>>,
    /// The answer goes on after it.
    goes_on: bool,
    waits: Option<Ending>,
    parts: Option<Parts>,
    /// What the socket had taken when this last looked
    /// ([`ParkIo::sent`]).
    sent: Option<u64>,
}

impl<'a> End<'a> {
    const fn new(watch: Option<&'a Arc<ConnWatch>>, goes_on: bool) -> Self {
        Self {
            watch,
            goes_on,
            waits: None,
            parts: None,
            sent: None,
        }
    }

    /// `polled`, a write or a flush of `io`, unless it has to wait and the
    /// client has taken nothing for too long.
    #[inline]
    fn bound<IO: ParkIo, T>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        io: &IO,
        polled: Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        match polled {
            Poll::Ready(r) => {
                if let Some(waits) = &mut self.waits {
                    waits.moved();
                }
                Poll::Ready(r)
            }
            Poll::Pending => {
                let Some(watch) = self.watch else {
                    return Poll::Pending;
                };
                if self.goes_on {
                    // (The connection's own watch fires.)
                    self.parts.get_or_insert_with(|| Parts::new(watch));
                    return Poll::Pending;
                }
                let waits = self.waits.get_or_insert_with(|| Ending::new(watch));
                // It waits, but some went out: a TLS stream's flush.
                if let Some(sent) = io.sent()
                    && self.sent.replace(sent).is_some_and(|before| before != sent)
                {
                    waits.moved();
                }
                waits
                    .poll_late(cx)
                    .map(|()| Err(std::io::ErrorKind::TimedOut.into()))
            }
        }
    }
}

/// One attempt after the other to write to `socket`, until one does or it
/// takes no more for now.
fn poll_socket(
    socket: &tokio::net::TcpStream,
    cx: &mut std::task::Context<'_>,
    mut write: impl FnMut() -> std::io::Result<usize>,
) -> Poll<std::io::Result<usize>> {
    loop {
        std::task::ready!(socket.poll_write_ready(cx))?;
        match socket.try_io(tokio::io::Interest::WRITABLE, &mut write) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            wrote => return Poll::Ready(wrote),
        }
    }
}

/// Writes all of `parts`, with `end` where the body does not watch it.
/// `watch` is told what went out. `closes`: nothing follows but the end of
/// the stream, which then travels with the last of it.
async fn write_all<IO: AsyncWrite + Unpin + ParkIo>(
    io: &mut IO,
    parts: &[&[u8]],
    closes: bool,
    watch: Option<&Arc<ConnWatch>>,
    mut end: Option<&mut End<'_>>,
) -> std::io::Result<()> {
    let together = io.is_write_vectored();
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
        let wrote = poll_fn(|cx| {
            let polled = if let Some(socket) = io.plain().filter(|_| closes) {
                poll_socket(socket, cx, || {
                    crate::file_body::send_more(socket, &slices[..n])
                })
            } else if together && n > 1 {
                Pin::new(&mut *io).poll_write_vectored(cx, &slices[..n])
            } else {
                Pin::new(&mut *io).poll_write(cx, &slices[0])
            };
            if let Some(watch) = watch {
                watch.took(io, written(&polled));
            }
            match &mut end {
                Some(end) => end.bound(cx, io, polled),
                None => polled,
            }
        })
        .await?;
        if wrote == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        done += wrote;
    }
    Ok(())
}

/// Sends a file's part of an answer, behind what is in `out`, for as long
/// as the kernel has the file in memory and can send it itself. The body
/// stays until all of it is with the socket, and watches how the client
/// takes it.
async fn send_file<IO: ParkIo, B: FileParts>(
    io: &mut IO,
    out: &mut Vec<u8>,
    mut body: Pin<&mut B>,
    left: &mut u64,
    watch: Option<&Arc<ConnWatch>>,
) -> std::io::Result<()> {
    let mut head = 0;
    while *left > 0 {
        let here = body.as_mut().file_here();
        if here == 0 {
            break;
        }
        let most = usize::try_from(*left).map_or(here, |left| left.min(here));
        let sent = poll_fn(|cx| {
            let Some(socket) = io.plain() else {
                return Poll::Ready(Ok(0));
            };
            poll_socket(socket, cx, || {
                match out.get(head..).filter(|h| !h.is_empty()) {
                    Some(head) => crate::file_body::send_more(socket, &[IoSlice::new(head)]),
                    None => body.as_mut().send_file(socket, most),
                }
            })
        })
        .await?;
        if let Some(watch) = watch {
            watch.took(io, sent);
        }
        if head < out.len() {
            if sent == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            head += sent;
            continue;
        }
        *left -= sent as u64;
        if sent == here && *left > 0 {
            // A client that takes all at once does not keep the others of
            // this thread waiting.
            tokio::task::yield_now().await;
        }
    }
    out.drain(..head);
    Ok(())
}

/// Flushes, bounded by `end`: what a TLS stream holds goes out.
async fn flush<IO: AsyncWrite + Unpin + ParkIo>(
    io: &mut IO,
    watch: Option<&Arc<ConnWatch>>,
    end: &mut End<'_>,
) -> std::io::Result<()> {
    poll_fn(|cx| {
        let polled = Pin::new(&mut *io).poll_flush(cx);
        if let Some(watch) = watch {
            watch.took(io, 0);
        }
        end.bound(cx, io, polled)
    })
    .await
}

/// Sends what is in `out`, and what a TLS stream still holds of the pieces
/// before, while the rest of the answer is still to come.
async fn send_ahead<IO: AsyncWrite + Unpin + ParkIo>(
    io: &mut IO,
    out: &mut Vec<u8>,
    watch: Option<&Arc<ConnWatch>>,
) -> std::io::Result<()> {
    let mut end = End::new(watch, true);
    write_all(io, &[out], false, watch, Some(&mut end)).await?;
    flush(io, watch, &mut end).await?;
    out.clear();
    if out.capacity() > GATHER_KEEP {
        // The wait may be long: an event stream.
        *out = Vec::new();
    }
    Ok(())
}

/// Reads once without waiting: `None` when nothing is there yet.
pub(crate) fn read_now<IO: AsyncRead + Unpin>(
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

/// A connection's first bytes, waited for: as much as the loop below reads
/// for a head. Gives how many there are, 0 at the end of the stream.
pub(crate) async fn read_first<IO: AsyncRead + Unpin + ParkIo>(
    io: &mut IO,
    buf: &mut BytesMut,
) -> std::io::Result<usize> {
    // (No room is taken before there is something to read.)
    poll_fn(|cx| {
        loop {
            std::task::ready!(io.poll_park(cx))?;
            if let Some(read) = read_now(io, buf, cx, READ_MIN) {
                if matches!(read, Ok(n) if n >= READ_MIN) {
                    // The head may be longer: the rest of what is there.
                    let _ = read_now(io, buf, cx, READ_SIZE);
                }
                return Poll::Ready(read.map(|_| buf.len()));
            }
        }
    })
    .await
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

/// What of a request matters to how its answer is sent. (Aligned like a
/// pointer: an `async fn` keeps an argument of a smaller alignment behind
/// all its other state, and calling it then copies everything in between.)
#[derive(Clone, Copy)]
#[repr(align(8))]
struct Asked {
    /// A `HEAD`: no body is sent.
    head: bool,
    /// The connection is closed after the answer.
    close: bool,
}

/// One exchange: the answer to a request, written to `io`: `ready`, or else
/// what the service's future `answer` gives. `Ok(true)` when the connection
/// may serve another request.
///
/// The body is dropped as soon as it has given its last piece, before
/// that piece is written: what the body holds (the request's place in
/// the limits, its watch on a slow reader) ends there, as it does when
/// hyper drops a finished body, and the writes that remain are bounded
/// by [`Ending`].
#[allow(clippy::too_many_arguments)]
async fn exchange<IO, Fut, B>(
    io: &mut IO,
    buf: &mut BytesMut,
    out: &mut Vec<u8>,
    asked: Asked,
    ready: Option<Response<B>>,
    mut answer: Pin<&mut Option<Fut>>,
    draining: &watch::Receiver<bool>,
    watch: Option<&Arc<ConnWatch>>,
) -> std::io::Result<bool>
where
    IO: AsyncRead + AsyncWrite + Unpin + ParkIo,
    Fut: Future<Output = Response<B>>,
    B: Body<Data = Bytes> + FileParts,
{
    let resp = match ready {
        Some(resp) => Some(resp),
        None => {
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
        asked.head,
        body.size_hint().exact(),
        asked.close || *draining.borrow(),
    );
    let mut body = pin!(Some(body));
    drop(parts);
    let mut end = End::new(watch, false);
    // Whether pieces are in `out`, behind the head.
    let mut gathered = false;
    loop {
        if matches!(framing, Framing::None | Framing::Length(0)) {
            break;
        }
        let Some(mut piece) = body.as_mut().as_pin_mut() else {
            break;
        };
        // A file is not read here where the kernel can send it.
        if let Framing::Length(left) = &mut framing
            && io.plain().is_some()
            && piece.as_mut().file_here() > 0
        {
            send_file(io, out, piece.as_mut(), left, watch).await?;
            if *left == 0 {
                break;
            }
        }
        // What is not sent yet (the head, chunks) goes out with the next
        // piece when that is there already, and before a wait for it.
        let here = poll_fn(|cx| Poll::Ready(piece.as_mut().poll_frame(cx))).await;
        let frame = match here {
            Poll::Ready(f) => f,
            Poll::Pending => {
                send_ahead(io, out, watch).await?;
                match next_piece(io, buf, piece.as_mut()).await {
                    Some(f) => f,
                    None => return Ok(false),
                }
            }
        };
        // Its last piece given, the body goes before the piece is written.
        let last = frame.is_none() || piece.is_end_stream();
        if last {
            body.set(None);
        }
        let data = match frame {
            None => break,
            // The body failed: what was promised cannot be sent. (What
            // came before is.)
            Some(Err(_)) => {
                if gathered && !out.is_empty() {
                    send_ahead(io, out, watch).await?;
                }
                return Ok(false);
            }
            Some(Ok(f)) => match f.into_data() {
                Ok(d) if !d.is_empty() => d,
                // Trailers are not sent; empty pieces say nothing.
                _ => continue,
            },
        };
        let mut data = &data[..];
        let mut tail: &[u8] = b"";
        // More than was announced: the announced part, then close.
        let mut too_long = false;
        match &mut framing {
            Framing::Length(left) => {
                let len = data.len() as u64;
                if len > *left {
                    data = &data[..usize::try_from(*left).unwrap_or(usize::MAX)];
                    too_long = true;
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
                if out.len() + data.len() + tail.len() <= GATHER_MAX {
                    out.extend_from_slice(data);
                    out.extend_from_slice(tail);
                    gathered = true;
                    continue;
                }
            }
            Framing::None => {}
        }
        let closes = !keep && matches!(framing, Framing::None | Framing::Length(0));
        let end = last.then_some(&mut end);
        if !io.is_write_vectored() && data.len() <= COPY_MAX {
            out.extend_from_slice(data);
            out.extend_from_slice(tail);
            write_all(io, &[out], closes, watch, end).await?;
        } else {
            write_all(io, &[out, data, tail], closes, watch, end).await?;
        }
        out.clear();
        if too_long {
            keep = false;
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
        write_all(io, &[out], !keep, watch, Some(&mut end)).await?;
        out.clear();
    }
    flush(io, watch, &mut end).await?;
    if gathered && out.capacity() > GATHER_KEEP {
        *out = Vec::new();
    }
    Ok(keep)
}

/// An orderly close (TLS close_notify, FIN), bounded.
async fn close<IO: AsyncWrite + Unpin>(io: &mut IO) -> Outcome {
    let _ = tokio::time::timeout(Duration::from_secs(1), io.shutdown()).await;
    Outcome::Closed
}

/// Empty lines passed over before one request head.
const MAX_BLANK_LINES: u8 = 4;

/// Passes over empty lines before a request (RFC 9112, 2.2), which begin no
/// head: an old client's stray one after a body does not start the head's
/// clock, nor does it stop the idle one. A few (`passed` counts them); more
/// are hyper's to judge.
pub(crate) fn pass_blank_lines(buf: &mut BytesMut, passed: &mut u8) {
    while *passed < MAX_BLANK_LINES && buf.starts_with(b"\r\n") {
        buf.advance(2);
        *passed += 1;
    }
}

/// Serves requests on `io` until the connection ends or something arrives
/// that is hyper's to serve. `buf` holds bytes already read; `first_due`
/// is when the connection's first head is due. Without it the connection
/// rests between two requests: `expiry` (the idle timeout) bounds the wait,
/// and a head has `head_timeout` from its first byte.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<IO, H, Fut, B, E>(
    io: &mut IO,
    mut buf: BytesMut,
    first_due: Option<Instant>,
    head_timeout: Duration,
    watch: Option<&Arc<ConnWatch>>,
    max_headers: usize,
    handler: H,
    // The flat path's view of the connection, when that path is on.
    flat: Option<crate::http1_flat::Ctx<'_, B>>,
    park: &std::sync::Arc<crate::park::ParkState>,
    // To look at, and to wait on.
    draining: &watch::Receiver<bool>,
    drain_wait: &mut watch::Receiver<bool>,
    mut expiry: Pin<&mut E>,
) -> Outcome
where
    IO: AsyncRead + AsyncWrite + Unpin + ParkIo,
    H: Fn(Request<Bytes>) -> Fut,
    Fut: Future<Output = Response<B>>,
    B: Body<Data = Bytes> + FileParts,
    E: Future<Output = Expiry>,
{
    let mut out = Vec::new();
    let mut due = first_due;
    // Small until the connection shows larger heads (a read that fills
    // what it asked for is followed by a full-sized one at once).
    let mut read_size = READ_MIN;
    // The waits of the whole connection: set up once, not per request.
    let drained = drain_wait.changed();
    tokio::pin!(drained);
    // Only the wait for a connection's first head has a timer here.
    let mut timer: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let nudged = park.nudged();
    tokio::pin!(nudged);
    let mut back_off = crate::http1_flat::BackOff::default();
    let mut blank_lines = 0;
    loop {
        if crate::server::stops(draining) {
            // A request that had already arrived is still answered (the
            // exchange closes the connection after it): closing over its
            // unread bytes would reset the connection under the client.
            // One that is on its way to an idle connection gets a moment.
            let arrived = !buf.is_empty()
                || (matches!(
                    tokio::time::timeout(crate::server::LAST_LOOK, poll_fn(|cx| io.poll_park(cx)))
                        .await,
                    Ok(Ok(()))
                ) && matches!(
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
            if timer.is_none() {
                timer = due.map(|due| Box::pin(tokio::time::sleep_until(due)));
            }
            let woke = loop {
                tokio::select! {
                    biased;
                    // A broken stream is closed now.
                    r = poll_fn(|cx| io.poll_park(cx)) => break r.is_ok().then_some(true),
                    _ = drained.as_mut() => break Some(false),
                    _ = expiry.as_mut() => break None,
                    () = nudged.as_mut() => {
                        nudged.set(park.nudged());
                        if park.idle_long() {
                            // Idle for a while: nothing is held but the
                            // socket.
                            if buf.capacity() > 0 {
                                crate::park::parked();
                                crate::request_slots::drop_free(1);
                            }
                            buf = BytesMut::new();
                            out = Vec::new();
                        }
                    }
                    () = async {
                        if let Some(timer) = &mut timer {
                            timer.as_mut().await;
                        }
                    }, if timer.is_some() => break None,
                }
            };
            park.works();
            match woke {
                Some(true) => {}
                // The gateway stops: see above.
                Some(false) => break,
                None => return close(io).await,
            }
        }
        pass_blank_lines(&mut buf, &mut blank_lines);
        if buf.is_empty() {
            continue;
        }
        let had = buf.len();
        let Some((req, close_after)) = parse_simple(&mut buf, max_headers) else {
            let due = due.unwrap_or_else(|| Instant::now() + head_timeout);
            return Outcome::Handoff { buf, due };
        };
        read_size = read_size_after(had - buf.len());
        due = None;
        timer = None;
        blank_lines = 0;
        let asked = Asked {
            head: req.method() == Method::HEAD,
            close: close_after,
        };
        // A plain forward is answered by the flat path; anything else is
        // the handler's, untouched: asking whose a request is has no
        // effect and sets nothing up.
        let (ready, answer) = 'whose: {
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
                            Some(resp) => break 'whose (Some(resp), None),
                            // The client left.
                            None => return close(io).await,
                        }
                    }
                }
            }
            (None, Some(handler(req)))
        };
        // One place sends every answer.
        let answer = pin!(answer);
        let kept = tokio::select! {
            biased;
            k = exchange(
                io, &mut buf, &mut out, asked, ready, answer, draining, watch,
            ) => k,
            e = expiry.as_mut() => return Outcome::Expired(e),
        };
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
        (req.map(|(req, _)| req), buf.len())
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
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close, x-a\r\nX-A: 1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: x-a\r\nX-A: 1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nConnection: close\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: keep-alive\r\nConnection: x-a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection:\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\n\r\n",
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
    fn a_plain_connection_header_is_taken() {
        for (said, close) in [
            ("close", true),
            ("Close ", true),
            ("keep-alive", false),
            ("Keep-Alive", false),
        ] {
            let mut buf = BytesMut::from(
                format!("GET / HTTP/1.1\r\nconnection: {said}\r\nHost: h.test\r\n\r\nGET")
                    .as_bytes(),
            );
            let (req, closes) = parse_simple(&mut buf, 100).expect("simple");
            assert_eq!(closes, close, "{said}");
            assert_eq!(req.headers()["connection"], said.trim());
            assert_eq!(&buf[..], b"GET");
        }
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
    impl FileParts for Flagged {}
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
        let (_tx, draining) = watch::channel(false);
        let mut drain_wait = draining.clone();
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
            &draining,
            &mut drain_wait,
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
        let bounds =
            ConnWatch::new(Duration::ZERO, Duration::from_millis(300), 0).expect("a watch");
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
                Asked {
                    head: false,
                    close: false,
                },
                None,
                slot.as_mut(),
                &draining,
                Some(&bounds),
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

    /// The kernel sends a file itself where it can (in memory, and on the
    /// layers of a container), behind the head, and is not asked to where
    /// it cannot say whether it would have to wait.
    #[cfg(all(target_os = "linux", feature = "hosting"))]
    #[tokio::test]
    async fn files_are_sent_by_the_kernel() {
        use crate::file_body::{FileBody, Opened, SENT};
        struct Whole(FileBody);
        impl FileParts for Whole {
            fn file_here(self: Pin<&mut Self>) -> usize {
                self.get_mut().0.file_here()
            }
            fn send_file(
                self: Pin<&mut Self>,
                to: &tokio::net::TcpStream,
                most: usize,
            ) -> std::io::Result<usize> {
                self.get_mut().0.send_file(to, most)
            }
        }
        let content: Vec<u8> = (0..3_000_000u32).flat_map(u32::to_le_bytes).collect();
        for dir in ["/dev/shm", "/tmp"] {
            let path = format!("{dir}/pgw-sent-{}", std::process::id());
            std::fs::write(&path, &content).expect("write");
            let file = std::fs::File::open(&path).expect("open");
            let file = std::sync::Arc::new(Opened::new(file, content.len() as u64, None));
            std::fs::remove_file(&path).expect("remove");
            let (from, len) = (70_001, content.len() - 90_002);
            let mut body = Box::pin(Whole(FileBody::new(file, from as u64, len as u64)));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let mut client = tokio::net::TcpStream::connect(listener.local_addr().expect("addr"))
                .await
                .expect("connect");
            let (mut io, _) = listener.accept().await.expect("accept");
            let mut out = b"head\r\n\r\n".to_vec();
            let mut left = len as u64;
            let before = SENT.get();
            let (sent, got) = tokio::join!(
                async {
                    let sent = send_file(&mut io, &mut out, body.as_mut(), &mut left, None).await;
                    drop(io);
                    sent
                },
                async {
                    let mut got = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(&mut client, &mut got)
                        .await
                        .expect("read");
                    got
                }
            );
            sent.expect("sent");
            assert_eq!(left, 0, "{dir}");
            assert!(out.is_empty(), "{dir}");
            assert_eq!(SENT.get() - before, len as u64, "{dir}");
            assert!(got.starts_with(b"head\r\n\r\n"), "{dir}");
            assert!(got[8..] == content[from..from + len], "{dir}");
        }
    }

    /// A body of the given steps: a piece, a failure, or a wait.
    struct Steps(std::collections::VecDeque<Step>);
    impl FileParts for Steps {}
    enum Step {
        Piece(Bytes),
        Fail,
        Wait(Duration),
        Waiting(Pin<Box<tokio::time::Sleep>>),
    }
    impl Body for Steps {
        type Data = Bytes;
        type Error = &'static str;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            loop {
                match self.0.front_mut() {
                    Some(Step::Wait(d)) => {
                        let sleep = Box::pin(tokio::time::sleep(*d));
                        self.0[0] = Step::Waiting(sleep);
                        continue;
                    }
                    Some(Step::Waiting(sleep)) => {
                        std::task::ready!(sleep.as_mut().poll(cx));
                        self.0.pop_front();
                        continue;
                    }
                    _ => {}
                }
                return Poll::Ready(match self.0.pop_front() {
                    Some(Step::Piece(data)) => Some(Ok(http_body::Frame::data(data))),
                    Some(Step::Fail) => Some(Err("failed")),
                    _ => None,
                });
            }
        }
        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    /// A stream that counts what is written to it, write by write.
    struct Counted(tokio::net::TcpStream, Vec<usize>);
    impl AsyncRead for Counted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Counted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let n = std::task::ready!(Pin::new(&mut self.0).poll_write(cx, data))?;
            self.1.push(n);
            Poll::Ready(Ok(n))
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            data: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            let n = std::task::ready!(Pin::new(&mut self.0).poll_write_vectored(cx, data))?;
            self.1.push(n);
            Poll::Ready(Ok(n))
        }
        fn is_write_vectored(&self) -> bool {
            self.0.is_write_vectored()
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    impl ParkIo for Counted {
        fn poll_park(&mut self, cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
            self.0.poll_park(cx)
        }
    }

    /// Holds what is written to it as a TLS stream does, and lets go of
    /// `each` bytes every 50 ms while it is flushed.
    struct Holding {
        held: u64,
        gone: u64,
        each: u64,
        timer: Pin<Box<tokio::time::Sleep>>,
    }
    impl Holding {
        fn new(held: u64, each: u64) -> Self {
            Self {
                held,
                gone: 0,
                each,
                timer: Box::pin(tokio::time::sleep(Duration::from_millis(50))),
            }
        }
    }
    impl AsyncWrite for Holding {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.held += data.len() as u64;
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            while self.held > 0 {
                std::task::ready!(self.timer.as_mut().poll(cx));
                self.timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(50));
                let n = self.each.min(self.held);
                self.held -= n;
                self.gone += n;
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl ParkIo for Holding {
        fn poll_park(&mut self, _: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
        fn sent(&self) -> Option<u64> {
            Some(self.gone)
        }
    }

    /// What a TLS stream holds goes out bit by bit. At the end of an answer
    /// a client has its time anew whenever it takes some; in the middle, as
    /// long as for a piece.
    #[tokio::test]
    async fn a_flush_that_gets_on_is_no_stopped_client() {
        // 20 steps of 50 ms, for a client that has 300 ms.
        for (goes_on, each, done) in [(false, 1024, true), (false, 0, false), (true, 1024, false)] {
            let watch =
                ConnWatch::new(Duration::ZERO, Duration::from_millis(300), 0).expect("a watch");
            let mut io = Holding::new(20 * 1024, each);
            let mut end = End::new(Some(&watch), goes_on);
            let flushed = tokio::select! {
                r = flush(&mut io, Some(&watch), &mut end) => r.is_ok(),
                _ = watch.expired() => false,
            };
            assert_eq!(flushed, done, "goes on: {goes_on}, {each} at a time");
        }
    }

    /// The same for the minimum rate: it is measured over what the socket
    /// takes, also while a flush fills the whole window.
    #[tokio::test]
    async fn a_flush_counts_for_the_minimum_rate() {
        // 20 KB/s, over a window of 10 s and a bit. (A rate that makes 1 MiB
        // more than what is due by then: a client may be that far behind.)
        for (rate, late) in [(5_000, false), (200_000, true)] {
            let watch = ConnWatch::new(Duration::ZERO, Duration::ZERO, rate).expect("a watch");
            let mut io = Holding::new(1024 * 210, 1024);
            let mut out = Vec::new();
            let sent = tokio::select! {
                r = send_ahead(&mut io, &mut out, Some(&watch)) => r.is_ok(),
                _ = watch.expired() => false,
            };
            assert_eq!(sent, !late, "at least {rate} B/s");
        }
    }

    /// Sends an answer of `steps`; gives whether the connection is kept,
    /// the writes made, and what the client got (without the head).
    async fn sent(steps: Vec<Step>) -> (bool, Vec<usize>, String) {
        let (kept, writes, _, body) = answered(Response::new(Steps(steps.into())), false).await;
        (kept, writes, body)
    }

    /// Sends `answer`, `close` when the client asked for the connection to
    /// be closed: as [`sent`], with the head before the body.
    async fn answered(answer: Response<Steps>, close: bool) -> (bool, Vec<usize>, String, String) {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (io, _) = listener.accept().await.expect("accept");
        let mut io = Counted(io, Vec::new());
        let (_tx, draining) = watch::channel(false);
        let kept = exchange::<_, std::future::Pending<_>, _>(
            &mut io,
            &mut BytesMut::new(),
            &mut Vec::new(),
            Asked { head: false, close },
            Some(answer),
            pin!(None),
            &draining,
            None,
        )
        .await
        .expect("written");
        let writes = std::mem::take(&mut io.1);
        drop(io);
        let mut got = String::new();
        client.read_to_string(&mut got).await.expect("read");
        let (head, body) = got.split_once("\r\n\r\n").unwrap_or_default();
        (kept, writes, head.to_owned(), body.to_owned())
    }

    #[tokio::test]
    async fn chunks_that_are_there_go_out_in_one_write() {
        let piece = |s: &'static str| Step::Piece(Bytes::from_static(s.as_bytes()));
        let wait = || Step::Wait(Duration::from_millis(20));

        let (kept, writes, body) = sent(vec![piece("ab"), piece(""), piece("c"), piece("d")]).await;
        assert_eq!(body, "2\r\nab\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n");
        assert_eq!((kept, writes.len()), (true, 1), "{writes:?}");

        // Nothing is held back while the next piece is waited for.
        let (kept, writes, body) =
            sent(vec![piece("ab"), piece("c"), wait(), piece("d"), wait()]).await;
        assert_eq!(body, "2\r\nab\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n");
        assert_eq!((kept, writes.len()), (true, 3), "{writes:?}");

        // Many: written at the bound, none lost.
        let many: Vec<_> = (0..100)
            .map(|_| Step::Piece(Bytes::from(vec![b'x'; 1000])))
            .collect();
        let (kept, writes, body) = sent(many).await;
        assert_eq!(
            body,
            format!("3e8\r\n{}\r\n", "x".repeat(1000)).repeat(100) + "0\r\n\r\n"
        );
        assert!(kept && writes.len() < 12, "{writes:?}");
        // (The head, the gathered chunks and the one that no longer fits.)
        assert!(writes.iter().all(|n| *n <= GATHER_MAX + 1100), "{writes:?}");
    }

    /// A connection that closes after an answer still carries all of it.
    #[tokio::test]
    async fn a_closing_connection_sends_the_whole_answer() {
        let steps = || {
            ["ab", "c", "de"]
                .into_iter()
                .flat_map(|s| {
                    [
                        Step::Piece(Bytes::from_static(s.as_bytes())),
                        Step::Wait(Duration::from_millis(5)),
                    ]
                })
                .collect::<Vec<_>>()
        };
        let mut sized = Response::new(Steps(steps().into()));
        sized
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        let chunked = Response::new(Steps(steps().into()));
        for (answer, whole) in [
            (sized, "abcde"),
            (chunked, "2\r\nab\r\n1\r\nc\r\n2\r\nde\r\n0\r\n\r\n"),
        ] {
            let (kept, _, head, body) = answered(answer, true).await;
            assert_eq!(body, whole);
            assert!(!kept && head.contains("\r\nconnection: close"), "{head}");
        }
    }

    #[tokio::test]
    async fn a_body_that_fails_ends_after_the_pieces_before() {
        let (kept, _, body) = sent(vec![
            Step::Piece(Bytes::from_static(b"ab")),
            Step::Piece(Bytes::from_static(b"c")),
            Step::Fail,
        ])
        .await;
        assert_eq!(body, "2\r\nab\r\n1\r\nc\r\n", "no last chunk");
        assert!(!kept);
    }

    /// Pieces in one write are watched like one piece: a client that does
    /// not take them is dropped by the write timeout.
    #[tokio::test]
    async fn a_client_that_takes_no_chunks_is_slow() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut io, _) = listener.accept().await.expect("accept");
        // Fill what the socket holds (it may find more room for a while).
        let mut quiet = 0;
        while quiet < 5 {
            match io.try_write(&[b'x'; 4096]) {
                Ok(_) => quiet = 0,
                Err(_) => {
                    quiet += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let bounds =
            ConnWatch::new(Duration::from_secs(9), Duration::from_millis(300), 0).expect("a watch");
        let mut out = b"2\r\nab\r\n".to_vec();
        let started = Instant::now();
        let ended = tokio::select! {
            r = send_ahead(&mut io, &mut out, Some(&bounds)) => panic!("sent: {r:?}"),
            e = bounds.expired() => e,
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("not noticed"),
        };
        assert_eq!(ended, Expiry::SlowReader);
        assert!(started.elapsed() >= Duration::from_millis(300));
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
