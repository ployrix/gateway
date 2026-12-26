//! The branded page for requests hyper cannot parse.
//!
//! hyper answers an unparseable request (bad method, URI, header or
//! version: 400; head too large: 431; URI too long: 414) itself, with an
//! empty body, and has no hook to change that. [`Malformed`] wraps the
//! connection's IO and swaps exactly that answer for the built-in error
//! page, without parsing anything by hand.
//!
//! Safety of the guess: a write is replaced only when its whole buffer is
//! byte-for-byte what hyper writes for such an answer (see [`classify`])
//! and the service did not produce an identical answer itself (the service
//! counts those in `lookalikes`; each matching write first consumes one
//! such count). A wrong guess can therefore only leave hyper's answer as
//! it is, never alter a real response. The wrapper is transparent for
//! reads, so upgraded connections (WebSocket) are unaffected.

use crate::snapshot::Snapshot;
use arc_swap::ArcSwap;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// hyper's automatic answers are far below this; longer writes are never
/// candidates.
const MAX_CANDIDATE: usize = 160;

/// Count of answers the service produced that look like hyper's own.
pub type Lookalikes = Arc<AtomicUsize>;

/// What the wrapper needs to render and report a replacement.
#[derive(Debug)]
pub struct ReplyContext {
    pub conn: Arc<crate::proxy::ConnInfo>,
    pub snapshot: Arc<ArcSwap<Snapshot>>,
}

/// A write that looks like hyper's automatic answer.
#[derive(Debug, PartialEq, Eq)]
struct Candidate<'a> {
    code: u16,
    /// The status line without its line ending.
    status_line: &'a [u8],
    /// The value of the `date` header, when present.
    date: Option<&'a [u8]>,
}

/// Whether a response the service returns would serialize exactly like
/// hyper's automatic answer: status 400/414/431, no headers except
/// `content-length: 0`, `connection: close` and `date`, and no body.
pub fn is_lookalike<B: hyper::body::Body>(resp: &http::Response<B>) -> bool {
    if !matches!(resp.status().as_u16(), 400 | 414 | 431) {
        return false;
    }
    let empty = resp.body().is_end_stream() || resp.body().size_hint().exact() == Some(0);
    empty
        && resp.headers().iter().all(|(k, v)| {
            *k == http::header::DATE
                || (*k == http::header::CONTENT_LENGTH && v == "0")
                || (*k == http::header::CONNECTION && v == "close")
        })
}

/// Matches the whole buffer against hyper's automatic answer:
/// `HTTP/1.1 <400|414|431> <reason>\r\n`, then only `content-length: 0`,
/// `connection: close` and `date: <value>` lines (any order, lowercase), then `\r\n`, and
/// nothing more.
fn classify(buf: &[u8]) -> Option<Candidate<'_>> {
    if buf.first() != Some(&b'H') || buf.len() > MAX_CANDIDATE {
        return None;
    }
    let rest = buf.strip_prefix(b"HTTP/1.1 ")?;
    let (code, reason): (u16, &[u8]) = if rest.starts_with(b"400 Bad Request\r\n") {
        (400, b"Bad Request")
    } else if rest.starts_with(b"414 URI Too Long\r\n") {
        (414, b"URI Too Long")
    } else if rest.starts_with(b"431 Request Header Fields Too Large\r\n") {
        (431, b"Request Header Fields Too Large")
    } else {
        return None;
    };
    let line_len = b"HTTP/1.1 ".len() + 3 + 1 + reason.len();
    let status_line = &buf[..line_len];
    // After the status line's CRLF: header lines, then the empty line.
    let mut h = buf.get(line_len + 2..)?.strip_suffix(b"\r\n")?;
    let mut length = false;
    let mut close = false;
    let mut date = None;
    while !h.is_empty() {
        let i = h.windows(2).position(|w| w == b"\r\n")?;
        let (line, tail) = (&h[..i], &h[i + 2..]);
        h = tail;
        if line == b"content-length: 0" && !length {
            length = true;
        } else if line == b"connection: close" && !close {
            close = true;
        } else if let Some(v) = line.strip_prefix(b"date: ")
            && date.is_none()
            && !v.is_empty()
            && v.iter().all(|b| (0x20..0x7f).contains(b))
        {
            date = Some(v);
        } else {
            return None;
        }
    }
    Some(Candidate {
        code,
        status_line,
        date,
    })
}

/// The replacement answer for a candidate: same status, `body` as its page,
/// then the connection closes.
fn replacement(c: &Candidate<'_>, body: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 512);
    out.extend_from_slice(c.status_line);
    out.extend_from_slice(b"\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\ncache-control: no-store\r\nx-content-type-options: nosniff\r\ncontent-security-policy: ");
    out.extend_from_slice(crate::error_page::builtin_csp().as_bytes());
    out.extend_from_slice(b"\r\nconnection: close\r\n");
    if let Some(d) = c.date {
        out.extend_from_slice(b"date: ");
        out.extend_from_slice(d);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body.as_bytes());
    out
}

/// IO wrapper that replaces hyper's automatic parse-error answer.
#[derive(Debug)]
pub struct Malformed<IO> {
    inner: IO,
    lookalikes: Lookalikes,
    /// Lookalike answers of the service already written.
    consumed: usize,
    ctx: ReplyContext,
    /// A replacement still to be written, from `pos`.
    pending: Vec<u8>,
    pos: usize,
    /// Bytes an earlier connection object had read past its last request:
    /// read again before the socket.
    prefix: bytes::Bytes,
    /// Flush tracking for parking (HTTP/1.1 connections only).
    park: Option<std::sync::Arc<crate::park::ParkState>>,
    /// Told what the socket takes.
    watch: Option<std::sync::Arc<crate::conn_watch::ConnWatch>>,
    /// What the socket had taken when a write or flush last had to wait.
    sent: Option<u64>,
    /// The last answer was for a request that could not be read.
    refused: bool,
}

impl<IO> Malformed<IO> {
    pub fn new(inner: IO, lookalikes: Lookalikes, ctx: ReplyContext) -> Self {
        Self {
            inner,
            lookalikes,
            consumed: 0,
            ctx,
            pending: Vec::new(),
            pos: 0,
            prefix: bytes::Bytes::new(),
            park: None,
            watch: None,
            sent: None,
            refused: false,
        }
    }

    pub(crate) fn watched(
        mut self,
        watch: Option<std::sync::Arc<crate::conn_watch::ConnWatch>>,
    ) -> Self {
        self.watch = watch;
        self
    }

    pub(crate) fn parkable(mut self, park: std::sync::Arc<crate::park::ParkState>) -> Self {
        self.park = Some(park);
        self
    }

    /// Bytes to hand out before reading the socket again.
    pub(crate) fn replay(&mut self, prefix: bytes::Bytes) {
        // An empty `Bytes` cut from hyper's read buffer still holds that
        // buffer's allocation: keep nothing of it.
        self.prefix = if prefix.is_empty() {
            bytes::Bytes::new()
        } else {
            prefix
        };
    }

    pub(crate) fn has_replay(&self) -> bool {
        !self.prefix.is_empty()
    }

    /// Whether the connection's last answer was for a request that could not
    /// be read: more of it may be on its way.
    pub(crate) fn refused(&self) -> bool {
        self.refused
    }

    pub(crate) fn inner_mut(&mut self) -> &mut IO {
        &mut self.inner
    }

    /// Whether the service produced an unconsumed lookalike answer.
    fn service_owns_next(&self) -> bool {
        self.lookalikes.load(Ordering::Acquire) > self.consumed
    }

    /// Queues the replacement for `c` and records it.
    fn replace(&mut self, c: &Candidate<'_>) {
        let snapshot = self.ctx.snapshot.load();
        let (on, peer) = (&self.ctx.conn.on, self.ctx.conn.peer);
        let id = crate::error_page::request_id();
        let code = http::StatusCode::from_u16(c.code).unwrap_or(http::StatusCode::BAD_REQUEST);
        let branding = snapshot.config.error_pages.branding;
        // The request is unreadable, so no host is shown.
        let body = crate::error_page::builtin_html(code, false, None, &id, branding);
        self.pending = replacement(c, &body);
        self.refused = true;
        self.pos = 0;
        on.metrics.malformed_request(match c.code {
            414 => "414",
            431 => "431",
            _ => "400",
        });
        // Logged where the other requests are. Under the gateway's own name
        // a client that sends many of them would hide what the gateway has to
        // say, also where requests have a file of their own.
        if let Some(log) = &snapshot.access_log {
            log.unread(peer, on.listener.clone(), c.code, body.len() as u64, &id);
        }
        tracing::info!(
            target: "access",
            listener = %on.listener,
            peer = %peer,
            status = c.code,
            request_id = %id,
            "unparseable request answered with the error page"
        );
    }
}

impl<IO: AsyncWrite + Unpin> Malformed<IO> {
    /// Writes the pending replacement; ready when nothing is left.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pos < self.pending.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pos += n;
        }
        if !self.pending.is_empty() {
            self.pending = Vec::new();
            self.pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Malformed<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix.split_to(n));
            if this.prefix.is_empty() {
                this.prefix = bytes::Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Some(p) = &this.park {
            p.read(&buf.filled()[before..]);
        }
        polled
    }
}

impl<IO> Malformed<IO> {
    /// Tells the connection's state what the socket took.
    #[inline]
    fn noted(&mut self, r: Poll<io::Result<usize>>) -> Poll<io::Result<usize>>
    where
        IO: crate::park::ParkIo,
    {
        if let Some(p) = &self.park {
            p.wrote_some(&r);
            if let Some(watch) = &self.watch {
                watch.took(&self.inner, crate::conn_watch::written(&r));
            }
            if r.is_pending() {
                self.waits();
            }
        } else if let (Some(watch), Poll::Ready(Ok(n))) = (&self.watch, &r) {
            watch.socket_took(*n);
        }
        r
    }

    /// A write or flush has to wait, but some of what a TLS stream holds may
    /// have gone out since the last time: the client goes on.
    fn waits(&mut self)
    where
        IO: crate::park::ParkIo,
    {
        if let (Some(p), Some(sent)) = (&self.park, self.inner.sent()) {
            let before = self.sent.replace(sent).unwrap_or(sent);
            p.went_on(sent.wrapping_sub(before));
        }
    }
}

impl<IO: AsyncWrite + Unpin + crate::park::ParkIo> AsyncWrite for Malformed<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(p) = &this.park {
            p.wrote();
            p.sent();
        }
        if !this.pending.is_empty() {
            ready!(this.poll_drain(cx))?;
        }
        if let Some(c) = classify(buf) {
            if !this.service_owns_next() {
                this.replace(&c);
                return Poll::Ready(Ok(buf.len()));
            }
            let r = Pin::new(&mut this.inner).poll_write(cx, buf);
            if matches!(r, Poll::Ready(Ok(_))) {
                this.consumed += 1;
            }
            return this.noted(r);
        }
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.noted(r)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(p) = &this.park {
            p.wrote();
            p.sent();
        }
        if !this.pending.is_empty() {
            ready!(this.poll_drain(cx))?;
        }
        // Only a short write starting like a status line is gathered and
        // checked; every other write goes straight through.
        let first = bufs.iter().find(|b| !b.is_empty());
        let maybe =
            first.is_some_and(|f| f[0] == b'H' && (f.len() < 10 || f.starts_with(b"HTTP/1.1 4")));
        if maybe {
            let mut total = 0usize;
            let mut stack = [0u8; MAX_CANDIDATE];
            for b in bufs {
                let end = total + b.len();
                if end > MAX_CANDIDATE {
                    total = usize::MAX;
                    break;
                }
                stack[total..end].copy_from_slice(b);
                total = end;
            }
            if total != usize::MAX
                && let Some(c) = classify(&stack[..total])
            {
                if !this.service_owns_next() {
                    this.replace(&c);
                    return Poll::Ready(Ok(total));
                }
                let r = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
                if matches!(r, Poll::Ready(Ok(_))) {
                    this.consumed += 1;
                }
                return this.noted(r);
            }
        }
        let r = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.noted(r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = &this.park {
            p.wrote();
        }
        ready!(this.poll_drain(cx))?;
        let flushed = Pin::new(&mut this.inner).poll_flush(cx);
        if let Some(p) = &this.park {
            if let Some(watch) = &this.watch {
                watch.took(&this.inner, 0);
            }
            match &flushed {
                Poll::Ready(Ok(())) => p.flushed(),
                Poll::Ready(Err(_)) => {}
                Poll::Pending => this.waits(),
            }
        }
        flushed
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        // hyper stopped so the connection can be parked: the socket stays open.
        if this.park.as_ref().is_some_and(|p| p.is_parking()) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &[u8] =
        b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\ndate: Sat, 12 Dec 2026 10:00:00 GMT\r\n\r\n";

    /// A full TLS stream: a write has to wait, while `step` of what the
    /// stream holds goes out.
    struct Full {
        gone: u64,
        step: u64,
    }
    impl AsyncWrite for Full {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.gone += self.step;
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl crate::park::ParkIo for Full {
        fn poll_park(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn sent(&self) -> Option<u64> {
            Some(self.gone)
        }
    }

    /// A client is slow only if nothing goes out, not because a write still
    /// waits after some did.
    #[test]
    fn a_waiting_write_that_gets_on_is_progress() {
        for (step, progress) in [(700, true), (0, false)] {
            let park = crate::park::ParkState::new(Arc::default());
            let ctx = ReplyContext {
                conn: Arc::new(crate::proxy::ConnInfo::for_tests()),
                snapshot: Arc::new(ArcSwap::from_pointee(Snapshot::empty())),
            };
            let mut io = Malformed::new(Full { gone: 0, step }, Lookalikes::default(), ctx)
                .parkable(park.clone());
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut write = || Pin::new(&mut io).poll_write(&mut cx, b"more").is_pending();
            assert!(write());
            let before = park.taken();
            assert!(write());
            assert_eq!(park.taken() != before, progress, "{step} at a time");
        }
    }

    #[test]
    fn hyper_answers_match() {
        let c = classify(ANSWER).expect("candidate");
        assert_eq!(c.code, 400);
        assert_eq!(c.status_line, b"HTTP/1.1 400 Bad Request");
        assert_eq!(c.date, Some(&b"Sat, 12 Dec 2026 10:00:00 GMT"[..]));
        for (code, reason) in [
            (414, "URI Too Long"),
            (431, "Request Header Fields Too Large"),
        ] {
            let b = format!("HTTP/1.1 {code} {reason}\r\ncontent-length: 0\r\n\r\n");
            assert_eq!(classify(b.as_bytes()).expect("candidate").code, code);
        }
    }

    #[test]
    fn header_order_and_absence_do_not_matter() {
        let b = b"HTTP/1.1 400 Bad Request\r\ndate: x\r\ncontent-length: 0\r\n\r\n";
        assert!(classify(b).is_some());
        assert!(classify(b"HTTP/1.1 400 Bad Request\r\n\r\n").is_some());
    }

    #[test]
    fn anything_else_is_not_a_candidate() {
        // extra header, duplicate, other length, case variants
        for b in [
            &b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nx-a: b\r\n\r\n"[..],
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\ncontent-length: 0\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\nconnection: close\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\nconnection: keep-alive\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 5\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nDate: x\r\n\r\n",
            b"HTTP/1.1 400 bad request\r\ncontent-length: 0\r\n\r\n",
            b"http/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n",
            b"HTTP/1.0 400 Bad Request\r\ncontent-length: 0\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\ndate: \r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\nbody",
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n\r\n",
            b"",
            b"H",
        ] {
            assert!(classify(b).is_none(), "{:?}", String::from_utf8_lossy(b));
        }
        // split writes: neither half matches
        for cut in 1..ANSWER.len() {
            assert!(classify(&ANSWER[..cut]).is_none(), "prefix {cut}");
            assert!(classify(&ANSWER[cut..]).is_none(), "suffix {cut}");
        }
    }

    #[test]
    fn a_long_write_is_never_a_candidate() {
        let mut b = ANSWER.to_vec();
        let d = b.len() - 4;
        b.splice(d..d, std::iter::repeat_n(b'x', 200));
        assert!(classify(&b).is_none());
    }

    #[test]
    fn lookalike_responses() {
        use http_body_util::Empty;
        let r = |code: u16, h: &[(&str, &str)]| {
            let mut b = http::Response::builder().status(code);
            for (k, v) in h {
                b = b.header(*k, *v);
            }
            b.body(Empty::<bytes::Bytes>::new()).expect("resp")
        };
        assert!(is_lookalike(&r(400, &[])));
        assert!(is_lookalike(&r(
            431,
            &[
                ("content-length", "0"),
                ("connection", "close"),
                ("date", "x")
            ]
        )));
        assert!(!is_lookalike(&r(400, &[("x-a", "b")])));
        assert!(!is_lookalike(&r(400, &[("connection", "keep-alive")])));
        assert!(!is_lookalike(&r(404, &[])));
        assert!(!is_lookalike(&r(400, &[("content-length", "3")])));
        let full = http::Response::builder()
            .status(400)
            .body(http_body_util::Full::new(bytes::Bytes::from("x")))
            .expect("resp");
        assert!(!is_lookalike(&full));
    }
}
