//! What one client connection is doing, for the two connection deadlines:
//! the idle timeout (`limits.idle_connection_timeout_ms`: no request in
//! flight for that long) and the slow-reader timeout
//! (`limits.client_write_timeout_ms`: a piece of a response handed to
//! hyper and not taken by the client for that long). Neither is tracked
//! when it is off; with both off a connection has no watch at all.
//!
//! The slow-reader rule works at the response body: hyper asks a body for
//! its next piece only when it has room to write it, so a client that does
//! not read (a full TCP window, or HTTP/2 flow control it never opens)
//! leaves a handed-out piece untaken. Time a body spends waiting for the
//! upstream is not counted: nothing is handed out then.
//!
//! Over HTTP/2 hyper takes far more than it can write: with the windows of
//! a browser, whole answers of every stream at once. What it holds is
//! therefore followed piece by piece until the socket has it ([`Piece`]),
//! and a connection is not idle while such pieces are left.
//!
//! The optional minimum response rate (`limits.min_response_rate`) uses
//! the same hand-outs: the time during which some piece waits for the
//! client is summed, with the bytes the socket took meanwhile, and from 10
//! seconds of such waiting on the rate over them is judged ([`judge`]). A
//! trickling reader that takes one piece just before each slow-reader
//! deadline is caught by it. The bytes are counted at the socket, not piece
//! by piece: a piece can take a slow but honest client longer than that,
//! and a TLS stream takes up to 64 KiB for which its socket has no room.

use crate::client::{Body, BoxError};
use bytes::Bytes;
use http_body::Frame;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

#[derive(Debug)]
pub(crate) struct ConnWatch {
    start_ms: u64,
    idle_ms: Option<u64>,
    write_ms: Option<u64>,
    /// Requests from their head until their response body is sent or
    /// dropped (idle timeout only).
    in_flight: AtomicUsize,
    /// Milliseconds after `start` when the last request ended.
    last_ms: AtomicU64,
    /// Response pieces handed to hyper and not yet taken (slow-reader
    /// timeout only).
    handed: AtomicUsize,
    /// Milliseconds after `start` of the last piece taken, or of the first
    /// hand-out while nothing was outstanding.
    progress_ms: AtomicU64,
    /// Bytes per second; `None`: no rate check.
    rate: Option<u64>,
    /// Bytes the client took in the current rate window.
    taken_bytes: AtomicU64,
    /// Milliseconds of the current window during which something waited
    /// for the client, not counting the stretch going on now.
    blocked_ms: AtomicU64,
    /// When the stretch going on now began (meaningful while `handed`).
    blocked_since: AtomicU64,
    /// HTTP/2 only: pieces that hyper holds and the socket has not taken.
    pieces: AtomicUsize,
    /// HTTP/2: bytes the socket took, and how many of them there were
    /// when a piece last left. Pieces of a stream that the client gives up
    /// go without any: that is no progress. HTTP/1 over TLS: what the
    /// socket had taken when that was last looked at.
    socket: AtomicU64,
    socket_seen: AtomicU64,
}

/// How much waiting-for-the-client time a rate check looks at, at least.
const RATE_WINDOW_MS: u64 = 10_000;

/// How a client does against the minimum rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pace {
    /// It holds the rate: a new window begins.
    Holds,
    /// Behind, but by no more than may be on its way: the window goes on.
    Unclear,
    Slow,
}

/// `bytes` taken in `blocked` ms of waiting, at `rate` bytes per second. The
/// kernel makes room for more only once a good part of its buffer is empty
/// (a third on Linux), so what a client takes shows in bursts: one that
/// reads 3 KB a second can seem to take nothing for half a minute. It may
/// be behind by such a burst: what is due in a minute, 1 MiB at most. (One
/// that takes nothing at all has the write timeout, by default a minute.)
fn judge(rate: u64, bytes: u64, blocked: u64) -> Pace {
    let due = u128::from(rate) * u128::from(blocked) / 1_000;
    let burst = (u128::from(rate) * 60).min(1 << 20);
    match u128::from(bytes) {
        b if b >= due => Pace::Holds,
        b if b + burst >= due => Pace::Unclear,
        _ => Pace::Slow,
    }
}

/// Why a connection's watch fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expiry {
    Idle,
    SlowReader,
    /// Under `min_response_rate`.
    SlowRate,
}

/// How much a write wrote: nothing if it has to wait or failed.
pub(crate) fn written(r: &Poll<std::io::Result<usize>>) -> usize {
    match r {
        Poll::Ready(Ok(n)) => *n,
        _ => 0,
    }
}

fn ms(d: Duration) -> Option<u64> {
    (!d.is_zero()).then(|| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1))
}

impl ConnWatch {
    /// `None` when both timeouts and the rate check are off.
    pub(crate) fn new(idle: Duration, write: Duration, min_rate: u64) -> Option<Arc<Self>> {
        let (idle_ms, write_ms) = (ms(idle), ms(write));
        let rate = (min_rate > 0).then_some(min_rate);
        (idle_ms.is_some() || write_ms.is_some() || rate.is_some()).then(|| {
            Arc::new(Self {
                start_ms: crate::clock::coarse_ms(),
                idle_ms,
                write_ms,
                in_flight: AtomicUsize::new(0),
                last_ms: AtomicU64::new(0),
                handed: AtomicUsize::new(0),
                progress_ms: AtomicU64::new(0),
                rate,
                taken_bytes: AtomicU64::new(0),
                blocked_ms: AtomicU64::new(0),
                blocked_since: AtomicU64::new(0),
                pieces: AtomicUsize::new(0),
                socket: AtomicU64::new(0),
                socket_seen: AtomicU64::new(0),
            })
        })
    }

    /// Whether response pieces are tracked at all.
    fn watches_writes(&self) -> bool {
        self.write_ms.is_some() || self.rate.is_some()
    }

    fn now_ms(&self) -> u64 {
        crate::clock::coarse_ms().saturating_sub(self.start_ms)
    }

    /// A request begins; taken before it is handled, so one dropped half
    /// way (the client gone) is released too.
    pub(crate) fn request(self: &Arc<Self>) -> Busy {
        if self.idle_ms.is_some() {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
        }
        Busy(self.clone())
    }

    /// The next request's head has begun to arrive: the connection is no
    /// longer idle. Called at most once per head, whose own timeout then
    /// bounds it, so a client cannot hold the connection by trickling.
    pub(crate) fn head_begun(&self) {
        if self.idle_ms.is_some() {
            self.last_ms.store(self.now_ms(), Ordering::Release);
        }
    }

    fn hand_out(&self) {
        if self.handed.fetch_add(1, Ordering::AcqRel) == 0 {
            let now = self.now_ms();
            self.progress_ms.store(now, Ordering::Release);
            if self.rate.is_some() {
                self.blocked_since.store(now, Ordering::Release);
            }
        }
    }

    /// A handed-out piece is no longer waiting: taken by the client, or
    /// dropped with its body (`taken` false). `len` of its bytes were not
    /// counted elsewhere.
    fn settle(&self, len: u64, taken: bool) {
        let now = self.now_ms();
        if taken {
            self.progress_ms.store(now, Ordering::Release);
            if self.rate.is_some() {
                self.taken_bytes.fetch_add(len, Ordering::AcqRel);
            }
        }
        if self.handed.fetch_sub(1, Ordering::AcqRel) == 1 && self.rate.is_some() {
            let since = self.blocked_since.load(Ordering::Acquire);
            self.blocked_ms
                .fetch_add(now.saturating_sub(since), Ordering::AcqRel);
        }
    }

    /// HTTP/1: `io` was written `n` bytes, or flushed. Counts what its
    /// socket took for the minimum rate.
    #[inline]
    pub(crate) fn took(&self, io: &impl crate::park::ParkIo, n: usize) {
        if self.rate.is_some() {
            let n = match io.sent() {
                Some(all) => all.wrapping_sub(self.socket.swap(all, Ordering::Relaxed)),
                None => n as u64,
            };
            self.taken_bytes.fetch_add(n, Ordering::AcqRel);
        }
    }

    /// [`Self::took`] counts from here: not the handshake.
    pub(crate) fn counts_from(&self, io: &impl crate::park::ParkIo) {
        self.socket.store(io.sent().unwrap_or(0), Ordering::Relaxed);
    }

    /// The socket took `n` bytes of an HTTP/2 connection.
    #[inline]
    pub(crate) fn socket_took(&self, n: usize) {
        self.socket.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// hyper was given a piece to hold.
    fn piece_out(&self) {
        let first = self.pieces.fetch_add(1, Ordering::AcqRel) == 0;
        if self.watches_writes() {
            self.hand_out();
        } else if first {
            self.progress_ms.store(self.now_ms(), Ordering::Release);
        }
    }

    /// It holds that piece of `len` bytes no longer.
    fn piece_gone(&self, len: u64) {
        let socket = self.socket.load(Ordering::Relaxed);
        let taken = socket.wrapping_sub(self.socket_seen.load(Ordering::Relaxed)) >= len;
        if taken {
            self.socket_seen.store(socket, Ordering::Relaxed);
        }
        if self.watches_writes() {
            self.settle(len, taken);
        } else if taken {
            self.progress_ms.store(self.now_ms(), Ordering::Release);
        }
        if self.idle_ms.is_some() {
            self.last_ms.store(self.now_ms(), Ordering::Release);
        }
        self.pieces.fetch_sub(1, Ordering::AcqRel);
    }

    /// Resolves when a deadline passes. Nothing outstanding for the
    /// slow-reader rule is looked at again after half its timeout; a busy
    /// connection's idle check a full timeout later. So a connection costs
    /// a few timer wakes per period, not one per byte or request.
    pub(crate) async fn expired(&self) -> Expiry {
        loop {
            let now = self.now_ms();
            let mut wait = u64::MAX;
            if let Some(t) = self.write_ms {
                if self.handed.load(Ordering::Acquire) > 0 {
                    let stalled = now.saturating_sub(self.progress_ms.load(Ordering::Acquire));
                    if stalled >= t {
                        return Expiry::SlowReader;
                    }
                    wait = t - stalled;
                } else {
                    wait = (t / 2).max(1);
                }
            }
            if let Some(rate) = self.rate {
                let handed = self.handed.load(Ordering::Acquire) > 0;
                let open = if handed {
                    now.saturating_sub(self.blocked_since.load(Ordering::Acquire))
                } else {
                    0
                };
                let blocked = self.blocked_ms.load(Ordering::Acquire) + open;
                if blocked >= RATE_WINDOW_MS {
                    let bytes = self.taken_bytes.load(Ordering::Acquire);
                    match judge(rate, bytes, blocked) {
                        Pace::Slow => return Expiry::SlowRate,
                        // Nothing changes while nothing is handed out.
                        Pace::Unclear if handed => wait = wait.min(1_000),
                        Pace::Unclear => wait = wait.min(RATE_WINDOW_MS / 2),
                        Pace::Holds => {
                            // A new window.
                            self.taken_bytes.fetch_sub(bytes, Ordering::AcqRel);
                            self.blocked_ms.store(0, Ordering::Release);
                            if handed {
                                self.blocked_since.store(now, Ordering::Release);
                            }
                            wait = wait.min(RATE_WINDOW_MS);
                        }
                    }
                } else if handed {
                    wait = wait.min(RATE_WINDOW_MS - blocked);
                } else {
                    wait = wait.min(RATE_WINDOW_MS / 2);
                }
            }
            if let Some(t) = self.idle_ms {
                if self.in_flight.load(Ordering::Acquire) > 0 {
                    wait = wait.min(t);
                } else if self.pieces.load(Ordering::Acquire) > 0 {
                    // Only ends of answers are left. Where the write timeout
                    // is off, this one bounds a client that takes nothing.
                    let stalled = now.saturating_sub(self.progress_ms.load(Ordering::Acquire));
                    wait = wait.min(match self.write_ms {
                        // Its own rule, above, ends this.
                        Some(_) => t,
                        None if stalled >= t => return Expiry::SlowReader,
                        None => t - stalled,
                    });
                } else {
                    let idle = now.saturating_sub(self.last_ms.load(Ordering::Acquire));
                    if idle >= t {
                        return Expiry::Idle;
                    }
                    wait = wait.min(t - idle);
                }
            }
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
    }

    /// How long the client may take nothing of what is left to send, also
    /// on a connection that is closing: the write timeout, or the idle
    /// timeout where that is off.
    pub(crate) fn patience(&self) -> Option<Duration> {
        self.write_ms.or(self.idle_ms).map(Duration::from_millis)
    }
}

/// The end of an answer while it waits for the client. Its body is gone,
/// and with it the watch on its pieces: for as long as this lives the
/// connection is not idle, and the client has [`ConnWatch::patience`] to
/// take some of what is left, anew each time it does.
#[derive(Debug)]
pub(crate) struct Ending {
    busy: Busy,
    patience: Option<Duration>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Ending {
    pub(crate) fn new(watch: &Arc<ConnWatch>) -> Self {
        let patience = watch.patience();
        // The minimum rate holds for the end of an answer too.
        if watch.rate.is_some() {
            watch.hand_out();
        }
        Self {
            busy: watch.request(),
            patience,
            timer: patience.map(|p| Box::pin(tokio::time::sleep(p))),
        }
    }

    /// The client took some more.
    pub(crate) fn moved(&mut self) {
        let watch = &self.busy.0;
        watch.progress_ms.store(watch.now_ms(), Ordering::Release);
        if let (Some(timer), Some(patience)) = (&mut self.timer, self.patience) {
            timer.as_mut().reset(tokio::time::Instant::now() + patience);
        }
    }

    /// Ready once the client has taken nothing for too long.
    pub(crate) fn poll_late(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match &mut self.timer {
            Some(timer) => timer.as_mut().poll(cx),
            None => Poll::Pending,
        }
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        if self.busy.0.rate.is_some() {
            self.busy.0.settle(0, false);
        }
    }
}

/// Pieces that wait for the client after their body was asked for the next
/// one, and so counts them as taken: until this is dropped the client has as
/// long for them as for a piece the body has handed out.
#[derive(Debug)]
pub(crate) struct Parts(Option<Arc<ConnWatch>>);

impl Parts {
    pub(crate) fn new(watch: &Arc<ConnWatch>) -> Self {
        Self(watch.watches_writes().then(|| {
            watch.hand_out();
            watch.clone()
        }))
    }
}

impl Drop for Parts {
    fn drop(&mut self) {
        if let Some(watch) = &self.0 {
            watch.settle(0, true);
        }
    }
}

/// A piece of an HTTP/2 answer, followed from hyper's hands to the socket.
struct Piece {
    data: Bytes,
    watch: Arc<ConnWatch>,
}

impl Piece {
    fn follow(data: Bytes, watch: &Arc<ConnWatch>) -> Bytes {
        watch.piece_out();
        Bytes::from_owner(Self {
            data,
            watch: watch.clone(),
        })
    }
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        self.watch.piece_gone(self.data.len() as u64);
    }
}

/// One request in flight; ending it stamps the connection's last activity.
#[derive(Debug)]
pub(crate) struct Busy(Arc<ConnWatch>);

impl Drop for Busy {
    fn drop(&mut self) {
        if self.0.idle_ms.is_some() {
            self.0.last_ms.store(self.0.now_ms(), Ordering::Release);
            self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Every response body of a connection, as hyper sees it. Unboxed: the
/// service returns it directly, so a response costs no allocation and no
/// second dynamic call per piece for the watch. Without a watch it only
/// forwards. With one it keeps its request in flight until it is sent or
/// dropped, and reports each data piece handed to hyper until hyper asks
/// for the next one (the client took it).
///
/// A piece longer than [`PIECE`] (a whole answer from the cache is one)
/// goes out in parts: as one it would show nothing of how the client gets
/// on with it, and one that reads slowly but steadily would be taken for
/// one that has stopped.
pub(crate) struct ConnBody {
    inner: Body,
    /// What is left of a longer piece.
    rest: Option<Box<Bytes>>,
    busy: Option<Busy>,
    /// A piece is handed out and not yet taken.
    handed: bool,
    /// The response half of the exchange, for parking (HTTP/1.1 only).
    park: Option<crate::park::OutGuard>,
    /// HTTP/2 only: bytes handed out since the last [`Piece`].
    loose: Option<usize>,
    /// The body was read to its end.
    ended: bool,
}

/// The most that is handed out at once: at the default write timeout a
/// client has to take about 2 KB per second.
const PIECE: usize = 128 * 1024;

/// The same over HTTP/2: what one frame carries. The streams of a
/// connection take turns, so with longer pieces a slow client that reads a
/// hundred answers at once would finish none for a long time.
const H2_PIECE: usize = 16 * 1024;

/// Over HTTP/2, small pieces up to this many bytes in a row are not
/// followed: the time a closing connection has is enough for them.
const LOOSE: usize = 2 * 1024;

impl ConnBody {
    pub(crate) fn new(
        inner: Body,
        busy: Option<Busy>,
        park: Option<crate::park::OutGuard>,
    ) -> Self {
        Self {
            inner,
            rest: None,
            busy,
            handed: false,
            park,
            loose: None,
            ended: false,
        }
    }

    /// For an answer over HTTP/2, see [`Piece`].
    pub(crate) fn over_http2(mut self) -> Self {
        self.loose = Some(0);
        self
    }

    const fn most(&self) -> usize {
        if self.loose.is_some() {
            H2_PIECE
        } else {
            PIECE
        }
    }

    /// Sees to it that the bytes of a piece are counted: when the socket
    /// takes them, those of small pieces over HTTP/2 right away.
    fn follow(&mut self, data: &mut Bytes) {
        let len = data.len();
        let (Some(loose), Some(busy)) = (&mut self.loose, &self.busy) else {
            // ([`ConnWatch::took`].)
            return;
        };
        if *loose + len <= LOOSE {
            *loose += len;
            if busy.0.rate.is_some() {
                busy.0.taken_bytes.fetch_add(len as u64, Ordering::AcqRel);
            }
            return;
        }
        *loose = 0;
        *data = Piece::follow(std::mem::take(data), &busy.0);
    }

    /// The next piece, no longer than [`Self::most`].
    #[inline]
    fn poll_piece(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        use http_body::Body as _;
        if let Some(mut rest) = self.rest.take() {
            let piece = rest.split_to(self.most().min(rest.len()));
            self.rest = (!rest.is_empty()).then_some(rest);
            return Poll::Ready(Some(Ok(Frame::data(piece))));
        }
        let most = self.most();
        let mut polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &mut polled
            && let Some(data) = frame.data_mut().filter(|d| d.len() > most)
        {
            self.rest = Some(Box::new(data.split_off(most)));
            // What a finished body holds (a place in the limits) ends with
            // it, not with the client's reading.
            if self.inner.is_end_stream() {
                self.inner = Body::Empty;
            }
        }
        polled
    }
}

impl Drop for ConnBody {
    fn drop(&mut self) {
        use http_body::Body as _;
        if let Some(park) = self.park.take() {
            park.finish(self.ended || self.is_end_stream());
        }
        if self.handed
            && let Some(busy) = &self.busy
        {
            busy.0.settle(0, false);
        }
    }
}

impl crate::file_body::FileParts for ConnBody {
    #[inline]
    fn file_here(self: Pin<&mut Self>) -> usize {
        #[cfg(feature = "hosting")]
        {
            let this = self.get_mut();
            if let Body::File(file) = &mut this.inner
                && this.rest.is_none()
            {
                // As with pieces: whoever asks for the next has sent the
                // one before.
                if let Some(busy) = &this.busy
                    && std::mem::take(&mut this.handed)
                {
                    busy.0.settle(0, true);
                }
                let here = file.file_here();
                if here > 0
                    && let Some(busy) = this.busy.as_ref().filter(|b| b.0.watches_writes())
                {
                    this.handed = true;
                    busy.0.hand_out();
                }
                return here;
            }
        }
        0
    }

    fn send_file(
        self: Pin<&mut Self>,
        socket: &tokio::net::TcpStream,
        most: usize,
    ) -> std::io::Result<usize> {
        #[cfg(feature = "hosting")]
        if let Body::File(file) = &mut self.get_mut().inner {
            return file.send_file(socket, most);
        }
        #[cfg(not(feature = "hosting"))]
        let _ = (socket, most);
        Ok(0)
    }
}

impl http_body::Body for ConnBody {
    type Data = Bytes;
    type Error = BoxError;

    #[inline]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        let Some(busy) = &this.busy else {
            let polled = Pin::new(&mut this.inner).poll_frame(cx);
            if matches!(polled, Poll::Ready(None)) {
                this.ended = true;
            }
            return polled;
        };
        if std::mem::take(&mut this.handed) {
            busy.0.settle(0, true);
        }
        let mut polled = this.poll_piece(cx);
        if let Poll::Ready(Some(Ok(frame))) = &mut polled
            && let Some(d) = frame.data_mut().filter(|d| !d.is_empty())
        {
            this.follow(d);
            // The last piece is not watched here: the body is dropped once
            // it ends, and [`Ending`] is for it. Over HTTP/2 hyper keeps the
            // body until the client's window lets that piece go.
            if (this.loose.is_some() || !this.is_end_stream())
                && let Some(busy) = this.busy.as_ref().filter(|b| b.0.watches_writes())
            {
                this.handed = true;
                busy.0.hand_out();
            }
        }
        if matches!(polled, Poll::Ready(None)) {
            this.ended = true;
        }
        polled
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.rest.is_none() && self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = self.inner.size_hint();
        if let Some(rest) = &self.rest {
            let left = rest.len() as u64;
            // (The upper end first: it may not be under the lower one.)
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(left));
            }
            hint.set_lower(hint.lower().saturating_add(left));
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_watch_when_both_timeouts_are_off() {
        assert!(ConnWatch::new(Duration::ZERO, Duration::ZERO, 0).is_none());
        assert!(ConnWatch::new(Duration::from_secs(1), Duration::ZERO, 0).is_some());
        assert!(ConnWatch::new(Duration::ZERO, Duration::from_secs(1), 0).is_some());
        assert!(ConnWatch::new(Duration::ZERO, Duration::ZERO, 1).is_some());
    }

    /// The minimum rate is judged over all of the waiting, with room for
    /// what the kernel takes in bursts.
    #[test]
    fn a_pace_is_judged_with_room_for_a_burst() {
        // 1 KB/s asked for.
        assert_eq!(judge(1_000, 10_000, 10_000), Pace::Holds);
        assert_eq!(judge(1_000, 0, 10_000), Pace::Unclear);
        assert_eq!(judge(1_000, 0, 60_000), Pace::Unclear);
        assert_eq!(judge(1_000, 0, 60_001), Pace::Slow);
        // 3 KB/s, seen every 25 s only; half of what is asked for.
        assert_eq!(judge(1_000, 75_000, 25_000), Pace::Holds);
        assert_eq!(judge(1_000, 12_500, 25_000), Pace::Unclear);
        assert_eq!(judge(1_000, 61_000, 122_000), Pace::Slow);
        // The room is 1 MiB at most.
        assert_eq!(judge(1 << 20, 8 << 20, 10_000), Pace::Slow);
        assert_eq!(judge(1 << 20, 9 << 20, 10_000), Pace::Unclear);
        assert_eq!(judge(u64::MAX, u64::MAX, u64::MAX), Pace::Slow);
    }

    /// The end of an answer waits for a client longer than the idle timeout:
    /// the connection sleeps meanwhile.
    #[tokio::test]
    async fn waiting_for_the_client_past_the_idle_timeout_is_no_busy_loop() {
        let watch =
            ConnWatch::new(Duration::from_millis(50), Duration::from_secs(30), 0).expect("one");
        watch.pieces.store(1, Ordering::Release);
        watch.handed.store(1, Ordering::Release);
        let mut polls = 0;
        let mut expired = std::pin::pin!(watch.expired());
        let watched = std::future::poll_fn(|cx| {
            polls += 1;
            expired.as_mut().poll(cx)
        });
        let ended = tokio::time::timeout(Duration::from_millis(400), watched).await;
        assert!(ended.is_err(), "the write timeout is 30 s");
        assert!(polls < 20, "{polls} polls");
    }

    /// Over HTTP/2 the watch follows what hyper holds: the body is gone and
    /// the connection busy until the last piece is; a piece that goes
    /// without the socket having taken it is no progress.
    #[test]
    fn http2_pieces_are_followed_to_the_socket() {
        use http_body::Body as _;
        let watch = ConnWatch::new(Duration::from_secs(1), Duration::from_secs(1), 1).expect("one");
        let full = crate::client::full(vec![b'x'; H2_PIECE * 2 + 7]);
        let mut body = ConnBody::new(full, Some(watch.request()), None).over_http2();
        let handed = || watch.handed.load(Ordering::Acquire);
        let pieces = || watch.pieces.load(Ordering::Acquire);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut held = Vec::new();
        while !body.is_end_stream() {
            let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
                panic!("a piece is there");
            };
            held.push(frame.into_data().expect("data"));
        }
        let sizes: Vec<usize> = held.iter().map(Bytes::len).collect();
        assert_eq!(sizes, [H2_PIECE, H2_PIECE, 7]);
        drop(body);
        assert_eq!(watch.in_flight.load(Ordering::Acquire), 0);
        assert_eq!(
            (handed(), pieces()),
            (2, 2),
            "the short end is not followed"
        );

        let bytes = || watch.taken_bytes.load(Ordering::Acquire);
        let short = bytes();
        // One is cut in two on its way; it goes when both halves have.
        let first = held.remove(0);
        let half = first.slice(..10);
        drop(first);
        assert_eq!(pieces(), 2);
        watch.socket_took(H2_PIECE + 9);
        drop(half);
        assert_eq!((handed(), pieces()), (1, 1));
        assert_eq!(bytes(), short + H2_PIECE as u64);
        // The other is thrown away.
        held.clear();
        assert_eq!((handed(), pieces()), (0, 0));
        assert_eq!(bytes(), short + H2_PIECE as u64);
    }

    /// A long answer in one piece is handed out in parts, each watched but
    /// the last; its length and its bytes stay the same.
    #[test]
    fn a_long_piece_goes_out_in_parts() {
        use http_body::Body as _;
        let whole: Vec<u8> = (0..PIECE * 2 + 7).map(|i| (i % 251) as u8).collect();
        let watch = ConnWatch::new(Duration::ZERO, Duration::from_secs(1), 0).expect("a watch");
        let full = crate::client::full(whole.clone());
        let mut body = ConnBody::new(full, Some(watch.request()), None);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (mut got, mut parts) = (Vec::new(), Vec::new());
        while !body.is_end_stream() {
            let left = (whole.len() - got.len()) as u64;
            assert_eq!(body.size_hint().exact(), Some(left));
            let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
                panic!("a piece is there");
            };
            let data = frame.into_data().expect("data");
            parts.push(data.len());
            got.extend_from_slice(&data);
            let waits = watch.handed.load(Ordering::Acquire);
            assert_eq!(waits, usize::from(!body.is_end_stream()));
        }
        assert_eq!(parts, [PIECE, PIECE, 7]);
        assert!(got == whole);
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }
}
