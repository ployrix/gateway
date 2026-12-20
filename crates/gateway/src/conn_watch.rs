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
//! The optional minimum response rate (`limits.min_response_rate`) uses
//! the same hand-outs: the time during which some piece waits for the
//! client is summed, with the bytes the client took, and every 10 seconds
//! of such waiting the rate over them is checked. A trickling reader that
//! takes one piece just before each slow-reader deadline is caught by it.

use crate::client::{Body, BoxError};
use bytes::Bytes;
use http_body::Frame;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct ConnWatch {
    start: Instant,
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
}

/// How much waiting-for-the-client time a rate check looks at.
const RATE_WINDOW_MS: u64 = 10_000;

/// Why a connection's watch fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expiry {
    Idle,
    SlowReader,
    /// Under `min_response_rate`.
    SlowRate,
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
                start: Instant::now(),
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
            })
        })
    }

    /// Whether response pieces are tracked at all.
    fn watches_writes(&self) -> bool {
        self.write_ms.is_some() || self.rate.is_some()
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// A request begins; taken before it is handled, so one dropped half
    /// way (the client gone) is released too.
    pub(crate) fn request(self: &Arc<Self>) -> Busy {
        if self.idle_ms.is_some() {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
        }
        Busy(self.clone())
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

    /// A handed-out piece of `len` bytes is no longer waiting: taken by
    /// the client, or dropped with its body (`taken` false).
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
                    let bytes = self.taken_bytes.swap(0, Ordering::AcqRel);
                    if u128::from(bytes) * 1_000 < u128::from(rate) * u128::from(blocked) {
                        return Expiry::SlowRate;
                    }
                    // A new window.
                    self.blocked_ms.store(0, Ordering::Release);
                    if handed {
                        self.blocked_since.store(now, Ordering::Release);
                    }
                    wait = wait.min(RATE_WINDOW_MS);
                } else if handed {
                    wait = wait.min(RATE_WINDOW_MS - blocked);
                } else {
                    wait = wait.min(RATE_WINDOW_MS / 2);
                }
            }
            if let Some(t) = self.idle_ms {
                if self.in_flight.load(Ordering::Acquire) > 0 {
                    wait = wait.min(t);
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

    /// How long a connection that is closing on its own may take to
    /// finish before it is dropped.
    pub(crate) fn grace(&self) -> Option<Duration> {
        self.write_ms.map(Duration::from_millis)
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
pub(crate) struct ConnBody {
    inner: Body,
    busy: Option<Busy>,
    /// The length of the piece handed out and not yet taken.
    handed: Option<u64>,
    /// The response half of the exchange, for parking (HTTP/1.1 only).
    park: Option<crate::park::OutGuard>,
    /// The body was read to its end.
    ended: bool,
}

impl ConnBody {
    pub(crate) fn new(
        inner: Body,
        busy: Option<Busy>,
        park: Option<crate::park::OutGuard>,
    ) -> Self {
        Self {
            inner,
            busy,
            handed: None,
            park,
            ended: false,
        }
    }
}

impl Drop for ConnBody {
    fn drop(&mut self) {
        if let Some(park) = self.park.take() {
            use http_body::Body as _;
            park.finish(self.ended || self.inner.is_end_stream());
        }
        if let Some(len) = self.handed
            && let Some(busy) = &self.busy
        {
            busy.0.settle(len, false);
        }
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
        if let Some(len) = this.handed.take() {
            busy.0.settle(len, true);
        }
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && busy.0.watches_writes()
            && let Some(d) = frame.data_ref().filter(|d| !d.is_empty())
            && !this.inner.is_end_stream()
        {
            // The last piece is not watched: hyper drops the body once it
            // ends, and from then on the idle timeout's bounded close
            // applies.
            this.handed = Some(d.len() as u64);
            busy.0.hand_out();
        }
        if matches!(polled, Poll::Ready(None)) {
            this.ended = true;
        }
        polled
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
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
}
