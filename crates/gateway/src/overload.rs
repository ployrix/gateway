//! Concurrency gates: how many requests (or connections) one thing may
//! have at once, with an optional bounded queue in front.
//!
//! A gate is a counter and a limit, both atomics, so the limit can change
//! while the gate is in use (a reload never drops what is in flight) and
//! the way in is a compare-and-swap, not a lock. A request that has to
//! wait waits in its own connection's task on a [`Notify`]: there is no
//! task, timer wheel entry or allocation per queued request beyond the
//! future the connection already polls. Gates that are off are not built
//! at all, so the request path then pays nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// Why a gate turned a request away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// At the limit and the queue is full (or there is none).
    Full,
    /// Waited in the queue for its whole timeout.
    Timeout,
}

#[derive(Debug, Default)]
pub struct Gate {
    count: AtomicUsize,
    /// 0: no limit (counted all the same, so a limit set later is exact).
    max: AtomicUsize,
    queued: AtomicUsize,
    max_queue: AtomicUsize,
    queue_timeout_ms: AtomicU64,
    notify: Notify,
}

impl Gate {
    pub(crate) fn new(max: usize, max_queue: usize, queue_timeout: Duration) -> Arc<Self> {
        let g = Arc::new(Self::default());
        g.set(max, max_queue, queue_timeout);
        g
    }

    /// Changes the limits in place. Raising the limit wakes the waiters;
    /// lowering it admits nobody new until enough have left.
    pub(crate) fn set(&self, max: usize, max_queue: usize, queue_timeout: Duration) {
        let old = self.max.swap(max, Ordering::AcqRel);
        self.max_queue.store(max_queue, Ordering::Release);
        self.queue_timeout_ms.store(
            u64::try_from(queue_timeout.as_millis()).unwrap_or(u64::MAX),
            Ordering::Release,
        );
        if max == 0 || (old != 0 && max > old) {
            self.notify.notify_waiters();
        }
    }

    #[cfg_attr(not(feature = "http3"), allow(dead_code))] // HTTP/3 accept loop
    pub(crate) fn max(&self) -> usize {
        self.max.load(Ordering::Acquire)
    }

    /// Held now.
    pub(crate) fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// The queue's timeout, for `Retry-After`.
    pub(crate) fn queue_timeout(&self) -> Duration {
        Duration::from_millis(self.queue_timeout_ms.load(Ordering::Acquire))
    }

    fn try_take(&self) -> bool {
        let max = self.max.load(Ordering::Acquire);
        if max == 0 {
            self.count.fetch_add(1, Ordering::SeqCst);
            return true;
        }
        bounded_inc(&self.count, max)
    }

    /// A place now, or `None`, without queueing.
    pub(crate) fn try_enter(self: &Arc<Self>) -> Option<Permit> {
        self.try_take().then(|| Permit(self.clone()))
    }

    /// The same for what is cheap to fake, a UDP client: a quarter of the
    /// places stays for others, and one of two or three.
    pub(crate) fn try_enter_modestly(self: &Arc<Self>) -> Option<Permit> {
        let taken = match self.modest_share() {
            None => self.try_take(),
            Some(most) => bounded_inc(&self.count, most),
        };
        taken.then(|| Permit(self.clone()))
    }

    /// The most that [`Self::try_enter_modestly`] gives, if there is a limit.
    pub(crate) fn modest_share(&self) -> Option<usize> {
        let max = self.max.load(Ordering::Acquire);
        (max != 0).then(|| max - (max / 4).max(usize::from(max > 1)))
    }

    /// A place now, or after waiting in the queue for at most its
    /// timeout. The wait ends early when the future is dropped (the client
    /// left), which also leaves the queue.
    pub(crate) async fn enter(self: &Arc<Self>) -> Result<Permit, Refused> {
        if let Some(p) = self.try_enter() {
            return Ok(p);
        }
        let max_queue = self.max_queue.load(Ordering::Acquire);
        if !bounded_inc(&self.queued, max_queue) {
            return Err(Refused::Full);
        }
        let _leave = Queued(self);
        let deadline = tokio::time::Instant::now() + self.queue_timeout();
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Registered before the second look, so a place freed between
            // the look and the wait still wakes this request.
            notified.as_mut().enable();
            if let Some(p) = self.try_enter() {
                return Ok(p);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.try_enter().ok_or(Refused::Timeout);
            }
        }
    }

    /// Waits without a timeout or queue bound (accept loops: the waiting
    /// is the backpressure, and only one task waits per listening socket).
    /// The future may be dropped while it waits (a listener stopped or
    /// replaced): the queue count is given back however it ends.
    pub(crate) async fn wait(self: &Arc<Self>) -> Permit {
        if let Some(p) = self.try_enter() {
            return p;
        }
        // SeqCst with the load in `Permit::drop`: either this waiter sees
        // the freed place or the dropper sees the waiter (no missed wake).
        self.queued.fetch_add(1, Ordering::SeqCst);
        let _leave = Queued(self);
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(p) = self.try_enter() {
                return p;
            }
            notified.await;
        }
    }

    /// Requests waiting for a place right now.
    pub(crate) fn queued(&self) -> usize {
        self.queued.load(Ordering::SeqCst)
    }
}

/// The gates of a running gateway by key (`route:<tenant>\0<id>`, ...),
/// kept across reloads so a reload neither resets what is in flight nor
/// lets a second batch in beside it. Only `Snapshot::compile` uses the
/// lock; requests hold the gate itself.
#[derive(Debug, Default)]
pub struct Gates {
    gates: std::sync::Mutex<std::collections::HashMap<String, Arc<Gate>>>,
}

impl Gates {
    /// The gate for `key` with `limit` applied, made on first use.
    pub(crate) fn get(
        &self,
        key: String,
        limit: ployrix_gateway_config::Concurrency,
        keep: &mut std::collections::HashSet<String>,
    ) -> Arc<Gate> {
        let (max, queue, timeout) = (
            limit.max as usize,
            limit.max_queue as usize,
            Duration::from_millis(limit.queue_timeout_ms),
        );
        let mut m = self
            .gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keep.insert(key.clone());
        let g = m.entry(key).or_default().clone();
        g.set(max, queue, timeout);
        g
    }

    /// Forgets gates no longer configured. Requests holding one keep it
    /// until they finish.
    pub(crate) fn retain(&self, keep: &std::collections::HashSet<String>) {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| keep.contains(k));
    }

    /// Requests waiting in any gate's queue right now.
    pub(crate) fn queued(&self) -> usize {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|g| g.queued())
            .sum()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.gates.lock().map_or(0, |m| m.len())
    }
}

/// Adds one to `n` unless it is at `max` already.
/// SeqCst: a waiter's queue increment and its look at the count, and a
/// dropper's count decrement and its look at the queue, form the
/// store-buffer pattern; with weaker orderings both could read the old
/// value and the waiter would miss its wake-up.
fn bounded_inc(n: &AtomicUsize, max: usize) -> bool {
    let mut cur = n.load(Ordering::SeqCst);
    while cur < max {
        match n.compare_exchange_weak(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
    false
}

/// Leaves the queue however the wait ends.
struct Queued<'a>(&'a Gate);

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.queued.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One place in a gate; given back on drop.
#[derive(Debug)]
pub(crate) struct Permit(Arc<Gate>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, Ordering::SeqCst);
        // Nobody waits in the common case: one load, no wake-up. SeqCst:
        // see `bounded_inc`.
        if self.0.queued.load(Ordering::SeqCst) > 0 {
            self.0.notify.notify_one();
        }
    }
}

/// The places an upgraded tunnel (WebSocket) keeps until it closes. The
/// tunnel is started below the route's handling, which took the route's
/// and the tenant's places: the 101 carries this to it, and the tunnel task
/// holds the other clone. Whichever is dropped last gives the places back.
#[derive(Debug, Clone, Default)]
pub(crate) struct TunnelHold(Arc<std::sync::Mutex<Vec<Permit>>>);

impl TunnelHold {
    pub(crate) fn keep(&self, p: Option<Permit>) {
        if let Some(p) = p {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(p);
        }
    }
}

/// A response body that holds places until it is sent or dropped. Built
/// only for requests that took one, so routes without limits pay nothing.
pub(crate) struct HeldBody<T> {
    pub(crate) inner: crate::client::Body,
    pub(crate) _held: T,
}

impl<T: Send + Unpin + 'static> http_body::Body for HeldBody<T> {
    type Data = bytes::Bytes;
    type Error = crate::client::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// The answer to a request refused for overload: 503 with `Retry-After`
/// (the gateway's error page applies), counted under `kind`.
pub(crate) fn refused(
    metrics: &crate::metrics::Metrics,
    kind: &'static str,
    retry: Duration,
) -> http::Response<crate::client::Body> {
    metrics.overloaded(kind);
    let mut r = crate::proxy::status(http::StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut()
        .insert(http::header::RETRY_AFTER, retry_after(retry));
    crate::recent::because(r, kind)
}

/// `Retry-After` in whole seconds for a refusal after `waited`: at least
/// one second.
pub(crate) fn retry_after(waited: Duration) -> http::HeaderValue {
    let s = waited.as_secs() + u64::from(waited.subsec_nanos() > 0);
    http::HeaderValue::from(s.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_counts_and_releases() {
        let g = Gate::new(2, 0, Duration::ZERO);
        let a = g.try_enter().expect("first");
        let _b = g.try_enter().expect("second");
        assert!(g.try_enter().is_none());
        drop(a);
        assert!(g.try_enter().is_some());
    }

    #[test]
    fn zero_is_unlimited_but_counted() {
        let g = Gate::new(0, 0, Duration::ZERO);
        let held: Vec<_> = (0..100).map(|_| g.try_enter().expect("open")).collect();
        assert_eq!(g.count(), 100);
        g.set(50, 0, Duration::ZERO);
        assert!(
            g.try_enter().is_none(),
            "a limit set later sees what is held"
        );
        drop(held);
        assert_eq!(g.count(), 0);
    }

    #[tokio::test]
    async fn queue_is_bounded_and_times_out() {
        let g = Gate::new(1, 1, Duration::from_millis(50));
        let _held = g.try_enter().expect("first");
        let g2 = g.clone();
        let waiter = tokio::spawn(async move { g2.enter().await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(10)).await;
        // The queue holds one: a second waiter is refused at once.
        assert_eq!(g.enter().await.err(), Some(Refused::Full));
        assert_eq!(
            waiter.await.expect("task").err(),
            Some(Refused::Timeout),
            "nobody left: the waiter times out"
        );
    }

    #[tokio::test]
    async fn a_released_place_goes_to_the_waiter() {
        let g = Gate::new(1, 4, Duration::from_secs(5));
        let held = g.try_enter().expect("first");
        let g2 = g.clone();
        let waiter = tokio::spawn(async move { g2.enter().await.is_ok() });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(held);
        let started = std::time::Instant::now();
        assert!(waiter.await.expect("task"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn raising_the_limit_wakes_waiters() {
        let g = Gate::new(1, 4, Duration::from_secs(5));
        let _held = g.try_enter().expect("first");
        let g2 = g.clone();
        let waiter = tokio::spawn(async move { g2.wait().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        g.set(2, 4, Duration::from_secs(5));
        let p = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("woken")
            .expect("task");
        assert_eq!(g.count(), 2);
        drop(p);
    }

    #[tokio::test]
    async fn a_dropped_wait_leaves_the_queue() {
        let g = Gate::new(1, 0, Duration::ZERO);
        let held = g.try_enter().expect("first");
        let waiting = tokio::time::timeout(Duration::from_millis(20), g.wait()).await;
        assert!(waiting.is_err(), "the gate is full");
        assert_eq!(g.queued(), 0, "the dropped wait left the queue");
        drop(held);
        let p = tokio::time::timeout(Duration::from_secs(1), g.wait())
            .await
            .expect("a free place");
        assert_eq!(g.queued(), 0);
        drop(p);
    }

    #[test]
    fn gates_survive_a_reload_with_their_count() {
        let gates = Gates::default();
        let limit = |max| ployrix_gateway_config::Concurrency {
            max,
            max_queue: 0,
            queue_timeout_ms: 1,
        };
        let mut keep = std::collections::HashSet::new();
        let g = gates.get("route:a".into(), limit(2), &mut keep);
        let _p = g.try_enter().expect("place");
        let mut keep = std::collections::HashSet::new();
        let again = gates.get("route:a".into(), limit(1), &mut keep);
        assert!(Arc::ptr_eq(&g, &again));
        assert!(
            again.try_enter().is_none(),
            "the lowered limit counts what is held"
        );
        gates.retain(&std::collections::HashSet::new());
        assert_eq!(gates.len(), 0);
    }

    #[test]
    fn retry_after_rounds_up() {
        assert_eq!(retry_after(Duration::ZERO), "1");
        assert_eq!(retry_after(Duration::from_millis(1_500)), "2");
        assert_eq!(retry_after(Duration::from_secs(3)), "3");
    }
}
