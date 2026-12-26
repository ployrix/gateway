//! HTTP/2 clients that ask and take it back at once ("rapid reset",
//! CVE-2023-44487). A stream that is reset no longer counts as concurrent,
//! so the limit on those does not bound how many requests, each with its
//! work and its connection to the application, a client can start. h2
//! itself bounds only the streams that are reset before it hands them on.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How many requests one connection may take back in a row of [`WINDOW`],
/// if that is more than half of what it asks; and at once, whatever else it
/// asks, with [`PER_SECOND`] more as time goes by. A browser that is
/// quicker than its pages (a map being dragged) comes near neither for
/// long, and loses nothing: it is told to go on over a new connection.
const MOST: u32 = 200;
/// Cheap requests that are answered do not buy more than this.
const PER_SECOND: u32 = 50;
/// Requests after which the counting starts anew.
const WINDOW: u32 = 1_000;
/// A request taken back later than this was wanted.
const AT_ONCE: Duration = Duration::from_secs(1);

/// The requests one HTTP/2 connection took back.
#[derive(Debug, Default)]
pub(crate) struct Resets {
    asked: AtomicU32,
    taken_back: AtomicU32,
    /// Those of the last seconds: how many, less [`PER_SECOND`], and when
    /// that was worked out.
    recent: Mutex<Option<(f64, Instant)>>,
    limit: tokio::sync::Notify,
    /// Requests without an answer now, and the most there were.
    open: AtomicU32,
    most_open: AtomicU32,
}

/// A request without an answer so far.
#[derive(Debug)]
pub(crate) struct Unanswered {
    of: Arc<Resets>,
    since: Instant,
    answered: bool,
}

impl Resets {
    pub(crate) fn asked(self: &Arc<Self>) -> Unanswered {
        if self.asked.fetch_add(1, Ordering::Relaxed) >= WINDOW {
            self.start_anew();
        }
        let open = self.open.fetch_add(1, Ordering::Relaxed) + 1;
        self.most_open.fetch_max(open, Ordering::Relaxed);
        Unanswered {
            of: self.clone(),
            since: Instant::now(),
            answered: false,
        }
    }

    /// Resolves when the client has taken back too many, each time anew.
    pub(crate) async fn too_many(&self) {
        self.limit.notified().await;
    }

    /// The most requests that waited for their answers together.
    pub(crate) fn most_at_once(&self) -> usize {
        self.most_open.load(Ordering::Relaxed) as usize
    }

    fn start_anew(&self) {
        self.asked.store(0, Ordering::Relaxed);
        self.taken_back.store(0, Ordering::Relaxed);
    }

    fn took_back(&self, now: Instant) {
        let n = self.taken_back.fetch_add(1, Ordering::Relaxed) + 1;
        let most = n >= MOST && n.saturating_mul(2) > self.asked.load(Ordering::Relaxed);
        if self.burst(now) || most {
            self.start_anew();
            self.limit.notify_one();
        }
    }

    /// One more was taken back; whether that is too many in a short time.
    fn burst(&self, now: Instant) -> bool {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        let (held, at) = recent.unwrap_or((0.0, now));
        let gone = now.saturating_duration_since(at).as_secs_f64() * f64::from(PER_SECOND);
        let held = (held - gone).max(0.0) + 1.0;
        let over = held >= f64::from(MOST);
        *recent = (!over).then_some((held, now));
        over
    }
}

impl Unanswered {
    pub(crate) fn answered(mut self) {
        self.answered = true;
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        self.of.open.fetch_sub(1, Ordering::Relaxed);
        let now = Instant::now();
        if !self.answered && now.saturating_duration_since(self.since) < AT_ONCE {
            self.of.took_back(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn met(resets: &Resets) -> bool {
        use std::future::Future;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::pin!(resets.too_many()).poll(&mut cx).is_ready()
    }

    /// `each` requests of ten are taken back, `asked` in all, so many a
    /// second.
    fn after(asked: u32, each: u32, per_second: u32) -> bool {
        let resets = Arc::new(Resets::default());
        let began = Instant::now();
        for i in 0..asked {
            resets.asked().answered();
            if i % 10 < each {
                resets.took_back(began + Duration::from_secs(1) * i / per_second);
            }
        }
        met(&resets)
    }

    #[test]
    fn only_a_client_that_takes_back_most_of_it_is_stopped() {
        assert!(!after(199, 10, 100));
        assert!(after(200, 10, 40));
        assert!(after(WINDOW, 6, 80));
        // A map being dragged for hours.
        assert!(!after(100 * WINDOW, 4, 120));
        assert!(!after(100 * WINDOW, 0, 100_000));
    }

    #[test]
    fn requests_at_once_are_counted() {
        let resets = Arc::new(Resets::default());
        resets.asked().answered();
        resets.asked().answered();
        assert_eq!(resets.most_at_once(), 1);
        let (a, b) = (resets.asked(), resets.asked());
        drop(a);
        b.answered();
        resets.asked().answered();
        assert_eq!(resets.most_at_once(), 2);
    }

    /// Requests that are answered in between buy nothing.
    #[test]
    fn many_at_once_are_too_many_whatever_else_is_asked() {
        assert!(after(5 * MOST, 4, 5_000));
        assert!(after(40 * MOST, 1, 1_000));
        assert!(!after(40 * MOST, 1, 400));
    }

    #[test]
    fn a_request_given_up_counts_and_an_answered_one_does_not() {
        let resets = Arc::new(Resets::default());
        for _ in 0..2 * MOST {
            resets.asked().answered();
        }
        assert!(!met(&resets));
        for _ in 0..MOST + 20 {
            drop(resets.asked());
        }
        assert!(met(&resets));
    }

    #[test]
    fn a_request_given_up_late_does_not_count() {
        let resets = Arc::new(Resets::default());
        for _ in 0..2 * MOST {
            let mut request = resets.asked();
            let Some(before) = request.since.checked_sub(AT_ONCE) else {
                return;
            };
            request.since = before;
        }
        assert!(!met(&resets));
    }
}
