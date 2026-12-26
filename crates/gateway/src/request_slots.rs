//! Where requests are served.
//!
//! What serves a request is a large future: every wait on the way to an
//! application and back keeps its variables in it. As a value it is copied
//! whenever it is handed on, into a box or into the task of an HTTP/2
//! stream, and that takes longer than reading the request does. So here it
//! stays where it is. A slot is one future that serves request after
//! request and waits in between: a request goes in and its answer comes
//! out, and nothing else is moved.
//!
//! Slots are the thread's, not a connection's, and the one used last is
//! taken first: with many connections open, a request then starts in memory
//! that is still in the processor's cache.

use std::any::Any;
use std::cell::RefCell;
use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

/// A kind of request, and how one is served.
pub(crate) trait Serve: 'static {
    type Request: Send + 'static;
    type Answer: Send + 'static;

    fn serve(request: Self::Request) -> impl Future<Output = Self::Answer> + Send;
}

/// Most free slots of a kind that a thread keeps.
const MOST_FREE: usize = 256;

/// What goes into a slot, and what comes out.
struct Desk<S: Serve> {
    request: Option<S::Request>,
    answer: Option<S::Answer>,
}

type Shared<S> = Arc<Mutex<Desk<S>>>;

fn lock<S: Serve>(desk: &Shared<S>) -> MutexGuard<'_, Desk<S>> {
    desk.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Slot<S: Serve> {
    desk: Shared<S>,
    /// Never ends; waits while there is no request.
    serving: Pin<Box<dyn Future<Output = Infallible> + Send>>,
}

impl<S: Serve> Slot<S> {
    fn new() -> Self {
        let desk: Shared<S> = Arc::new(Mutex::new(Desk {
            request: None,
            answer: None,
        }));
        let serving = Box::pin(serving::<S>(desk.clone()));
        Self { desk, serving }
    }
}

async fn serving<S: Serve>(desk: Shared<S>) -> Infallible {
    loop {
        let request = poll_fn(|_| {
            // (No waker is kept: who puts a request here polls next.)
            lock(&desk)
                .request
                .take()
                .map_or(Poll::Pending, Poll::Ready)
        })
        .await;
        let answer = S::serve(request).await;
        lock(&desk).answer = Some(answer);
    }
}

/// The free slots of one kind.
trait Free {
    fn slots(&mut self) -> &mut dyn Any;
    fn shrink(&mut self, by: usize);
}

impl<S: Serve> Free for Vec<Slot<S>> {
    fn slots(&mut self) -> &mut dyn Any {
        self
    }

    fn shrink(&mut self, by: usize) {
        self.truncate(self.len().saturating_sub(by));
    }
}

thread_local! {
    /// This thread's free slots, a list for every kind.
    static FREE: RefCell<Vec<Box<dyn Free>>> = const { RefCell::new(Vec::new()) };
}

fn with_free<S: Serve, R>(f: impl FnOnce(&mut Vec<Slot<S>>) -> R) -> Option<R> {
    FREE.with_borrow_mut(|kinds| {
        let at = kinds
            .iter_mut()
            .position(|k| k.slots().is::<Vec<Slot<S>>>())
            .unwrap_or_else(|| {
                kinds.push(Box::new(Vec::<Slot<S>>::new()));
                kinds.len() - 1
            });
        kinds[at].slots().downcast_mut().map(f)
    })
}

/// The answer to `request`, which is served as this is polled.
pub(crate) fn serve<S: Serve>(request: S::Request) -> Served<S> {
    let slot = with_free::<S, _>(Vec::pop)
        .flatten()
        .unwrap_or_else(Slot::new);
    lock(&slot.desk).request = Some(request);
    Served(Some(slot))
}

/// Connections went to rest, or are gone: as many free slots of the thread
/// go with them, so that what a burst left behind is not kept for good.
pub(crate) fn drop_free(slots: usize) {
    // (Also from what a thread that ends lets go of last.)
    let _ = FREE.try_with(|kinds| {
        for kind in kinds.borrow_mut().iter_mut() {
            kind.shrink(slots);
        }
    });
}

/// A request that is being served. Dropped before it has given its answer,
/// it takes its slot along, and with that all the request had begun.
pub(crate) struct Served<S: Serve>(Option<Slot<S>>);

impl<S: Serve> Future for Served<S> {
    type Output = S::Answer;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<S::Answer> {
        let Some(slot) = &mut self.0 else {
            return Poll::Pending;
        };
        match slot.serving.as_mut().poll(cx) {
            Poll::Pending => {}
            Poll::Ready(never) => match never {},
        }
        let answer = lock(&slot.desk).answer.take();
        if answer.is_some()
            && let Some(slot) = self.0.take()
        {
            with_free::<S, _>(|free| {
                if free.len() < MOST_FREE {
                    free.push(slot);
                }
            });
        }
        answer.map_or(Poll::Pending, Poll::Ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    /// Says when it is let go of.
    struct Held(Arc<AtomicUsize>);

    impl Held {
        fn new(open: &Arc<AtomicUsize>) -> Self {
            open.fetch_add(1, Ordering::SeqCst);
            Self(open.clone())
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Doubles a number once it is told to.
    struct Doubles;

    impl Serve for Doubles {
        type Request = (u32, Option<oneshot::Receiver<()>>, Held);
        type Answer = u32;

        async fn serve((n, told, _held): Self::Request) -> u32 {
            if let Some(told) = told {
                let _ = told.await;
            }
            n * 2
        }
    }

    struct Says;

    impl Serve for Says {
        type Request = &'static str;
        type Answer = String;

        async fn serve(what: &'static str) -> String {
            tokio::task::yield_now().await;
            what.to_owned()
        }
    }

    /// The answer. A slot that is used again too early never has one.
    async fn answer<S: Serve>(served: Served<S>) -> S::Answer {
        let long = std::time::Duration::from_secs(10);
        let answered = tokio::time::timeout(long, served).await;
        answered.expect("an answer in time")
    }

    fn waits<S: Serve>(served: &mut Served<S>) -> bool {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(served).poll(&mut cx).is_pending()
    }

    fn free<S: Serve>() -> usize {
        with_free::<S, _>(|f| f.len()).unwrap_or(0)
    }

    #[tokio::test]
    async fn every_request_gets_its_own_answer() {
        let open = Arc::new(AtomicUsize::new(0));
        assert_eq!(
            answer(serve::<Doubles>((1, None, Held::new(&open)))).await,
            2
        );
        assert_eq!(free::<Doubles>(), 1);
        // The same slot again, and nothing of the request before is in it.
        assert_eq!(
            answer(serve::<Doubles>((2, None, Held::new(&open)))).await,
            4
        );
        assert_eq!((free::<Doubles>(), open.load(Ordering::SeqCst)), (1, 0));

        // Several at once, answered in another order than they came.
        let (one, told_one) = oneshot::channel();
        let (two, told_two) = oneshot::channel();
        let mut first = serve::<Doubles>((10, Some(told_one), Held::new(&open)));
        let mut second = serve::<Doubles>((20, Some(told_two), Held::new(&open)));
        assert!(waits(&mut first));
        assert!(waits(&mut second));
        assert_eq!(open.load(Ordering::SeqCst), 2);
        let _ = two.send(());
        assert_eq!(answer(second).await, 40);
        assert_eq!(open.load(Ordering::SeqCst), 1);
        let _ = one.send(());
        assert_eq!(answer(first).await, 20);
        assert_eq!((free::<Doubles>(), open.load(Ordering::SeqCst)), (2, 0));
    }

    #[tokio::test]
    async fn a_request_that_is_given_up_lets_go_of_everything() {
        let open = Arc::new(AtomicUsize::new(0));
        let (_told, wait) = oneshot::channel();
        let mut given_up = serve::<Doubles>((1, Some(wait), Held::new(&open)));
        assert!(waits(&mut given_up));
        drop(given_up);
        assert_eq!((free::<Doubles>(), open.load(Ordering::SeqCst)), (0, 0));
        // One nobody ever looked at, too.
        drop(serve::<Doubles>((1, None, Held::new(&open))));
        assert_eq!((free::<Doubles>(), open.load(Ordering::SeqCst)), (0, 0));
        assert_eq!(
            answer(serve::<Doubles>((3, None, Held::new(&open)))).await,
            6
        );
    }

    #[tokio::test]
    async fn kinds_do_not_share_and_free_slots_go() {
        let open = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            assert_eq!(
                answer(serve::<Doubles>((4, None, Held::new(&open)))).await,
                8
            );
            assert_eq!(answer(serve::<Says>("a")).await, "a");
        }
        assert_eq!((free::<Doubles>(), free::<Says>()), (1, 1));
        let many: Vec<_> = (0..MOST_FREE + 9).map(|_| serve::<Says>("b")).collect();
        for one in many {
            assert_eq!(answer(one).await, "b");
        }
        assert_eq!(free::<Says>(), MOST_FREE);
        drop_free(6);
        assert_eq!((free::<Doubles>(), free::<Says>()), (0, MOST_FREE - 6));
        drop_free(MOST_FREE);
        assert_eq!((free::<Doubles>(), free::<Says>()), (0, 0));
    }
}
