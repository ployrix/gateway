//! Connection workers: one single-threaded runtime per core for client
//! connections.
//!
//! On the shared multi-threaded runtime a worker holds 256 ready tasks in
//! its own queue and pushes the rest to a queue all workers share, which a
//! busy worker reads once in some tens of polls. With far more busy
//! connections than its queue holds, the ones in its queue are served again
//! and again while the others wait: measured at 1024 saturated connections
//! on one core, p50 3 ms and p99 171 ms (NGINX: 12 and 18 ms). Reading the
//! shared queue at every poll is no cure: it then starves the worker's own
//! queue instead (requests that hang for seconds).
//!
//! A single-threaded runtime has one queue and serves it in order. A
//! connection is given to a worker when it is accepted and stays there, so
//! every connection waits its turn and nothing is stolen between cores.
//! Everything that is not a client connection stays on the shared runtime.
//!
//! On Linux each worker accepts for itself, from a socket of its own on the
//! listener's address (`SO_REUSEPORT`): a new connection is served where it
//! arrived, without waking another thread. The kernel spreads connections
//! by a hash of their addresses, which is uneven for few of them, so a
//! worker that holds more than another gives the new one away. Elsewhere
//! one task on the shared runtime accepts and hands out in turn.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::sync::watch;

/// `GATEWAY_CONNECTION_WORKERS`: how many workers serve client connections
/// (0: none, the accepting runtime serves them). `None` when unset or not a
/// number.
pub fn configured() -> Option<usize> {
    std::env::var("GATEWAY_CONNECTION_WORKERS")
        .ok()?
        .parse::<usize>()
        .ok()
        .map(|n| n.min(1024))
}

/// The workers of a gateway. Empty until [`Workers::start`]: connections
/// are then served on the runtime that accepted them.
#[derive(Debug, Default)]
pub struct Workers {
    workers: OnceLock<Box<[Worker]>>,
    next: AtomicUsize,
    /// Set once they are to end.
    end: watch::Sender<bool>,
}

/// One worker. On a cache line of its own: its count changes with every
/// connection it opens and closes.
#[derive(Debug)]
#[repr(align(128))]
struct Worker {
    runtime: Handle,
    /// Connections it serves now.
    open: Arc<AtomicUsize>,
    thread: JoinHandle<()>,
}

/// A connection counted for its worker.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(open: &Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::Relaxed);
        Self(open.clone())
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Whether a worker with `own` open connections gives a new one to a
/// worker with `other`: at a difference that is felt. Giving away costs
/// more than a short connection that stays.
fn gives_away(own: usize, other: usize) -> bool {
    own > other + 1 + own / 8
}

impl Workers {
    /// Starts `count` worker threads, once; later calls change nothing.
    /// The threads live until [`Workers::end`], or as long as the process.
    pub fn start(&self, count: usize) -> std::io::Result<()> {
        if count == 0 || self.workers.get().is_some() {
            return Ok(());
        }
        let mut workers = Vec::with_capacity(count);
        for i in 0..count {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let mut end = self.end.subscribe();
            let thread = std::thread::Builder::new()
                .name(format!("gw-conn-{i}"))
                .spawn(move || {
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => {
                            let _ = tx.send(Ok(rt.handle().clone()));
                            rt.block_on(async {
                                if end.wait_for(|end| *end).await.is_err() {
                                    // (Nobody is left who could say so.)
                                    std::future::pending::<()>().await;
                                }
                            });
                            // What it serves is dropped here. A file that is
                            // being read is not waited for.
                            rt.shutdown_background();
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    }
                })?;
            let runtime = rx
                .recv()
                .map_err(|_| std::io::Error::other("a connection worker ended while starting"))??;
            workers.push(Worker {
                runtime,
                open: Arc::default(),
                thread,
            });
        }
        let _ = self.workers.set(workers.into_boxed_slice());
        Ok(())
    }

    /// Ends the workers and the connections they still serve. Whatever
    /// belongs to a request goes with it, so one that is cut off here has its
    /// line in the log, which it would not have if the process ended first.
    /// Waits for `limit` at most, as a worker may be in the middle of
    /// something; whether all have ended.
    pub async fn end(&self, limit: Duration) -> bool {
        self.end.send_replace(true);
        let all = self.workers.get().map_or(&[][..], |all| all);
        let ended = async {
            while !all.iter().all(|w| w.thread.is_finished()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(limit, ended).await.is_ok()
    }

    /// How many workers serve connections (0: the accepting runtime does).
    pub fn count(&self) -> usize {
        self.workers.get().map_or(0, |w| w.len())
    }

    /// The runtime of worker `at`, for a task that accepts there.
    pub(crate) fn runtime(&self, at: usize) -> Option<&Handle> {
        self.workers.get()?.get(at).map(|w| &w.runtime)
    }

    /// Serves a connection accepted on worker `here`: there, unless another
    /// one has fewer. Accepted elsewhere (`None`): on the next worker in
    /// turn, or, with no workers, on the current runtime. The socket, one
    /// that does not block, joins the event loop of the one that serves it.
    pub(crate) fn serve<F, Fut>(&self, stream: std::net::TcpStream, here: Option<usize>, serve: F)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let on = self.workers.get().map(|all| {
            let next = self.next.fetch_add(1, Ordering::Relaxed) % all.len();
            // Two are compared, not all of them: enough to stay even.
            match here.and_then(|h| all.get(h)) {
                Some(own)
                    if !gives_away(
                        own.open.load(Ordering::Relaxed),
                        all[next].open.load(Ordering::Relaxed),
                    ) =>
                {
                    own
                }
                _ => &all[next],
            }
        });
        let counted = on.map(|w| Counted::new(&w.open));
        let serving = async move {
            let _counted = counted;
            match TcpStream::from_std(stream) {
                Ok(stream) => serve(stream).await,
                Err(e) => {
                    tracing::debug!(error = %e, "connection could not join an event loop, closed");
                }
            }
        };
        match on {
            Some(worker) => drop(worker.runtime.spawn(serving)),
            None => drop(tokio::spawn(serving)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn echo_once(workers: &Workers) -> (String, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = TcpStream::connect(addr).await.expect("connect");
        let (stream, _) = listener.accept().await.expect("accept");
        let (tx, rx) = tokio::sync::oneshot::channel();
        let stream = stream.into_std().expect("a plain socket");
        workers.serve(stream, None, move |mut s| async move {
            let name = std::thread::current().name().unwrap_or("").to_owned();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.expect("read");
            s.write_all(&buf).await.expect("write");
            let _ = tx.send(name);
        });
        client.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.expect("read");
        (
            String::from_utf8_lossy(&buf).into_owned(),
            rx.await.expect("thread name"),
        )
    }

    #[tokio::test]
    async fn without_workers_the_current_runtime_serves() {
        let workers = Workers::default();
        assert_eq!(workers.count(), 0);
        let (echo, thread) = echo_once(&workers).await;
        assert_eq!(echo, "ping");
        assert!(!thread.starts_with("gw-conn-"), "{thread}");
    }

    #[test]
    fn a_connection_moves_only_at_a_difference_that_is_felt() {
        for (own, other, moves) in [
            (0, 0, false),
            (1, 0, false),
            (2, 0, true),
            (9, 7, false),
            (10, 7, true),
            (100, 88, false),
            (100, 80, true),
            (7, 100, false),
        ] {
            assert_eq!(gives_away(own, other), moves, "{own} {other}");
        }
    }

    /// Where the kernel puts connections is chance; ten that stay open and
    /// all arrive at one worker are shared out all the same.
    #[tokio::test]
    async fn a_worker_keeps_what_arrives_until_it_holds_more_than_another() {
        let workers = Workers::default();
        workers.start(2).expect("start");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut clients = Vec::new();
        let mut threads = Vec::new();
        for _ in 0..10 {
            clients.push(TcpStream::connect(addr).await.expect("connect"));
            let (stream, _) = listener.accept().await.expect("accept");
            let (tx, rx) = tokio::sync::oneshot::channel();
            workers.serve(
                stream.into_std().expect("a plain socket"),
                Some(0),
                move |mut s| async move {
                    let _ = tx.send(std::thread::current().name().unwrap_or("").to_owned());
                    let _ = s.read(&mut [0u8; 1]).await;
                },
            );
            threads.push(rx.await.expect("thread name"));
        }
        assert_eq!(threads[0], "gw-conn-0", "served where it arrived");
        let here = threads.iter().filter(|t| *t == "gw-conn-0").count();
        assert!((4..=8).contains(&here), "{threads:?}");
        // Closed connections no longer count.
        drop(clients);
        let all = workers.workers.get().expect("started");
        for _ in 0..500 {
            if all.iter().all(|w| w.open.load(Ordering::Relaxed) == 0) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("still counted: {all:?}");
    }

    /// What a connection holds is dropped when the workers end, before
    /// anybody is told that they have. One that cannot end is not waited for.
    #[tokio::test]
    async fn the_end_drops_what_the_workers_still_serve() {
        let workers = Workers::default();
        assert!(workers.end(Duration::ZERO).await, "there are none");
        let workers = Workers::default();
        workers.start(2).expect("start");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let held = Arc::new(());
        let mut clients = Vec::new();
        for _ in 0..4 {
            clients.push(TcpStream::connect(addr).await.expect("connect"));
            let (stream, _) = listener.accept().await.expect("accept");
            let (tx, rx) = tokio::sync::oneshot::channel();
            let held = held.clone();
            let stream = stream.into_std().expect("a plain socket");
            workers.serve(stream, None, move |mut s| async move {
                let _ = tx.send(());
                let _ = s.read(&mut [0u8; 1]).await;
                drop(held);
            });
            rx.await.expect("served");
        }
        assert_eq!(Arc::strong_count(&held), 5);
        assert!(workers.end(Duration::from_secs(20)).await);
        assert_eq!(Arc::strong_count(&held), 1);
        for client in &mut clients {
            assert_eq!(client.read(&mut [0u8; 1]).await.expect("closed"), 0);
        }

        let workers = Workers::default();
        workers.start(1).expect("start");
        let (go_on, wait) = std::sync::mpsc::channel::<()>();
        let (tx, rx) = tokio::sync::oneshot::channel();
        clients.push(TcpStream::connect(addr).await.expect("connect"));
        let (stream, _) = listener.accept().await.expect("accept");
        let stream = stream.into_std().expect("a plain socket");
        workers.serve(stream, None, move |_| async move {
            let _ = tx.send(());
            let _ = wait.recv();
        });
        rx.await.expect("served");
        assert!(!workers.end(Duration::from_millis(50)).await, "it is busy");
        drop(go_on);
        assert!(workers.end(Duration::from_secs(20)).await);
    }

    #[tokio::test]
    async fn connections_go_to_the_workers_in_turn() {
        let workers = Workers::default();
        workers.start(2).expect("start");
        workers.start(5).expect("a second start changes nothing");
        assert_eq!(workers.count(), 2);
        let mut threads = Vec::new();
        for _ in 0..4 {
            let (echo, thread) = echo_once(&workers).await;
            assert_eq!(echo, "ping");
            threads.push(thread);
        }
        assert_eq!(
            threads,
            ["gw-conn-0", "gw-conn-1", "gw-conn-0", "gw-conn-1"]
        );
    }
}
