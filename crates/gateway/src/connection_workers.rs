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
//! The listeners, the limits at accept time and everything that is not a
//! client connection stay on the shared runtime.

use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpStream;
use tokio::runtime::Handle;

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
    handles: OnceLock<Box<[Handle]>>,
    next: AtomicUsize,
}

impl Workers {
    /// Starts `count` worker threads, once; later calls change nothing.
    /// The threads live as long as the process.
    pub fn start(&self, count: usize) -> std::io::Result<()> {
        if count == 0 || self.handles.get().is_some() {
            return Ok(());
        }
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::Builder::new()
                .name(format!("gw-conn-{i}"))
                .spawn(move || {
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => {
                            let _ = tx.send(Ok(rt.handle().clone()));
                            rt.block_on(std::future::pending::<()>());
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    }
                })?;
            let handle = rx
                .recv()
                .map_err(|_| std::io::Error::other("a connection worker ended while starting"))??;
            handles.push(handle);
        }
        let _ = self.handles.set(handles.into_boxed_slice());
        Ok(())
    }

    /// How many workers serve connections (0: the accepting runtime does).
    pub fn count(&self) -> usize {
        self.handles.get().map_or(0, |h| h.len())
    }

    /// Serves an accepted connection: on the next worker in turn, or, with
    /// no workers, on the current runtime. The socket joins the event loop
    /// of the one that serves it.
    pub(crate) fn serve<F, Fut>(&self, stream: std::net::TcpStream, serve: F)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let serving = async move {
            match stream
                .set_nonblocking(true)
                .and_then(|()| TcpStream::from_std(stream))
            {
                Ok(stream) => serve(stream).await,
                Err(e) => {
                    tracing::debug!(error = %e, "connection could not join an event loop, closed");
                }
            }
        };
        match self.handles.get() {
            Some(handles) => {
                let at = self.next.fetch_add(1, Ordering::Relaxed) % handles.len();
                handles[at].spawn(serving);
            }
            None => {
                tokio::spawn(serving);
            }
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
        workers.serve(stream, move |mut s| async move {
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
