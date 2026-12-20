//! Upgraded tunnels (WebSocket): both connections spliced byte for byte,
//! closed when either side ends or when nothing moves either way for the
//! idle timeout (`limits.tunnel_idle_timeout_ms`).

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// Per-direction WebSocket tunnel copy buffer (4 KiB x 2 = 8 KiB/tunnel, half
/// of Tokio's default 16 KiB) to fit L1 data cache on small frames and halve
/// per-tunnel heap footprint at high WebSocket concurrency.
const TUNNEL_BUF_BYTES: usize = 4096;

/// Copies both ways until one side ends or fails, or (unless `idle` is
/// zero) no byte has moved either way for `idle`.
pub(crate) async fn splice<C, U>(client: C, upstream: U, idle: Duration)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if idle.is_zero() {
        let (mut c, mut u) = (client, upstream);
        let _ = tokio::io::copy_bidirectional_with_sizes(
            &mut c,
            &mut u,
            TUNNEL_BUF_BYTES,
            TUNNEL_BUF_BYTES,
        )
        .await;
        return;
    }
    let clock = Clock {
        active: AtomicBool::new(false),
    };
    let mut c = Stamped {
        io: client,
        clock: &clock,
    };
    let mut u = Stamped {
        io: upstream,
        clock: &clock,
    };
    let copy = tokio::io::copy_bidirectional_with_sizes(
        &mut c,
        &mut u,
        TUNNEL_BUF_BYTES,
        TUNNEL_BUF_BYTES,
    );
    // Coarse watchdog: data-plane reads/writes only set a 1-byte relaxed latch
    // when it is clear (zero `clock_gettime` calls and zero repeated cache-line
    // writes under active WebSocket streaming), while the timer samples at
    // <= 10% of `idle` (capped at 1s).
    let step = if idle < Duration::from_millis(100) {
        (idle / 8).max(Duration::from_millis(1))
    } else {
        (idle / 10).clamp(Duration::from_millis(10), Duration::from_secs(1))
    };
    let watch = async {
        let mut quiet = Duration::ZERO;
        let mut last = Instant::now();
        loop {
            tokio::time::sleep(step).await;
            let now = Instant::now();
            let dt = now.saturating_duration_since(last);
            last = now;
            if clock.active.swap(false, Ordering::Relaxed) {
                quiet = Duration::ZERO;
            } else {
                quiet = quiet.saturating_add(dt);
                if quiet >= idle {
                    return;
                }
            }
        }
    };
    tokio::select! {
        _ = copy => {}
        () = watch => tracing::debug!("idle tunnel closed"),
    }
}

struct Clock {
    active: AtomicBool,
}

impl Clock {
    #[inline]
    fn touch(&self) {
        if !self.active.load(Ordering::Relaxed) {
            self.active.store(true, Ordering::Relaxed);
        }
    }
}

/// An I/O object that stamps the activity latch on every byte read or written.
struct Stamped<'a, T> {
    io: T,
    clock: &'a Clock,
}

impl<T: AsyncRead + Unpin> AsyncRead for Stamped<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.clock.touch();
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Stamped<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.clock.touch();
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.clock.touch();
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_quiet_tunnel_is_closed_and_a_busy_one_is_not() {
        let (mut client, c) = tokio::io::duplex(1024);
        let (mut upstream, u) = tokio::io::duplex(1024);
        let started = std::time::Instant::now();
        let task = tokio::spawn(splice(c, u, Duration::from_millis(300)));
        // Traffic every 100 ms for 900 ms keeps it open.
        for _ in 0..9 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            client.write_all(b"ping").await.expect("write");
            let mut got = [0u8; 4];
            upstream.read_exact(&mut got).await.expect("read");
        }
        assert!(!task.is_finished(), "a busy tunnel was closed");
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the quiet tunnel was closed")
            .expect("task");
        assert!(started.elapsed() >= Duration::from_millis(1_150));
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).await.expect("eof"), 0);
    }
}
