//! How much room an HTTP/2 target has left for requests' bodies.
//!
//! What a target holds of a body that it has not read counts against its
//! whole connection (RFC 9113, 6.9). One that answers first and reads later,
//! or never, leaves little or nothing for the next request on it, whose body
//! then waits. hyper does not say how much is left, so this reads along.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The room on every connection before the target says more.
const AT_FIRST: u64 = 65_535;
/// The length of a frame's head.
const HEAD: usize = 9;
const WINDOW_UPDATE: u8 = 8;

/// The room for bodies on one connection.
#[derive(Debug)]
pub(crate) struct Room {
    /// What the target has added.
    added: Arc<AtomicU64>,
    /// What was sent.
    sent: u64,
    /// The most there has been.
    most: u64,
}

impl Room {
    /// Notes what a request's body has taken.
    pub(crate) const fn took(&mut self, bytes: u64) {
        self.sent = self.sent.saturating_add(bytes);
    }

    /// Whether one more body can be sent. Most targets make room again when
    /// half of it is used up, at the latest: with less than that left, one has
    /// not been read, and the next might not get through beside it. (Where a
    /// target waits longer, a new connection comes each time half is used up.
    /// That is seldom: such a one, NGINX for example, gives a lot at once.)
    pub(crate) fn is_enough(&mut self) -> bool {
        let left = (AT_FIRST + self.added.load(Ordering::Relaxed)).saturating_sub(self.sent);
        self.most = self.most.max(left);
        left * 2 >= self.most
    }
}

/// A connection to a target, read along for its [`Room`].
#[derive(Debug)]
pub(crate) struct Overheard<T> {
    io: T,
    added: Arc<AtomicU64>,
    /// The beginning of the frame that arrives, and how much there is of it.
    begun: [u8; HEAD + 4],
    have: usize,
    /// What is still to come of a frame that says nothing about it.
    skip: usize,
}

impl<T> Overheard<T> {
    pub(crate) fn new(io: T) -> (Self, Room) {
        let added = Arc::new(AtomicU64::new(0));
        let room = Room {
            added: added.clone(),
            sent: 0,
            most: AT_FIRST,
        };
        let heard = Self {
            io,
            added,
            begun: [0; HEAD + 4],
            have: 0,
            skip: 0,
        };
        (heard, room)
    }

    fn hear(&mut self, mut said: &[u8]) {
        while !said.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(said.len());
                self.skip -= n;
                said = &said[n..];
                continue;
            }
            let need = if self.have < HEAD { HEAD } else { HEAD + 4 };
            let n = (need - self.have).min(said.len());
            self.begun[self.have..self.have + n].copy_from_slice(&said[..n]);
            self.have += n;
            said = &said[n..];
            if self.have < need {
                return;
            }
            let [a, b, c, kind, _flags, stream @ .., w, x, y, z] = self.begun;
            if need > HEAD {
                // (The first bit means nothing, here and in the stream.)
                let more = u32::from_be_bytes([w, x, y, z]) & 0x7fff_ffff;
                self.added.fetch_add(more.into(), Ordering::Relaxed);
            } else {
                let length = u32::from_be_bytes([0, a, b, c]);
                let of_all = u32::from_be_bytes(stream) & 0x7fff_ffff == 0;
                if kind == WINDOW_UPDATE && of_all && length == 4 {
                    continue;
                }
                self.skip = length as usize;
            }
            self.have = 0;
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Overheard<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.io).poll_read(cx, buf);
        this.hear(&buf.filled()[before..]);
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Overheard<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).expect("short").to_be_bytes();
        let mut f = length[1..].to_vec();
        f.extend([kind, 0]);
        f.extend(stream.to_be_bytes());
        f.extend(payload);
        f
    }

    /// Cut anywhere, the frames mean the same; and what is in a body, or is
    /// said of one request, says nothing about the connection.
    #[test]
    fn what_a_target_adds_is_heard() {
        let mut said = frame(4, 0, &[0, 3, 0, 0, 0, 100]);
        said.extend(frame(WINDOW_UPDATE, 0, &1_000_000_u32.to_be_bytes()));
        said.extend(frame(WINDOW_UPDATE, 1, &77_u32.to_be_bytes()));
        let within = frame(WINDOW_UPDATE, 0, &5_u32.to_be_bytes());
        said.extend(frame(0, 1, &within));
        said.extend(frame(4, 0, &[]));
        // With the bit that means nothing.
        said.extend(frame(
            WINDOW_UPDATE,
            1 << 31,
            &(1 << 31 | 9_u32).to_be_bytes(),
        ));
        // One that hyper ends the connection for.
        said.extend(frame(WINDOW_UPDATE, 0, &[1; 5]));
        said.extend(frame(WINDOW_UPDATE, 0, &3_u32.to_be_bytes()));
        for size in 1..=said.len() {
            let (mut heard, room) = Overheard::new(());
            for piece in said.chunks(size) {
                heard.hear(piece);
            }
            assert_eq!(room.added.load(Ordering::Relaxed), 1_000_012, "{size}");
        }
    }

    /// Targets that read what they are sent have enough at any time, however
    /// late they say so.
    #[test]
    fn who_reads_has_enough() {
        for window in [65_535_u64, 1 << 20, 1 << 30] {
            let (_, mut room) = Overheard::new(());
            room.added.fetch_add(window - AT_FIRST, Ordering::Relaxed);
            let mut unsaid = 0;
            for i in 0..10_000_u64 {
                assert!(room.is_enough(), "{window} {i}");
                let body = i * 7919 % (window / 2);
                room.took(body);
                unsaid += body;
                if unsaid >= window / 2 {
                    room.added.fetch_add(unsaid, Ordering::Relaxed);
                    unsaid = 0;
                }
            }
        }
    }

    /// What is held is noticed before it can hold up a body, and forgotten
    /// once it has been read.
    #[test]
    fn who_does_not_read_has_not() {
        let (_, mut room) = Overheard::new(());
        room.took(20_000);
        assert!(room.is_enough());
        room.took(12_767);
        assert!(room.is_enough());
        room.took(1);
        assert!(!room.is_enough());
        room.took(32_767);
        assert!(!room.is_enough());
        room.added.fetch_add(40_000, Ordering::Relaxed);
        assert!(room.is_enough());
        // Of a megabyte 100 KB are left: that is not enough for a target that
        // says so after half of it only.
        let (_, mut room) = Overheard::new(());
        room.added
            .fetch_add((1 << 20) - AT_FIRST, Ordering::Relaxed);
        assert!(room.is_enough());
        room.took((1 << 20) - 100_000);
        assert!(!room.is_enough());
    }
}
