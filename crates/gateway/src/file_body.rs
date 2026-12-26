//! A stretch of a file as a response body.
//!
//! On a plain HTTP/1 connection the kernel sends it from its own memory
//! (`sendfile`): the gateway's request loop asks the body for that
//! ([`FileParts`]) and copies nothing. Everyone else (TLS, HTTP/2, HTTP/3)
//! polls it like any body and gets it read, 64 KiB at a time.
//!
//! What the kernel does not have in memory is read on Tokio's blocking pool:
//! on a connection's thread every other connection of that thread would wait
//! for the disk, too. Before anything is read or sent on it, the kernel is
//! asked about every 64 KiB of what is next. (It may let go of some of that
//! in the moment between, or have lost less than such a piece: then the
//! thread waits for one read.)
//!
//! A file on storage that is not on this machine is always read elsewhere,
//! and closed there ([`crate::storage`]).

use std::io;
use std::pin::Pin;
use tokio::net::TcpStream;

#[cfg(feature = "hosting")]
pub use of_a_file::{FileBody, Opened};

/// A response body that may be a file, or a part of one.
pub(crate) trait FileParts {
    /// How many of the bytes that come next are a file's and in the
    /// kernel's memory, as far as this looks. 0: the body is to be polled.
    fn file_here(self: Pin<&mut Self>) -> usize {
        0
    }

    /// Has the kernel send them to `socket`, `most` at most. How many went;
    /// 0 if it cannot do that with this file: the body is to be polled.
    fn send_file(self: Pin<&mut Self>, _socket: &TcpStream, _most: usize) -> io::Result<usize> {
        Ok(0)
    }
}

/// Sends `data`, with more to follow at once, or the end of the stream: the
/// kernel waits for that and puts both into one packet.
pub(crate) fn send_more(socket: &TcpStream, data: &[io::IoSlice<'_>]) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    const MORE: i32 = libc::MSG_MORE | libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    const MORE: i32 = 0;
    socket2::SockRef::from(socket).send_vectored_with_flags(data, MORE)
}

#[cfg(feature = "hosting")]
mod of_a_file {
    use crate::client::BoxError;
    use crate::clock::coarse_ms;
    use crate::storage::Share;
    use bytes::Bytes;
    use http_body::{Frame, SizeHint};
    use std::fs::File;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll, ready};
    use tokio::net::TcpStream;

    /// How much is read at a time, and asked about at once.
    const CHUNK: usize = 64 * 1024;

    /// The most that is looked for, and sent, in one go.
    const REACH: usize = 1024 * 1024;

    /// How long an answer to that holds, in milliseconds. A client may take
    /// minutes to read a stretch, while the kernel needs the memory for
    /// something else.
    const HOLDS_MS: u64 = 100;

    /// How long it holds that a whole file was there. Within that time a
    /// file is asked for again or again, which is why the kernel keeps it.
    const ALL_HOLDS_MS: u64 = 1_000;

    /// How long a download waits for storage that is not on this machine: a
    /// file server that is started anew is back within that.
    const PATIENCE: std::time::Duration =
        std::time::Duration::from_secs(if cfg!(test) { 2 } else { 60 });

    /// How to find out whether a read would wait for a disk.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Asks {
        /// The kernel says so.
        Kernel,
        /// It does not (the layers of a container image are such a file
        /// system): a read of one byte takes long, or not.
        #[cfg(target_os = "linux")]
        Clock,
        /// Not at all: every read may have to wait for another machine or
        /// another program.
        Never,
    }

    /// A file that is open for any number of answers. (Reads name their
    /// place, and none moves another's.)
    #[derive(Debug)]
    pub struct Opened {
        /// `None`: nobody needs it any more ([`Self::done`]).
        file: Option<File>,
        len: u64,
        /// What it is on, unless that is this machine.
        far: Option<Share>,
        /// All of it was in the kernel's memory, which is not asked about
        /// again until then ([`coarse_ms`]).
        here_until: AtomicU64,
    }

    impl Opened {
        pub(crate) const fn new(file: File, len: u64, far: Option<Share>) -> Self {
            Self {
                file: Some(file),
                len,
                far,
                here_until: AtomicU64::new(0),
            }
        }

        /// In the place of a file that somebody else closes.
        const fn nothing() -> Self {
            Self {
                file: None,
                len: 0,
                far: None,
                here_until: AtomicU64::new(0),
            }
        }

        /// The file, where all that is needed of it is known. It is for the
        /// thread that asked storage which is not on this machine to close.
        pub(crate) fn done(&mut self) -> Option<File> {
            if self.is_far() {
                self.file.take()
            } else {
                None
            }
        }

        /// Whether a worker must not ask for anything about it.
        pub(crate) const fn is_far(&self) -> bool {
            self.far.is_some()
        }

        /// The file, for a thread that may wait for it.
        pub(crate) fn file(&self) -> io::Result<&File> {
            self.file
                .as_ref()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }
    }

    impl Drop for Opened {
        fn drop(&mut self) {
            if let (Some(far), Some(file)) = (&self.far, self.file.take()) {
                far.close(file);
            }
        }
    }

    /// `left` bytes of a file from `at` on.
    #[derive(Debug)]
    pub struct FileBody {
        file: Arc<Opened>,
        at: u64,
        left: u64,
        /// Bytes from `at` on that were in the kernel's memory when it was
        /// asked, and when that was.
        here: usize,
        asked: u64,
        /// Since when everything from the front of the file up to there was.
        /// `None`: something was not, or this is not the whole file.
        all_since: Option<u64>,
        asks: Asks,
        /// The last look found that the next bytes are not in memory.
        cold: bool,
        /// The kernel cannot send this file itself.
        only_read: bool,
        /// A read under way on the blocking pool.
        reading: Option<tokio::task::JoinHandle<io::Result<Bytes>>>,
        log: Option<crate::access_log::AccessLogGuard>,
        _permits: (
            Option<crate::overload::Permit>,
            Option<crate::overload::Permit>,
        ),
        _client_slot: Option<crate::limits::Slot>,
    }

    impl FileBody {
        pub(crate) fn new(file: Arc<Opened>, at: u64, len: u64) -> Self {
            Self {
                at,
                left: len,
                here: 0,
                asked: 0,
                all_since: (at == 0 && len == file.len).then_some(u64::MAX),
                asks: if cfg!(target_os = "linux") && !file.is_far() {
                    Asks::Kernel
                } else {
                    Asks::Never
                },
                file,
                cold: false,
                only_read: false,
                reading: None,
                log: None,
                _permits: (None, None),
                _client_slot: None,
            }
        }

        pub(crate) fn set_access_log(&mut self, guard: crate::access_log::AccessLogGuard) {
            self.log = Some(guard);
        }

        pub(crate) fn hold_permits(
            &mut self,
            permits: (
                Option<crate::overload::Permit>,
                Option<crate::overload::Permit>,
            ),
        ) {
            self._permits = permits;
        }

        pub(crate) fn hold_client_slot(&mut self, slot: crate::limits::Slot) {
            self._client_slot = Some(slot);
        }

        /// `len` bytes went out, or are about to.
        fn gone(&mut self, len: usize) {
            self.at += len as u64;
            self.left = self.left.saturating_sub(len as u64);
            self.here = self.here.saturating_sub(len);
            if let Some(log) = &mut self.log {
                log.add_bytes(len);
            }
        }

        /// How many of the next bytes are left, `most` at most.
        fn next_len(&self, most: usize) -> usize {
            usize::try_from(self.left).map_or(most, |left| left.min(most))
        }

        /// How many of the next bytes the kernel has in its memory, as far
        /// as this looks; 0 when a disk would have to be waited for.
        ///
        /// Asked about are the ends of every [`CHUNK`]. (Of a file that is
        /// read here and there, parts come and go, mostly in longer
        /// stretches than that.)
        fn look(&mut self) -> usize {
            if self.left == 0 || self.cold || self.reading.is_some() {
                return 0;
            }
            let now = coarse_ms();
            let len = self.next_len(REACH);
            if now < self.file.here_until.load(Ordering::Relaxed) {
                self.here = len;
                return len;
            }
            if self.here > 0 && now.saturating_sub(self.asked) < HOLDS_MS {
                return self.here;
            }
            self.asked = now;
            self.here = 0;
            if self.in_memory(self.at) {
                while self.here < len {
                    let end = (self.here + CHUNK).min(len);
                    if !self.in_memory(self.at + end as u64 - 1) {
                        break;
                    }
                    self.here = end;
                }
            }
            self.cold = self.here == 0;
            self.all_since = self.all_since.map(|since| since.min(now));
            if self.here < len {
                self.all_since = None;
            } else if len as u64 == self.left
                && let Some(since) = self.all_since
            {
                let until = since + ALL_HOLDS_MS;
                self.file.here_until.store(until, Ordering::Relaxed);
            }
            self.here
        }

        /// Whether the byte at `at` can be read without waiting.
        #[cfg(target_os = "linux")]
        fn in_memory(&mut self, at: u64) -> bool {
            use rustix::io::{Errno, ReadWriteFlags};
            /// A read from memory takes a hundredth of this, the fastest
            /// disk more.
            const WAITED: std::time::Duration = std::time::Duration::from_micros(50);
            let mut byte = [0u8; 1];
            if self.asks == Asks::Never {
                return false;
            }
            let Ok(file) = self.file.file() else {
                return false;
            };
            if self.asks == Asks::Kernel {
                match rustix::io::preadv2(
                    file,
                    &mut [io::IoSliceMut::new(&mut byte)],
                    at,
                    ReadWriteFlags::NOWAIT,
                ) {
                    Ok(_) => return true,
                    Err(Errno::AGAIN) => return false,
                    Err(_) => self.asks = Asks::Clock,
                }
            }
            let begun = std::time::Instant::now();
            rustix::io::pread(file, &mut byte, at).is_ok() && begun.elapsed() < WAITED
        }

        #[cfg(not(target_os = "linux"))]
        fn in_memory(&self, _: u64) -> bool {
            // Not asked for elsewhere: a system for development.
            self.asks != Asks::Never
        }

        /// See [`super::FileParts::file_here`].
        pub(crate) fn file_here(&mut self) -> usize {
            if self.only_read { 0 } else { self.look() }
        }

        /// See [`super::FileParts::send_file`].
        pub(crate) fn send_file(&mut self, socket: &TcpStream, most: usize) -> io::Result<usize> {
            let len = self.here.min(most);
            if len == 0 {
                return Ok(0);
            }
            match send(self.file.file()?, self.at, len, socket)? {
                Some(0) => Err(shorter()),
                Some(n) => {
                    #[cfg(test)]
                    super::SENT.with(|s| s.set(s.get() + n as u64));
                    self.gone(n);
                    Ok(n)
                }
                None => {
                    self.only_read = true;
                    Ok(0)
                }
            }
        }
    }

    /// Has the kernel send `len` bytes from `at` on. `None`: it cannot do
    /// that with this file.
    #[cfg(target_os = "linux")]
    fn send(file: &File, mut at: u64, len: usize, socket: &TcpStream) -> io::Result<Option<usize>> {
        use rustix::io::Errno;
        match rustix::io::retry_on_intr(|| rustix::fs::sendfile(socket, file, Some(&mut at), len)) {
            Ok(n) => Ok(Some(n)),
            Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unnecessary_wraps)]
    const fn send(_: &File, _: u64, _: usize, _: &TcpStream) -> io::Result<Option<usize>> {
        Ok(None)
    }

    /// The file has become shorter: the answer ends short rather than being
    /// filled up.
    fn shorter() -> io::Error {
        io::Error::new(io::ErrorKind::UnexpectedEof, "file truncated while serving")
    }

    /// `len` bytes from `at` on; fewer where the file ends before.
    fn read(file: &Opened, at: u64, len: usize) -> io::Result<Bytes> {
        let file = file.file()?;
        let mut data: Vec<u8> = Vec::with_capacity(len);
        while data.len() < len {
            let from = at + data.len() as u64;
            let n = rustix::io::retry_on_intr(|| {
                rustix::io::pread(file, rustix::buffer::spare_capacity(&mut data), from)
            })?;
            if n == 0 {
                break;
            }
        }
        // (The allocator may have given more room than was asked for.)
        data.truncate(len);
        Ok(data.into())
    }

    impl http_body::Body for FileBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let this = self.get_mut();
            if this.left == 0 {
                return Poll::Ready(None);
            }
            let here = this.look().min(CHUNK);
            let data = if here > 0 {
                read(&this.file, this.at, here)
            } else {
                let (at, len) = (this.at, this.next_len(CHUNK));
                let ends = len as u64 == this.left;
                let reading = this.reading.get_or_insert_with(|| {
                    let file = if ends && this.file.is_far() {
                        // (Closed by the thread that reads the end.)
                        std::mem::replace(&mut this.file, Arc::new(Opened::nothing()))
                    } else {
                        this.file.clone()
                    };
                    match file.far.clone() {
                        None => tokio::task::spawn_blocking(move || read(&file, at, len)),
                        Some(far) => tokio::spawn(async move {
                            let data = far
                                .ask(PATIENCE, move || (read(&file, at, len), file))
                                .await;
                            data.unwrap_or_else(|| Err(io::ErrorKind::TimedOut.into()))
                        }),
                    }
                });
                let done = ready!(Pin::new(reading).poll(cx));
                this.reading = None;
                this.cold = false;
                done.unwrap_or_else(|e| Err(io::Error::other(e)))
            };
            Poll::Ready(Some(match data {
                Ok(data) if !data.is_empty() => {
                    this.gone(data.len());
                    Ok(Frame::data(data))
                }
                other => {
                    this.left = 0;
                    Err(other.map_or_else(|e| e, |_| shorter()).into())
                }
            }))
        }

        fn is_end_stream(&self) -> bool {
            self.left == 0
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.left)
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    mod tests {
        use super::*;

        fn opened(name: &str, len: usize) -> Arc<Opened> {
            // (Memory: all of it is there, and stays.)
            let path = format!("/dev/shm/pgw-{name}-{}", std::process::id());
            std::fs::write(&path, vec![b'x'; len]).expect("write");
            let file = File::open(&path).expect("open");
            std::fs::remove_file(&path).expect("remove");
            Arc::new(Opened::new(file, len as u64, None))
        }

        /// A file that was found in memory as a whole is not looked for
        /// again for a while, by none of its answers; a part says nothing
        /// about the rest.
        #[test]
        fn a_whole_file_is_looked_for_once() {
            let len = 3 * CHUNK + 5;
            let file = opened("whole", len);
            let trusted = || file.here_until.load(Ordering::Relaxed) > coarse_ms();
            for (at, count) in [(0, len - 1), (1, len - 1), (7, CHUNK)] {
                let mut part = FileBody::new(file.clone(), at as u64, count as u64);
                assert_eq!(part.look(), count);
                assert!(!trusted(), "{count} from {at}");
            }
            let mut whole = FileBody::new(file.clone(), 0, len as u64);
            assert_eq!(whole.look(), len);
            assert!(trusted());

            let mut next = FileBody::new(file.clone(), 0, len as u64);
            next.asks = Asks::Never;
            assert_eq!(next.look(), len, "without asking");
            next.gone(CHUNK);
            assert_eq!(next.look(), len - CHUNK);
            file.here_until.store(0, Ordering::Relaxed);
            assert_eq!(next.look(), 0, "asked again");
            assert!(next.cold);
        }

        /// What was in memory once is asked about again when a client took
        /// its time.
        #[test]
        fn an_answer_does_not_hold_for_long() {
            let len = 3 * REACH;
            let mut body = FileBody::new(opened("holds", len), 0, len as u64);
            assert_eq!(body.look(), REACH, "no further");
            body.asks = Asks::Never;
            body.gone(CHUNK);
            assert_eq!(body.look(), REACH - CHUNK);
            body.asked -= HOLDS_MS;
            assert_eq!(body.look(), 0);
            assert_eq!(body.all_since, None);
        }

        /// A download that took long says nothing about the front of the
        /// file.
        #[test]
        fn a_long_download_does_not_vouch_for_all() {
            let len = 2 * REACH;
            let file = opened("long", len);
            let mut body = FileBody::new(file.clone(), 0, len as u64);
            assert_eq!(body.look(), REACH);
            body.gone(REACH);
            body.all_since = Some(coarse_ms() - ALL_HOLDS_MS);
            assert_eq!(body.look(), REACH);
            assert!(file.here_until.load(Ordering::Relaxed) <= coarse_ms());
        }

        /// A stretch ends where something is missing, also when what follows
        /// is there again.
        #[test]
        fn a_gap_ends_a_stretch() {
            use rustix::fs::{Advice, fadvise};
            let len = 4 * CHUNK;
            let path = format!("/var/tmp/pgw-gap-{}", std::process::id());
            std::fs::write(&path, vec![b'x'; len]).expect("write");
            let file = File::open(&path).expect("open");
            std::fs::remove_file(&path).expect("remove");
            file.sync_all().expect("written");
            // The kernel lets go of all of it and gets both ends back,
            // nothing around them. (Told to let go of the middle it may keep
            // everything: it holds a file in pieces that can be larger than
            // that, and drops whole ones only.)
            fadvise(&file, 0, None, Advice::DontNeed).expect("advice");
            fadvise(&file, 0, None, Advice::Random).expect("advice");
            let file = Arc::new(Opened::new(file, len as u64, None));
            for at in [0, 3 * CHUNK] {
                assert_eq!(read(&file, at as u64, CHUNK).expect("read").len(), CHUNK);
            }
            let mut body = FileBody::new(file, 0, len as u64);
            // (The first byte of the gap; `look` asks about its other end.)
            if body.in_memory(CHUNK as u64) || body.asks != Asks::Kernel {
                // A file system that does not say, or a disk that has the
                // byte there before the question is answered.
                eprintln!("no gap to be seen on this disk");
                return;
            }
            assert_eq!(body.look(), CHUNK);
            assert_eq!(body.all_since, None);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Bytes of files this thread has had the kernel send.
    pub(crate) static SENT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
