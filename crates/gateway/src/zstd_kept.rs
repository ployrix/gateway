//! Zstandard frames, and the memory they are made in.
//!
//! A context is about a megabyte, asked of the system and cleared before its
//! first use: for an answer of a few kilobytes that is five times the work
//! of compressing it. So a thread keeps up to two for what it compresses
//! next, and what has not been used for ten seconds is let go: a gateway at
//! rest has none.
//!
//! A frame knows nothing of the ones made in the same memory before: the
//! library starts each with nothing to refer to. A frame that was not
//! finished (its client left) goes with its context.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;
use zstd::stream::raw::{Encoder, Operation as _};
use zstd::zstd_safe::{CParameter, InBuffer, OutBuffer};

/// Threads that share no place have their contexts for themselves.
const PLACES: usize = 64;
/// Contexts in one place.
const MOST_KEPT: usize = 2;
const IDLE: Duration = Duration::from_secs(10);
/// 256 KiB, for a frame made while it passes: how far back it refers, and
/// what it holds of a long body.
const WINDOW_LOG: u32 = 18;

type Kept = Vec<(Encoder<'static>, Instant)>;

/// The contexts that wait for their next frame. (Not in the threads that
/// use them: one looks after those of all.)
struct Contexts {
    places: [Mutex<Kept>; PLACES],
    /// Something looks for those not used any more.
    looking: AtomicBool,
}

static CONTEXTS: Contexts = Contexts::new();

impl Contexts {
    const fn new() -> Self {
        Self {
            places: [const { Mutex::new(Vec::new()) }; PLACES],
            looking: AtomicBool::new(false),
        }
    }

    fn mine(&self) -> MutexGuard<'_, Kept> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        thread_local! {
            static PLACE: usize = NEXT.fetch_add(1, Ordering::Relaxed) % PLACES;
        }
        lock(&self.places[PLACE.with(|p| *p)])
    }

    fn take(&self) -> Option<Encoder<'static>> {
        self.mine().pop().map(|(context, _)| context)
    }

    fn give_back(&'static self, context: Encoder<'static>) {
        // (Outside the runtime nothing would let it go again.)
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut mine = self.mine();
        if mine.len() == MOST_KEPT {
            return;
        }
        mine.push((context, Instant::now()));
        drop(mine);
        if !self.looking.load(Ordering::SeqCst) && !self.looking.swap(true, Ordering::SeqCst) {
            runtime.spawn(self.let_go(Looking(self)));
        }
    }

    /// Lets go of what is not used any more, until there is nothing left.
    async fn let_go(&'static self, looking: Looking) {
        let mut looking = Some(looking);
        loop {
            tokio::time::sleep(IDLE).await;
            let mut left = 0;
            for place in &self.places {
                let mut kept = lock(place);
                kept.retain(|(_, used)| used.elapsed() < IDLE);
                left += kept.len();
            }
            if left > 0 {
                continue;
            }
            drop(looking.take());
            // One given back since then found this still looking.
            if self.places.iter().all(|p| lock(p).is_empty())
                || self.looking.swap(true, Ordering::SeqCst)
            {
                return;
            }
            looking = Some(Looking(self));
        }
    }
}

fn lock(place: &Mutex<Kept>) -> MutexGuard<'_, Kept> {
    place.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Says when nothing looks any more, also when the runtime ends.
struct Looking(&'static Contexts);

impl Drop for Looking {
    fn drop(&mut self) {
        self.0.looking.store(false, Ordering::SeqCst);
    }
}

/// A Zstandard frame while it is made.
pub(crate) struct Frame {
    context: Encoder<'static>,
    made: Vec<u8>,
    /// Where the context goes after it.
    back: Option<&'static Contexts>,
}

impl Frame {
    /// One for a body that passes; `size`: all it is going to hold, if that
    /// is known. (A frame that does not hold just that much fails.)
    pub(crate) fn passing(level: i32, size: Option<u64>) -> io::Result<Self> {
        Self::with(&CONTEXTS, level, size)
    }

    fn with(contexts: &'static Contexts, level: i32, size: Option<u64>) -> io::Result<Self> {
        let mut context = match contexts.take() {
            Some(mut context) => {
                context.reinit()?;
                context
            }
            None => {
                let mut context = Encoder::new(level)?;
                context.set_parameter(CParameter::WindowLog(WINDOW_LOG))?;
                context
            }
        };
        context.set_parameter(CParameter::CompressionLevel(level))?;
        context.set_pledged_src_size(size)?;
        Ok(Self {
            context,
            made: Vec::new(),
            back: Some(contexts),
        })
    }

    /// One in memory of its own, with the level's own window.
    pub(crate) fn alone(level: i32) -> io::Result<Self> {
        Ok(Self {
            context: Encoder::new(level)?,
            made: Vec::new(),
            back: None,
        })
    }

    /// Has the context do one step, with room for what it makes.
    fn step(
        &mut self,
        work: impl FnOnce(&mut Encoder<'static>, &mut OutBuffer<'_, Vec<u8>>) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let at = self.made.len();
        if self.made.capacity() - at < 1024 {
            self.made.reserve(at.clamp(4 * 1024, 64 * 1024));
        }
        let mut room = OutBuffer::around_pos(&mut self.made, at);
        work(&mut self.context, &mut room)
    }

    pub(crate) fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let mut input = InBuffer::around(data);
        while input.pos() < data.len() {
            self.step(|context, room| context.run(&mut input, room))?;
        }
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        while self.step(|context, room| context.flush(room))? > 0 {}
        Ok(())
    }

    /// What there is of the frame and was not taken yet.
    pub(crate) fn made(&mut self) -> &mut Vec<u8> {
        &mut self.made
    }

    pub(crate) fn finish(mut self) -> io::Result<Vec<u8>> {
        while self.step(|context, room| context.finish(room, true))? > 0 {}
        if let Some(contexts) = self.back {
            contexts.give_back(self.context);
        }
        Ok(self.made)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contexts() -> &'static Contexts {
        Box::leak(Box::new(Contexts::new()))
    }

    fn kept(contexts: &Contexts) -> usize {
        contexts.places.iter().map(|p| lock(p).len()).sum()
    }

    fn whole(contexts: &'static Contexts, level: i32, size: Option<u64>, body: &[u8]) -> Vec<u8> {
        let mut frame = Frame::with(contexts, level, size).expect("a frame");
        let mut sent = Vec::new();
        for part in body.chunks(9_973) {
            frame.write(part).expect("write");
            if part.len() % 3 == 1 {
                frame.flush().expect("flush");
            }
            sent.append(frame.made());
        }
        sent.append(&mut frame.finish().expect("finish"));
        sent
    }

    /// Bodies of any size one after the other in the same memory: each comes
    /// out as it went in, with nothing of the ones before it.
    #[tokio::test]
    async fn frames_in_the_same_memory_are_apart() {
        let contexts = contexts();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for i in 0..400_u64 {
            let len = match below(4) {
                0 => below(200),
                1 => below(6_000),
                2 => below(70_000),
                _ => below(500_000),
            };
            // Words of this body alone, so that a reference to an earlier
            // one would show.
            let words: Vec<String> = (0..40)
                .map(|w| format!("{i}-{w}-{:x} ", below(1 << 40)))
                .collect();
            let mut body = Vec::new();
            while (body.len() as u64) < len {
                body.extend_from_slice(
                    words[usize::try_from(below(40)).expect("small")].as_bytes(),
                );
            }
            let size = (below(2) == 0).then_some(body.len() as u64);
            let level = if below(2) == 0 { 3 } else { 1 };
            let frame = whole(contexts, level, size, &body);
            assert!(
                zstd::decode_all(&frame[..]).expect("a frame") == body,
                "{i}: {len} bytes"
            );
            assert_eq!(kept(contexts), 1);
        }
    }

    #[tokio::test]
    async fn a_few_contexts_are_kept_and_an_unfinished_one_is_not() {
        let contexts = contexts();
        let frame = || Frame::with(contexts, 3, None).expect("a frame");
        let mut open: Vec<Frame> = (0..5).map(|_| frame()).collect();
        assert_eq!(kept(contexts), 0);
        open.pop().expect("one").finish().expect("finish");
        assert_eq!(kept(contexts), 1);
        // The client left.
        let mut left = frame();
        assert_eq!(kept(contexts), 0, "used again");
        left.write(b"half of it").expect("write");
        drop(left);
        assert_eq!(kept(contexts), 0);
        for frame in open {
            frame.finish().expect("finish");
        }
        assert_eq!(kept(contexts), MOST_KEPT);
    }

    /// A frame said to hold more or less than it was given is not finished
    /// as if it were whole.
    #[tokio::test]
    async fn a_frame_of_another_size_fails() {
        let contexts = contexts();
        for size in [9, 11] {
            let mut frame = Frame::with(contexts, 3, Some(size)).expect("a frame");
            let made = frame.write(b"ten bytes!").and_then(|()| frame.finish());
            assert!(made.is_err(), "{size}");
        }
        assert_eq!(kept(contexts), 0);
        assert_eq!(
            zstd::decode_all(&whole(contexts, 3, Some(10), b"ten bytes!")[..]).expect("a frame"),
            b"ten bytes!"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_not_used_is_let_go() {
        let contexts = contexts();
        whole(contexts, 3, None, b"one");
        for _ in 0..5 {
            tokio::time::sleep(IDLE / 2).await;
            whole(contexts, 3, None, b"again");
            assert_eq!(kept(contexts), 1);
        }
        assert!(contexts.looking.load(Ordering::SeqCst));
        tokio::time::sleep(IDLE * 3).await;
        assert_eq!(kept(contexts), 0);
        assert!(
            !contexts.looking.load(Ordering::SeqCst),
            "and nothing looks"
        );
        whole(contexts, 3, None, b"another");
        assert!(contexts.looking.load(Ordering::SeqCst));
        tokio::time::sleep(IDLE * 3).await;
        assert_eq!(kept(contexts), 0);
    }

    /// The runtime that looked is gone: the next one looks.
    #[test]
    fn a_runtime_that_ends_is_followed_by_another() {
        let contexts = contexts();
        for _ in 0..2 {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("a runtime");
            runtime.block_on(async { whole(contexts, 3, None, b"one") });
            assert!(contexts.looking.load(Ordering::SeqCst));
            drop(runtime);
            assert!(!contexts.looking.load(Ordering::SeqCst));
        }
        whole(contexts, 3, None, b"outside of any");
    }
}
