//! What the gateway's two logs share (the access log's file and the process
//! log): the queue between the threads that serve requests and the one
//! thread that writes, and the count of the lines that were lost.
//!
//! No request waits for a log. A line goes into a bounded queue ([`QUEUE`]);
//! one that finds it full is counted and gone. The writer takes all that
//! waits at once, writes it, and rests for a moment before it looks again,
//! so a busy gateway writes some hundred lines with one call.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// Lines waiting for the writer.
pub const QUEUE: usize = 65_536;
/// Bytes the waiting lines may keep besides their places (long paths): they
/// must not take the memory while nothing can be written.
const QUEUE_HEAP: usize = 16 * 1024 * 1024;
/// What the gateway's own messages find free when requests have filled the
/// queue.
const OWN_PLACES: usize = 4_096;
const OWN_HEAP: usize = 4 * 1024 * 1024;
/// Initial buffer capacity (`~45 KiB` per buffer instead of `sync_channel`'s
/// eager `16.25 MiB` array preallocation), growing on demand up to [`QUEUE`].
const INITIAL_QUEUE_CAP: usize = 256;
/// Steady-state capacity retained after transient disk-stall bursts clear.
const STEADY_QUEUE_CAP: usize = 2_048;
/// Capacity threshold above which a drained batch shrinks back to [`STEADY_QUEUE_CAP`].
const SHRINK_THRESHOLD_CAP: usize = 4_096;
/// Wake-up interval of an idle writer (to look after its file).
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// Brief coalescing window while traffic is active so the writer drains batches
/// in large sequential writes without parking in `recv_timeout` (avoiding
/// per-request `futex_wake` syscalls and 3-thread CFS preemption on 2-vCPU hosts).
const COALESCE_WINDOW: Duration = Duration::from_millis(8);
/// How often lost lines are told, at most.
const TELL_EVERY: Duration = Duration::from_secs(60);
/// Pause between two looks at whether the writer is done.
const ASK_AGAIN: Duration = Duration::from_millis(1);

/// Something that waits to be written.
pub(crate) trait Waiting {
    /// Bytes it keeps besides its place in the queue.
    fn heap(&self) -> usize;

    /// Whether it is a message of the gateway itself. Those find some places
    /// that the lines of requests cannot take: a warning must not be lost
    /// among them.
    fn own(&self) -> bool {
        false
    }
}

/// Lines that did not reach a log, since the start.
#[derive(Debug, Default)]
pub struct Lost {
    /// More came than could be written: the queue was full.
    queue_full: AtomicU64,
    /// The system did not take them (a full disk).
    write_failed: AtomicU64,
}

impl Lost {
    pub(crate) fn total(&self) -> u64 {
        let [(_, queue_full), (_, write_failed)] = self.by_reason();
        queue_full.saturating_add(write_failed)
    }

    /// The numbers by reason, for the metric.
    pub(crate) fn by_reason(&self) -> [(&'static str, u64); 2] {
        [
            ("queue_full", self.queue_full.load(Ordering::Relaxed)),
            ("write_failed", self.write_failed.load(Ordering::Relaxed)),
        ]
    }
}

struct QueueState<T> {
    buf: Vec<T>,
    /// Bytes `buf`'s lines keep besides.
    heap: usize,
    sleeping: bool,
    closed: bool,
    /// The writer has written all of it and said what is missing.
    ended: bool,
    /// Lines taken since the start; of those the ones given to the writer,
    /// and the ones it is done with.
    taken: u64,
    given: u64,
    done: u64,
}

impl<T> QueueState<T> {
    fn give(&mut self, out: &mut Vec<T>) {
        std::mem::swap(&mut self.buf, out);
        self.heap = 0;
        self.given = self.taken;
    }
}

/// On-demand bounded double-buffered queue. Starts at [`INITIAL_QUEUE_CAP`]
/// (`~90 KiB` total across producer/consumer buffers instead of `16.25 MiB`
/// preallocated by `mpsc::sync_channel(65_536)`), enforces [`QUEUE`] as a hard
/// cap, drains entire batches in one `O(1)` `std::mem::swap`, and shrinks
/// excess capacity once transient bursts subside.
pub(crate) struct LogQueue<T> {
    state: Mutex<QueueState<T>>,
    cvar: Condvar,
    lost: Arc<Lost>,
}

impl<T> std::fmt::Debug for LogQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LogQueue")
    }
}

enum RecvOutcome {
    Batch,
    Timeout,
    Disconnected,
}

impl<T: Waiting> LogQueue<T> {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                buf: Vec::with_capacity(INITIAL_QUEUE_CAP),
                heap: 0,
                sleeping: false,
                closed: false,
                ended: false,
                taken: 0,
                given: 0,
                done: 0,
            }),
            cvar: Condvar::new(),
            lost: Arc::default(),
        })
    }

    pub(crate) fn lost(&self) -> &Arc<Lost> {
        &self.lost
    }

    fn lock(&self) -> MutexGuard<'_, QueueState<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes `line`, or counts it as lost. Never waits for the writer.
    #[inline]
    pub(crate) fn push(&self, line: T) {
        if !self.try_push(line) {
            self.lost.queue_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Takes `line` if there is a place for it; whether there was.
    #[inline]
    pub(crate) fn try_push(&self, line: T) -> bool {
        let heap = line.heap();
        let (places, bytes) = if line.own() {
            (QUEUE + OWN_PLACES, QUEUE_HEAP + OWN_HEAP)
        } else {
            (QUEUE, QUEUE_HEAP)
        };
        let mut q = self.lock();
        if q.closed || q.buf.len() >= places || q.heap.saturating_add(heap) > bytes {
            return false;
        }
        q.buf.push(line);
        q.heap += heap;
        q.taken += 1;
        let wake = q.sleeping;
        q.sleeping = false;
        drop(q);
        if wake {
            self.cvar.notify_one();
        }
        true
    }

    /// Nothing more is taken; the writer ends when it has written the rest.
    pub(crate) fn close(&self) {
        let mut q = self.lock();
        q.closed = true;
        q.sleeping = false;
        drop(q);
        self.cvar.notify_all();
    }

    /// Swaps any ready items into `out` (`out` must be empty); whether there
    /// were any.
    #[inline]
    fn try_swap(&self, out: &mut Vec<T>) -> bool {
        debug_assert!(out.is_empty());
        let mut q = self.lock();
        if q.buf.is_empty() {
            return false;
        }
        q.give(out);
        true
    }

    /// Waits up to `timeout` for at least one record and swaps the ready batch
    /// into `out` (`out` must be empty).
    fn recv_batch_timeout(&self, out: &mut Vec<T>, timeout: Duration) -> RecvOutcome {
        debug_assert!(out.is_empty());
        let mut q = self.lock();
        if q.buf.is_empty() && !q.closed {
            q.sleeping = true;
            let (guard, _) = self
                .cvar
                .wait_timeout_while(q, timeout, |s| s.buf.is_empty() && !s.closed)
                .unwrap_or_else(PoisonError::into_inner);
            q = guard;
            q.sleeping = false;
        }
        if !q.buf.is_empty() {
            q.give(out);
            RecvOutcome::Batch
        } else if q.closed {
            RecvOutcome::Disconnected
        } else {
            RecvOutcome::Timeout
        }
    }

    /// The writer is done with what it was given.
    fn written(&self) {
        let mut q = self.lock();
        q.done = q.given;
    }

    /// Takes nothing more, and waits until the writer has written the rest
    /// and said what is missing, for `limit` at most; whether it has.
    pub(crate) fn finish(&self, limit: Duration) -> bool {
        self.close();
        self.wait(limit, |q| q.ended)
    }

    /// Waits until the writer is done with all that waits now, for `limit` at
    /// most; whether it is.
    pub(crate) fn wait_written(&self, limit: Duration) -> bool {
        let mut all = None;
        self.wait(limit, |q| q.done >= *all.get_or_insert(q.taken))
    }

    /// Waits until `so` is true, for `limit` at most; whether it is. The lock
    /// is asked for, never waited for: a thread that panics may be the one
    /// that holds it.
    fn wait(&self, limit: Duration, mut so: impl FnMut(&QueueState<T>) -> bool) -> bool {
        let until = Instant::now() + limit;
        loop {
            let state = match self.state.try_lock() {
                Ok(q) => Some(q),
                Err(TryLockError::Poisoned(q)) => Some(q.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            };
            if state.is_some_and(|q| so(&q)) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(ASK_AGAIN);
        }
    }
}

#[inline]
fn clear_and_trim<T>(batch: &mut Vec<T>) {
    batch.clear();
    if batch.capacity() > SHRINK_THRESHOLD_CAP {
        batch.shrink_to(STEADY_QUEUE_CAP);
    }
}

/// Where the lines of a queue go.
pub(crate) trait Sink<T> {
    fn write(&mut self, batch: &[T]);

    /// Hands what was written to the system and looks after the log. Called
    /// after each batch, and every [`LOOK_EVERY`] without one.
    fn rest(&mut self);

    /// The same for the last time: what the system does not take now is lost.
    fn end(&mut self);
}

/// The writer's thread: writes what comes through `queue` to `sink` until the
/// queue is closed and empty.
pub(crate) fn run<T: Waiting>(queue: &LogQueue<T>, sink: &mut impl Sink<T>) {
    let mut batch = Vec::with_capacity(INITIAL_QUEUE_CAP);
    loop {
        match queue.recv_batch_timeout(&mut batch, LOOK_EVERY) {
            RecvOutcome::Batch => loop {
                sink.write(&batch);
                clear_and_trim(&mut batch);
                sink.rest();
                queue.written();
                // Yield briefly before parking on `cvar`: records that arrive
                // within 8 ms are drained in one O(1) move and written with
                // one call, without per-request `futex_wake` syscalls or
                // per-line `write(2)` calls.
                std::thread::sleep(COALESCE_WINDOW);
                if !queue.try_swap(&mut batch) {
                    break;
                }
            },
            RecvOutcome::Timeout => sink.rest(),
            RecvOutcome::Disconnected => {
                sink.end();
                queue.lock().ended = true;
                return;
            }
        }
    }
}

/// When to say again what stays true: at once, then after a minute.
#[derive(Debug, Default)]
pub(crate) struct Rarely(Option<Instant>);

impl Rarely {
    pub(crate) fn is_time(&mut self, now: Instant) -> bool {
        let lately = |at: Instant| now.saturating_duration_since(at) < TELL_EVERY;
        if self.0.is_some_and(lately) {
            return false;
        }
        self.0 = Some(now);
        true
    }
}

/// Where a log's lines go.
#[derive(Debug)]
pub(crate) enum Place {
    File {
        file: File,
        /// It may end with a part of a line, so what comes next begins with
        /// a line break.
        cut: bool,
    },
    /// The file could not be opened yet, because of this: every write fails
    /// with it.
    NoFile(io::ErrorKind),
}

impl From<File> for Place {
    fn from(file: File) -> Self {
        Self::File { file, cut: false }
    }
}

impl Write for Place {
    fn write(&mut self, lines: &[u8]) -> io::Result<usize> {
        match self {
            Self::File { file, cut } => {
                if *cut {
                    file.write_all(b"\n")?;
                    *cut = false;
                }
                file.write(lines)
            }
            Self::NoFile(why) => Err((*why).into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.flush(),
            Self::NoFile(_) => Ok(()),
        }
    }
}

/// A log's file. A line is written whole or counted as lost.
#[derive(Debug)]
pub(crate) struct Lines {
    /// Keeps what the system does not take and tries it again with the next
    /// lines: nothing in it is lost while the disk is full, and no line is
    /// cut in two.
    out: BufWriter<Place>,
    lost: Arc<Lost>,
    /// Why the system last refused a line.
    refused: Option<std::io::Error>,
    /// It refused what is in `out` when that was last tried.
    waits: bool,
    /// How many lost lines were told, by reason.
    told: [u64; 2],
    tell: Rarely,
}

/// Lines that are missing from a log since that was last told.
#[derive(Debug)]
pub(crate) struct Untold {
    pub(crate) lines: u64,
    pub(crate) why: String,
    /// All since the start, by reason.
    all: [u64; 2],
}

impl Lines {
    pub(crate) fn new(place: Place, buffer: usize, lost: Arc<Lost>) -> Self {
        Self {
            out: BufWriter::with_capacity(buffer, place),
            lost,
            refused: None,
            waits: false,
            told: [0; 2],
            tell: Rarely::default(),
        }
    }

    /// Takes `line`, or counts it as lost; whether it was taken.
    #[inline]
    pub(crate) fn put(&mut self, line: &[u8]) -> bool {
        let Err(e) = self.out.write_all(line) else {
            return true;
        };
        // (Nothing waits in the buffer: the line was longer than that and
        // went to the system at once, which may have taken a part.)
        if self.out.buffer().is_empty()
            && let Place::File { cut, .. } = self.out.get_mut()
        {
            *cut = true;
        }
        self.lost.write_failed.fetch_add(1, Ordering::Relaxed);
        self.refused = Some(e);
        false
    }

    /// Hands everything to the system; whether it took it.
    pub(crate) fn flush(&mut self) -> bool {
        let taken = self.out.flush();
        self.waits = taken.is_err();
        if let Err(e) = taken {
            self.refused = Some(e);
        }
        !self.waits
    }

    /// Lines that the system has refused so far and that are tried again. (0
    /// without a file: whoever cannot open it says that.)
    pub(crate) fn waiting(&self) -> u64 {
        match self.out.get_ref() {
            Place::File { .. } if self.waits => self.left(),
            _ => 0,
        }
    }

    /// Lines in the buffer. (A line break at its beginning ends one that the
    /// system has taken.)
    fn left(&self) -> u64 {
        let left = self.out.buffer();
        let left = left.strip_prefix(b"\n").unwrap_or(left);
        left.iter().filter(|b| **b == b'\n').count() as u64
    }

    pub(crate) fn file(&self) -> Option<&File> {
        match self.out.get_ref() {
            Place::File { file, .. } => Some(file),
            Place::NoFile(_) => None,
        }
    }

    /// Bytes in the file. (Asked, not counted: somebody may have cut it.)
    pub(crate) fn size(&self) -> u64 {
        let meta = self.file().map(File::metadata);
        meta.and_then(Result::ok).map_or(0, |m| m.len())
    }

    /// The next lines go to `next`. Those the old file never took are lost;
    /// if there was none yet, they waited for this one.
    pub(crate) fn change(&mut self, next: Place) {
        if let Place::NoFile(_) = self.out.get_ref() {
            *self.out.get_mut() = next;
            return;
        }
        self.flush();
        self.leave_for(next);
    }

    /// The log ends: what the system does not take now is lost. That is to
    /// be told at once, as there is no later.
    pub(crate) fn give_up(&mut self) {
        if !self.flush() {
            let why = self.refused.as_ref().map(io::Error::kind);
            self.leave_for(Place::NoFile(why.unwrap_or(io::ErrorKind::Other)));
        }
        self.tell = Rarely::default();
    }

    /// Goes on in `next` without the lines the old place has not taken.
    fn leave_for(&mut self, next: Place) {
        self.lost
            .write_failed
            .fetch_add(self.left(), Ordering::Relaxed);
        self.waits = false;
        let next = BufWriter::with_capacity(self.out.capacity(), next);
        // (In parts: dropped whole, the old one would try once more.)
        drop(std::mem::replace(&mut self.out, next).into_parts());
    }

    /// The lines lost since this was last told, when there are any, or some
    /// that are `waiting`, and it is time to tell it. (A message for each
    /// would bury everything else the gateway has to say.)
    pub(crate) fn untold(&mut self, waiting: u64, now: Instant) -> Option<Untold> {
        let all = self.lost.by_reason().map(|(_, lines)| lines);
        let queue_full = all[0].saturating_sub(self.told[0]);
        let write_failed = all[1].saturating_sub(self.told[1]);
        let lines = queue_full.saturating_add(write_failed);
        if (lines == 0 && waiting == 0) || !self.tell.is_time(now) {
            return None;
        }
        let why = match &self.refused {
            Some(e) if write_failed > 0 || lines == 0 => e.to_string(),
            _ => "more came than could be written".to_owned(),
        };
        Some(Untold { lines, why, all })
    }

    /// `news` was told. (What was not comes again a minute later, with what
    /// is lost until then.)
    pub(crate) fn told(&mut self, news: &Untold) {
        self.told = news.all;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[derive(Debug, Clone, PartialEq)]
    struct Line {
        text: String,
        own: bool,
    }

    impl Waiting for Line {
        fn heap(&self) -> usize {
            self.text.len()
        }
        fn own(&self) -> bool {
            self.own
        }
    }

    fn line(text: &str) -> Line {
        Line {
            text: text.to_owned(),
            own: false,
        }
    }

    fn own(text: &str) -> Line {
        Line {
            text: text.to_owned(),
            own: true,
        }
    }

    impl Sink<Line> for Lines {
        fn write(&mut self, batch: &[Line]) {
            for l in batch {
                self.put(format!("{}\n", l.text).as_bytes());
            }
        }
        fn rest(&mut self) {
            self.flush();
        }
        fn end(&mut self) {
            self.give_up();
        }
    }

    /// A file that takes nothing, as on a full disk: opened to be read.
    fn refuses() -> Place {
        File::open("/dev/null").expect("open").into()
    }

    #[test]
    fn queue_starts_compact_enforces_cap_and_shrinks_after_burst() {
        let q = LogQueue::new();
        assert_eq!(q.lock().buf.capacity(), INITIAL_QUEUE_CAP);
        for _ in 0..QUEUE {
            assert!(q.try_push(line("")));
        }
        assert!(!q.try_push(line("")), "QUEUE hard cap must reject overflow");
        let mut batch = Vec::with_capacity(INITIAL_QUEUE_CAP);
        assert!(q.try_swap(&mut batch));
        assert_eq!(batch.len(), QUEUE);
        clear_and_trim(&mut batch);
        assert!(batch.capacity() <= SHRINK_THRESHOLD_CAP);
        q.close();
        assert!(!q.try_push(line("")));
    }

    /// Long paths are what a client can fill memory with while nothing is
    /// written.
    #[test]
    fn the_bytes_of_waiting_lines_are_bounded_too() {
        let q = LogQueue::new();
        let long = "p".repeat(64 * 1024);
        let mut taken = 0;
        while q.try_push(line(&long)) {
            taken += 1;
            assert!(taken < QUEUE, "no end to it");
        }
        assert_eq!(taken * long.len(), QUEUE_HEAP);
        // The gateway's own word is still taken, up to a limit as well.
        assert!(q.try_push(own("a warning")));
        assert!(q.lock().heap <= QUEUE_HEAP + OWN_HEAP);
        // Once they are given to the writer there is room again.
        assert!(q.try_swap(&mut Vec::new()));
        assert!(q.try_push(line(&long)));
    }

    #[test]
    fn requests_do_not_push_out_the_gateways_own_messages() {
        let q = LogQueue::new();
        for _ in 0..QUEUE + 10 {
            q.push(line(""));
        }
        assert_eq!(q.lost().total(), 10);
        for _ in 0..OWN_PLACES + 3 {
            q.push(own("a warning"));
        }
        assert_eq!(q.lost().total(), 13, "bounded, too");
        assert_eq!(
            q.lost().by_reason(),
            [("queue_full", 13), ("write_failed", 0)]
        );
    }

    #[test]
    fn a_reader_that_stops_reading_costs_lines_and_no_time() {
        let (mut reader, writer) = std::io::pipe().expect("pipe");
        let q = LogQueue::new();
        let thread = {
            let q = q.clone();
            let mut to = Lines::new(
                File::from(std::os::fd::OwnedFd::from(writer)).into(),
                4096,
                q.lost().clone(),
            );
            std::thread::spawn(move || run(&q, &mut to))
        };
        // More than the pipe, the writer's hands and the queue hold.
        let sent = 2 * QUEUE + 40_000;
        let started = Instant::now();
        for i in 0..sent {
            q.push(line(&format!("line {i}")));
        }
        assert!(started.elapsed() < Duration::from_secs(10));
        let lost = q.lost().total();
        assert!(lost > 0);
        assert!(!q.wait_written(Duration::from_millis(50)), "nobody reads");
        // It reads again: whole lines, in their order, all but the lost ones.
        q.close();
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("read");
        thread.join().expect("the writer ended");
        let mut last = None;
        for l in text.lines() {
            let n: usize = l.strip_prefix("line ").expect("whole").parse().expect("n");
            assert!(last.is_none_or(|b| b < n), "{l}");
            last = Some(n);
        }
        assert_eq!(text.lines().count() as u64, sent as u64 - lost);
    }

    #[test]
    fn the_end_waits_for_the_writer_and_never_for_the_lock() {
        let q = LogQueue::new();
        assert!(q.wait_written(Duration::ZERO), "nothing waits");
        q.push(line("one"));
        assert!(!q.wait_written(Duration::from_millis(5)), "no writer yet");
        let thread = {
            let q = q.clone();
            let mut to = Lines::new(refuses(), 4096, q.lost().clone());
            std::thread::spawn(move || run(&q, &mut to))
        };
        // (Written or refused: the writer is done with it.)
        assert!(q.wait_written(Duration::from_secs(10)));
        q.push(line("two"));
        {
            let _held = q.lock();
            let asked = Instant::now();
            assert!(!q.wait_written(Duration::from_millis(20)));
            assert!(asked.elapsed() < Duration::from_secs(5));
        }
        assert!(q.wait_written(Duration::from_secs(10)));
        assert_eq!(q.lost().total(), 0, "both wait for a file that takes them");
        // At the end there is nothing left to wait for.
        assert!(q.finish(Duration::from_secs(10)));
        assert_eq!(
            q.lost().by_reason(),
            [("queue_full", 0), ("write_failed", 2)]
        );
        thread.join().expect("the writer ended");
        q.push(line("three"));
        assert_eq!(q.lost().total(), 3, "nobody is there to write it");
        let no_writer = LogQueue::<Line>::new();
        assert!(!no_writer.finish(Duration::from_millis(5)));
    }

    #[test]
    fn lost_lines_are_told_once_a_minute_with_their_number() {
        let lost: Arc<Lost> = Arc::default();
        // (Each line is longer than the buffer: none is kept for later.)
        let mut to = Lines::new(refuses(), 1, lost.clone());
        let start = Instant::now();
        let after = |secs| start + Duration::from_secs(secs);
        assert!(to.untold(0, start).is_none());
        for _ in 0..1000 {
            assert!(!to.put(b"a line\n"));
        }
        let news = to.untold(0, start).expect("told at once");
        assert_eq!(news.lines, 1000);
        assert!(news.why.contains("os error"), "{}", news.why);
        to.told(&news);
        for _ in 0..500 {
            to.put(b"a line\n");
        }
        assert!(to.untold(0, after(59)).is_none());
        let news = to.untold(0, after(60)).expect("again");
        assert_eq!(news.lines, 500);
        // The message found no place: its lines are in the next one.
        to.put(b"a line\n");
        assert!(to.untold(0, after(119)).is_none());
        let news = to.untold(0, after(120)).expect("again");
        assert_eq!(news.lines, 501);
        to.told(&news);
        assert!(to.untold(0, after(600)).is_none(), "no news");
        assert_eq!(
            lost.by_reason(),
            [("queue_full", 0), ("write_failed", 1501)]
        );
        // At the end nobody waits for the minute to be over.
        to.put(b"a line\n");
        let news = to.untold(0, after(600)).expect("one");
        to.told(&news);
        to.put(b"a line\n");
        assert!(to.untold(0, after(601)).is_none());
        to.give_up();
        assert_eq!(to.untold(0, after(601)).expect("the last").lines, 1);
    }

    /// Lines that wait are not lost, and are told too: they may wait for long
    /// where only a few come.
    #[test]
    fn lines_that_wait_are_counted_and_told() {
        let lost: Arc<Lost> = Arc::default();
        let mut to = Lines::new(refuses(), 4096, lost.clone());
        let start = Instant::now();
        to.put(b"one\n");
        assert_eq!(to.waiting(), 0, "nobody has refused it");
        assert!(!to.flush());
        to.put(b"two\n");
        assert_eq!(to.waiting(), 2);
        let news = to.untold(to.waiting(), start).expect("told at once");
        assert_eq!(news.lines, 0);
        assert!(news.why.contains("os error"), "{}", news.why);
        assert_eq!(lost.total(), 0);
        to.give_up();
        assert_eq!((to.waiting(), lost.total()), (0, 2));
        assert!(to.flush(), "nothing is left to be tried again");
    }

    /// One longer than the buffer goes to the system at once. What a disk
    /// took of it before it was full must not begin the next line.
    #[test]
    fn a_line_that_was_cut_does_not_spoil_the_next_one() {
        let (to, mut from) = std::os::unix::net::UnixStream::pair().expect("pair");
        // Full once nobody reads, with a part of the line taken.
        to.set_nonblocking(true).expect("to");
        let lost: Arc<Lost> = Arc::default();
        let to = File::from(std::os::fd::OwnedFd::from(to));
        let mut lines = Lines::new(to.into(), 4096, lost.clone());
        let long = format!("{}\n", "x".repeat(4 * 1024 * 1024));
        lines.put(long.as_bytes());
        assert_eq!(lost.total(), 1);
        // There is room again.
        from.set_nonblocking(true).expect("from");
        let mut part = Vec::new();
        let _ = from.read_to_end(&mut part);
        assert!((1..long.len()).contains(&part.len()), "{}", part.len());
        lines.put(b"next\n");
        lines.put(b"last\n");
        assert!(lines.flush());
        drop(lines);
        let mut rest = String::new();
        from.read_to_string(&mut rest).expect("read");
        assert_eq!(rest, "\nnext\nlast\n");
        assert_eq!(lost.total(), 1);
    }

    /// What the full disk did not take is still there when it takes again,
    /// or is counted when the log goes on elsewhere.
    #[test]
    fn lines_a_disk_refused_are_kept_or_counted() {
        let lost: Arc<Lost> = Arc::default();
        let mut to = Lines::new(refuses(), 64, lost.clone());
        to.put(b"one\n");
        to.put(b"two\n");
        to.flush();
        assert_eq!((lost.total(), to.waiting()), (0, 2), "they wait");
        let (mut reader, writer) = std::io::pipe().expect("pipe");
        to.change(File::from(std::os::fd::OwnedFd::from(writer)).into());
        assert_eq!((lost.total(), to.waiting()), (2, 0));
        to.put(b"three\n");
        to.flush();
        drop(to);
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("read");
        assert_eq!(text, "three\n");
    }
}
