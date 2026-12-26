//! Storage that may stop answering: a file server on the network, or a
//! program that stands in for a disk. The kernel holds whoever asks it for
//! something until it answers, and lets nobody go before that.
//!
//! A worker serves the visitors of many sites, so none asks such storage.
//! Threads that may wait do ([`crate::waiting`]), a few for each storage
//! ([`PLACES`]) and fewer for each root ([`OF_A_ROOT`]), and who waits for
//! one gives up after a while. What is on this machine answers sooner than
//! another thread wakes up: that the worker asks itself.
//!
//! Closing a file asks the storage, too, where another program stands in for
//! a disk. The thread that has read a small file closes it, after it has
//! answered and before it gives its place to the next: so there are never
//! more of these than places. What was sent as a download is closed by the
//! thread that has read its end. All else (a visitor left, or asked only
//! whether a file has changed) waits for a place as a look does
//! ([`Share::close`]).

use crate::clock::coarse_ms;
use crate::document_root::Root;
pub(crate) use crate::waiting::PATIENCE;
use crate::waiting::{on_a_thread, share_of_threads};
use cap_std::fs::Dir;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Result;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

/// Threads that may wait for one storage at once.
const PLACES: usize = 40;

/// Threads that may wait for what one root leads to, on any storage: the
/// files of one site do not take a share from the others on it, nor do many
/// silent ones that its links lead to take the threads of all.
const OF_A_ROOT: usize = 8;

/// Threads next to [`PLACES`] for roots that use all of theirs, while less
/// than half of those for all storage are in use: a site that is busy alone
/// uses its share as fast as it is. (Not some of the places: one root that
/// holds these for good leaves the others as many as there were.) One root
/// has no more than these on all storage together.
const MORE: usize = 24;

/// Places given in addition where all are held for good. (Storage that was
/// taken away and put back does not answer those who had asked before.)
const IN_PLACE: usize = 3;

/// Threads that may wait for all of them together, next to one for each.
static ALL: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(all()));

fn all() -> usize {
    share_of_threads(256)
}

/// How long storage that is silent is left alone before one visitor tries
/// again. (Those who wait for it hear of it sooner when it answers. This is
/// for storage that forgot them.)
const AGAIN_MS: u64 = 10_000;

/// How often the log is told of the same storage.
const TELL_MS: u64 = 60_000;

/// Places for threads, some of which may never come back.
#[derive(Debug)]
pub(crate) struct Places {
    free: Arc<Semaphore>,
    /// When one was last taken or given back.
    moved: AtomicU64,
    /// Those given in addition for others that are held for good.
    lost: AtomicUsize,
    /// How many of [`MORE`] the root may still have.
    more: Arc<Semaphore>,
}

impl Places {
    fn new(most: usize, more: Arc<Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            free: Arc::new(Semaphore::new(most)),
            moved: AtomicU64::new(coarse_ms()),
            lost: AtomicUsize::new(0),
            more,
        })
    }

    pub(crate) fn of_a_root() -> Arc<Self> {
        Self::new(OF_A_ROOT, Arc::new(Semaphore::new(MORE)))
    }

    /// New ones for the same root. (What it holds of [`MORE`] it still does.)
    pub(crate) fn anew(&self) -> Arc<Self> {
        Self::new(OF_A_ROOT, self.more.clone())
    }

    /// Whether any is held.
    pub(crate) fn are_in_use(&self) -> bool {
        self.free.available_permits() < OF_A_ROOT + self.lost.load(Ordering::Relaxed)
    }

    /// Whether all have been held for ten seconds; then not for as long.
    fn stand_still(&self) -> bool {
        let (now, moved) = (coarse_ms(), self.moved.load(Ordering::Relaxed));
        let (order, on_loss) = (Ordering::Relaxed, Ordering::Relaxed);
        now.saturating_sub(moved) >= AGAIN_MS
            && (self.moved)
                .compare_exchange(moved, now, order, on_loss)
                .is_ok()
    }

    /// Waits for a place. If all are held for good there is another one.
    async fn take(self: &Arc<Self>) -> Option<Place> {
        if self.free.available_permits() == 0
            && self.stand_still()
            && count_up(&self.lost, IN_PLACE)
        {
            self.free.add_permits(1);
        }
        let permit = self.free.clone().acquire_owned().await.ok()?;
        self.moved.fetch_max(coarse_ms(), Ordering::Relaxed);
        Some(Place {
            permit: Some(permit),
            since: coarse_ms(),
            of: self.clone(),
        })
    }
}

/// One more, if there are fewer than `most`.
fn count_up(n: &AtomicUsize, most: usize) -> bool {
    let (order, on_loss) = (Ordering::Relaxed, Ordering::Relaxed);
    n.try_update(order, on_loss, |n| (n < most).then_some(n + 1))
        .is_ok()
}

fn count_down(n: &AtomicUsize) -> bool {
    let (order, on_loss) = (Ordering::Relaxed, Ordering::Relaxed);
    n.try_update(order, on_loss, |n| n.checked_sub(1)).is_ok()
}

/// One of [`Places`], until it is dropped.
#[derive(Debug)]
struct Place {
    permit: Option<OwnedSemaphorePermit>,
    since: u64,
    of: Arc<Places>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let now = coarse_ms();
        self.of.moved.fetch_max(now, Ordering::Relaxed);
        // There may be another one for this already.
        if now.saturating_sub(self.since) >= AGAIN_MS
            && count_down(&self.of.lost)
            && let Some(permit) = self.permit.take()
        {
            permit.forget();
        }
    }
}

/// Storage that is not on this machine.
#[derive(Debug)]
pub(crate) struct Far {
    places: Arc<Places>,
    /// See [`MORE`].
    more: Arc<Semaphore>,
    /// One thread is its own, however many others are silent and hold all
    /// of theirs.
    own: Arc<Semaphore>,
    /// When it last gave somebody an answer.
    answered: AtomicU64,
    /// When the log may be told again.
    tell: AtomicU64,
    /// Held by a test: nobody gets an answer.
    #[cfg(test)]
    pub(crate) stopped: std::sync::RwLock<()>,
}

/// Those in use, by the number the kernel gives each file system.
static BY_DEVICE: Mutex<BTreeMap<u64, Weak<Far>>> = Mutex::new(BTreeMap::new());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The storage that `folder` is on; `None`: this machine's. This asks it.
pub(crate) fn of(folder: &Dir) -> Result<Option<Arc<Far>>> {
    use cap_std::fs::MetadataExt as _;
    if is_here(folder) {
        return Ok(None);
    }
    Ok(Some(Far::with_device(folder.dir_metadata()?.dev())))
}

/// Whether an open file or folder is in this machine's memory or on its
/// disks, as far as is known: what is not known counts as elsewhere. This
/// asks the storage.
pub(crate) fn is_here(it: impl AsFd) -> bool {
    #[cfg(target_os = "linux")]
    return rustix::fs::fstatfs(it).is_ok_and(|fs| {
        // (The field's type differs between processors.)
        #[allow(clippy::unnecessary_cast)]
        let kind = fs.f_type as i64 & 0xffff_ffff;
        matches!(
            kind,
            0x794c_7630 // overlayfs
            | 0x0102_1994 | 0x8584_58f6 // tmpfs, ramfs
            | 0xef53 | 0x5846_5342 | 0x9123_683e | 0xf2f5_2010 // ext4, xfs, btrfs, f2fs
            | 0x2fc1_2fc1 | 0xca45_1a4e // zfs, bcachefs
            | 0x3153_464a | 0x5265_4973 | 0x7366_746e // jfs, reiserfs, ntfs3
            | 0x4d44 | 0x2011_bab0 // vfat, exfat
            | 0xe0f5_e1e2 | 0x7371_7368 | 0x9660 // erofs, squashfs, iso9660
        )
    });
    #[cfg(target_vendor = "apple")]
    return rustix::fs::fstatfs(it)
        .is_ok_and(|fs| fs.f_flags & libc::MNT_LOCAL.cast_unsigned() != 0);
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = it;
        true
    }
}

/// Whether the file system that an open file or folder is on gives long
/// names a short one as well (`GIT~1` for `.git`), as those of Windows do.
/// This asks the storage.
pub(crate) fn has_short_names(it: impl AsFd) -> bool {
    #[cfg(test)]
    if tests_short::has(&it) {
        return true;
    }
    #[cfg(target_os = "linux")]
    return rustix::fs::fstatfs(it).is_ok_and(|fs| {
        #[allow(clippy::unnecessary_cast)]
        let kind = fs.f_type as i64 & 0xffff_ffff;
        matches!(
            kind,
            0x4d44 // vfat, msdos
            | 0x5346_544e | 0x7366_746e // ntfs, ntfs3
            | 0x517b | 0xff53_4d42 | 0xfe53_4d42 // smb, cifs, smb2
        )
    });
    #[cfg(not(target_os = "linux"))]
    {
        let _ = it;
        false
    }
}

/// Folders and files a test has on such a file system, by number.
#[cfg(test)]
pub(crate) mod tests_short {
    use super::{AsFd, Mutex, lock};

    static ALL: Mutex<Vec<u64>> = Mutex::new(Vec::new());

    pub(super) fn has(it: &impl AsFd) -> bool {
        #[allow(clippy::unnecessary_cast)]
        rustix::fs::fstat(it).is_ok_and(|s| lock(&ALL).contains(&(s.st_ino as u64)))
    }

    pub(crate) fn put(number: u64) {
        lock(&ALL).push(number);
    }
}

/// Whether it is `at` or later: for one who asks, and then not for `every`.
pub(crate) fn is_time(at: &AtomicU64, every: u64) -> bool {
    let (now, next) = (coarse_ms(), at.load(Ordering::Relaxed));
    let (order, on_loss) = (Ordering::Relaxed, Ordering::Relaxed);
    now >= next
        && at
            .compare_exchange(next, now + every, order, on_loss)
            .is_ok()
}

impl Far {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            places: Places::new(PLACES, Arc::new(Semaphore::new(0))),
            more: Arc::new(Semaphore::new(MORE)),
            own: Arc::new(Semaphore::new(1)),
            answered: AtomicU64::new(0),
            tell: AtomicU64::new(0),
            #[cfg(test)]
            stopped: std::sync::RwLock::default(),
        })
    }

    fn with_device(device: u64) -> Arc<Self> {
        let mut all = lock(&BY_DEVICE);
        if let Some(far) = all.get(&device).and_then(Weak::upgrade) {
            return far;
        }
        all.retain(|_, far| far.strong_count() > 0);
        let far = Self::new();
        all.insert(device, Arc::downgrade(&far));
        far
    }

    /// One of [`MORE`] for a root with these `places`, if there is one.
    fn one_more(&self, places: &Places) -> Option<[OwnedSemaphorePermit; 2]> {
        if ALL.available_permits() * 2 < all() {
            return None;
        }
        let of_root = places.more.clone().try_acquire_owned().ok()?;
        Some([of_root, self.more.clone().try_acquire_owned().ok()?])
    }

    /// Whether the log should hear that there was no answer.
    pub(crate) fn may_tell(&self) -> bool {
        is_time(&self.tell, TELL_MS)
    }
}

/// How a storage has treated the visitors of one root. (They speak for no
/// other: a single file that never answers makes nobody else wait.)
#[derive(Debug, Default)]
pub(crate) struct Asked {
    /// When the last of them asked who gave up waiting.
    in_vain: AtomicU64,
    /// When one may try while there is no answer.
    again: AtomicU64,
}

/// The log hears once a minute that the system has no thread to give.
fn tell_no_thread(error: &std::io::Error) {
    static TELL: AtomicU64 = AtomicU64::new(0);
    if is_time(&TELL, TELL_MS) {
        tracing::warn!(
            %error,
            "no thread can be started to ask storage that is not on this machine: visitors \
             who need one get 503 (is the limit of processes, `pids.max`, too low?)"
        );
    }
}

/// Whether an error means that this process, or the system, has too many
/// files open. It says nothing about the file that was asked for.
pub(crate) fn is_out_of_files(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

thread_local! {
    /// This thread holds a place, and closes itself what nobody needs.
    static HOLDS_A_PLACE: Cell<bool> = const { Cell::new(false) };
}

/// A file that nobody needs any more. Whoever drops this is not held.
struct Done(Option<File>);

impl Drop for Done {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            let _ = on_a_thread(move || drop(file));
        }
    }
}

/// Storage as one root uses it.
#[derive(Debug, Clone)]
pub(crate) struct Share {
    far: Arc<Far>,
    /// (Held by a thread as long as that waits: a site that is taken out and
    /// put in again finds the places it had.)
    root: Arc<Root>,
    /// Those of the root when this was made: what waits for storage that was
    /// taken away since does not take new ones.
    places: Arc<Places>,
    asked: Arc<Asked>,
}

/// What a thread holds while it waits: a place of the root and one of the
/// storage, or one of [`MORE`], and one of [`ALL`] or the storage's own.
#[derive(Default)]
#[allow(dead_code)] // (Given back when they are dropped.)
struct Held {
    root_place: Option<Place>,
    more: Option<[OwnedSemaphorePermit; 2]>,
    storage_place: Option<Place>,
    one_of_all: Option<SemaphorePermit<'static>>,
    own: Option<OwnedSemaphorePermit>,
}

impl Share {
    pub(crate) const fn new(
        far: Arc<Far>,
        root: Arc<Root>,
        places: Arc<Places>,
        asked: Arc<Asked>,
    ) -> Self {
        Self {
            far,
            root,
            places,
            asked,
        }
    }

    /// Whether nobody has had an answer since a visitor of this root asked
    /// in vain. The threads of those wait on, and the first that gets one
    /// ends this.
    fn is_silent(&self) -> bool {
        let in_vain = self.asked.in_vain.load(Ordering::Relaxed);
        in_vain != 0 && in_vain >= self.far.answered.load(Ordering::Relaxed)
    }

    /// Whether to try all the same. That is for one visitor now and then.
    fn may_try(&self) -> bool {
        is_time(&self.asked.again, AGAIN_MS)
    }

    /// Waits for a place among those of the root.
    async fn of_root(&self) -> Option<Held> {
        let mut held = Held::default();
        if self.places.free.available_permits() == 0 {
            held.more = self.far.one_more(&self.places);
        }
        if held.more.is_none() {
            held.root_place = Some(self.places.take().await?);
        }
        Some(held)
    }

    /// Waits for all else that a thread needs.
    async fn held(&self, mut held: Held) -> Option<Held> {
        // (Not one of all while waiting for one of these.)
        if held.more.is_none() {
            held.storage_place = Some(self.far.places.take().await?);
        }
        tokio::select! {
            biased;
            of_all = ALL.acquire() => held.one_of_all = of_all.ok(),
            own = self.far.own.clone().acquire_owned() => held.own = own.ok(),
        }
        Some(held)
    }

    /// Has a thread do `work` while it holds `held`. An error: there is none.
    fn send(&self, held: Held, work: impl FnOnce() + Send + 'static) -> Result<()> {
        let this = self.clone();
        let sent = on_a_thread(move || {
            #[cfg(test)]
            drop(this.far.stopped.read());
            HOLDS_A_PLACE.set(true);
            work();
            HOLDS_A_PLACE.set(false);
            drop((held, this));
        });
        sent.inspect_err(tell_no_thread)
    }

    /// As [`Self::ask`] for a visitor, who does not join others in waiting
    /// for storage that is silent.
    pub(crate) async fn look<T: Send + 'static, R: Send + 'static>(
        &self,
        work: impl FnOnce() -> (T, R) + Send + 'static,
    ) -> Option<T> {
        if self.is_silent() && !self.may_try() {
            self.root.asked_in_vain();
            return None;
        }
        self.ask(PATIENCE, work).await
    }

    /// Has another thread do `work`, which asks this storage, and waits for
    /// `patience` at most. `None`: there was no answer. The second thing
    /// that `work` returns is dropped by the thread, after it has answered
    /// and before anybody else has its place.
    pub(crate) async fn ask<T: Send + 'static, R: Send + 'static>(
        &self,
        patience: Duration,
        work: impl FnOnce() -> (T, R) + Send + 'static,
    ) -> Option<T> {
        let until = tokio::time::Instant::now() + patience;
        // (That a root has no place left says nothing about the storage.)
        let of_root = tokio::time::timeout_at(until, self.of_root()).await;
        let Ok(of_root) = of_root else {
            self.root.asked_in_vain();
            return None;
        };
        let began = coarse_ms();
        let answer = async {
            let held = self.held(of_root?).await?;
            let (tell, answer) = tokio::sync::oneshot::channel();
            let far = self.far.clone();
            let sent = self.send(held, move || {
                let (answer, rest) = work();
                far.answered.fetch_max(coarse_ms(), Ordering::Relaxed);
                let _ = tell.send(answer);
                drop(rest);
            });
            sent.ok()?;
            answer.await.ok()
        };
        if let Ok(answer) = tokio::time::timeout_at(until, answer).await {
            return answer;
        }
        self.asked.in_vain.fetch_max(began, Ordering::Relaxed);
        let later = coarse_ms() + AGAIN_MS;
        self.asked.again.fetch_max(later, Ordering::Relaxed);
        self.root.asked_in_vain();
        None
    }

    /// Whether the log should hear that there was no answer.
    pub(crate) fn may_tell(&self) -> bool {
        self.far.may_tell()
    }

    #[cfg(test)]
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.far, &other.far)
    }

    /// Closes `file`, which can mean to wait, too, without holding who is
    /// done with it: a thread that has a place does it at once, and for
    /// others one does that waits for its turn among those who look for
    /// files. So who opens many waits until they are closed.
    pub(crate) fn close(&self, file: File) {
        if HOLDS_A_PLACE.get() {
            return;
        }
        let done = Done(Some(file));
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let this = self.clone();
        runtime.spawn(async move {
            // (Not lost when there is no thread.)
            let done = Arc::new(Mutex::new(done));
            loop {
                let Some(of_root) = this.of_root().await else {
                    return;
                };
                let Some(held) = this.held(of_root).await else {
                    return;
                };
                let it = done.clone();
                let close = move || {
                    let file = lock(&it).0.take();
                    drop(file);
                };
                if this.send(held, close).is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Instant;

    /// Storage as the root `name` uses it.
    fn share(far: &Arc<Far>, name: &str) -> Share {
        Root::of(&Path::new("/nowhere").join(name)).share(far.clone())
    }

    /// Asks for a number, `times` times at once.
    fn ask_at_once(share: &Share, times: usize) -> Vec<tokio::task::JoinHandle<Option<usize>>> {
        let ask = |i| {
            let share = share.clone();
            tokio::spawn(async move { share.look(move || (i, ())).await })
        };
        (0..times).map(ask).collect()
    }

    /// Something a thread holds until told, or is.
    pub(crate) type Go = std::sync::mpsc::Sender<()>;

    /// Has a thread wait for `share` until what comes back is dropped.
    pub(crate) async fn hold(share: &Share) -> Go {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        struct Waits(std::sync::mpsc::Receiver<()>);
        impl Drop for Waits {
            fn drop(&mut self) {
                let _ = self.0.recv();
            }
        }
        let held = share.ask(PATIENCE, move || (1, Waits(wait))).await;
        assert_eq!(held, Some(1), "a place");
        go
    }

    /// A pipe, and its end that a file system would close: who reads the
    /// other end hears when that is done.
    fn a_file() -> (std::io::PipeReader, File) {
        let (read, write) = std::io::pipe().expect("pipe");
        (read, File::from(std::os::fd::OwnedFd::from(write)))
    }

    /// Whether the other end is closed within a while.
    async fn is_closed(mut read: std::io::PipeReader) -> bool {
        use std::io::Read as _;
        let (tell, ended) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || tell.send(read.read(&mut [0]).is_ok_and(|n| n == 0)));
        let ended = tokio::time::timeout(PATIENCE * 4, ended).await;
        ended.is_ok_and(|e| e == Ok(true))
    }

    /// Nobody waits longer than is worth it, those who come later do not
    /// wait at all, and the first answer ends that.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn who_comes_later_does_not_wait() {
        let far = Far::new();
        let one = share(&far, "later");
        assert_eq!(one.look(|| (1, ())).await, Some(1));
        let stopped = far.stopped.write().expect("lock");
        let began = Instant::now();
        for asked in ask_at_once(&one, PLACES + 8) {
            assert_eq!(asked.await.expect("task"), None);
        }
        assert!(began.elapsed() < PATIENCE * 2, "{:?}", began.elapsed());
        let left = far.places.free.available_permits();
        assert_eq!(left, PLACES - OF_A_ROOT, "no more threads");
        assert_eq!(far.more.available_permits(), 0);
        let began = Instant::now();
        for _ in 0..100 {
            assert_eq!(one.look(|| (2, ())).await, None);
        }
        assert!(began.elapsed() < PATIENCE, "{:?}", began.elapsed());
        // One tries again after a while.
        one.asked.again.store(0, Ordering::Relaxed);
        assert!(one.may_try() && !one.may_try());
        assert!(far.may_tell() && !far.may_tell());
        drop(stopped);
        let mut answer = one.look(|| (3, ())).await;
        while answer.is_none() {
            assert!(began.elapsed() < PATIENCE * 4);
            tokio::time::sleep(Duration::from_millis(10)).await;
            answer = one.look(|| (3, ())).await;
        }
        assert_eq!(answer, Some(3));
    }

    /// Storage that forgot those who waited is asked again all the same, by
    /// one.
    #[tokio::test]
    async fn silence_is_not_for_ever() {
        let far = Far::new();
        let one = share(&far, "silence");
        one.asked.in_vain.store(1, Ordering::Relaxed);
        let later = coarse_ms() + AGAIN_MS;
        one.asked.again.store(later, Ordering::Relaxed);
        assert_eq!(one.look(|| (1, ())).await, None);
        one.asked.again.store(coarse_ms(), Ordering::Relaxed);
        assert_eq!(one.look(|| (2, ())).await, Some(2));
        assert_eq!(one.look(|| (3, ())).await, Some(3));
    }

    /// Storage that is busy is not silent: who gave up may have been far
    /// back in the row.
    #[tokio::test]
    async fn busy_is_not_silent() {
        let far = Far::new();
        let one = share(&far, "busy");
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let slow = one.ask(Duration::from_millis(20), move || (wait.recv().is_ok(), ()));
        assert_eq!(slow.await, None);
        assert!(one.is_silent());
        assert_eq!(one.ask(PATIENCE, || (1, ())).await, Some(1));
        assert!(!one.is_silent());
        assert_eq!(one.look(|| (2, ())).await, Some(2));
        drop(go);

        // While all its threads are at work, the next one waits its turn.
        let most = u32::try_from(PLACES).expect("few");
        let at_work = far.places.free.clone().acquire_many_owned(most).await;
        let next = ask_at_once(&one, 1).remove(0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!next.is_finished());
        drop(at_work.expect("open"));
        assert_eq!(next.await.expect("task"), Some(0));
    }

    /// A file of one root that never answers is no reason to send the
    /// visitors of another away, nor are those of storage that is gone.
    #[tokio::test]
    async fn one_root_does_not_speak_for_the_storage() {
        let far = Far::new();
        let (bad, quiet) = (share(&far, "bad"), share(&far, "quiet"));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let hangs = move || (wait.recv().is_ok(), ());
        assert_eq!(bad.ask(Duration::from_millis(20), hangs).await, None);
        assert!(bad.is_silent() && !quiet.is_silent());
        assert_eq!(bad.look(|| (1, ())).await, None);
        // (Also when the root is looked up again.)
        let again = share(&far, "quiet");
        assert_eq!(again.look(|| (2, ())).await, Some(2));
        // The answer that one had is good for all.
        assert_eq!(share(&far, "bad").look(|| (3, ())).await, Some(3));
        drop(go);
        // What a root has asked one storage says nothing about another.
        let asked = &bad.asked;
        asked.in_vain.store(coarse_ms() + 1, Ordering::Relaxed);
        asked.again.store(coarse_ms() + AGAIN_MS, Ordering::Relaxed);
        assert!(share(&far, "bad").is_silent());
        let other = bad.root.share(Far::new());
        assert_eq!(other.look(|| (4, ())).await, Some(4));
    }

    /// Others that are silent leave it a thread, and so do those who hold
    /// all of theirs for another reason.
    #[tokio::test]
    async fn one_thread_is_its_own() {
        let far = Far::new();
        let one = share(&far, "own");
        let most = u32::try_from(ALL.available_permits()).expect("few");
        let all = ALL.acquire_many(most).await.expect("open");
        let began = Instant::now();
        for (i, asked) in ask_at_once(&one, 20).into_iter().enumerate() {
            assert_eq!(asked.await.expect("task"), Some(i));
        }
        assert!(began.elapsed() < PATIENCE, "{:?}", began.elapsed());
        drop(all);
        assert_eq!(one.look(|| (1, ())).await, Some(1));
        while far.own.available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// One root does not take a storage from the others on it, and takes no
    /// more threads by leading to many. Nor do two.
    #[tokio::test]
    async fn a_root_has_a_few_places_only() {
        let (far, other) = (Far::new(), Far::new());
        let (one, two) = (share(&far, "greedy"), share(&far, "modest"));
        let elsewhere = one.root.share(other.clone());
        let mut held = Vec::new();
        // (More than eight, for there is plenty.)
        for i in 0..OF_A_ROOT + MORE {
            let on_other = i < OF_A_ROOT && i % 2 == 1;
            held.push(hold(if on_other { &elsewhere } else { &one }).await);
        }
        let asks = one.ask(Duration::from_millis(50), || (1, ()));
        assert_eq!(asks.await, None);
        assert!(!one.is_silent(), "that says nothing about the storage");
        let asks = elsewhere.ask(Duration::from_millis(50), || (1, ()));
        assert_eq!(asks.await, None, "nor more by leading elsewhere");
        // The second one that does so gets its own, and no more.
        for _ in 0..OF_A_ROOT {
            held.push(hold(&two).await);
        }
        let asks = two.ask(Duration::from_millis(50), || (1, ()));
        assert_eq!(asks.await, None);
        let left = PLACES - OF_A_ROOT / 2 - OF_A_ROOT;
        assert_eq!(far.places.free.available_permits(), left);
        let three = share(&far, "third");
        for (i, asked) in ask_at_once(&three, 40).into_iter().enumerate() {
            assert_eq!(asked.await.expect("task"), Some(i));
        }
        drop(held);
    }

    /// What asked storage that was taken away does not count when something
    /// else is mounted there: a root starts with new places then, a few
    /// times while threads hold the old ones.
    #[tokio::test]
    async fn a_root_whose_storage_was_exchanged_starts_anew() {
        let path = Path::new("/nowhere/exchanged");
        let (far, root) = (Far::new(), Root::of(path));
        let mount = |n| {
            crate::mounts::tests::put(path, n);
            root.asked_in_vain_now();
        };
        let mut held = Vec::new();
        mount(1);
        for n in 0..=3 {
            let below = root.below();
            for _ in 0..OF_A_ROOT {
                held.push(hold(&root.share(far.clone())).await);
            }
            mount(n + 1);
            assert!(root.below().is_same(&below), "the same is there");
            mount(n + 2);
            assert_eq!(!root.below().is_same(&below), n < 3, "{n}");
            assert_eq!(root.places().are_in_use(), n == 3, "{n}");
            // (What was sent from the old one does not take new places.)
            assert!(below.places.are_in_use());
        }
        // Once the old ones are given back there are new ones again.
        drop(held);
        while root.places().are_in_use() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let below = root.below();
        mount(9);
        assert!(!root.below().is_same(&below));
    }

    /// Threads that never come back are made up for, up to a limit, and not
    /// any more when they do come back.
    #[tokio::test]
    async fn places_that_are_lost_are_made_up_for() {
        let places = Places::new(2, Arc::new(Semaphore::new(0)));
        let long_ago = coarse_ms() - AGAIN_MS;
        let now = async || tokio::time::timeout(Duration::from_millis(20), places.take()).await;
        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(now().await.expect("free").expect("open"));
        }
        assert!(now().await.is_err(), "not yet");
        for _ in 0..IN_PLACE {
            places.moved.store(long_ago, Ordering::Relaxed);
            held.push(now().await.expect("another").expect("open"));
            assert!(now().await.is_err(), "one");
        }
        places.moved.store(long_ago, Ordering::Relaxed);
        assert!(now().await.is_err(), "no more than that");
        // One that is given back soon is there for the next.
        held.pop();
        held.push(now().await.expect("free").expect("open"));
        for place in &mut held {
            place.since = long_ago;
        }
        drop(held);
        assert_eq!(places.free.available_permits(), 2);
        assert_eq!(places.lost.load(Ordering::Relaxed), 0);
    }

    /// What a thread has to close it closes itself, after it has answered,
    /// and nobody has its place before.
    #[tokio::test]
    async fn who_has_read_a_file_closes_it() {
        let far = Far::new();
        let one = share(&far, "closes");
        let mut held = Vec::new();
        for _ in 0..OF_A_ROOT + MORE {
            held.push(hold(&one).await);
        }
        let next = one.ask(Duration::from_millis(50), || (0, ()));
        assert_eq!(next.await, None);
        drop(held);
        assert_eq!(one.ask(PATIENCE, || (1, ())).await, Some(1));
    }

    /// Who is done with a file is not held by storage that has to be told: a
    /// thread closes it that waits for a place as others do. However many
    /// there are, those who look for files have their turn and get answers.
    #[tokio::test]
    async fn a_file_is_closed_elsewhere() {
        let far = Far::new();
        let (one, two) = (share(&far, "closed"), share(&far, "other"));
        let mut held = Vec::new();
        for _ in 0..OF_A_ROOT + MORE {
            held.push(hold(&one).await);
        }
        let began = Instant::now();
        let mut open = Vec::new();
        for _ in 0..400 {
            let (read, file) = a_file();
            one.close(file);
            open.push(read);
        }
        assert!(began.elapsed() < PATIENCE, "{:?}", began.elapsed());
        // Another root does not notice, and one that looks for a file now
        // waits until those are closed.
        assert_eq!(two.look(|| (1, ())).await, Some(1));
        let next = ask_at_once(&one, 1).remove(0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!next.is_finished());
        drop(held);
        assert_eq!(next.await.expect("task"), Some(0));
        for read in open {
            assert!(is_closed(read).await);
        }
        // A thread that has a place closes what it is done with itself.
        let (read, file) = a_file();
        let this = one.clone();
        let mut held = Vec::new();
        let closes = move || (this.close(file), ());
        assert_eq!(one.ask(PATIENCE, closes).await, Some(()));
        assert!(is_closed(read).await);
        // Without a runtime (the gateway ends) nobody waits either.
        let (read, file) = a_file();
        let this = one.clone();
        std::thread::spawn(move || this.close(file))
            .join()
            .expect("closed");
        assert!(is_closed(read).await);
        held.push(hold(&one).await);
    }

    #[test]
    fn what_is_here_is_known() {
        let here = Dir::open_ambient_dir(std::env::temp_dir(), cap_std::ambient_authority());
        assert!(of(&here.expect("folder")).expect("asked").is_none());
        #[cfg(target_os = "linux")]
        assert!(!is_here(File::open("/proc/self/stat").expect("open")));
        let one = Far::with_device(7);
        assert!(Arc::ptr_eq(&one, &Far::with_device(7)));
        assert!(!Arc::ptr_eq(&one, &Far::with_device(8)));
        assert_eq!(share_of_threads(1), 1);
    }
}
