//! The folder a site is served from.
//!
//! Deployment tools put each release into a folder of its own and switch a
//! link to it (`current -> releases/7`), so a link on the way to a root is
//! followed anew each time the root is opened. Whoever may write the folder
//! that holds such a link could lead the site to everything the gateway can
//! read: to `/`, or to the files of another account. So a link counts only
//! when root made it, or when it and the folder at the end belong to the
//! same account: that account could have put the folder there without a link.
//!
//! A link can also lead to storage that gives no answer for minutes, or ever
//! (a file server that is gone, an address the automounter waits for), and
//! who asks it is held until there is one. A worker serves the visitors of
//! many sites, so none walks the way to a root itself: a thread made for it
//! does, one at a time for each root, and who needs the folder waits for
//! that thread, but not forever ([`PATIENCE`]). What the folder is on may
//! stop answering later: whoever looks for files in it has to know
//! ([`Folder::far`]).

use crate::clock::coarse_ms;
use crate::kept_files::FRESH_MS;
use crate::mounts;
use crate::storage::{self, Asked, Far, PATIENCE, Places, Share};
use crate::waiting::{on_a_thread, share_of_threads};
use cap_std::fs::Dir;
use ployrix_gateway_config::{GatewayConfig, Route, RouteAction};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Error, ErrorKind, Result};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// The way is walked again after this long, also while it leads to the same
/// folder: a link on it, or the folder, may belong to somebody else by now.
const WALK_MS: u64 = 10_000;

/// That there is no folder holds for a hundred times the processor time it
/// took to find out, within this and [`WALK_MS`]: a first release shows
/// soon, also on storage that is far away, and a way that is laid out to be
/// long costs little.
const REFUSED_MS: u64 = 100;

/// Folders on the way, with those that links lead over. No site has nearly
/// as many.
const MAX_PARTS: usize = 1_000;

/// A folder that is exchanged by two renames is away for less than this.
const EXCHANGED: Duration = Duration::from_millis(20);

/// Roots looked at at once when a configuration is applied.
const LOOKS: usize = 16;

/// A look that has not ended after this long may have asked storage that
/// was taken away since, and is never answered: there may be another one.
const ANOTHER: Duration = Duration::from_secs(10);

/// Looks at one root that may be under way at once, all but the last of
/// them in vain.
const MOST_LOOKS: u8 = 3;

/// The same with those that asked what was mounted there before: when that
/// has changed, they do not count any more.
const MOST_WITH_OLD: u8 = 12;

/// How often a root whose storage was taken away starts with new places
/// while threads still hold all of the old ones.
const MOST_RENEWED: usize = 3;

/// Whether something else is mounted is asked no more often than this.
const ASK_FOR_MOUNTS_MS: u64 = 1_000;

/// A look that has been at one folder for so long is held up there.
const HELD_UP: Duration = Duration::from_secs(1);

/// How often who waits for a place asks for one of those that are kept.
const ASK_FOR_KEPT: Duration = Duration::from_millis(100);

/// A place for each thread that may be on its way at once, for all roots
/// together: one that storage does not answer stays there.
#[derive(Debug)]
struct Looks {
    any: Arc<Semaphore>,
    /// Kept for roots that nobody has looked at yet: they have nothing to
    /// serve from until somebody does. Not for those that would have to wait
    /// where another one is held up ([`go_on`]).
    first: Arc<Semaphore>,
}

impl Looks {
    fn new(any: usize, first: usize) -> Self {
        let places = |n| Arc::new(Semaphore::new(n));
        Self {
            any: places(any),
            first: places(first),
        }
    }
}

static LOOKS_AT_ALL: LazyLock<Arc<Looks>> = LazyLock::new(|| {
    let all = share_of_threads(1024);
    Arc::new(Looks::new(all - all / 4, all / 4))
});

/// Numbers for looks.
static WALKS: AtomicU64 = AtomicU64::new(0);

/// Where the threads are that are on their way, and since when, by the
/// number of the look.
static ON_THE_WAY: Mutex<BTreeMap<u64, (PathBuf, Instant)>> = Mutex::new(BTreeMap::new());

/// Writes down that the look `id` asks for `part` next. One in a place that
/// is `kept` does not follow another one into storage that is silent: many
/// roots on one, whatever links lead there, do not take what is kept. It
/// waits until those who are there now have passed, or gives up. (`began`:
/// when its look did.)
fn go_on(id: u64, part: &Path, kept: bool, began: Instant) -> Result<()> {
    let on = kept.then(|| mounts::elsewhere(part)).flatten();
    loop {
        let mut all = lock(&ON_THE_WAY);
        // (Nobody has to wait for one who waits here.)
        all.remove(&id);
        let is_there = |at: &Path| {
            part.starts_with(at) || on.as_ref().is_some_and(|(_, top)| at.starts_with(top))
        };
        let there = all.values().filter(|(at, _)| kept && is_there(at));
        match there.map(|(_, since)| since.elapsed()).max() {
            Some(held) if held >= HELD_UP => return Err(Error::other(HeldUp)),
            Some(_) if began.elapsed() < HELD_UP => {}
            _ => {
                all.insert(id, (part.to_owned(), Instant::now()));
                return Ok(());
            }
        }
        drop(all);
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Why a look in a place that is kept did not go on.
#[derive(Debug)]
struct HeldUp;

impl std::fmt::Display for HeldUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("too many others wait for the storage it is on")
    }
}

impl std::error::Error for HeldUp {}

/// How often the log is told of a root there is no folder for.
const TELL_AGAIN: Duration = Duration::from_secs(60);

const NO_ANSWER: &str = "the storage it is on does not answer";

/// Why there is no folder to serve from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoFolder {
    /// It is not there, or must not be used.
    Refused,
    /// The storage it is on does not answer.
    Silent,
}

/// A root that is open.
#[derive(Debug, Clone)]
pub(crate) struct Folder {
    pub(crate) dir: Arc<Dir>,
    /// What it is on, unless that is this machine.
    pub(crate) far: Option<Arc<Far>>,
    /// Until when what is found below it may be kept.
    pub(crate) until: u64,
}

type Answer = std::result::Result<Folder, NoFolder>;

/// A root and what is known of it, for all who use its path.
#[derive(Debug)]
pub(crate) struct Root {
    path: PathBuf,
    uses: Mutex<Uses>,
    /// When somebody may ask again whether something else is mounted.
    ask_for_mounts: AtomicU64,
    known: Mutex<Known>,
    /// Wakes those who wait for a look to end.
    ended: Notify,
}

/// What threads hold that wait for what a root leads to.
#[derive(Debug)]
struct Uses {
    places: Arc<Places>,
    /// What is mounted below the root: together, for nobody knows before
    /// asking which of them a path leads to.
    below: Arc<Far>,
    /// Where the root was when somebody first asked in vain, and what was
    /// mounted there. (A link that leads elsewhere now changes nothing: its
    /// owner could have new places each time.)
    mounts: Option<(PathBuf, Vec<u64>)>,
    /// The places before these, as long as threads hold some.
    before: Vec<Weak<Places>>,
    /// How each storage has treated the visitors of this root.
    asked: Vec<(Weak<Far>, Arc<Asked>)>,
}

impl Uses {
    fn new() -> Self {
        Self {
            places: Places::of_a_root(),
            below: Far::new(),
            mounts: None,
            before: Vec::new(),
            asked: Vec::new(),
        }
    }

    fn asked(&mut self, far: &Arc<Far>) -> Arc<Asked> {
        let of_it = |(of, _): &&(Weak<Far>, _)| std::ptr::eq(of.as_ptr(), Arc::as_ptr(far));
        if let Some((_, asked)) = self.asked.iter().find(of_it) {
            return asked.clone();
        }
        self.asked.retain(|(of, _)| of.strong_count() > 0);
        let asked = Arc::<Asked>::default();
        self.asked.push((Arc::downgrade(far), asked.clone()));
        asked
    }
}

#[derive(Debug, Default)]
struct Known {
    /// What the last look found.
    found: Option<Found>,
    /// Why it found nothing.
    refused: Option<(ErrorKind, String)>,
    /// Until when that holds; 0 before the first one has ended.
    until: u64,
    /// When the way is walked again, wherever it leads.
    walk_at: u64,
    /// When the last look began, if it has not ended yet.
    looking: Option<Instant>,
    /// The number of that look, and of the last one that has ended.
    begun: u64,
    ended: u64,
    /// Looks under way, with those that another one was begun after.
    under_way: u8,
    /// Those of them that count: not the ones up to this number, which asked
    /// what is not mounted there any more.
    counted: u8,
    old: u64,
    /// The last one in [`ON_THE_WAY`].
    on_the_way: u64,
    /// Where it was when it was first found to take long, and what was
    /// mounted there; and when that may be asked about again.
    held_at: Option<(PathBuf, Vec<u64>)>,
    ask_for_mounts: u64,
    /// Until when no place that is kept is taken: the last look in one would
    /// have had to wait where others do.
    held_up: u64,
    /// There is no folder because no more files could be opened.
    out_of_files: bool,
    /// Until when nobody waits for a thread again: somebody did in vain.
    no_thread: u64,
    /// When the log was last told that there is no folder, and that there
    /// is no answer.
    told_refused: Option<Instant>,
    told_silent: Option<Instant>,
    /// It was told of the last, and not yet that this is over.
    counts_as_silent: bool,
}

/// Where the way ended.
#[derive(Debug)]
struct Found {
    dir: Arc<Dir>,
    /// See [`Folder::far`].
    far: Option<Arc<Far>>,
    /// Its path without links.
    real: PathBuf,
    #[cfg(target_os = "linux")]
    id: Option<Id>,
}

/// The roots in use. A configuration that is applied anew finds them here:
/// so one that does not answer holds one thread, and not one more each time.
static ROOTS: Mutex<BTreeMap<PathBuf, Weak<Root>>> = Mutex::new(BTreeMap::new());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Root {
    pub(crate) fn of(path: &Path) -> Arc<Self> {
        let mut all = lock(&ROOTS);
        if let Some(root) = all.get(path).and_then(Weak::upgrade) {
            return root;
        }
        let root = Arc::new(Self {
            path: path.to_owned(),
            uses: Mutex::new(Uses::new()),
            ask_for_mounts: AtomicU64::new(0),
            known: Mutex::default(),
            ended: Notify::new(),
        });
        all.insert(path.to_owned(), Arc::downgrade(&root));
        root
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub(crate) fn places(&self) -> Arc<Places> {
        lock(&self.uses).places.clone()
    }

    /// `far` as this root uses it.
    pub(crate) fn share(self: &Arc<Self>, far: Arc<Far>) -> Share {
        let mut uses = lock(&self.uses);
        let asked = uses.asked(&far);
        Share::new(far, self.clone(), uses.places.clone(), asked)
    }

    /// What is mounted below this root. (The root outlives a configuration:
    /// one that is applied while threads wait does not bring new ones.)
    pub(crate) fn below(self: &Arc<Self>) -> Share {
        let mut uses = lock(&self.uses);
        let far = uses.below.clone();
        let asked = uses.asked(&far);
        Share::new(far, self.clone(), uses.places.clone(), asked)
    }

    /// Somebody had no answer. Storage that was taken away gives none to
    /// those who have asked it: when something else is mounted there now,
    /// this root starts anew, and what they hold does not count any more.
    pub(crate) fn asked_in_vain(&self) {
        if storage::is_time(&self.ask_for_mounts, ASK_FOR_MOUNTS_MS) {
            self.asked_in_vain_now();
        }
    }

    pub(crate) fn asked_in_vain_now(&self) {
        let real = lock(&self.known).found.as_ref().map(|f| f.real.clone());
        let mut uses = lock(&self.uses);
        let Some((at, before)) = &mut uses.mounts else {
            let at = real.unwrap_or_else(|| self.path.clone());
            let now = mounts::about(&at);
            uses.mounts = Some((at, now));
            return;
        };
        let now = mounts::about(at);
        if *before == now {
            return;
        }
        let mounts = Some((at.clone(), now));
        let in_use = |p: &Weak<Places>| p.upgrade().is_some_and(|p| p.are_in_use());
        uses.before.retain(in_use);
        if uses.before.len() < MOST_RENEWED {
            let new = uses.places.anew();
            let old = std::mem::replace(&mut uses.places, new);
            uses.before.push(Arc::downgrade(&old));
            uses.below = Far::new();
            uses.asked.clear();
            uses.mounts = mounts;
        }
    }

    /// The way leads to another folder. What was mounted at the one before
    /// says nothing about this one, unless threads still wait there.
    fn moved(&self) {
        let mut uses = lock(&self.uses);
        if !uses.places.are_in_use() {
            uses.mounts = None;
        }
    }

    /// Where the way led at the last look, without links. `None`: nobody
    /// knows, or there was no folder (the next one may be anywhere).
    pub(crate) fn real(&self) -> Option<PathBuf> {
        let known = lock(&self.known);
        if known.until == 0 || known.looking.is_some_and(|at| at.elapsed() >= PATIENCE) {
            return None;
        }
        known.found.as_ref().map(|f| f.real.clone())
    }

    /// The folder, if what is known of it still holds.
    pub(crate) fn now(&self) -> Option<Answer> {
        lock(&self.known).now(&self.path)
    }

    /// Why there is no folder, as far as that is known. A look that is late
    /// counts as one: the storage does not answer.
    pub(crate) fn problem(&self) -> Option<Error> {
        let known = lock(&self.known);
        // (With another look the time begins anew.)
        let is_late = |at: Instant| at.elapsed() >= PATIENCE || known.under_way > 1;
        if known.looking.is_some_and(is_late) {
            return Some(Error::new(ErrorKind::TimedOut, NO_ANSWER));
        }
        let (kind, why) = known.refused.clone()?;
        Some(Error::new(kind, why))
    }

    /// The folder as it is now, or was within the last second.
    pub(crate) async fn folder(self: &Arc<Self>) -> Answer {
        self.find(true).await
    }

    /// The same for who is no visitor and says what came of it: the log is
    /// not told.
    pub(crate) async fn ask(self: &Arc<Self>) -> Answer {
        self.find(false).await
    }

    async fn find(self: &Arc<Self>, tells: bool) -> Answer {
        let came = Instant::now();
        let mut place = None;
        loop {
            let first;
            let look = {
                let mut known = lock(&self.known);
                first = known.ended == 0;
                if let Some(answer) = known.now(&self.path) {
                    return answer;
                }
                match self.look(&mut known, place.take(), tells) {
                    // (Made while the look cannot end: its end is not missed.)
                    Ok(began) => Some((began, self.ended.notified())),
                    Err(why) => {
                        // The folder found before serves on: it was the right
                        // one, and is still open.
                        if let Some(found) = &known.found {
                            let until = coarse_ms() + FRESH_MS;
                            let folder = found.folder(until);
                            known.until = until;
                            return Ok(folder);
                        }
                        let in_vain = came.elapsed() >= PATIENCE;
                        if in_vain {
                            known.no_thread = coarse_ms() + FRESH_MS;
                        }
                        if in_vain || coarse_ms() < known.no_thread.max(known.held_up) {
                            if tells {
                                known.tell(&self.path, NoFolder::Silent, &why);
                            }
                            return Err(NoFolder::Silent);
                        }
                        None
                    }
                }
            };
            if let Some((began, ended)) = look {
                let left = PATIENCE.saturating_sub(began.elapsed());
                if left.is_zero() {
                    if tells {
                        lock(&self.known).tell(&self.path, NoFolder::Silent, &"no answer");
                    }
                    return Err(NoFolder::Silent);
                }
                let _ = tokio::time::timeout(left, ended).await;
            } else {
                // All threads are with other roots. They are back in no time,
                // unless what they ask is silent. (Not at once: that the
                // system had none to give may be the reason, too.)
                tokio::time::sleep(EXCHANGED).await;
                let left = PATIENCE.saturating_sub(came.elapsed());
                let left = if first { left.min(ASK_FOR_KEPT) } else { left };
                let free = self.looks().any.clone().acquire_owned();
                let free = tokio::time::timeout(left, free).await;
                place = free.ok().and_then(std::result::Result::ok);
            }
        }
    }

    /// The places for looks.
    fn looks(&self) -> Arc<Looks> {
        #[cfg(test)]
        if let Some(looks) = tests::own_looks(&self.path) {
            return looks;
        }
        LOOKS_AT_ALL.clone()
    }

    /// A place for a look, if one is free, and whether it is one of those
    /// that are kept.
    fn place(&self, may_be_kept: bool) -> Option<(OwnedSemaphorePermit, bool)> {
        let looks = self.looks();
        if let Ok(place) = looks.any.clone().try_acquire_owned() {
            return Some((place, false));
        }
        let kept = may_be_kept.then(|| looks.first.clone().try_acquire_owned());
        Some((kept?.ok()?, true))
    }

    /// When the look began that is under way. If there is none, or none that
    /// is likely to end, a thread is sent to walk the way, in `place` or one
    /// that is free.
    fn look(
        self: &Arc<Self>,
        known: &mut Known,
        place: Option<OwnedSemaphorePermit>,
        tells: bool,
    ) -> Result<Instant> {
        if let Some(began) = known.looking {
            let is_old = began.elapsed() >= PATIENCE && known.has_other_mounts();
            let may = is_old || (began.elapsed() >= ANOTHER && known.counted < MOST_LOOKS);
            if !may || known.under_way >= MOST_WITH_OLD {
                return Ok(began);
            }
            if is_old {
                (known.counted, known.old, known.held_at) = (0, known.begun, None);
            }
        }
        match (self.send(known, place, tells), known.looking) {
            (Ok(()), _) => {
                // (It cannot have ended: `known` is held.)
                Ok(*known.looking.insert(Instant::now()))
            }
            (Err(_), Some(began)) => Ok(began),
            (Err(e), None) => Err(e),
        }
    }

    fn send(
        self: &Arc<Self>,
        known: &mut Known,
        place: Option<OwnedSemaphorePermit>,
        tells: bool,
    ) -> Result<()> {
        #[cfg(test)]
        tests::may_look(&self.path)?;
        let first = known.ended == 0 && coarse_ms() >= known.held_up;
        let (place, kept) = place
            .map(|place| (place, false))
            .or_else(|| self.place(first))
            .ok_or_else(|| Error::other("too many others do not answer, no more are looked at"))?;
        let (root, number) = (self.clone(), known.begun + 1);
        let id = WALKS.fetch_add(1, Ordering::Relaxed);
        on_a_thread(move || {
            root.walk(number, id, kept, tells);
            drop(place);
        })?;
        known.begun = number;
        known.on_the_way = id;
        known.under_way += 1;
        known.counted += 1;
        Ok(())
    }

    /// Walks the way and writes down where it ended.
    fn walk(&self, number: u64, id: u64, kept: bool, tells: bool) {
        let began = Instant::now();
        let at = |part: &Path| go_on(id, part, kept, began);
        let began = processor_time();
        let look = || {
            at(&self.path)?;
            #[cfg(test)]
            tests::before_a_look(&self.path);
            #[cfg(test)]
            tests::may_open(&self.path)?;
            open_and_tell(&self.path, at)
        };
        let mut found = look();
        if found.is_err() && lock(&self.known).found.is_some() {
            std::thread::sleep(EXCHANGED);
            found = look();
        }
        lock(&ON_THE_WAY).remove(&id);
        let took = processor_time().saturating_sub(began);
        let now = coarse_ms();
        let mut known = lock(&self.known);
        known.under_way -= 1;
        if number > known.old {
            known.counted -= 1;
        }
        let is_held_up = |e: &Error| e.get_ref().is_some_and(|e| e.is::<HeldUp>());
        if found.as_ref().is_err_and(is_held_up) {
            // (It has found out nothing.)
            known.held_up = now + FRESH_MS;
            if known.found.is_none() {
                known.refused = Some((ErrorKind::TimedOut, NO_ANSWER.to_owned()));
            }
            if number == known.begun {
                known.looking = None;
            }
            drop(known);
            self.ended.notify_waiters();
            return;
        }
        if number < known.ended {
            // One that was begun later knows better.
            return;
        }
        known.ended = number;
        if number == known.begun {
            known.looking = None;
            known.held_at = None;
        }
        known.walk_at = now + WALK_MS;
        known.out_of_files = false;
        let mut before = None;
        match found {
            Ok(found) => {
                known.until = now + FRESH_MS;
                before = known.found.replace(found);
                known.refused = None;
                if std::mem::take(&mut known.counts_as_silent) {
                    tracing::info!(root = %self.path.display(), "document root answers again");
                }
            }
            // That says nothing about the folder: the one found before
            // serves on.
            Err(e) if storage::is_out_of_files(&e) => {
                known.until = now + REFUSED_MS;
                known.walk_at = known.until;
                known.out_of_files = true;
                if known.found.is_none() {
                    known.refused = Some((e.kind(), e.to_string()));
                }
                if tells {
                    known.tell(&self.path, NoFolder::Refused, &e);
                }
            }
            Err(e) => {
                let took = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
                known.until = now + took.saturating_mul(100).clamp(REFUSED_MS, WALK_MS);
                before = known.found.take();
                known.refused = Some((e.kind(), e.to_string()));
                if tells {
                    known.tell(&self.path, NoFolder::Refused, &e);
                }
            }
        }
        let has_moved =
            (before.as_ref().zip(known.found.as_ref())).is_some_and(|(a, b)| a.real != b.real);
        // (Another share at the same place, perhaps.)
        let far = |f: &Option<Found>| f.as_ref().and_then(|f| f.far.as_ref()).map(Arc::as_ptr);
        let is_other = before.is_some() && far(&before) != far(&known.found);
        drop(known);
        drop(before);
        if has_moved {
            self.moved();
        } else if is_other {
            self.asked_in_vain();
        }
        self.ended.notify_waiters();
    }

    /// Whether the way still leads where it did, as far as the kernel knows
    /// without a look. If not, what is known does not hold any more.
    fn holds(&self) -> bool {
        let mut known = lock(&self.known);
        if known.looking.is_some() {
            return false;
        }
        let holds = known.found.as_ref().is_some_and(|f| f.is_at(&self.path));
        if !holds {
            known.until = 0;
            known.walk_at = 0;
        }
        holds
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let mut all = lock(&ROOTS);
        // (Another one may have been made since the last one let go of this.)
        if all.get(&self.path).is_some_and(|r| r.strong_count() == 0) {
            all.remove(&self.path);
        }
    }
}

impl Known {
    /// Whether something else is mounted where the last look is than when it
    /// was first found to take long.
    fn has_other_mounts(&mut self) -> bool {
        let now = coarse_ms();
        if now < self.ask_for_mounts {
            return false;
        }
        self.ask_for_mounts = now + ASK_FOR_MOUNTS_MS;
        if let Some((at, mounts)) = &self.held_at {
            return mounts::over(at) != *mounts;
        }
        let at = (lock(&ON_THE_WAY).get(&self.on_the_way)).map(|(at, _)| at.clone());
        self.held_at = at.map(|at| {
            let mounts = mounts::over(&at);
            (at, mounts)
        });
        false
    }

    fn now(&mut self, path: &Path) -> Option<Answer> {
        let now = coarse_ms();
        if now >= self.until {
            if self.looking.is_some() || now >= self.walk_at || !self.found.as_ref()?.is_at(path) {
                return None;
            }
            self.until = now + FRESH_MS;
        }
        let none = match self.out_of_files {
            true => NoFolder::Silent,
            false => NoFolder::Refused,
        };
        let found = self.found.as_ref().ok_or(none);
        Some(found.map(|f| f.folder(self.until)))
    }

    /// Operators must hear of a root there is no folder for, but not once
    /// per request, nor each time that it comes and goes.
    fn tell(&mut self, path: &Path, why: NoFolder, error: &dyn std::fmt::Display) -> NoFolder {
        let told = match why {
            NoFolder::Refused => &mut self.told_refused,
            NoFolder::Silent => &mut self.told_silent,
        };
        if told.is_none_or(|at| at.elapsed() >= TELL_AGAIN) {
            *told = Some(Instant::now());
            self.counts_as_silent |= why == NoFolder::Silent;
            let root = path.display();
            match why {
                NoFolder::Refused => {
                    tracing::warn!(%root, %error, "document root cannot be opened");
                }
                NoFolder::Silent => tracing::warn!(
                    %root, %error,
                    "document root does not answer: visitors get 503 until it does \
                     (is it, or what a link on the way leads to, on a server that is gone?)"
                ),
            }
        }
        why
    }
}

/// The folder a route's files are in, if it has one.
pub(crate) fn of_route(route: &Route) -> Option<&Path> {
    match &route.action {
        RouteAction::Static(s) => Some(&s.root),
        RouteAction::Php(p) => Some(&p.root),
        _ => None,
    }
}

/// The roots of the sites in `cfg`, which is about to be put to use, looked
/// at as far as they answer. What was found is known while they are held.
pub(crate) async fn of_sites(cfg: &GatewayConfig) -> Vec<Arc<Root>> {
    let roots: Vec<_> = cfg
        .routes
        .iter()
        .filter_map(of_route)
        .map(Root::of)
        .collect();
    look_at(&roots).await;
    roots
}

async fn look_at(roots: &[Arc<Root>]) {
    let old = roots.iter().filter(|r| !r.holds());
    looks(old, true, PATIENCE).await;
}

/// The roots in use that there is no folder for, as far as is known. Those
/// are looked at again `within` this time: it may have come since. (Only
/// those. A gateway can have thousands of sites, and this is asked often.)
pub(crate) async fn with_problems(within: Duration) -> Vec<Arc<Root>> {
    // (Let go of before any of them is: that takes the same lock.)
    let mut roots: Vec<_> = lock(&ROOTS).values().filter_map(Weak::upgrade).collect();
    roots.retain(|root| root.problem().is_some());
    looks(roots.iter(), false, within).await;
    roots.retain(|root| root.problem().is_some());
    roots
}

async fn looks(roots: impl Iterator<Item = &Arc<Root>>, tells: bool, within: Duration) {
    let all = async {
        let mut looks = tokio::task::JoinSet::new();
        for root in roots {
            if looks.len() >= LOOKS {
                looks.join_next().await;
            }
            let root = root.clone();
            looks.spawn(async move { root.find(tells).await.is_ok() });
        }
        while looks.join_next().await.is_some() {}
    };
    let _ = tokio::time::timeout(within, all).await;
}

/// What makes a folder this one, and whose it is.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
struct Id {
    mount: u64,
    device: (u32, u32),
    number: u64,
    owner: u32,
}

#[cfg(target_os = "linux")]
impl Id {
    /// From what the kernel has in memory, as far as the storage leaves it
    /// at that (file servers of Windows may be asked all the same).
    fn of(folder: impl std::os::fd::AsFd, mount: u64) -> Option<Self> {
        use rustix::fs::{AtFlags, StatxFlags};
        let flags = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
        let s = rustix::fs::statx(folder, "", flags, StatxFlags::INO | StatxFlags::UID).ok()?;
        Some(Self {
            mount,
            device: (s.stx_dev_major, s.stx_dev_minor),
            number: s.stx_ino,
            owner: s.stx_uid,
        })
    }
}

/// The number of the mount an open folder is on. The kernel says so without
/// asking the storage.
#[cfg(target_os = "linux")]
fn mount_of(folder: impl std::os::fd::AsFd) -> Option<u64> {
    use std::os::fd::AsRawFd as _;
    let fd = folder.as_fd().as_raw_fd();
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    let id = info.lines().find_map(|l| l.strip_prefix("mnt_id:"))?;
    id.trim().parse().ok()
}

impl Found {
    fn folder(&self, until: u64) -> Folder {
        Folder {
            dir: self.dir.clone(),
            far: self.far.clone(),
            until,
        }
    }

    /// Whether `path` leads to this very folder, which nobody else can pass
    /// for while it is open. The kernel says so from memory, or not at all
    /// (`RESOLVE_CACHED`, since Linux 5.12). More is asked only on the mount
    /// of this folder, which is one of this machine: this cannot hang.
    #[cfg(target_os = "linux")]
    fn is_at(&self, path: &Path) -> bool {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags};
        let (None, Some(id)) = (&self.far, &self.id) else {
            return false;
        };
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        rustix::fs::openat2(CWD, path, flags, Mode::empty(), ResolveFlags::CACHED).is_ok_and(|f| {
            mount_of(&f) == Some(id.mount) && Id::of(&f, id.mount).as_ref() == Some(id)
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn is_at(&self, _: &Path) -> bool {
        false
    }
}

/// What this thread has had of the processor. (Not the time on the clock:
/// most of that may be spent waiting for storage.)
fn processor_time() -> Duration {
    #[cfg(unix)]
    {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
        Duration::try_from(t).unwrap_or_default()
    }
    #[cfg(not(unix))]
    Duration::ZERO
}

/// Links on the way before a path counts as a loop, as in the kernel.
const MAX_LINKS: usize = 40;

const ACCOUNTS: &str = "a link on the way belongs to another account than the folder it leads to \
                        (`namei -l` with the path shows both); give them the same owner, or let \
                        root make the link";

fn refused(why: &str) -> Error {
    Error::new(ErrorKind::PermissionDenied, why)
}

/// Opens `root` part by part. Every folder is compared with the one that
/// was looked at, and whose link it is and where it leads are read from the
/// very same link: what is checked is what is opened. `at` hears of each part
/// before it is asked for.
fn open_and_tell(root: &Path, at: impl Fn(&Path) -> Result<()>) -> Result<Found> {
    let top = || Dir::open_ambient_dir("/", cap_std::ambient_authority());
    // Parts still to walk, last first.
    let mut todo = Vec::new();
    push(&mut todo, root)?;
    let mut here = top()?;
    let mut real = PathBuf::from("/");
    let (mut links, mut parts) = (0, 0);
    // Whose links were followed, root's aside.
    let mut account = None;
    while let Some(name) = todo.pop() {
        parts += 1;
        if parts + todo.len() > MAX_PARTS {
            return Err(refused("too many folders on the way"));
        }
        if name == ".." {
            here = here.open_parent_dir(cap_std::ambient_authority())?;
            real.pop();
            continue;
        }
        at(&real.join(&name))?;
        let seen = here.symlink_metadata(&name)?;
        if seen.is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Err(refused("too many links on the way"));
            }
            let (owner, to) = read_link(&here, &name)?;
            if owner != 0 && account.replace(owner).is_some_and(|a| a != owner) {
                return Err(refused(ACCOUNTS));
            }
            if to.is_absolute() {
                here = top()?;
                real = PathBuf::from("/");
            }
            push(&mut todo, &to)?;
            continue;
        }
        if !seen.is_dir() {
            return Err(refused("not a folder"));
        }
        let next = here.open_dir(&name)?;
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt as _;
            let got = next.dir_metadata()?;
            if (got.dev(), got.ino()) != (seen.dev(), seen.ino()) {
                return Err(refused("changed while it was opened"));
            }
        }
        here = next;
        real.push(&name);
    }
    #[cfg(unix)]
    if let Some(account) = account {
        use cap_std::fs::MetadataExt as _;
        if here.dir_metadata()?.uid() != account {
            return Err(refused(ACCOUNTS));
        }
    }
    // That a folder is open does not mean that this account may enter it:
    // Linux says so only when something is looked up in it.
    #[cfg(unix)]
    rustix::fs::statat(&here, ".", rustix::fs::AtFlags::empty())?;
    let far = storage::of(&here)?;
    #[cfg(test)]
    let far = tests::far(&real).or(far);
    Ok(Found {
        far,
        #[cfg(target_os = "linux")]
        id: mount_of(&here).and_then(|mount| Id::of(&here, mount)),
        dir: Arc::new(here),
        real,
    })
}

/// Puts the parts of `path` in front of those still to walk.
fn push(todo: &mut Vec<OsString>, path: &Path) -> Result<()> {
    for c in path.components().rev() {
        match c {
            Component::Normal(n) => todo.push(n.to_owned()),
            Component::ParentDir => todo.push("..".into()),
            Component::RootDir | Component::CurDir => {}
            Component::Prefix(_) => return Err(refused("not a path of this system")),
        }
    }
    Ok(())
}

/// The account a link belongs to, and where it leads. The link itself is
/// held open for it: another one put in its place in between, as fast as it
/// may be, cannot pass for it.
#[cfg(target_os = "linux")]
fn read_link(dir: &Dir, name: &OsString) -> Result<(u32, PathBuf)> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStringExt as _;
    let link = rustix::fs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let owner = rustix::fs::fstat(&link)?.st_uid;
    let to = rustix::fs::readlinkat(&link, "", Vec::new())?;
    Ok((owner, OsString::from_vec(to.into_bytes()).into()))
}

/// The same where a link cannot be held open: it has to be there before and
/// after it was read.
#[cfg(all(unix, not(target_os = "linux")))]
fn read_link(dir: &Dir, name: &OsString) -> Result<(u32, PathBuf)> {
    use cap_std::fs::MetadataExt as _;
    let before = dir.symlink_metadata(name)?;
    let to = dir.read_link_contents(name)?;
    let after = dir.symlink_metadata(name)?;
    if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        return Err(refused("changed while it was opened"));
    }
    Ok((before.uid(), to))
}

#[cfg(not(unix))]
fn read_link(_: &Dir, _: &OsString) -> Result<(u32, PathBuf)> {
    Err(refused("a link is on the way"))
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, lchown, symlink};
    use std::sync::atomic::AtomicUsize;

    fn open(root: &Path) -> Result<Found> {
        open_and_tell(root, |_| Ok(()))
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("pgw-root-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("folder");
            Self(p.canonicalize().expect("real path"))
        }
        fn folder(&self, name: &str) -> PathBuf {
            let p = self.0.join(name);
            std::fs::create_dir_all(&p).expect("folder");
            p
        }
        /// Puts a link in the place of what is there, at once.
        fn link(&self, name: &str, to: impl AsRef<Path>) -> PathBuf {
            let (p, next) = (self.0.join(name), self.0.join(format!("{name}.next")));
            symlink(to, &next).expect("link");
            std::fs::rename(&next, &p).expect("switch");
            p
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Whether `path` opens as the very folder `is`.
    fn opens(path: &Path, is: &Path) -> bool {
        use cap_std::fs::MetadataExt as _;
        let want = std::fs::metadata(is).expect("folder");
        let found = open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(found.real, is.canonicalize().expect("real path"));
        let got = found.dir.dir_metadata().expect("metadata");
        (got.dev(), got.ino()) == (want.dev(), want.ino())
    }

    fn why(path: &Path) -> String {
        open(path).expect_err("refused").to_string()
    }

    type Before = Box<dyn FnOnce() + Send>;
    /// What a test has done just before each look at a root.
    static BEFORE: Mutex<BTreeMap<PathBuf, Vec<Before>>> = Mutex::new(BTreeMap::new());

    /// Called before each look.
    pub(super) fn before_a_look(root: &Path) {
        let next = lock(&BEFORE)
            .get_mut(root)
            .and_then(|all| (!all.is_empty()).then(|| all.remove(0)));
        if let Some(next) = next {
            next();
        }
    }

    fn before_looks(root: &Path, all: Vec<Before>) {
        lock(&BEFORE).insert(root.to_owned(), all);
    }

    /// Roots that cannot be opened because too many files are.
    static OUT_OF_FILES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn may_open(root: &Path) -> Result<()> {
        match lock(&OUT_OF_FILES).iter().any(|r| r == root) {
            true => Err(Error::from_raw_os_error(libc::EMFILE)),
            false => Ok(()),
        }
    }

    /// Roots no thread is to be had for.
    static NO_THREAD: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn may_look(root: &Path) -> Result<()> {
        match lock(&NO_THREAD).iter().any(|r| r == root) {
            true => Err(Error::other("no thread")),
            false => Ok(()),
        }
    }

    /// Places that a test has for a root instead of those for all.
    static OWN_LOOKS: Mutex<BTreeMap<PathBuf, Arc<Looks>>> = Mutex::new(BTreeMap::new());

    pub(super) fn own_looks(root: &Path) -> Option<Arc<Looks>> {
        lock(&OWN_LOOKS).get(root).cloned()
    }

    /// Folders that a test has on storage of another machine.
    static FAR: Mutex<BTreeMap<PathBuf, Arc<Far>>> = Mutex::new(BTreeMap::new());

    pub(super) fn far(real: &Path) -> Option<Arc<Far>> {
        lock(&FAR).get(real).cloned()
    }

    pub(crate) fn put_far(folder: &Path) -> Arc<Far> {
        let (real, far) = (folder.canonicalize().expect("real path"), Far::new());
        lock(&FAR).insert(real, far.clone());
        far
    }

    /// How many of the looks that were waited for have been taken.
    fn looks(root: &Path, of: usize) -> usize {
        of - lock(&BEFORE).get(root).map_or(0, Vec::len)
    }

    /// A look that does not end before something is sent.
    fn hangs() -> (Before, std::sync::mpsc::Sender<()>) {
        let (answers, wait) = std::sync::mpsc::channel();
        let hang = move || {
            let _ = wait.recv();
        };
        (Box::new(hang), answers)
    }

    fn nothing(times: usize) -> Vec<Before> {
        (0..times).map(|_| Box::new(|| ()) as Before).collect()
    }

    fn number(answer: &Answer) -> u64 {
        use cap_std::fs::MetadataExt as _;
        let folder = answer.as_ref().expect("a folder");
        folder.dir.dir_metadata().expect("metadata").ino()
    }

    fn inode(path: &Path) -> u64 {
        std::fs::metadata(path).expect("folder").ino()
    }

    /// Storage that does not answer holds the one thread that asked it: not
    /// who waits for longer than that is worth, not who comes later, and no
    /// other site. (Here all of them are on one thread, so that a walk on it
    /// would end the test.)
    #[tokio::test]
    async fn storage_that_does_not_answer_holds_nobody_else() {
        let s = Scratch::new("silent");
        let (gone, well) = (s.folder("gone"), s.folder("well"));
        let (hang, answers) = hangs();
        before_looks(&gone, std::iter::once(hang).chain(nothing(9)).collect());
        let root = Root::of(&gone);
        let first = tokio::spawn({
            let root = root.clone();
            async move { root.folder().await }
        });
        tokio::task::yield_now().await;
        let began = Instant::now();
        assert_eq!(number(&Root::of(&well).folder().await), inode(&well));
        assert!(began.elapsed() < PATIENCE);
        let of_first = first.await.expect("the first");
        assert_eq!(of_first.expect_err("silent"), NoFolder::Silent);
        // Later ones hear it at once, and nobody asks a second time: also
        // not for a configuration that is applied now.
        let began = Instant::now();
        for _ in 0..50 {
            let answer = root.folder().await;
            assert_eq!(answer.expect_err("silent"), NoFolder::Silent);
        }
        look_at(&[root.clone(), Root::of(&gone), Root::of(&well)]).await;
        assert!(began.elapsed() < PATIENCE);
        assert_eq!(looks(&gone, 10), 1);
        assert_eq!(root.real(), None);
        // It answers again.
        answers.send(()).expect("the thread that waits");
        let mut answer = root.folder().await;
        for _ in 0..500 {
            if answer.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            answer = root.folder().await;
        }
        assert_eq!(number(&answer), inode(&gone));
        assert_eq!(root.real(), Some(gone));
    }

    /// A gateway takes a configuration with such a site, and later ones, and
    /// serves its other sites.
    #[tokio::test]
    async fn a_gateway_with_a_silent_site_goes_on() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let s = Scratch::new("gateway");
        let (gone, well) = (s.folder("gone"), s.folder("well"));
        for folder in [&gone, &well] {
            std::fs::write(folder.join("index.html"), "a page").expect("file");
        }
        let (hang, answers) = hangs();
        before_looks(&gone, vec![hang]);
        let cfg = |note: &str| -> GatewayConfig {
            let site = |id: &str, action| {
                serde_json::json!({"id": id, "tenant": "t", "listeners": ["web"],
                    "hosts": [format!("{id}.test")], "action": action,
                    "middlewares": {"response_headers": {"X-Note": note}}})
            };
            serde_json::from_value(serde_json::json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "routes": [
                    site("gone", serde_json::json!({"type": "static", "root": gone})),
                    site("php", serde_json::json!({"type": "php", "root": gone, "fpm": "127.0.0.1:9"})),
                    site("well", serde_json::json!({"type": "static", "root": well})),
                ],
            }))
            .expect("parses")
        };
        let gateway = crate::Gateway::new(None);
        let began = Instant::now();
        gateway.apply(cfg("one")).await.expect("applied");
        assert!(began.elapsed() < PATIENCE * 2, "{:?}", began.elapsed());
        let at = gateway.listener_addr("web").await.expect("listener");
        let ask = async |host: &str| {
            let mut c = tokio::net::TcpStream::connect(at).await.expect("connect");
            let head = format!("GET / HTTP/1.1\r\nHost: {host}.test\r\nConnection: close\r\n\r\n");
            c.write_all(head.as_bytes()).await.expect("send");
            let mut answer = String::new();
            c.read_to_string(&mut answer).await.expect("answer");
            answer
        };
        let began = Instant::now();
        for _ in 0..10 {
            for host in ["gone", "php"] {
                let answer = ask(host).await;
                assert!(answer.starts_with("HTTP/1.1 503 "), "{host}: {answer}");
            }
            let answer = ask("well").await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        }
        gateway.apply(cfg("two")).await.expect("applied");
        assert!(began.elapsed() < PATIENCE, "{:?}", began.elapsed());
        assert!(ask("well").await.contains("x-note: two"));
        answers.send(()).expect("the thread that waits");
        let mut answer = ask("gone").await;
        for _ in 0..500 {
            if answer.starts_with("HTTP/1.1 200 ") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            answer = ask("gone").await;
        }
        assert!(answer.ends_with("a page"), "{answer}");
    }

    /// An apply that has begun goes on when nobody waits for it any more:
    /// the sender of a request may hang up at any time.
    #[tokio::test]
    async fn an_apply_goes_on_without_who_asked_for_it() {
        let s = Scratch::new("given-up");
        let gone = s.folder("gone");
        let (hang, answers) = hangs();
        before_looks(&gone, vec![hang]);
        let cfg: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": 1,
            "revision": "new",
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [{"id": "gone", "tenant": "t", "listeners": ["web"], "hosts": ["gone.test"],
                "action": {"type": "static", "root": gone}}],
        }))
        .expect("parses");
        let gateway = crate::Gateway::new(None);
        let given_up = tokio::time::timeout(Duration::from_millis(50), gateway.apply(cfg)).await;
        assert!(given_up.is_err(), "it waits for the folder");
        assert_eq!(gateway.snapshot().generation, 0);
        // Meanwhile others are answered.
        let began = Instant::now();
        let _ = gateway.status().await;
        assert!(began.elapsed() < PATIENCE / 2, "{:?}", began.elapsed());
        while gateway.snapshot().generation == 0 {
            assert!(began.elapsed() < PATIENCE * 3, "it was given up");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(gateway.snapshot().config.revision.as_deref(), Some("new"));
        let at = async || gateway.listener_addr("web").await;
        while at().await.is_none() {
            assert!(began.elapsed() < PATIENCE * 3, "no listener");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(answers);
    }

    /// Applies take turns: one that waits for a folder does not replace what
    /// was sent after it.
    #[tokio::test]
    async fn an_older_apply_does_not_replace_a_newer_one() {
        let s = Scratch::new("turns");
        let gone = s.folder("gone");
        let (hang, answers) = hangs();
        before_looks(&gone, vec![hang]);
        let cfg = |revision: &str, root: &Path| -> GatewayConfig {
            serde_json::from_value(serde_json::json!({
                "version": 1,
                "revision": revision,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["r.test"],
                    "action": {"type": "static", "root": root}}],
            }))
            .expect("parses")
        };
        let gateway = crate::Gateway::new(None);
        let older = tokio::spawn({
            let (gateway, cfg) = (gateway.clone(), cfg("older", &gone));
            async move { gateway.apply(cfg).await }
        });
        while looks(&gone, 1) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let newer = gateway.apply(cfg("newer", &s.folder("well"))).await;
        assert_eq!(newer.expect("applied").generation, 2);
        assert_eq!(older.await.expect("task").expect("applied").generation, 1);
        let live = gateway.snapshot().config.revision.clone();
        assert_eq!(live.as_deref(), Some("newer"));
        drop(answers);
    }

    /// However many ask, one looks; and what it finds holds for a second.
    #[tokio::test]
    async fn many_who_ask_share_one_look() {
        let s = Scratch::new("shared");
        let (one, two) = (s.folder("releases/1"), s.folder("releases/2"));
        let path = s.link("current", "releases/1");
        before_looks(&path, nothing(10));
        let root = Root::of(&path);
        assert!(Arc::ptr_eq(&root, &Root::of(&path)));
        assert_eq!(root.real(), None);
        let all: Vec<_> = (0..20)
            .map(|_| {
                let root = root.clone();
                tokio::spawn(async move { root.folder().await })
            })
            .collect();
        for one_of_them in all {
            assert_eq!(number(&one_of_them.await.expect("task")), inode(&one));
        }
        assert_eq!(looks(&path, 10), 1);
        assert_eq!(root.real(), Some(one.clone()));
        // After it, the kernel can tell that the way leads there still. (Only
        // Linux has the question, and it does not answer for a link on an
        // overlay, as in a container. There the way is walked again.)
        let found = open(&one).expect("a folder");
        assert_eq!(found.is_at(&one), cfg!(target_os = "linux"));
        let kernel_knows = found.is_at(&path);
        tokio::time::sleep(Duration::from_millis(FRESH_MS + 50)).await;
        assert_eq!(number(&root.folder().await), inode(&one));
        let again = if kernel_knows { 1 } else { 2 };
        assert_eq!(looks(&path, 10), again);
        // A switch shows after that second, at an apply at once.
        s.link("current", "releases/2");
        tokio::time::sleep(Duration::from_millis(FRESH_MS + 50)).await;
        assert_eq!(number(&root.folder().await), inode(&two));
        assert_eq!(looks(&path, 10), again + 1);
        s.link("current", "releases/1");
        look_at(std::slice::from_ref(&root)).await;
        assert_eq!(root.real(), Some(one.clone()));
        assert_eq!(number(&root.folder().await), inode(&one));
        // Nobody uses it any more.
        drop(root);
        assert!(!lock(&ROOTS).contains_key(&path));
    }

    /// A release may be put in its place by two renames. Who comes between
    /// them does not find the folder missing, and nobody after them does.
    #[tokio::test]
    async fn a_folder_that_is_exchanged_is_not_missed() {
        let s = Scratch::new("exchanged");
        let (path, next) = (s.folder("site"), s.folder("next"));
        let (old, new) = (inode(&path), inode(&next));
        let root = Root::of(&path);
        assert_eq!(number(&root.folder().await), old);
        let away = (path.clone(), s.0.join("old"));
        let there = (next, path.clone());
        before_looks(
            &path,
            vec![
                Box::new(move || std::fs::rename(away.0, away.1).expect("away")),
                Box::new(move || std::fs::rename(there.0, there.1).expect("there")),
            ],
        );
        look_anew(&root);
        assert_eq!(number(&root.folder().await), new);
        assert_eq!(looks(&path, 2), 2);
    }

    fn look_anew(root: &Root) {
        let mut known = lock(&root.known);
        (known.until, known.walk_at) = (1, 1);
    }

    /// That a folder is missing is asked again soon, but not by every
    /// request.
    #[tokio::test]
    async fn a_missing_folder_is_looked_for_again_soon() {
        let s = Scratch::new("missing");
        let path = s.0.join("site");
        before_looks(&path, nothing(10));
        let root = Root::of(&path);
        for _ in 0..50 {
            let answer = root.folder().await;
            assert_eq!(answer.expect_err("missing"), NoFolder::Refused);
        }
        assert!(looks(&path, 10) <= 2, "{}", looks(&path, 10));
        assert_eq!(root.real(), None, "the next one may be anywhere");
        s.folder("site");
        tokio::time::sleep(Duration::from_millis(FRESH_MS + 50)).await;
        assert_eq!(number(&root.folder().await), inode(&path));
        // An apply does not go by what was the case before.
        std::fs::remove_dir(&path).expect("remove");
        look_anew(&root);
        assert_eq!(root.folder().await.expect_err("gone"), NoFolder::Refused);
        s.folder("site");
        look_at(std::slice::from_ref(&root)).await;
        assert_eq!(number(&root.folder().await), inode(&path));
    }

    /// What took long to refuse is not looked for again soon: a way that is
    /// laid out to be long costs a hundredth of a processor at most.
    #[tokio::test]
    async fn a_long_way_to_nowhere_is_not_walked_often() {
        let s = Scratch::new("long");
        let path = s.0.join("site");
        let slow = || {
            let began = processor_time();
            while processor_time() - began < Duration::from_millis(30) {}
        };
        before_looks(&path, vec![Box::new(slow)]);
        let root = Root::of(&path);
        assert_eq!(root.folder().await.expect_err("missing"), NoFolder::Refused);
        let left = lock(&root.known).until - coarse_ms();
        assert!((2_500..=WALK_MS).contains(&left), "{left} ms");
        // Three links that lead over more folders than any site has.
        s.folder("a");
        for (i, next) in ["b1", "b2", "a"].iter().enumerate() {
            let to = format!("{}{next}", "a/../".repeat(180));
            s.link(&format!("b{i}"), to);
        }
        assert!(opens(&s.0.join("b2"), &s.0.join("a")));
        assert!(why(&s.0.join("b0")).contains("too many folders"));
    }

    /// Time that is spent waiting does not count: what was away for a moment
    /// on storage that is slow is there again a moment later.
    #[tokio::test]
    async fn a_missing_folder_on_slow_storage_is_not_given_up() {
        let s = Scratch::new("slow");
        let path = s.0.join("site");
        let slow = || std::thread::sleep(Duration::from_millis(200));
        before_looks(&path, vec![Box::new(slow)]);
        let root = Root::of(&path);
        assert_eq!(root.folder().await.expect_err("missing"), NoFolder::Refused);
        let left = lock(&root.known).until.saturating_sub(coarse_ms());
        assert!(left < 5_000, "{left} ms");
    }

    /// That no more files can be opened says nothing about a folder: the one
    /// that was found serves on, and one that was not is not missing.
    #[tokio::test]
    async fn too_many_open_files_are_no_missing_folder() {
        let s = Scratch::new("files");
        let folder = s.folder("site");
        let root = Root::of(&folder);
        lock(&OUT_OF_FILES).push(folder.clone());
        assert_eq!(root.folder().await.expect_err("none"), NoFolder::Silent);
        lock(&OUT_OF_FILES).retain(|f| *f != folder);
        look_anew(&root);
        assert_eq!(number(&root.folder().await), inode(&folder));
        lock(&OUT_OF_FILES).push(folder.clone());
        look_anew(&root);
        assert_eq!(number(&root.folder().await), inode(&folder));
        lock(&OUT_OF_FILES).retain(|f| *f != folder);
    }

    /// Storage that was taken away does not answer who asked it before. What
    /// is there now is found all the same, without a thread more each time.
    #[tokio::test]
    async fn a_look_that_never_ends_is_made_up_for() {
        let s = Scratch::new("another");
        let folder = s.folder("site");
        let root = Root::of(&folder);
        let (mut looks_that_hang, mut answers) = (Vec::new(), Vec::new());
        for _ in 0..MOST_LOOKS {
            let (hang, answer) = hangs();
            looks_that_hang.push(hang);
            answers.push(answer);
        }
        looks_that_hang.extend(nothing(5));
        before_looks(&folder, looks_that_hang);
        let long_ago = || {
            let mut known = lock(&root.known);
            known.looking = known.looking.and_then(|at| at.checked_sub(ANOTHER));
        };
        let of = 5 + usize::from(MOST_LOOKS);
        for n in 1..=usize::from(MOST_LOOKS) {
            for _ in 0..3 {
                assert_eq!(root.folder().await.expect_err("hangs"), NoFolder::Silent);
                assert_eq!(looks(&folder, of), n);
            }
            long_ago();
        }
        assert_eq!(root.folder().await.expect_err("hangs"), NoFolder::Silent);
        assert_eq!(looks(&folder, of), usize::from(MOST_LOOKS), "no more");
        // One of them comes back, and what it found counts.
        answers.remove(1).send(()).expect("it waits");
        while lock(&root.known).under_way == MOST_LOOKS {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        look_anew(&root);
        assert_eq!(number(&root.folder().await), inode(&folder));
        assert!(lock(&root.known).looking.is_none());
        // The others do not count any more.
        let ended = lock(&root.known).ended;
        drop(answers);
        while lock(&root.known).under_way > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(lock(&root.known).ended, ended);
    }

    /// Also after all looks were used up: when something else is mounted
    /// there, those before do not count.
    #[tokio::test]
    async fn a_look_at_another_mount_is_a_new_one() {
        let s = Scratch::new("other-mount");
        let folder = s.folder("site");
        let root = Root::of(&folder);
        mounts::tests::put(&folder, 1);
        let (mut all, mut answers) = (Vec::new(), Vec::new());
        for _ in 0..MOST_LOOKS {
            let (hang, answer) = hangs();
            all.push(hang);
            answers.push(answer);
        }
        before_looks(&folder, all);
        for _ in 0..MOST_LOOKS {
            assert_eq!(root.folder().await.expect_err("hangs"), NoFolder::Silent);
            let mut known = lock(&root.known);
            known.looking = known.looking.and_then(|at| at.checked_sub(ANOTHER));
        }
        let next = || lock(&root.known).ask_for_mounts = 0;
        for _ in 0..3 {
            next();
            assert_eq!(root.folder().await.expect_err("hangs"), NoFolder::Silent);
        }
        mounts::tests::put(&folder, 2);
        next();
        assert_eq!(number(&root.folder().await), inode(&folder));
        assert_eq!(lock(&root.known).counted, 0);
        drop(answers);
        while lock(&root.known).under_way > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(lock(&root.known).counted, 0);
    }

    /// Who leads a link from one share to the next has no new places each
    /// time: what counts is what is mounted where the old ones are held.
    #[tokio::test]
    async fn a_link_brings_no_new_places() {
        let s = Scratch::new("leads-on");
        let folders = [s.folder("a"), s.folder("b")];
        for (folder, n) in folders.iter().zip(1..) {
            mounts::tests::put(folder, n);
        }
        let link = s.link("current", &folders[0]);
        let root = Root::of(&link);
        assert_eq!(number(&root.folder().await), inode(&folders[0]));
        let places = root.places();
        let held = storage::tests::hold(&root.below()).await;
        root.asked_in_vain_now();
        s.link("current", &folders[1]);
        look_anew(&root);
        assert_eq!(number(&root.folder().await), inode(&folders[1]));
        root.asked_in_vain_now();
        assert!(Arc::ptr_eq(&places, &root.places()));
        // Something else is mounted at the first one: that is over.
        mounts::tests::put(&folders[0], 3);
        root.asked_in_vain_now();
        assert!(!Arc::ptr_eq(&places, &root.places()));
        drop(held);
    }

    /// Many silent roots, also those that are asked for the first time, do
    /// not take the places of roots that nobody has looked at yet.
    #[tokio::test]
    async fn a_new_root_has_a_place() {
        let s = Scratch::new("kept");
        let share = s.folder("share");
        let places = Arc::new(Looks::new(1, 1));
        let own = |folder: &Path| {
            lock(&OWN_LOOKS).insert(folder.to_owned(), places.clone());
        };
        let known = s.folder("known");
        own(&known);
        assert_eq!(number(&Root::of(&known).folder().await), inode(&known));
        let known = Root::of(&known);
        assert_eq!(number(&known.folder().await), inode(known.path()));
        own(&share);
        let (hang, answers) = hangs();
        before_looks(&share, vec![hang]);
        let silent = Root::of(&share);
        assert_eq!(silent.folder().await.expect_err("hangs"), NoFolder::Silent);
        // One that was looked at before does not get what is kept, nor does
        // one stay there that would have to pass where the other waits, also
        // when a link leads it there.
        assert!(known.place(false).is_none());
        s.folder("share/site");
        for same in [s.0.join("share/site"), s.link("dead", s.0.join("share"))] {
            own(&same);
            let same = Root::of(&same);
            assert_eq!(same.folder().await.expect_err("held up"), NoFolder::Silent);
            assert_eq!(places.first.available_permits(), 1);
            assert_eq!(same.folder().await.expect_err("held up"), NoFolder::Silent);
        }
        let well = s.folder("well");
        own(&well);
        assert_eq!(number(&Root::of(&well).folder().await), inode(&well));
        drop(answers);
    }

    /// When no thread is to be had for a look, the folders that were found
    /// serve on. Only a site nobody has looked at yet has to wait.
    #[tokio::test]
    async fn folders_that_are_known_need_no_thread() {
        let s = Scratch::new("no-thread");
        let (known, new) = (s.folder("known"), s.folder("new"));
        let root = Root::of(&known);
        assert_eq!(number(&root.folder().await), inode(&known));
        lock(&NO_THREAD).extend([known.clone(), new.clone()]);
        look_anew(&root);
        assert_eq!(number(&root.folder().await), inode(&known));
        look_at(std::slice::from_ref(&root)).await;
        assert_eq!(number(&root.folder().await), inode(&known));
        let answer = Root::of(&new).folder().await;
        assert_eq!(answer.expect_err("not looked at"), NoFolder::Silent);
    }

    /// The system may have no thread to give for a moment.
    #[tokio::test]
    async fn a_thread_that_is_not_to_be_had_is_tried_for_again() {
        let s = Scratch::new("later");
        let folder = s.folder("site");
        let root = Root::of(&folder);
        lock(&NO_THREAD).push(folder.clone());
        let asks = tokio::spawn({
            let root = root.clone();
            async move { root.folder().await }
        });
        tokio::time::sleep(PATIENCE / 10).await;
        assert!(!asks.is_finished());
        lock(&NO_THREAD).retain(|r| *r != folder);
        assert_eq!(number(&asks.await.expect("task")), inode(&folder));
        assert!(lock(&root.known).told_silent.is_none());
    }

    /// Only so many threads are on their way at once. Where they are with
    /// roots that answer, the others have their turn, and none is said to be
    /// silent.
    #[tokio::test]
    async fn busy_is_not_silent() {
        let s = Scratch::new("busy");
        let places = Arc::new(Looks::new(2, 0));
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut all = tokio::task::JoinSet::new();
        for i in 0..30 {
            let folder = s.folder(&format!("site{i}"));
            lock(&OWN_LOOKS).insert(folder.clone(), places.clone());
            let (now, most) = (now.clone(), most.clone());
            let slow = move || {
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                now.fetch_sub(1, Ordering::SeqCst);
            };
            before_looks(&folder, vec![Box::new(slow)]);
            // Several ask for each.
            let root = Root::of(&folder);
            for _ in 0..3 {
                let (root, folder) = (root.clone(), folder.clone());
                all.spawn(async move {
                    assert_eq!(number(&root.folder().await), inode(&folder));
                    assert_eq!(looks(&folder, 1), 1);
                    assert!(lock(&root.known).told_silent.is_none(), "{folder:?}");
                });
            }
        }
        while let Some(done) = all.join_next().await {
            done.expect("a folder");
        }
        assert!(most.load(Ordering::SeqCst) <= 2);
        while places.any.available_permits() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Where all threads stay with roots that are silent, a root that nobody
    /// has looked at has to do without. It is not waited for each time, and
    /// has its turn as soon as one is back.
    #[tokio::test]
    async fn without_a_thread_one_waits_once() {
        let s = Scratch::new("no-place");
        let (silent, new) = (s.folder("silent"), s.folder("new"));
        let (hang, answers) = hangs();
        before_looks(&silent, vec![hang]);
        let places = Arc::new(Looks::new(1, 0));
        for root in [&silent, &new] {
            lock(&OWN_LOOKS).insert(root.clone(), places.clone());
        }
        let (silent, root) = (Root::of(&silent), Root::of(&new));
        assert_eq!(silent.folder().await.expect_err("hangs"), NoFolder::Silent);
        let began = Instant::now();
        assert_eq!(root.folder().await.expect_err("no place"), NoFolder::Silent);
        assert!(began.elapsed() >= PATIENCE, "{:?}", began.elapsed());
        let began = Instant::now();
        assert_eq!(root.folder().await.expect_err("no place"), NoFolder::Silent);
        assert!(began.elapsed() < PATIENCE / 4, "{:?}", began.elapsed());
        answers.send(()).expect("it waits");
        while places.any.available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(number(&root.folder().await), inode(&new));
        assert_eq!(number(&silent.folder().await), inode(silent.path()));
    }

    /// The log hears of each kind of trouble once a minute, also when they
    /// take turns, and that it is over once.
    #[tokio::test]
    async fn the_log_is_not_told_of_every_turn() {
        let mut known = Known::default();
        let path = Path::new("/srv/site");
        let mut times = Vec::new();
        for why in [NoFolder::Silent, NoFolder::Refused].repeat(3) {
            assert_eq!(known.tell(path, why, &"no"), why);
            times.push((known.told_silent, known.told_refused));
        }
        assert!(known.counts_as_silent);
        assert!(times[1..].iter().all(|t| *t == times[1]), "{times:?}");
        // It answered, and stops again soon after: said a minute later.
        known.counts_as_silent = false;
        known.tell(path, NoFolder::Silent, &"no");
        assert!(!known.counts_as_silent);
        known.told_silent = known.told_silent.and_then(|at| at.checked_sub(TELL_AGAIN));
        known.tell(path, NoFolder::Silent, &"no");
        assert!(known.counts_as_silent);
    }

    /// The way is walked again now and then, also while it leads to the same
    /// folder: whose the links and the folder are decides, and may change.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_change_of_owners_shows() {
        let s = Scratch::new("owners");
        let mine = s.folder("mine");
        if std::fs::metadata(&mine).expect("folder").uid() != 0 {
            eprintln!("only root can give a folder to another account: nothing tested");
            return;
        }
        let path = s.link("site", "mine");
        let owner = |p: &Path, to: u32| lchown(p, Some(to), Some(to)).expect("owner");
        owner(&mine, 4001);
        owner(&path, 4001);
        let root = Root::of(&path);
        assert_eq!(number(&root.folder().await), inode(&mine));
        // The folder's owner is seen without a walk, a link's by the next.
        owner(&mine, 4002);
        tokio::time::sleep(Duration::from_millis(FRESH_MS + 50)).await;
        assert_eq!(root.folder().await.expect_err("others"), NoFolder::Refused);
        owner(&path, 4002);
        tokio::time::sleep(Duration::from_millis(FRESH_MS + 50)).await;
        assert_eq!(number(&root.folder().await), inode(&mine));
        owner(&path, 4001);
        look_anew(&root);
        assert_eq!(root.folder().await.expect_err("others"), NoFolder::Refused);
    }

    #[test]
    fn a_link_on_the_way_leads_to_the_folder_it_names_now() {
        let s = Scratch::new("switch");
        let (one, two) = (s.folder("releases/1/public"), s.folder("releases/2/public"));
        let root = s.link("current", "releases/1").join("public");
        assert!(opens(&root, &one));
        s.link("current", s.0.join("releases/2"));
        assert!(opens(&root, &two), "a whole path");
        // Back over a folder above, and through a second link.
        s.folder("app/shared");
        symlink("../../releases", s.0.join("app/shared/all")).expect("link");
        s.link("current", "app/shared/all/1");
        assert!(opens(&root, &one), "a path with `..`");
    }

    #[test]
    fn what_is_no_folder_and_what_leads_nowhere_is_refused() {
        let s = Scratch::new("nowhere");
        std::fs::write(s.0.join("file"), "x").expect("file");
        assert!(why(&s.0.join("file")).contains("not a folder"));
        let to_file = s.link("to-file", "file");
        assert!(why(&to_file).contains("not a folder"));
        let gone = s.link("gone", "missing");
        assert_eq!(open(&gone).expect_err("gone").kind(), ErrorKind::NotFound);
        let round = s.link("round", "round");
        assert!(why(&round).contains("too many links"));
    }

    /// A folder can be open and still give nothing: on Linux every one that
    /// this account may not enter, elsewhere one that it may only list. Its
    /// site would have no page, and nobody would hear why.
    #[test]
    fn a_folder_that_may_not_be_entered_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let s = Scratch::new("closed");
        let site = s.folder("site");
        std::fs::write(site.join("index.html"), "a page").expect("file");
        let mode = |bits| {
            let bits = std::fs::Permissions::from_mode(bits);
            std::fs::set_permissions(&site, bits).expect("mode");
        };
        for closed in [0o000, 0o600] {
            mode(closed);
            // (Root may enter all the same.)
            if std::fs::metadata(site.join("index.html")).is_err() {
                let e = open(&site).map(|found| found.real).expect_err("closed");
                assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{closed:o}: {e}");
            }
        }
        mode(0o755);
        assert!(opens(&site, &site));
    }

    /// Whose link it is decides: nobody leads a site to the files of
    /// another account. As root each case is set up with accounts of its
    /// own; else `/usr` is the folder of somebody else.
    #[test]
    fn a_link_does_not_lead_to_the_folder_of_another_account() {
        let s = Scratch::new("accounts");
        let mine = s.folder("mine");
        let link = s.link("site", "mine");
        if std::fs::metadata(&mine).expect("folder").uid() != 0 {
            assert!(opens(&link, &mine));
            let link = s.link("site", "/usr");
            assert!(why(&link).contains("another account"), "{}", why(&link));
            let link = s.link("site", "/");
            assert!(why(&link).contains("another account"), "{}", why(&link));
            return;
        }
        let owner = |p: &Path, to: u32| lchown(p, Some(to), Some(to)).expect("owner");
        // Root's own link leads anywhere.
        owner(&mine, 4001);
        assert!(opens(&link, &mine));
        // The account's own link to its own folder.
        owner(&link, 4001);
        assert!(opens(&link, &mine));
        // To the folder of another account, to root's, and to `/`.
        owner(&link, 4002);
        assert!(why(&link).contains("another account"));
        owner(&mine, 0);
        assert!(why(&link).contains("another account"));
        let top = s.link("site", "/");
        owner(&top, 4002);
        assert!(why(&top).contains("another account"));
        // Root's link to the link of one account, which leads to another's.
        owner(&mine, 4001);
        let inner = s.link("inner", "mine");
        owner(&inner, 4002);
        let outer = s.link("outer", "inner");
        assert!(why(&outer).contains("another account"));
        owner(&inner, 4001);
        assert!(opens(&outer, &mine));
        // Links of two accounts, whoever has the folder.
        owner(&outer, 4002);
        assert!(why(&outer).contains("another account"));
    }

    /// (A look.) A silent folder is named as one while another look is on.
    #[tokio::test]
    async fn a_silent_folder_is_named_while_another_look_is_on() {
        use crate::folders::{State, look};
        let s = Scratch::new("asked-again");
        let gone = s.folder("gone");
        let (one, answers_one) = hangs();
        let (two, answers_two) = hangs();
        before_looks(&gone, vec![one, two]);
        let root = Root::of(&gone);
        assert_eq!(look(&gone).await.state, State::Silent);
        assert!(root.problem().is_some());
        {
            let mut known = lock(&root.known);
            known.looking = known.looking.and_then(|at| at.checked_sub(ANOTHER));
        }
        let again = tokio::spawn({
            let gone = gone.clone();
            async move { look(&gone).await.state }
        });
        while lock(&root.known).under_way < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            root.problem().map(|e| e.to_string()).as_deref(),
            Some(NO_ANSWER)
        );
        let _ = answers_one.send(());
        let _ = answers_two.send(());
        assert_eq!(again.await.expect("task"), State::Open);
        assert_eq!(root.problem().map(|e| e.to_string()), None);
    }

    /// Who only asks what is there waits no longer than a visitor, holds
    /// nobody else, and leaves the log to those who visit.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn who_asks_about_a_folder_is_answered_and_not_logged() {
        use crate::folders::{State, look, problems};
        let s = Scratch::new("asked");
        let (gone, well) = (s.folder("gone"), s.folder("well"));
        std::fs::write(well.join("index.html"), "a page").expect("file");
        let (hang, answers) = hangs();
        before_looks(&gone, vec![hang]);
        let site = |id: &str, root: &Path| {
            serde_json::json!({"id": id, "tenant": "t", "listeners": ["web"],
                "hosts": [format!("{id}.test")], "action": {"type": "static", "root": root}})
        };
        let missing = s.0.join("missing");
        let cfg: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [site("gone", &gone), site("lost", &missing), site("well", &well)],
        }))
        .expect("parses");
        let began = Instant::now();
        // (Held as a site holds it.)
        let root = Root::of(&gone);
        let asked = tokio::spawn({
            let gone = gone.clone();
            async move { look(&gone).await }
        });
        tokio::task::yield_now().await;
        let found = look(&well).await;
        assert_eq!(
            (found.state, found.start),
            (State::Open, vec!["index.html"])
        );
        assert_eq!(asked.await.expect("task").state, State::Silent);
        assert!(began.elapsed() < PATIENCE * 2, "{:?}", began.elapsed());

        let lost = Root::of(&missing);
        assert_eq!(look(&missing).await.state, State::Missing);
        let began = Instant::now();
        for _ in 0..5 {
            assert_eq!(look(&gone).await.state, State::Silent);
            let all: Vec<_> = (problems(&cfg).await.into_iter())
                .map(|p| (p.routes, p.error))
                .collect();
            let [(silent, no_answer), (none, _)] = &all[..] else {
                panic!("{all:?}");
            };
            assert_eq!(
                (silent[0].as_str(), no_answer.as_str()),
                ("gone", NO_ANSWER)
            );
            assert_eq!(none[0], "lost");
        }
        assert!(began.elapsed() < PATIENCE, "{:?}", began.elapsed());
        let told = |root: &Root| {
            let known = lock(&root.known);
            (known.told_silent.is_some(), known.told_refused.is_some())
        };
        assert_eq!((told(&root), told(&lost)), ((false, false), (false, false)));
        // A visitor finds the same, and of him it hears.
        assert!(root.folder().await.is_err());
        tokio::time::sleep(Duration::from_millis(REFUSED_MS * 2)).await;
        assert!(lost.folder().await.is_err());
        assert_eq!((told(&root), told(&lost)), ((true, false), (false, true)));

        // It answers again, and so does the next look.
        answers.send(()).expect("the thread that waits");
        let began = Instant::now();
        while look(&gone).await.state != State::Open {
            assert!(began.elapsed() < PATIENCE, "it stays silent");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(root.problem().map(|e| e.to_string()), None);

        // A folder that is open can be on storage that stops.
        let far = put_far(&s.folder("share"));
        assert_eq!(look(&s.0.join("share")).await.state, State::Open);
        let stopped = far.stopped.write().expect("lock");
        let began = Instant::now();
        assert_eq!(look(&s.0.join("share")).await.state, State::Silent);
        assert!(began.elapsed() < PATIENCE * 2, "{:?}", began.elapsed());
        drop(stopped);
    }
}
