//! Files of a site that are asked for again and again, kept in memory.
//!
//! [`crate::static_files`] looks for the file of every request on the disk:
//! it opens the path below the site's root, asks for its size and times, and
//! reads it. A file asked for [`OFTEN`] times within a second is kept, with
//! its handle open. A request for it asks the file system one thing: whether
//! this very file is still as it was. A file that is edited, replaced or
//! deleted differs there at once, and is looked for as ever. (A file that is
//! not on this machine is not asked about: the answer may take its time. It
//! is answered with for a second, and then looked for.)
//!
//! What the handle does not tell (another folder has taken the place of the
//! one it was found in, a file now goes before it as the index) shows within
//! a second: then the file is looked for again, with every check. A path
//! that leads through a link is never kept, so that a site that is switched
//! by a link switches at once.
//!
//! Kept are the content of small files (the kernel sends larger ones from
//! its own memory), what a path leads to on a PHP site (never what is in a
//! script), and the compressed forms of a file, each made once instead of
//! for every visitor. Only what was sent under its plain name is kept: no
//! error, no redirect, no fallback under the name asked for. So clients
//! cannot fill the memory with names, and there is a bound for the process
//! ([`budget`], [`most_open`]).

use crate::clock::coarse_ms;
use crate::file_body::Opened;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::HeaderMap;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often within a second a file is asked for before it is kept.
const OFTEN: u64 = 8;

/// How long after the site's root was opened a file found below it is not
/// looked for again, in milliseconds. [`crate::static_files`] opens the root
/// anew after this time: what is kept never outlives the look at the root.
pub(crate) const FRESH_MS: u64 = 1_000;

/// A file asked for again within this many milliseconds of that is still
/// asked for [`OFTEN`] times a second.
const SOON_MS: u64 = FRESH_MS / OFTEN;

/// What has not been looked at again for this long is let go of.
const FORGET_MS: u64 = 5_000;

/// The content of a small file is read again after this long, also when the
/// file system says that nothing changed: a program that writes through a
/// memory map need not leave a trace.
const TRUST_MS: u64 = 10_000;

/// For the same reason a larger file is compressed again after this long.
const TRUST_ENCODED_MS: u64 = 60_000;

/// A file changed less than this long before it was read may change again
/// without its times showing it (they are only as fine as the kernel's
/// clock, or a file server's).
const SETTLES: Duration = Duration::from_secs(2);

/// The largest file that is kept in a compressed form.
#[cfg(feature = "compression")]
const MOST_ENCODED: u64 = 1024 * 1024;

/// Paths kept per site.
const MOST_FILES: usize = 512;

/// What an entry takes besides what is in the file.
const ENTRY_BYTES: usize = 1024;

/// The most bytes that are kept: a 32nd of the memory this process may use,
/// within 4 and 64 MiB.
fn budget() -> usize {
    static BUDGET: OnceLock<usize> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let share = crate::memory::limit().unwrap_or(0) / 32;
        usize::try_from(share)
            .unwrap_or(usize::MAX)
            .clamp(4 * 1024 * 1024, 64 * 1024 * 1024)
    })
}

/// The most files that are kept open: a 16th of those the process may have
/// open, within 16 and 1024. Connections need the others.
fn most_open() -> usize {
    static MOST: OnceLock<usize> = OnceLock::new();
    *MOST.get_or_init(|| {
        let may = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        let share = may.unwrap_or(u64::MAX) / 16;
        usize::try_from(share).unwrap_or(usize::MAX).clamp(16, 1024)
    })
}

/// What is kept: by all sites together, or by one.
#[derive(Debug, Default)]
struct Held {
    bytes: AtomicUsize,
    open: AtomicUsize,
}

static HELD: Held = Held::new();

/// A place within the bounds of the process and of the site, given back when
/// dropped.
#[derive(Debug)]
struct Charge {
    all: &'static Held,
    site: Arc<Held>,
    bytes: usize,
    open: usize,
}

impl Held {
    const fn new() -> Self {
        Self {
            bytes: AtomicUsize::new(0),
            open: AtomicUsize::new(0),
        }
    }

    /// Adds to both sums, unless one of them would pass its bound.
    fn add(&self, bytes: usize, open: usize, most: (usize, usize)) -> bool {
        let within = |sum: &AtomicUsize, n: usize, most: usize| {
            n == 0
                || sum
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |now| {
                        now.checked_add(n).filter(|&sum| sum <= most)
                    })
                    .is_ok()
        };
        if !within(&self.bytes, bytes, most.0) {
            return false;
        }
        let both = within(&self.open, open, most.1);
        if !both {
            self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
        both
    }

    fn give_back(&self, bytes: usize, open: usize) {
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        self.open.fetch_sub(open, Ordering::Relaxed);
    }

    /// A place for `site`, which has no more than half of what there is.
    fn take(&'static self, site: &Arc<Self>, bytes: usize, open: usize) -> Option<Charge> {
        let (all, files) = (budget(), most_open());
        if !site.add(bytes, open, (all / 2, files / 2)) {
            return None;
        }
        if !self.add(bytes, open, (all, files)) {
            site.give_back(bytes, open);
            return None;
        }
        Some(Charge {
            all: self,
            site: site.clone(),
            bytes,
            open,
        })
    }
}

impl Charge {
    /// It turned out to be `bytes`, which is less.
    #[cfg(feature = "compression")]
    fn shrink(&mut self, bytes: usize) {
        let less = self.bytes.saturating_sub(bytes);
        self.all.give_back(less, 0);
        self.site.give_back(less, 0);
        self.bytes -= less;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.all.give_back(self.bytes, self.open);
        self.site.give_back(self.bytes, self.open);
    }
}

/// What the file system says of a file: another file under the same name,
/// and nearly every change to it, shows here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Id {
    dev: u64,
    ino: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Id {
    pub(crate) fn of(md: &cap_std::fs::Metadata) -> Self {
        use cap_std::fs::MetadataExt as _;
        Self {
            dev: md.dev(),
            ino: md.ino(),
            len: md.len(),
            modified: (md.mtime(), md.mtime_nsec()),
            changed: (md.ctime(), md.ctime_nsec()),
        }
    }

    /// Whether the file is still as it was when this was made of it. (The
    /// last name of a file that is deleted or replaced goes, which is a
    /// change to the file itself.)
    fn holds(&self, file: &Opened) -> bool {
        // (The types of the fields differ between systems.)
        #[allow(clippy::unnecessary_cast)]
        file.file().is_ok_and(|f| {
            rustix::fs::fstat(f).is_ok_and(|now| {
                now.st_size as u64 == self.len
                    && (now.st_ctime as i64, now.st_ctime_nsec as i64) == self.changed
                    && (now.st_mtime as i64, now.st_mtime_nsec as i64) == self.modified
            })
        })
    }

    /// Whether the last change to the file is old enough for the next one to
    /// show in its times.
    fn settled(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let changed = u64::try_from(self.changed.0).unwrap_or(0);
        now.as_secs() > changed.saturating_add(SETTLES.as_secs())
    }
}

/// A file as it is answered with.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) id: Id,
    pub(crate) len: u64,
    /// The validator's text (`"5f-1a"`) and the time it stands for.
    pub(crate) etag: Box<str>,
    pub(crate) last_modified: Option<SystemTime>,
    /// All headers of the complete answer.
    pub(crate) headers: HeaderMap,
    pub(crate) file: Arc<Opened>,
    /// The whole content of a small file.
    pub(crate) data: Option<Bytes>,
}

/// What a path leads to.
#[derive(Debug)]
pub(crate) enum Thing {
    File(Entry),
    /// A PHP script to run, as a path below the root (`/index.php`).
    Script(Arc<str>),
}

/// See the module's description.
#[derive(Debug)]
pub(crate) struct Kept {
    pub(crate) thing: Thing,
    /// Not looked for again until then ([`coarse_ms`]).
    fresh_until: AtomicU64,
    /// When the content was read (of a larger file: when it was first
    /// looked at), and whether the file had settled.
    read_at: AtomicU64,
    settled: AtomicBool,
    /// The compressed forms, by coding, and when each may be begun
    /// ([`coarse_ms`]).
    #[cfg(feature = "compression")]
    encoded: [OnceLock<(Bytes, Charge)>; crate::compress::Coding::COUNT],
    #[cfg(feature = "compression")]
    not_before: [AtomicU64; crate::compress::Coding::COUNT],
    /// (Held for its end; what is compressed asks it for more room.)
    #[cfg_attr(not(feature = "compression"), allow(dead_code))]
    charge: Charge,
}

impl Kept {
    /// The content of a small file, if a look that found `id` need not read
    /// it again.
    pub(crate) fn content_of(&self, id: &Id) -> Option<Bytes> {
        match &self.thing {
            Thing::File(entry) if entry.id == *id && self.trusted(TRUST_MS) => entry.data.clone(),
            _ => None,
        }
    }

    /// Whether what was read is what the file holds, as far as its times
    /// can tell, and was read less than this long ago.
    fn trusted(&self, for_ms: u64) -> bool {
        self.settled.load(Ordering::Relaxed)
            && coarse_ms().saturating_sub(self.read_at.load(Ordering::Relaxed)) < for_ms
    }

    /// Whether the file is still as it was. (What a script's path leads to
    /// is PHP's to open.)
    fn holds(&self) -> bool {
        match &self.thing {
            Thing::File(entry) => entry.file.is_far() || entry.id.holds(&entry.file),
            Thing::Script(_) => true,
        }
    }

    /// Whether what a look found is what is kept.
    fn same(&self, found: &Thing) -> bool {
        match (&self.thing, found) {
            (Thing::Script(a), Thing::Script(b)) => a == b,
            (Thing::File(a), Thing::File(b)) => {
                a.id == b.id
                    && match (&a.data, &b.data) {
                        // (Mostly the very same bytes.)
                        (Some(a), Some(b)) => {
                            (a.as_ptr() == b.as_ptr() && a.len() == b.len()) || a == b
                        }
                        (None, None) => self.trusted(TRUST_ENCODED_MS),
                        _ => false,
                    }
            }
            _ => false,
        }
    }

    /// The whole file compressed with `coding`, once that has been done:
    /// the first to ask has it done on the side, and is answered as if
    /// nothing were kept.
    #[cfg(feature = "compression")]
    pub(crate) fn encoded(self: &Arc<Self>, coding: crate::compress::Coding) -> Option<Bytes> {
        /// Files compressed at once.
        static WORKING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
        /// One that is being made, or cannot be, is not begun again.
        const NEVER: u64 = u64::MAX;
        let i = coding.index();
        if let Some((data, _)) = self.encoded[i].get() {
            return Some(data.clone());
        }
        let Thing::File(entry) = &self.thing else {
            return None;
        };
        let begins = &self.not_before[i];
        // (Storage that does not answer would hold up those of all sites.)
        let must_wait = entry.data.is_none() && entry.file.is_far();
        if entry.len > MOST_ENCODED
            || must_wait
            || !self.settled.load(Ordering::Relaxed)
            || coarse_ms() < begins.load(Ordering::Relaxed)
        {
            return None;
        }
        let working = WORKING.try_acquire().ok()?;
        // Without room each answer is compressed as it goes, and room looked
        // for again in a while.
        let len = usize::try_from(entry.len).ok()?;
        let Some(mut charge) = self.charge.all.take(&self.charge.site, len, 0) else {
            begins.store(coarse_ms() + FORGET_MS, Ordering::Relaxed);
            return None;
        };
        if begins.swap(NEVER, Ordering::Relaxed) != NEVER {
            let kept = self.clone();
            tokio::task::spawn_blocking(move || {
                let _working = working;
                let Thing::File(entry) = &kept.thing else {
                    return;
                };
                let Some(data) = entry.data.clone().or_else(|| read_whole(entry)) else {
                    return;
                };
                match crate::compress::encode_whole(coding, &data) {
                    Ok(small) => {
                        charge.shrink(small.len());
                        let _ = kept.encoded[i].set((small, charge));
                    }
                    Err(e) => tracing::debug!(error = %e, "a kept file was not compressed"),
                }
            });
        }
        None
    }
}

/// All that is in a larger file, if it is as it was from before until after
/// the reading.
#[cfg(feature = "compression")]
fn read_whole(entry: &Entry) -> Option<Bytes> {
    use std::os::unix::fs::FileExt as _;
    let mut data = vec![0; usize::try_from(entry.len).ok()?];
    entry.file.file().ok()?.read_exact_at(&mut data, 0).ok()?;
    entry.id.holds(&entry.file).then(|| data.into())
}

type Map = HashMap<Arc<str>, Arc<Kept>>;

/// What is kept of one site.
#[derive(Debug, Default)]
pub(crate) struct KeptFiles {
    /// Read by every request; replaced as a whole by the few that change it.
    map: ArcSwap<Map>,
    changing: Mutex<()>,
    /// There was no room, and there is no use in asking again until then.
    full_until: AtomicU64,
    sweeping: AtomicBool,
    /// All that belongs to it.
    held: Arc<Held>,
}

impl KeptFiles {
    /// What is kept under `path`, and whether it may be answered with
    /// without looking for the file.
    pub(crate) fn get(&self, path: &str) -> Option<(Arc<Kept>, bool)> {
        let map = self.map.load();
        if map.is_empty() {
            return None;
        }
        let kept = map.get(path)?.clone();
        let fresh = coarse_ms() < kept.fresh_until.load(Ordering::Relaxed) && kept.holds();
        Some((kept, fresh))
    }

    /// A look for `path` found `thing`; it holds until `until`. Kept, if the
    /// path is asked for often; gives what is kept.
    ///
    /// `before` is what was kept under the path until now.
    // Not an error: what is not kept goes back to who found it.
    #[allow(clippy::result_large_err)]
    pub(crate) fn found(
        self: &Arc<Self>,
        path: &str,
        thing: Thing,
        before: Option<&Arc<Kept>>,
        until: u64,
    ) -> Result<Arc<Kept>, Thing> {
        let now = coarse_ms();
        let still = before
            .is_some_and(|b| now.saturating_sub(b.fresh_until.load(Ordering::Relaxed)) < SOON_MS);
        if before.is_none() && now < self.full_until.load(Ordering::Relaxed) {
            return Err(thing);
        }
        if !still && !self.asked_often(path, now / 1_000) {
            if before.is_some() {
                self.forget(path);
            }
            return Err(thing);
        }
        if let Some(before) = before
            && before.same(&thing)
        {
            if let (Thing::File(old), Thing::File(new)) = (&before.thing, &thing)
                && let (Some(old), Some(new)) = (&old.data, &new.data)
                && old.as_ptr() != new.as_ptr()
            {
                // Read again, and the same.
                before.read_at.store(now, Ordering::Relaxed);
                before.settled.store(new_settled(&thing), Ordering::Relaxed);
            }
            before.fresh_until.store(until, Ordering::Relaxed);
            return Ok(before.clone());
        }
        let (bytes, open) = match &thing {
            Thing::Script(rel) => (rel.len(), 0),
            Thing::File(entry) => (entry.data.as_ref().map_or(0, Bytes::len), 1),
        };
        let Some(charge) = self.room(bytes + ENTRY_BYTES, open, now) else {
            // No room. What was there is not what the look found.
            if before.is_some() {
                self.forget(path);
            }
            self.full_until.store(now + FRESH_MS, Ordering::Relaxed);
            return Err(thing);
        };
        let kept = Arc::new(Kept {
            settled: AtomicBool::new(new_settled(&thing)),
            thing,
            fresh_until: AtomicU64::new(until),
            read_at: AtomicU64::new(now),
            #[cfg(feature = "compression")]
            encoded: Default::default(),
            #[cfg(feature = "compression")]
            not_before: Default::default(),
            charge,
        });
        self.put(path, kept.clone(), now);
        Ok(kept)
    }

    /// A place for something new: if need be one of those that nobody has
    /// asked for in a while.
    fn room(&self, bytes: usize, open: usize, now: u64) -> Option<Charge> {
        let take = || HELD.take(&self.held, bytes, open);
        take().or_else(|| {
            let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
            let fresh = |k: &Arc<Kept>| now < k.fresh_until.load(Ordering::Relaxed);
            let map = self.map.load_full();
            if map.values().all(fresh) {
                return None;
            }
            let mut map = Map::clone(&map);
            map.retain(|_, k| fresh(k));
            self.map.store(Arc::new(map));
            take()
        })
    }

    fn put(self: &Arc<Self>, path: &str, kept: Arc<Kept>, now: u64) {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut map = Map::clone(&self.map.load());
        map.remove(path);
        if map.len() >= MOST_FILES {
            map.retain(|_, k| now < k.fresh_until.load(Ordering::Relaxed));
        }
        if map.len() < MOST_FILES {
            map.insert(path.into(), kept);
        } else {
            self.full_until.store(now + FRESH_MS, Ordering::Relaxed);
        }
        self.map.store(Arc::new(map));
        if !self.sweeping.swap(true, Ordering::Relaxed) {
            tokio::spawn(sweep(Sweeping(Arc::downgrade(self))));
        }
    }

    /// Nothing holds under `path` any more.
    pub(crate) fn forget(&self, path: &str) {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let map = self.map.load();
        if map.contains_key(path) {
            let mut map = Map::clone(&map);
            map.remove(path);
            self.map.store(Arc::new(map));
        }
    }

    /// Drops what has not been looked at again. Whether something is left.
    fn sweep(&self) -> bool {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = coarse_ms();
        let old = |k: &Arc<Kept>| now > k.fresh_until.load(Ordering::Relaxed) + FORGET_MS;
        let map = self.map.load();
        if map.values().any(old) {
            let mut map = Map::clone(&map);
            map.retain(|_, k| !old(k));
            let left = !map.is_empty();
            self.map.store(Arc::new(map));
            if left {
                return true;
            }
        } else if !map.is_empty() {
            return true;
        }
        // (Before the lock goes: who keeps something next starts it anew.)
        self.sweeping.store(false, Ordering::Relaxed);
        false
    }

    /// Counts a look for `path` in this `second`, and says whether there
    /// were [`OFTEN`] of them.
    ///
    /// The counts of all sites share a table of fixed size, four places for
    /// each path. A path that finds none counts anew each time: it is then
    /// looked for each time, as if it were asked for less often.
    fn asked_often(&self, path: &str, second: u64) -> bool {
        use std::hash::BuildHasher as _;
        const PLACES: usize = 4096;
        const WAYS: usize = 4;
        /// `second` (low 32 bits), 24 bits of the path's hash, the count.
        static COUNTS: [AtomicU64; PLACES] = [const { AtomicU64::new(0) }; PLACES];
        static KEY: OnceLock<std::hash::RandomState> = OnceLock::new();
        let hash = KEY
            .get_or_init(std::hash::RandomState::new)
            .hash_one((std::ptr::from_ref(self).addr(), path));
        let first = (hash as usize % (PLACES / WAYS)) * WAYS;
        let mine = (second << 32) | ((hash >> 40) << 8);
        let places = &COUNTS[first..first + WAYS];
        let mut least = (&places[0], u64::MAX);
        for place in places {
            let v = place.load(Ordering::Relaxed);
            if v & !0xff == mine {
                let count = (v & 0xff) + 1;
                if count < 0xff {
                    place.store(mine | count, Ordering::Relaxed);
                }
                return count >= OFTEN;
            }
            // A place of an earlier second is free.
            let count = if v >> 32 == second & 0xffff_ffff {
                v & 0xff
            } else {
                0
            };
            if count < least.1 {
                least = (place, count);
            }
        }
        least.0.store(mine | 1, Ordering::Relaxed);
        false
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.load().len()
    }
}

fn new_settled(thing: &Thing) -> bool {
    match thing {
        Thing::File(entry) => entry.id.settled(),
        Thing::Script(_) => true,
    }
}

/// Held by the task that sweeps: another starts when this one ends early,
/// with the thread it ran on.
struct Sweeping(std::sync::Weak<KeptFiles>);

impl Drop for Sweeping {
    fn drop(&mut self) {
        if let Some(files) = self.0.upgrade() {
            files.sweeping.store(false, Ordering::Relaxed);
        }
    }
}

/// Lets go of what is no longer asked for, for as long as a site keeps
/// anything.
async fn sweep(files: Sweeping) {
    loop {
        tokio::time::sleep(Duration::from_millis(FORGET_MS / 2)).await;
        if !files.0.upgrade().is_some_and(|f| f.sweep()) {
            // (Its flag is down already, and may be another's by now.)
            std::mem::forget(files);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn a_path_is_kept_when_it_is_asked_for_often() {
        let files = KeptFiles::default();
        // (Seconds no other test counts in.)
        for second in [900_000_000, 900_000_001] {
            for turn in 1..=20 {
                let often = files.asked_often("/a.css", second);
                assert_eq!(often, turn >= OFTEN, "turn {turn} of {second}");
                // Paths and sites count for themselves.
                assert!(!files.asked_often(&format!("/{turn}.css"), second));
            }
            let other = KeptFiles::default();
            assert!(!other.asked_often("/a.css", second));
        }
        // More paths than there are counts: none is taken for another, and
        // one that is asked for all the time still gets there.
        let mut often = 0;
        for i in 0..100_000 {
            assert!(!files.asked_often(&format!("/{i}"), 900_000_002), "{i}");
            often += usize::from(files.asked_often("/a.css", 900_000_002));
        }
        assert!(often > 1_000, "{often}");
    }

    fn no_one_else() -> &'static Held {
        Box::leak(Box::new(Held::new()))
    }

    #[test]
    fn what_is_kept_has_a_bound() {
        let held = no_one_else();
        assert!((4 << 20..=64 << 20).contains(&budget()));
        assert!((16..=1024).contains(&most_open()));
        // One site has half of it, and another finds the other half.
        let [one, other, third] = [(); 3].map(|()| Arc::new(Held::new()));
        let sums = |h: &Held| [&h.bytes, &h.open].map(|n| n.load(Ordering::Relaxed));
        assert!(held.take(&one, budget() / 2 + 1, 0).is_none());
        assert!(held.take(&one, usize::MAX, 0).is_none());
        let half = held.take(&one, budget() / 2, 0).expect("fits");
        assert!(held.take(&one, 1, 0).is_none());
        let rest = held.take(&other, budget() / 2, 0).expect("fits");
        assert!(held.take(&third, 2, 0).is_none(), "all is taken");
        assert_eq!(sums(&third), [0, 0]);
        drop((half, rest));
        let open = |site: &Arc<Held>| {
            let one_more = std::iter::from_fn(|| held.take(site, 1, 1));
            one_more.collect::<Vec<_>>()
        };
        let (half, rest) = (open(&one), open(&other));
        assert_eq!(half.len(), most_open() / 2);
        assert_eq!(rest.len(), most_open() / 2);
        assert_eq!(
            sums(&one),
            [half.len(); 2],
            "what did not fit is given back"
        );
        assert_eq!(sums(held), [half.len() + rest.len(); 2]);
        drop((half, rest));
        assert_eq!([sums(held), sums(&one), sums(&other)], [[0, 0]; 3]);
    }

    #[test]
    fn a_file_differs_after_every_kind_of_change() {
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!("pgw-kept-id-{}", std::process::id()));
        let id = |f: &File| Id::of(&cap_std::fs::Metadata::from_file(f).expect("metadata"));
        // (As fine as the coarsest clock of a file system here.)
        let tick = || std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, "one").expect("write");
        let open = || File::open(&path).expect("open");
        for change in ["edit", "longer", "mode", "replaced", "deleted"] {
            let file = open();
            let before = id(&file);
            let file = Opened::new(file, before.len, None);
            tick();
            assert!(before.holds(&file), "{change}: nothing happened yet");
            assert!(!before.settled(), "{change}: changed just now");
            match change {
                "edit" => std::fs::write(&path, "two").expect("write"),
                "longer" => File::options()
                    .append(true)
                    .open(&path)
                    .and_then(|mut f| f.write_all(b"!"))
                    .expect("append"),
                "mode" => {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mode = std::fs::Permissions::from_mode(0o600);
                    std::fs::set_permissions(&path, mode).expect("mode");
                }
                "replaced" => {
                    let new = path.with_extension("new");
                    std::fs::write(&new, "two!").expect("write");
                    std::fs::rename(&new, &path).expect("rename");
                }
                _ => std::fs::remove_file(&path).expect("remove"),
            }
            assert!(!before.holds(&file), "{change}");
        }
    }

    /// A file `one` in the temporary folder.
    struct One(std::path::PathBuf);

    impl One {
        fn new(tag: &str) -> Self {
            let name = format!("pgw-kept-{tag}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::write(&path, "one").expect("write");
            Self(path)
        }

        /// What is kept of it, `data` when it is small enough for that.
        /// (Not in the room that other tests fill at the same time.)
        fn kept(&self, data: Option<&'static str>, ago: u64, settled: bool) -> Kept {
            let file = File::open(&self.0).expect("open");
            let id = Id::of(&cap_std::fs::Metadata::from_file(&file).expect("metadata"));
            let thing = Thing::File(Entry {
                id,
                len: 3,
                etag: "".into(),
                last_modified: None,
                headers: HeaderMap::new(),
                file: Arc::new(Opened::new(file, 3, None)),
                data: data.map(|d| Bytes::from_static(d.as_bytes())),
            });
            let mut kept = keeps(
                thing,
                no_one_else().take(&Arc::default(), 1, 0).expect("room"),
            );
            kept.read_at = AtomicU64::new(coarse_ms() - ago);
            kept.settled = AtomicBool::new(settled);
            kept
        }
    }

    impl Drop for One {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn keeps(thing: Thing, charge: Charge) -> Kept {
        Kept {
            thing,
            fresh_until: AtomicU64::new(0),
            read_at: AtomicU64::new(0),
            settled: AtomicBool::new(true),
            #[cfg(feature = "compression")]
            encoded: Default::default(),
            #[cfg(feature = "compression")]
            not_before: Default::default(),
            charge,
        }
    }

    fn entry(kept: &Kept) -> &Entry {
        match &kept.thing {
            Thing::File(entry) => entry,
            Thing::Script(_) => unreachable!("a file"),
        }
    }

    /// What is read again though its times say that nothing changed.
    #[test]
    fn content_is_not_believed_for_long() {
        let one = One::new("trust");
        for (ago, settled, believed) in [
            (0, true, true),
            (TRUST_MS - 1_000, true, true),
            (TRUST_MS, true, false),
            (0, false, false),
        ] {
            let small = one.kept(Some("one"), ago, settled);
            let mut id = entry(&small).id;
            let same = small.content_of(&id);
            assert_eq!(same.is_some(), believed, "{ago} ms ago, {settled}");
            id.changed.1 += 1;
            assert_eq!(small.content_of(&id), None, "another file");
        }
        for (ago, settled, believed) in [
            (0, true, true),
            (TRUST_ENCODED_MS - 1_000, true, true),
            (TRUST_ENCODED_MS, true, false),
            (0, false, false),
        ] {
            let (large, found) = (one.kept(None, ago, settled), one.kept(None, 0, true));
            assert_eq!(
                large.same(&found.thing),
                believed,
                "{ago} ms ago, {settled}"
            );
        }
    }

    /// A file that may still be written to is not compressed for good, nor
    /// is one that changes while it is read.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn only_what_the_file_holds_is_compressed() {
        use crate::compress::Coding;
        let one = One::new("encode");
        for data in [Some("one"), None] {
            let writing = Arc::new(one.kept(data, 0, false));
            assert_eq!(writing.encoded(Coding::Gzip), None);
            let begins = &writing.not_before[Coding::Gzip.index()];
            assert_eq!(begins.load(Ordering::Relaxed), 0);
            let done = Arc::new(one.kept(data, 0, true));
            let began = std::time::Instant::now();
            // (Another test may be compressing two.)
            while done.encoded(Coding::Gzip).is_none() {
                assert!(began.elapsed() < Duration::from_secs(10), "{data:?}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        let kept = one.kept(None, 0, true);
        assert_eq!(read_whole(entry(&kept)).as_deref(), Some(&b"one"[..]));
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&one.0, "two").expect("write");
        assert_eq!(read_whole(entry(&kept)), None, "changed since it was found");
    }

    /// The compressed forms of a file count, too; and one that finds no room
    /// is tried again later.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn a_compressed_form_takes_room_of_its_site() {
        use crate::compress::Coding;
        let one = One::new("room");
        let site = Arc::new(Held::new());
        let mut kept = one.kept(Some("one"), 0, true);
        kept.charge = no_one_else().take(&site, 1, 0).expect("room");
        let all = kept.charge.all;
        let kept = Arc::new(kept);
        let bytes = || site.bytes.load(Ordering::Relaxed);

        let rest = all.take(&site, budget() / 2 - 2, 0).expect("room");
        assert_eq!(kept.encoded(Coding::Gzip), None);
        let begins = &kept.not_before[Coding::Gzip.index()];
        let again = begins.load(Ordering::Relaxed);
        assert!(again > coarse_ms() && again <= coarse_ms() + FORGET_MS);
        assert_eq!(bytes(), budget() / 2 - 1, "nothing was taken");

        drop(rest);
        begins.store(0, Ordering::Relaxed);
        let began = std::time::Instant::now();
        let small = loop {
            if let Some(small) = kept.encoded(Coding::Gzip) {
                break small;
            }
            assert!(began.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        // (Three bytes are more when they are compressed.)
        assert!(small.len() > 3);
        assert_eq!(bytes(), 1 + 3);
        drop(kept);
        assert_eq!(bytes(), 0);
    }

    /// Room for something new is made of what is not asked for any more,
    /// and only of that.
    #[tokio::test]
    async fn what_nobody_asks_for_makes_room() {
        let site = Arc::new(KeptFiles::default());
        let now = coarse_ms();
        let put = |path: &str, fresh_until: u64| {
            let charge = no_one_else().take(&site.held, 1, most_open() / 4);
            let mut kept = keeps(Thing::Script(path.into()), charge.expect("room"));
            kept.fresh_until = AtomicU64::new(fresh_until);
            site.put(path, Arc::new(kept), now);
        };
        put("/old", now);
        put("/asked-for", now + 60_000);
        let most = most_open() / 2 - most_open() / 4 + 1;
        assert!(site.room(1, most + most_open() / 4, now).is_none());
        assert_eq!(site.len(), 1, "looked for room in vain");
        assert!(site.get("/asked-for").is_some());
        assert!(site.room(1, 1, now).is_some());
        assert_eq!(site.len(), 1);
    }

    #[test]
    fn a_change_of_long_ago_has_settled() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let id = |ago: i64| Id {
            dev: 1,
            ino: 1,
            len: 1,
            modified: (0, 0),
            changed: (i64::try_from(now).expect("fits") - ago, 0),
        };
        for (ago, settled) in [
            (-3600, false),
            (0, false),
            (1, false),
            (4, true),
            (90, true),
        ] {
            assert_eq!(id(ago).settled(), settled, "{ago} s ago");
        }
    }
}
