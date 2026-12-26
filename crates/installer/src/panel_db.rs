//! The panel's database, kept aside while an upgrade is tried and, when the
//! upgrade stands, for going back to the release before.
//!
//! A newer panel brings its database up to date as soon as it starts, and
//! the older one then refuses it for good. An upgrade that is undone must
//! put the database back together with the programs, and going back to a
//! release needs the database that release had.
//!
//! A copy is two files, the database and its write-ahead log: after a stop
//! nearly everything can be in the log. A database without one gets an
//! empty log for its copy, and the database's file of a copy gets its name
//! last and gives it up first: where it is there, the copy is whole.
//!
//! Its name says from the start of which release's database it is, and that
//! a run made it. When the upgrade stands it gets another one, by which it
//! is kept for going back. So a copy that a run left behind is never taken
//! for one that is kept, nor the other way round.
//!
//! While a copy is moved into the place of the database, that place is
//! empty. A run that is cut off there leaves a panel that says so (it makes
//! no new database beside the files of another one), and the next run ends
//! the move ([`PanelFolder::recover`]). The panel of an earlier release does
//! make one, and SQLite finds a log by its name alone: a program of root's
//! that opens or closes the database just then may leave another one, or
//! take the log away. So nobody else should have it open
//! ([`PanelFolder::open_in`]), the place is empty for a few system calls
//! only, and whoever gives up a copy looks at the database first.
//!
//! What is moved in is a second copy. The first stays until the older panel
//! runs again: before that the newer program is in place, and whatever
//! starts it (the machine that comes up again, a command of root's) changes
//! the only database the older one opens.
//!
//! This runs as root in a folder that belongs to the panel's unprivileged
//! account. Every name is reached through the folder's descriptor and never
//! through a link, only regular files with one name are read, and a copy is
//! always a new file that belongs to the account the original belongs to.

use ployrix_gateway_admin::release::Version;
use ployrix_gateway_admin::store::{DB_FILE, MAX_READ_DB_BYTES};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The database's write-ahead log.
const LOG: &str = "admin.db-wal";
/// What SQLite keeps beside the database while it is open and makes anew
/// when it is missing.
const INDEX: &str = "admin.db-shm";

/// What the ending of the names of a copy begins with that a run makes
/// before it changes anything; its release follows.
const OF_A_RUN: &str = "before-upgrade-from-";
/// The ending of its names while it is written.
const UNFINISHED: &str = "before-upgrade.part";
/// The ending of the name of a database on its way into the place of the
/// one in use.
const NEXT: &str = "next";
/// What the ending of a copy begins with that is kept for going back; its
/// release follows.
const OF_RELEASE: &str = "release-";
/// In the place of a release that nobody can name for certain.
const UNKNOWN: &str = "unknown";

/// How often the database is copied again when it was written to meanwhile,
/// and how long the command that did it gets to end.
const COPIES: u32 = 5;
const COPY_AGAIN: Duration = Duration::from_millis(400);

/// The names of a copy's database and of its log.
fn names(ending: &str) -> [String; 2] {
    [format!("{DB_FILE}.{ending}"), format!("{LOG}.{ending}")]
}

/// The ending of the names of a copy of the database of `release` (`None`:
/// nobody can say which it is), `left` by a run or kept.
fn ending(left: bool, release: Option<&str>) -> String {
    let start = if left { OF_A_RUN } else { OF_RELEASE };
    format!("{start}{}", release.unwrap_or(UNKNOWN))
}

/// What [`ending`] made this of. Only of what a run gives: names are shown,
/// and the folder's account chooses what else is in it.
fn meaning(ending: &str) -> Option<(bool, Option<&str>)> {
    let (left, release) = match ending.strip_prefix(OF_A_RUN) {
        Some(release) => (true, release),
        None => (false, ending.strip_prefix(OF_RELEASE)?),
    };
    match release {
        UNKNOWN => Some((left, None)),
        v => Version::parse(v).is_ok().then_some((left, Some(v))),
    }
}

/// The panel's data folder.
#[derive(Debug)]
pub struct PanelFolder {
    path: PathBuf,
    dir: File,
    /// A run ends after this many steps as one that is killed (for tests).
    #[cfg(test)]
    ends_after: std::sync::atomic::AtomicUsize,
    /// How often there is no room for a second copy (for tests).
    #[cfg(test)]
    no_room: std::sync::atomic::AtomicUsize,
}

/// A copy of the panel's database that a run made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptDatabase {
    /// The release whose panel used it last; `None`: nobody can say.
    pub release: Option<String>,
    /// It is as the run made it, before that changed anything: the run was
    /// cut off, or did not get everything in order at its end. Otherwise it
    /// is kept for going back.
    pub left: bool,
    /// The full names of the database and of its log.
    pub db: PathBuf,
    pub log: PathBuf,
    /// The bytes of both.
    pub size: u64,
    /// When it was made (Unix time).
    pub made: i64,
    /// The same, for telling the later of two.
    written: (i64, i64),
}

impl KeptDatabase {
    fn ending(&self) -> String {
        ending(self.left, self.release.as_deref())
    }
}

/// The copy that this run made of the panel's database, with the panel
/// stopped.
#[derive(Debug)]
pub struct DatabaseCopy {
    /// The release whose database it is; `None`: that is not certain.
    pub release: Option<String>,
    /// The device and inode of the database's copy and of its log's.
    files: [(u64, u64); 2],
}

impl DatabaseCopy {
    /// What its files' names have after the names they were copied from.
    pub fn ending(&self) -> String {
        ending(true, self.release.as_deref())
    }
}

impl PanelFolder {
    /// The folder `path`; `None` when there is none.
    pub fn open(path: &Path) -> Result<Option<Self>, String> {
        match open_folder(path) {
            Ok(dir) => Ok(Some(Self {
                path: path.to_path_buf(),
                dir,
                #[cfg(test)]
                ends_after: usize::MAX.into(),
                #[cfg(test)]
                no_room: 0.into(),
            })),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn at(&self, name: &str) -> impl Fn(Error) -> String {
        let shown = self.path.join(name).display().to_string();
        move |e| format!("{shown}: {e}")
    }

    /// The user ids its files may belong to: the panel's account and root.
    pub fn owners(&self) -> Result<Vec<u32>, String> {
        let account = owner(&self.dir).map_err(self.at(""))?;
        Ok(vec![account, 0])
    }

    /// Whether there is a database in use.
    pub fn has_database(&self) -> Result<bool, String> {
        there(&self.dir, DB_FILE).map_err(self.at(DB_FILE))
    }

    /// The database in use and its log, by their full names.
    pub fn in_use(&self) -> [PathBuf; 2] {
        [self.path.join(DB_FILE), self.path.join(LOG)]
    }

    /// Who has the database in use open, as far as that is to be seen:
    /// SQLite keeps a lock on it from the first look to the end.
    pub fn open_in(&self) -> Option<String> {
        holder(&open_own(&self.dir, DB_FILE).ok()?)
    }

    /// The copy that [`PanelFolder::recover`] puts in the place of the
    /// database when that is empty and `release` is installed. One that
    /// nobody can name was made beside the other, so it is the later one.
    pub fn to_recover(&self, release: Option<&str>) -> Option<KeptDatabase> {
        self.left_of(None).or_else(|| self.left_of(release))
    }

    /// Ends the move of a copy into the place of the database that a run
    /// was cut off in; answers whether there was one. A panel that runs has
    /// a database, so there is nothing to end then. The copy stays.
    pub fn recover(&self, release: Option<&str>) -> Result<bool, String> {
        if self.has_database()? {
            return Ok(false);
        }
        let Some(k) = self.to_recover(release) else {
            return Ok(false);
        };
        self.put_in_place(&k.ending())?;
        Ok(true)
    }

    /// Removes what a run that was cut off had only begun: files on their
    /// way to their names, and the log of a copy whose database has gone or
    /// has another name.
    pub fn tidy(&self) -> Result<(), String> {
        for name in names(UNFINISHED).into_iter().chain(names(NEXT)) {
            remove(&self.dir, &name).map_err(self.at(&name))?;
        }
        for log in list(&self.dir).map_err(self.at(""))? {
            let ending = log.strip_prefix(LOG).and_then(|e| e.strip_prefix('.'));
            if let Some(ending) = ending.filter(|e| meaning(e).is_some())
                && !there(&self.dir, &names(ending)[0]).unwrap_or(true)
            {
                // No run needs its name, so nothing depends on this.
                let _ = remove(&self.dir, &log);
            }
        }
        Ok(())
    }

    /// The copy that a run made of the database of `release` and left as it
    /// was, if there is one.
    pub fn left_of(&self, release: Option<&str>) -> Option<KeptDatabase> {
        self.a_copy(true, release)
    }

    /// The copy that is kept of the database of `release`, if there is one.
    pub fn kept(&self, release: Option<&str>) -> Option<KeptDatabase> {
        self.a_copy(false, release)
    }

    /// The last copy of the database of `release`, whatever its name is: a
    /// run may have ended before that was in order.
    pub fn last_of(&self, release: &str) -> Option<KeptDatabase> {
        let both = [self.kept(Some(release)), self.left_of(Some(release))];
        both.into_iter().flatten().max_by_key(|k| k.written)
    }

    fn a_copy(&self, left: bool, release: Option<&str>) -> Option<KeptDatabase> {
        let [db, log] = names(&ending(left, release));
        let seen = |name: &str| seen(&self.dir, name).ok().flatten();
        let copy = seen(&db)?;
        Some(KeptDatabase {
            release: release.map(str::to_owned),
            left,
            size: copy.size + seen(&log).map_or(0, |l| l.size),
            made: copy.written.0,
            written: copy.written,
            db: self.path.join(&db),
            log: self.path.join(&log),
        })
    }

    /// Every copy there is.
    pub fn copies(&self) -> Result<Vec<KeptDatabase>, String> {
        let mut all: Vec<KeptDatabase> = list(&self.dir)
            .map_err(self.at(""))?
            .iter()
            .filter_map(|n| meaning(n.strip_prefix(DB_FILE)?.strip_prefix('.')?))
            .filter_map(|(left, release)| self.a_copy(left, release))
            .collect();
        all.sort_by(|a, b| a.db.cmp(&b.db));
        Ok(all)
    }

    /// Makes sure that the copy of the database of `release` which a run is
    /// about to make can have its name: a link that has it goes. An error
    /// when it is something no run removes (a folder), or another copy.
    pub fn make_way(&self, release: Option<&str>) -> Result<(), String> {
        let [db, log] = names(&ending(true, release));
        match open_own(&self.dir, &db) {
            Ok(_) => return Err(self.at(&db)(Error::other("is there already"))),
            Err(e) if e.kind() == ErrorKind::NotFound || is_link(&self.dir, &db) => {}
            Err(e) => return Err(self.at(&db)(e)),
        }
        for name in [db, log] {
            remove(&self.dir, &name).map_err(self.at(&name))?;
        }
        Ok(())
    }

    /// Copies the database, which is the one of `release` (`None`: that is
    /// not certain), aside in the same folder, so that it can be put back
    /// without any space too, by a rename. The panel must be stopped.
    /// `None`: there is no database. On an error no copy is left.
    pub fn copy(&self, release: Option<&str>) -> Result<Option<DatabaseCopy>, String> {
        self.copy_watched(release, &mut || {})
    }

    /// [`PanelFolder::copy`]; `between` runs when the database is copied
    /// and its log is not yet (for tests).
    fn copy_watched(
        &self,
        release: Option<&str>,
        between: &mut dyn FnMut(),
    ) -> Result<Option<DatabaseCopy>, String> {
        let unfinished = names(UNFINISHED);
        let clear = || {
            for name in &unfinished {
                let _ = remove(&self.dir, name);
            }
        };
        for n in 0..COPIES {
            if n > 0 {
                std::thread::sleep(COPY_AGAIN);
            }
            let before = self.originals()?;
            if before[0].is_none() {
                return Ok(None);
            }
            let made = (|| {
                let db = copy_file(&self.dir, DB_FILE, &unfinished[0]).map_err(self.at(DB_FILE))?;
                between();
                let log = copy_file(&self.dir, LOG, &unfinished[1]).map_err(self.at(LOG))?;
                Ok::<_, String>([db, log])
            })();
            // A command of root's that had the database open and ended
            // meanwhile moved the log into it: what was copied is neither
            // the one state nor the other.
            let whole = made.and_then(|files| Ok((self.originals()? == before).then_some(files)));
            match whole {
                Ok(Some(files)) => {
                    let copy = DatabaseCopy {
                        release: release.map(str::to_owned),
                        files,
                    };
                    let [db, log] = names(&copy.ending());
                    for (from, to) in [(&unfinished[1], &log), (&unfinished[0], &db)] {
                        rename(&self.dir, from, to).map_err(|e| {
                            clear();
                            self.at(to)(e)
                        })?;
                    }
                    self.settle();
                    return Ok(Some(copy));
                }
                Ok(None) => clear(),
                Err(e) => {
                    clear();
                    return Err(e);
                }
            }
        }
        Err(format!(
            "{} was written to each of the {COPIES} times it was copied: another program has it open, a `ployrix-gateway-admin user …` or `backup …` command for example, maybe from a timer. Let it end and run this again",
            self.path.join(DB_FILE).display()
        ))
    }

    /// The database and its log as they are now.
    fn originals(&self) -> Result<[Option<Seen>; 2], String> {
        Ok([
            seen(&self.dir, DB_FILE).map_err(self.at(DB_FILE))?,
            seen(&self.dir, LOG).map_err(self.at(LOG))?,
        ])
    }

    /// Puts what the copy `copy` holds in the place of the database that is
    /// there now. The panel must be stopped. The copy stays, if there is
    /// room for it: [`PanelFolder::discard`] is for when nothing can change
    /// the database any more that the older panel does not.
    pub fn put_back(&self, copy: &DatabaseCopy) -> Result<(), String> {
        let [db, log] = names(&copy.ending());
        // Looked at before anything is changed: the folder's account could
        // have put something else in a copy's place.
        for (name, id) in [&db, &log].into_iter().zip(copy.files) {
            let now = open_own(&self.dir, name).and_then(|f| identity(&f));
            if now.map_err(self.at(name))? != id {
                return Err(self.at(name)(Error::other(
                    "is not the copy this upgrade made",
                )));
            }
        }
        self.put_in_place(&copy.ending())
    }

    /// Puts a second copy of the copy with this ending in the place of the
    /// database. When the disk has no room for one more, the database in
    /// use goes first: that is about what it takes. Without any room the
    /// copy itself is moved in.
    fn put_in_place(&self, ending: &str) -> Result<(), String> {
        let ([db, log], [next, next_log]) = (names(ending), names(NEXT));
        let clear = || {
            for name in [&next, &next_log] {
                let _ = remove(&self.dir, name);
            }
        };
        let second = || {
            #[cfg(test)]
            if self.full() {
                return false;
            }
            let made = copy_file(&self.dir, &log, &next_log)
                .and_then(|_| copy_file(&self.dir, &db, &next));
            if made.is_err() {
                clear();
            }
            made.is_ok()
        };
        // Every copy has a log. One without it was on its own way in when
        // the run was cut off, and its log is in place.
        let half_way = !there(&self.dir, &log).map_err(self.at(&log))?;
        let mut stays = !half_way && second();
        // From here to the last name nothing waits for the disk: it writes
        // changes of names in their order.
        remove(&self.dir, DB_FILE).map_err(self.at(DB_FILE))?;
        self.step();
        if !stays && !half_way {
            for name in [LOG, INDEX] {
                remove(&self.dir, name).map_err(self.at(name))?;
            }
            stays = second();
        }
        if stays {
            self.move_in(&next, &next_log)
        } else {
            clear();
            self.move_in(&db, &log)
        }
    }

    /// Whether this time there is no room for a second copy.
    #[cfg(test)]
    fn full(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let times = self.no_room.load(SeqCst);
        self.no_room.store(times.saturating_sub(1), SeqCst);
        times > 0
    }

    /// Moves a copy into the place of the database, which is empty. Its log
    /// goes first: a database never gets its name beside a log it is not
    /// of, which SQLite would replay.
    fn move_in(&self, db: &str, log: &str) -> Result<(), String> {
        remove(&self.dir, INDEX).map_err(self.at(INDEX))?;
        // An empty log stands for none.
        let none = seen(&self.dir, log).is_ok_and(|s| s.is_some_and(|s| s.size == 0));
        if none {
            remove(&self.dir, LOG).map_err(self.at(LOG))?;
        } else {
            match rename(&self.dir, log, LOG) {
                // Moved already when the run was cut off.
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                r => r.map_err(self.at(log))?,
            }
        }
        self.step();
        rename(&self.dir, db, DB_FILE).map_err(self.at(db))?;
        self.settle();
        if none {
            let _ = remove(&self.dir, log);
        }
        Ok(())
    }

    /// The names as they are now outlive a power cut, on a file system that
    /// can do that for a folder.
    fn settle(&self) {
        let _ = self.dir.sync_all();
        self.step();
    }

    /// Called after every step a run may be cut off at.
    fn step(&self) {
        #[cfg(test)]
        if self
            .ends_after
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst)
            == 1
        {
            // Without the message of a panic.
            std::panic::resume_unwind(Box::new("killed"));
        }
    }

    /// Puts the database `ready`, one file in a folder of root's alone, in
    /// the place of the one in use, of which this run made the copy `copy`
    /// (`None`: there was none). The panel must be stopped.
    pub fn exchange(&self, ready: &Path, copy: Option<&DatabaseCopy>) -> Result<(), String> {
        if copy.is_none() && self.has_database()? {
            return Err(self.at(DB_FILE)(Error::other(
                "was made since this run began, so there is no copy of it",
            )));
        }
        let [next, _] = names(NEXT);
        copy_in(&self.dir, ready, &next).map_err(|e| {
            let _ = remove(&self.dir, &next);
            self.at(&next)(e)
        })?;
        self.empty_the_place()?;
        rename(&self.dir, &next, DB_FILE).map_err(self.at(&next))?;
        self.settle();
        Ok(())
    }

    /// Takes the database out of use. The panel must be stopped.
    pub fn take_out(&self) -> Result<(), String> {
        self.empty_the_place()?;
        self.settle();
        Ok(())
    }

    fn empty_the_place(&self) -> Result<(), String> {
        remove(&self.dir, DB_FILE).map_err(self.at(DB_FILE))?;
        self.step();
        // Not left beside a database it is not of.
        for name in [LOG, INDEX] {
            remove(&self.dir, name).map_err(self.at(name))?;
        }
        self.step();
        Ok(())
    }

    /// Keeps the copy `k` as the one of `release`, in the place of an
    /// earlier one. It is whole under the one name or the other wherever
    /// this is cut off: its log is there under both until the database has
    /// the new one.
    pub fn keep(&self, k: &KeptDatabase, release: Option<&str>) -> Result<(), String> {
        let (now, then) = (k.ending(), ending(false, release));
        if now == then {
            return Ok(());
        }
        self.remove_copy(&then)?;
        let ([db, log], [kept, kept_log]) = (names(&now), names(&then));
        copy_file(&self.dir, &log, &kept_log).map_err(|e| {
            let _ = remove(&self.dir, &kept_log);
            self.at(&kept_log)(e)
        })?;
        self.settle();
        rename(&self.dir, &db, &kept).map_err(self.at(&kept))?;
        self.settle();
        remove(&self.dir, &log).map_err(self.at(&log))
    }

    /// Removes the copy this run made: the database in place is the one
    /// that counts.
    pub fn discard(&self, copy: &DatabaseCopy) -> Result<(), String> {
        self.remove_copy(&copy.ending())
    }

    /// Removes the copy `k`, which nobody needs any more.
    pub fn remove(&self, k: &KeptDatabase) -> Result<(), String> {
        self.remove_copy(&k.ending())
    }

    fn remove_copy(&self, ending: &str) -> Result<(), String> {
        for name in names(ending) {
            remove(&self.dir, &name).map_err(self.at(&name))?;
            self.settle();
        }
        Ok(())
    }

    /// The copy `copy` as one that can be read; `None` when it is not there
    /// any more, whole and as it was made.
    pub fn made(&self, copy: &DatabaseCopy) -> Option<KeptDatabase> {
        let whole = self.left(copy).len() == copy.files.len();
        self.left_of(copy.release.as_deref()).filter(|_| whole)
    }

    /// The files of the copy `copy` that are still there, by their full
    /// names.
    pub fn left(&self, copy: &DatabaseCopy) -> Vec<String> {
        names(&copy.ending())
            .iter()
            .zip(copy.files)
            .filter(|(name, id)| {
                open_own(&self.dir, name)
                    .and_then(|f| identity(&f))
                    .is_ok_and(|now| now == *id)
            })
            .map(|(name, _)| self.path.join(name).display().to_string())
            .collect()
    }
}

/// What a file looks like while nobody writes to it: which one it is, its
/// size, and when its content and the file itself were last changed.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    id: (u64, u64),
    size: u64,
    written: (i64, i64),
    changed: (i64, i64),
}

/// The file `name` of the folder `dir` as it is now, if it is there.
#[cfg(unix)]
fn seen(dir: &File, name: &str) -> std::io::Result<Option<Seen>> {
    use std::os::unix::fs::MetadataExt;
    match open_own(dir, name) {
        Ok(f) => {
            let m = f.metadata()?;
            Ok(Some(Seen {
                id: (m.dev(), m.ino()),
                size: m.size(),
                written: (m.mtime(), m.mtime_nsec()),
                changed: (m.ctime(), m.ctime_nsec()),
            }))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Copies the file `name` of the folder `dir` to the new file `copy` and
/// answers that one's device and inode. A file that is not there gets an
/// empty copy.
#[cfg(unix)]
fn copy_file(dir: &File, name: &str, copy: &str) -> std::io::Result<(u64, u64)> {
    let from = match open_own(dir, name) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let owner = match &from {
        Some(f) => f.metadata()?,
        None => dir.metadata()?,
    };
    write_new(dir, copy, from.as_ref(), &owner)
}

/// Copies the file `from` of a folder only root reaches to the new file
/// `name` of the folder `dir`, which the folder's account gets.
#[cfg(unix)]
fn copy_in(dir: &File, from: &Path, name: &str) -> std::io::Result<()> {
    write_new(dir, name, Some(&File::open(from)?), &dir.metadata()?).map(drop)
}

/// Writes what `from` holds to the new file `name` of the folder `dir`,
/// which gets the owner and group of `like`; answers its device and inode.
#[cfg(unix)]
fn write_new(
    dir: &File,
    name: &str,
    from: Option<&File>,
    like: &std::fs::Metadata,
) -> std::io::Result<(u64, u64)> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};

    // Whatever has that name goes as a name: a link is removed, not
    // followed.
    remove(dir, name)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut to = File::from(rustix::fs::openat(
        dir,
        name,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?);
    if let Some(f) = from
        && std::io::copy(&mut f.take(MAX_READ_DB_BYTES + 1), &mut to)? > MAX_READ_DB_BYTES
    {
        return Err(too_large());
    }
    // 0600 is the only mode the panel opens its database with. Set before
    // the owner: the root service of the panel's updates may not change the
    // mode of another account's file.
    to.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    let made = to.metadata()?;
    if (made.uid(), made.gid()) != (like.uid(), like.gid()) {
        fchown(&to, Some(like.uid()), Some(like.gid()))?;
    }
    // A full disk may show only here.
    to.sync_all()?;
    identity(&to)
}

fn too_large() -> Error {
    Error::other(format!(
        "is larger than {} GiB, more than a panel ever keeps, so it is not copied",
        MAX_READ_DB_BYTES >> 30
    ))
}

/// The user id of the folder's account.
#[cfg(unix)]
fn owner(dir: &File) -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    dir.metadata().map(|m| m.uid())
}

/// The names in the folder `dir` (one that is not text is none a run made).
#[cfg(unix)]
fn list(dir: &File) -> std::io::Result<Vec<String>> {
    let mut all = Vec::new();
    for e in rustix::fs::Dir::read_from(dir)? {
        if let Ok(name) = e?.file_name().to_str() {
            all.push(name.to_owned());
        }
    }
    Ok(all)
}

#[cfg(unix)]
fn identity(f: &File) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    f.metadata().map(|m| (m.dev(), m.ino()))
}

/// The folder `path`. Its own name lies in root's `/var/lib`, where only
/// root could have put a link (the data moved to another disk): that one is
/// followed, nothing in the folder is.
#[cfg(unix)]
fn open_folder(path: &Path) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY;
    Ok(File::from(rustix::fs::open(path, flags, Mode::empty())?))
}

/// The file `name` of the folder `dir`, opened to read, as far as root may
/// copy it: a regular file with one name (a hard link could make another
/// account's file look like this one) that belongs to the folder's account
/// or to root and is no larger than a panel's database gets. A link is
/// refused, and nothing else that has the name (a FIFO) can hold the
/// installer.
#[cfg(unix)]
fn open_own(dir: &File, name: &str) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let f = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(f) => File::from(f),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK) => {
            return Err(Error::other("is a symbolic link, which is not followed"));
        }
        Err(e) => return Err(e.into()),
    };
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(Error::other("is not a regular file"));
    }
    if m.nlink() != 1 {
        return Err(Error::other(format!(
            "has {} names (hard links), so it is not copied; look at how it got there",
            m.nlink()
        )));
    }
    let account = dir.metadata()?.uid();
    if m.uid() != account && m.uid() != 0 {
        return Err(Error::other(format!(
            "belongs to user id {}, not to the folder's account (user id {account}), so it is not copied",
            m.uid()
        )));
    }
    if m.len() > MAX_READ_DB_BYTES {
        return Err(too_large());
    }
    Ok(f)
}

/// Which process has a lock on the file `f`. Only asked for, none is taken.
#[cfg(unix)]
fn holder(f: &File) -> Option<String> {
    use rustix::process::{Flock, FlockType, fcntl_getlk};
    let lock = fcntl_getlk(f, &Flock::from(FlockType::WriteLock)).ok()??;
    // One in a container has no number here.
    Some(lock.pid.map_or_else(
        || "another program".to_owned(),
        |pid| format!("process {}", pid.as_raw_nonzero()),
    ))
}

/// Whether anything has the name `name` in the folder `dir`.
#[cfg(unix)]
fn there(dir: &File, name: &str) -> std::io::Result<bool> {
    match rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn is_link(dir: &File, name: &str) -> bool {
    use rustix::fs::{AtFlags, FileType};
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
}

/// Removes the name `name` from the folder `dir`, if it is there.
#[cfg(unix)]
fn remove(dir: &File, name: &str) -> std::io::Result<()> {
    match rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn rename(dir: &File, from: &str, to: &str) -> std::io::Result<()> {
    Ok(rustix::fs::renameat(dir, from, dir, to)?)
}

#[cfg(not(unix))]
mod elsewhere {
    use super::*;

    fn no<T>() -> std::io::Result<T> {
        Err(Error::other("the panel's database is kept on Unix only"))
    }
    pub fn seen(_: &File, _: &str) -> std::io::Result<Option<Seen>> {
        no()
    }
    pub fn copy_file(_: &File, _: &str, _: &str) -> std::io::Result<(u64, u64)> {
        no()
    }
    pub fn copy_in(_: &File, _: &Path, _: &str) -> std::io::Result<()> {
        no()
    }
    pub fn owner(_: &File) -> std::io::Result<u32> {
        no()
    }
    pub fn list(_: &File) -> std::io::Result<Vec<String>> {
        no()
    }
    pub fn identity(_: &File) -> std::io::Result<(u64, u64)> {
        no()
    }
    pub fn open_folder(_: &Path) -> std::io::Result<File> {
        no()
    }
    pub fn open_own(_: &File, _: &str) -> std::io::Result<File> {
        no()
    }
    pub fn holder(_: &File) -> Option<String> {
        None
    }
    pub fn there(_: &File, _: &str) -> std::io::Result<bool> {
        no()
    }
    pub fn is_link(_: &File, _: &str) -> bool {
        false
    }
    pub fn remove(_: &File, _: &str) -> std::io::Result<()> {
        no()
    }
    pub fn rename(_: &File, _: &str, _: &str) -> std::io::Result<()> {
        no()
    }
}
#[cfg(not(unix))]
use elsewhere::{
    copy_file, copy_in, holder, identity, is_link, list, open_folder, open_own, owner, remove,
    rename, seen, there,
};

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use ployrix_gateway_admin::store::Store;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-panel-db-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    fn put(d: &Path, name: &str, data: &str) {
        std::fs::write(d.join(name), data).expect("write");
        std::fs::set_permissions(d.join(name), std::fs::Permissions::from_mode(0o600))
            .expect("mode");
    }

    fn folder(d: &Path) -> PanelFolder {
        PanelFolder::open(d).expect("open").expect("a folder")
    }

    fn copied(f: &PanelFolder) -> DatabaseCopy {
        f.copy(Some("2.0.0")).expect("copy").expect("a database")
    }

    /// Every name in the folder with what it holds.
    fn all(d: &Path) -> Vec<(String, String)> {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .expect("list")
            .flatten()
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read_to_string(e.path()).unwrap_or_default(),
                )
            })
            .collect();
        v.sort();
        v
    }

    fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn the_database_and_its_log_come_back_as_they_were() {
        let d = tmp("both");
        put(&d, "admin.db", "old");
        put(&d, "admin.db-wal", "old log");
        put(&d, "admin.db-shm", "old index");
        put(&d, "other", "kept");
        let f = folder(&d);
        let k = copied(&f);
        let m = std::fs::metadata(d.join("admin.db.before-upgrade-from-2.0.0")).expect("copy");
        let o = std::fs::metadata(d.join("admin.db")).expect("original");
        assert_eq!(m.mode() & 0o7777, 0o600);
        assert_eq!((m.uid(), m.gid()), (o.uid(), o.gid()));
        put(&d, "admin.db", "new");
        put(&d, "admin.db-wal", "new log");
        put(&d, "admin.db-shm", "new index");
        f.put_back(&k).expect("back");
        // The program in place is still the newer one.
        assert_eq!(f.left(&k).len(), 2, "the copy stays");
        put(&d, "admin.db", "changed by the newer program");
        f.put_back(&k).expect("once more");
        assert_eq!(
            all(&d),
            owned(&[
                ("admin.db", "old"),
                ("admin.db-wal", "old log"),
                ("admin.db-wal.before-upgrade-from-2.0.0", "old log"),
                ("admin.db.before-upgrade-from-2.0.0", "old"),
                ("other", "kept")
            ])
        );
        f.discard(&k).expect("not needed any more");
        assert_eq!(
            all(&d),
            owned(&[
                ("admin.db", "old"),
                ("admin.db-wal", "old log"),
                ("other", "kept")
            ])
        );
        assert_eq!(f.left(&k), [""; 0]);
    }

    /// The copy belongs to the panel's account as the original does, and so
    /// does the database put back. Only root can give files away: CI runs
    /// this once more as root.
    #[test]
    fn the_owner_stays_when_root_copies() {
        if !rustix::process::geteuid().is_root() {
            eprintln!("nothing was tested: only root can give files to another account");
            return;
        }
        let d = tmp("owner");
        put(&d, "admin.db", "old");
        for p in [d.clone(), d.join("admin.db")] {
            std::os::unix::fs::chown(p, Some(4242), Some(4243)).expect("owner");
        }
        let owner = |name: &str| {
            let m = std::fs::metadata(d.join(name)).expect("file");
            (m.uid(), m.gid(), m.mode() & 0o7777)
        };
        let f = folder(&d);
        let k = copied(&f);
        for name in ["admin.db", "admin.db-wal"] {
            let copy = format!("{name}.before-upgrade-from-2.0.0");
            assert_eq!(owner(&copy), (4242, 4243, 0o600), "{copy}");
        }
        // Not `put`: root without CAP_FOWNER (as the root service of the
        // panel's updates runs) may not change this file's mode.
        std::fs::write(d.join("admin.db"), "new").expect("write");
        f.put_back(&k).expect("back");
        assert_eq!(owner("admin.db"), (4242, 4243, 0o600));
        // So does the log of a copy that is kept for going back.
        let left = f.left_of(Some("2.0.0")).expect("the copy");
        f.keep(&left, Some("2.0.0")).expect("kept");
        for name in ["admin.db", "admin.db-wal"] {
            let kept = format!("{name}.release-2.0.0");
            assert_eq!(owner(&kept), (4242, 4243, 0o600), "{kept}");
        }
        let kept = f.kept(Some("2.0.0")).expect("kept");
        f.remove(&kept).expect("gone");
        assert_eq!(all(&d), owned(&[("admin.db", "old")]));
        // Nor is another account's file taken for the panel's.
        std::os::unix::fs::chown(d.join("admin.db"), Some(4244), None).expect("owner");
        let e = f.copy(None).expect_err("not the panel's");
        assert!(e.contains("user id 4244"), "{e}");
    }

    #[test]
    fn a_log_that_was_not_there_before_goes() {
        let d = tmp("no-log");
        put(&d, "admin.db", "old");
        // Of a run that was cut off before its copy was whole: not taken
        // for this one's.
        put(&d, "admin.db-wal.before-upgrade-from-2.0.0", "older log");
        put(&d, "admin.db.before-upgrade.part", "half");
        let f = folder(&d);
        f.tidy().expect("tidy");
        assert_eq!(all(&d), owned(&[("admin.db", "old")]));
        let k = copied(&f);
        put(&d, "admin.db", "new");
        put(&d, "admin.db-wal", "new log");
        f.put_back(&k).expect("back");
        f.discard(&k).expect("gone");
        assert_eq!(all(&d), owned(&[("admin.db", "old")]));
    }

    #[test]
    fn copies_are_removed_when_the_upgrade_stands() {
        let d = tmp("stands");
        put(&d, "admin.db", "old");
        put(&d, "admin.db-wal", "old log");
        let f = folder(&d);
        let k = copied(&f);
        assert_eq!(f.left(&k).len(), 2);
        put(&d, "admin.db", "new");
        f.discard(&k).expect("gone");
        assert_eq!(
            all(&d),
            owned(&[("admin.db", "new"), ("admin.db-wal", "old log")])
        );
    }

    #[test]
    fn no_folder_and_an_empty_one_have_no_database() {
        let d = tmp("none");
        assert!(
            PanelFolder::open(&d.join("missing"))
                .expect("nothing there")
                .is_none()
        );
        assert!(folder(&d).copy(None).expect("nothing to copy").is_none());
        assert_eq!(all(&d), []);
    }

    /// Nothing but a regular file with one name is read, and nothing in a
    /// database's place holds the installer or is followed.
    #[test]
    fn links_and_special_files_are_refused_and_no_copy_is_left() {
        type Kind = (&'static str, fn(&Path, &Path));
        let outside = tmp("outside").join("secret");
        std::fs::write(&outside, "secret").expect("outside");
        let kinds: [Kind; 5] = [
            ("symbolic link", |o, p| symlink(o, p).expect("link")),
            ("not a regular file", |_, p| {
                std::fs::create_dir(p).expect("dir");
            }),
            ("not a regular file", |_, p| {
                let made = std::process::Command::new("mkfifo").arg(p).status();
                assert!(made.expect("mkfifo").success());
            }),
            ("2 names", |_, p| {
                let first = p.with_file_name("first");
                std::fs::write(&first, "it").expect("file");
                std::fs::hard_link(&first, p).expect("hard link");
            }),
            ("larger than 1 GiB", |_, p| {
                let f = File::create(p).expect("file");
                f.set_len(MAX_READ_DB_BYTES + 1).expect("sparse");
            }),
        ];
        for name in ["admin.db", "admin.db-wal"] {
            for (says, make) in kinds {
                let d = tmp("kinds");
                put(&d, "admin.db", "old");
                let _ = std::fs::remove_file(d.join(name));
                make(&outside, &d.join(name));
                let (tx, rx) = std::sync::mpsc::channel();
                let at = d.clone();
                std::thread::spawn(move || tx.send(folder(&at).copy(None).map(drop)));
                let e = rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("it does not wait")
                    .expect_err(says);
                assert!(e.contains(name) && e.contains(says), "{e}");
                // Their names only: reading a FIFO waits.
                let left = std::fs::read_dir(&d).expect("list").flatten();
                let mut left = left.map(|e| e.file_name().to_string_lossy().into_owned());
                assert!(left.all(|n| !n.contains("before-upgrade")), "{says}");
            }
        }
    }

    /// Root's own link to the folder (the data moved to another disk) is no
    /// reason to refuse an upgrade.
    #[test]
    fn a_folder_moved_to_another_place_by_root_works() {
        let (top, moved) = (tmp("top"), tmp("moved"));
        put(&moved, "admin.db", "old");
        symlink(&moved, top.join("data")).expect("link");
        let f = folder(&top.join("data"));
        let k = copied(&f);
        put(&moved, "admin.db", "new");
        f.put_back(&k).expect("back");
        f.discard(&k).expect("gone");
        assert_eq!(all(&moved), owned(&[("admin.db", "old")]));
    }

    /// The panel's account could put something else in the copy's place
    /// while the newer panel runs: nothing is changed then.
    #[test]
    fn only_the_copy_that_was_made_is_put_back() {
        let outside = tmp("swap-outside").join("secret");
        std::fs::write(&outside, "secret").expect("outside");
        for name in ["admin.db", "admin.db-wal"] {
            let name = &format!("{name}.before-upgrade-from-2.0.0");
            let d = tmp("swap");
            put(&d, "admin.db", "old");
            let f = folder(&d);
            let k = copied(&f);
            let copy = d.join(name);
            put(&d, "admin.db", "new");
            std::fs::rename(&copy, d.join("aside")).expect("aside");
            symlink(&outside, &copy).expect("link");
            let e = f.put_back(&k).expect_err("a link");
            assert!(e.contains("symbolic link"), "{e}");
            std::fs::remove_file(&copy).expect("rm");
            put(&d, name, "another");
            let e = f.put_back(&k).expect_err("another file");
            assert!(e.contains("not the copy this upgrade made"), "{e}");
            assert!(
                f.left(&k).iter().all(|n| !n.ends_with(name)),
                "another file is not named as the copy"
            );
            assert_eq!(
                std::fs::read_to_string(d.join("admin.db")).expect("read"),
                "new"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&outside).expect("outside"),
            "secret"
        );
    }

    /// A panel's database with an account in it, open: all of it is in the
    /// log.
    async fn with_account(d: &Path) -> Store {
        let s = Store::open(d).await.expect("store");
        s.ensure_terminal_account().await.expect("account");
        let size = |n: &str| std::fs::metadata(d.join(n)).expect("file").len();
        assert!(size("admin.db") < size("admin.db-wal"));
        s
    }

    async fn has_account(d: &Path) -> Result<bool, String> {
        let s = Store::open(d).await.map_err(|e| e.to_string())?;
        let n = s.user_count().await.expect("read");
        s.pool.close().await;
        Ok(n == 1)
    }

    /// The database of a panel that was stopped without closing it: its
    /// files as they are while it is open.
    async fn left_open(tag: &str) -> PathBuf {
        let (from, d) = (tmp("open"), tmp(tag));
        let s = with_account(&from).await;
        for name in ["admin.db", "admin.db-wal", "admin.key"] {
            std::fs::copy(from.join(name), d.join(name)).expect("copy");
        }
        s.pool.close().await;
        d
    }

    /// A command of root's that has the database open and ends while it is
    /// copied moves the log into it and removes it. What was copied until
    /// then is nearly empty: it is copied again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_command_that_ends_while_the_database_is_copied_costs_nothing() {
        let d = tmp("ends");
        let mut open = Some(with_account(&d).await);
        let f = folder(&d);
        let k = f
            .copy_watched(None, &mut || {
                if let Some(s) = open.take() {
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(s.pool.close());
                    });
                    assert!(!d.join("admin.db-wal").exists(), "the log is gone");
                }
            })
            .expect("copied")
            .expect("a database");
        put(&d, "admin.db", "of a newer panel");
        f.put_back(&k).expect("back");
        assert_eq!(has_account(&d).await, Ok(true));
    }

    /// One that never lets go of it ends the upgrade instead, with the
    /// reason, and no copy is left that is not whole.
    #[test]
    fn a_database_written_to_all_the_time_is_not_copied() {
        let d = tmp("busy");
        put(&d, "admin.db", "old");
        let mut n = 0;
        let e = folder(&d)
            .copy_watched(None, &mut || {
                n += 1;
                put(&d, "admin.db-wal", &"x".repeat(n));
            })
            .expect_err("never whole");
        assert!(e.contains("another program has it open"), "{e}");
        assert!(all(&d).iter().all(|(n, _)| !n.contains("before-upgrade")));
    }

    /// The process that has the database open is found, and it is not this
    /// one. The other one is this test once more, in a process of its own.
    #[tokio::test]
    async fn who_has_the_database_open_is_seen() {
        const ME: &str = "panel_db::tests::who_has_the_database_open_is_seen";
        const HOLDS: &str = "PGW_TEST_HOLDS_THE_DATABASE";
        const SAYS: &str = "it is open";
        if let Some(d) = std::env::var_os(HOLDS) {
            let s = with_account(Path::new(&d)).await;
            eprintln!("{SAYS}");
            // Until the other end of it is closed.
            let _ = std::io::read_to_string(std::io::stdin());
            return s.pool.close().await;
        }
        use std::io::BufRead;
        use std::process::{Command, Stdio};
        let d = tmp("held");
        put(&d, "admin.db", "");
        let f = folder(&d);
        assert_eq!(f.open_in(), None);
        let mut other = Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", ME, "--nocapture"])
            .env(HOLDS, &d)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the other process");
        let said = std::io::BufReader::new(other.stderr.take().expect("its words"));
        let mut lines = said.lines().map_while(Result::ok);
        assert!(lines.any(|l| l.contains(SAYS)), "it did not open it");
        assert_eq!(f.open_in(), Some(format!("process {}", other.id())));
        drop(other.stdin.take());
        assert!(other.wait().expect("its end").success());
        assert_eq!(f.open_in(), None);
    }

    /// `what`, cut off after `steps` steps; `false`: it came to its end.
    fn cut(f: &PanelFolder, steps: usize, what: impl FnOnce(&PanelFolder)) -> bool {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        f.ends_after
            .store(steps, std::sync::atomic::Ordering::SeqCst);
        catch_unwind(AssertUnwindSafe(|| what(f))).is_err()
    }

    /// The panel in `d` after a cut: without its database it says so and
    /// makes nothing, and the next run ends the move. Answers whether there
    /// was one to end.
    async fn after_a_cut(d: &Path) -> bool {
        let half_way = !d.join("admin.db").exists();
        if half_way {
            let before = all(d);
            let e = has_account(d).await.expect_err("no database there");
            assert!(e.contains("admin.db is missing"), "{e}");
            assert_eq!(all(d), before, "nothing was made");
        }
        let (f, installed) = (folder(d), Some("2.0.0"));
        assert_eq!(f.recover(Some("1.0.0")), Ok(false), "of another release");
        assert_eq!(f.recover(installed), Ok(half_way));
        assert_eq!(f.recover(installed), Ok(false), "nothing more to end");
        half_way
    }

    /// Cut off anywhere while the copy is moved into its place, the panel
    /// finds the whole database or says that it is not there: it never
    /// begins an empty one. The next run ends the move. The copy stays, also
    /// when there is room for a second one only once the database in use is
    /// gone; without any room it is the copy itself that is moved. A
    /// database that was closed has no log to move.
    #[tokio::test]
    async fn a_move_that_is_cut_off_never_gives_an_empty_panel() {
        for (no_room, closed) in [(0, false), (1, false), (2, false), (0, true), (2, true)] {
            let mut half_way = 0;
            for steps in 1.. {
                let d = left_open("cut").await;
                if closed {
                    assert_eq!(has_account(&d).await, Ok(true));
                    assert!(!d.join("admin.db-wal").exists());
                }
                let f = folder(&d);
                let k = copied(&f);
                std::fs::write(d.join("admin.db-wal"), "of the newer panel").expect("log");
                f.no_room
                    .store(no_room, std::sync::atomic::Ordering::SeqCst);
                let cut = cut(&f, steps, |f| f.put_back(&k).expect("back"));
                let was = after_a_cut(&d).await;
                half_way += usize::from(was);
                let left = f.left(&k).len();
                if no_room < 2 {
                    assert_eq!(left, 2, "the copy stays, after {steps}");
                } else if !cut {
                    assert_eq!(left, 0, "it was moved");
                }
                assert!(!d.join("admin.db.next").exists(), "after {steps}");
                assert_eq!(has_account(&d).await, Ok(true), "after {steps}");
                if !cut {
                    break;
                }
            }
            assert_eq!(half_way, 2, "without its database, and with its log alone");
        }
    }

    /// The same while another database is put in the place of the one in
    /// use: there is the one or the other, whole, and the one of before
    /// when it was half-way.
    #[tokio::test]
    async fn an_exchange_that_is_cut_off_gives_one_of_the_two_databases() {
        let other = tmp("other");
        let s = Store::open(&other).await.expect("store");
        s.pool.close().await;
        let mut half_way = 0;
        for steps in 1.. {
            let d = left_open("exchange").await;
            let f = folder(&d);
            let k = copied(&f);
            let cut = cut(&f, steps, |f| {
                let other = other.join("admin.db");
                f.exchange(&other, Some(&k)).expect("exchanged");
            });
            let was = after_a_cut(&d).await;
            half_way += usize::from(was);
            assert_eq!(has_account(&d).await, Ok(was), "after {steps}");
            assert!(!d.join("admin.db.next").exists(), "after {steps}");
            if !cut {
                let m = std::fs::metadata(d.join("admin.db")).expect("database");
                assert_eq!(m.mode() & 0o7777, 0o600);
                assert_eq!(f.left(&k).len(), 2, "to go back again");
                break;
            }
        }
        assert_eq!(half_way, 2, "with its log beside nothing, and without");

        // One of which no copy was made is not given up.
        let d = left_open("exchange-none").await;
        let f = folder(&d);
        let ready = other.join("admin.db");
        let e = f.exchange(&ready, None).expect_err("one is there");
        assert!(e.contains("no copy of it"), "{e}");
        assert_eq!(has_account(&d).await, Ok(true));
        f.take_out().expect("out");
        f.exchange(&ready, None).expect("into an empty place");
        assert_eq!(has_account(&d).await, Ok(false));
    }

    /// One copy is kept of a release: the next one of it takes its place.
    /// Until then the later of the two counts. What else is in the folder is
    /// its account's choice and is not listed.
    #[test]
    fn the_copies_that_a_run_keeps_are_listed_by_their_release() {
        let outside = tmp("listed-outside").join("secret");
        std::fs::write(&outside, "secret").expect("outside");
        let d = tmp("listed");
        put(&d, "admin.db", "of now");
        put(&d, "admin.db-wal", "and its log");
        put(&d, "admin.db.release-2.0.0", "older");
        put(&d, "admin.db-wal.release-2.0.0", "older log");
        put(&d, "admin.db.release-unknown", "odd");
        for name in [
            "admin.db.release-",
            "admin.db.release-3.0.0\n\u{1b}[2J",
            "admin.db.release-one",
            "admin.db-wal.release-1.0.0",
            "admin.db.before-restore-1",
        ] {
            put(&d, name, "not a run's");
        }
        symlink(&outside, d.join("admin.db.release-4.0.0")).expect("link");
        let f = folder(&d);
        copied(&f);
        let last = f.last_of("2.0.0").expect("two");
        assert_eq!(std::fs::read(&last.db).expect("read"), b"of now");
        let listed = |f: &PanelFolder| -> Vec<_> {
            f.copies()
                .expect("list")
                .into_iter()
                .map(|k| (k.release, k.left, k.size, k.db, k.log))
                .collect()
        };
        let of = |release: Option<&str>, left: bool, size: u64, ending: &str| {
            (
                release.map(str::to_owned),
                left,
                size,
                d.join(format!("admin.db.{ending}")),
                d.join(format!("admin.db-wal.{ending}")),
            )
        };
        assert_eq!(
            listed(&f),
            [
                of(Some("2.0.0"), true, 17, "before-upgrade-from-2.0.0"),
                of(Some("2.0.0"), false, 14, "release-2.0.0"),
                of(None, false, 3, "release-unknown"),
            ]
        );
        f.keep(&last, Some("2.0.0")).expect("kept");
        assert_eq!(
            listed(&f),
            [
                of(Some("2.0.0"), false, 17, "release-2.0.0"),
                of(None, false, 3, "release-unknown"),
            ]
        );
        f.remove(&f.kept(None).expect("odd")).expect("gone");
        assert!(f.kept(None).is_none());
        let of_2 = f.last_of("2.0.0").expect("still there");
        assert_eq!(std::fs::read(of_2.db).expect("read"), b"of now");
        assert_eq!(std::fs::read(of_2.log).expect("read"), b"and its log");
        f.tidy().expect("tidy");
        assert!(
            !d.join("admin.db-wal.release-1.0.0").exists(),
            "half a copy"
        );
        assert!(d.join("admin.db.release-one").exists(), "no run's");
    }

    /// Cut off anywhere while it gets the name it is kept by, a copy is
    /// whole under one of the two, and what is left of the other goes with
    /// the next run.
    #[tokio::test]
    async fn a_copy_is_whole_wherever_the_change_of_its_name_is_cut_off() {
        let mut names = Vec::new();
        for steps in 1.. {
            let d = left_open("named").await;
            put(&d, "admin.db.release-2.0.0", "older");
            put(&d, "admin.db-wal.release-2.0.0", "older log");
            let f = folder(&d);
            copied(&f);
            put(&d, "admin.db", "of the newer panel");
            let left = f.left_of(Some("2.0.0")).expect("the copy");
            let cut = cut(&f, steps, |f| {
                f.keep(&left, Some("2.0.0")).expect("kept");
            });
            let f = folder(&d);
            f.tidy().expect("tidy");
            let k = f.last_of("2.0.0").expect("one of them");
            let look = tmp("named-look");
            std::fs::copy(&k.db, look.join("admin.db")).expect("copy");
            std::fs::copy(&k.log, look.join("admin.db-wal")).expect("its log");
            std::fs::copy(d.join("admin.key"), look.join("admin.key")).expect("key");
            assert_eq!(has_account(&look).await, Ok(true), "after {steps}");
            assert_eq!(all(&d).len(), 5, "after {steps}: {:?}", all(&d));
            names.push(k.left);
            assert_eq!(f.copies().expect("list"), [k], "after {steps}");
            if !cut {
                break;
            }
        }
        names.dedup();
        assert_eq!(names, [true, false]);
    }

    /// The copy of a run that was cut off is never written over, and no
    /// other than the one of the installed release, or a later one that
    /// nobody can name, is put in the place of a database that is missing.
    #[test]
    fn a_left_copy_is_not_written_over() {
        let d = tmp("left");
        put(&d, "admin.db", "old");
        let f = folder(&d);
        copied(&f);
        put(&d, "admin.db", "of the newer panel");
        let before = all(&d);
        let e = f.make_way(Some("2.0.0")).expect_err("one is there");
        assert!(e.contains("admin.db.before-upgrade-from-2.0.0"), "{e}");
        f.tidy().expect("tidy");
        assert_eq!(all(&d), before);
        f.make_way(None).expect("free");
        f.copy(None).expect("copy").expect("a database");
        assert_eq!(
            all(&d),
            owned(&[
                ("admin.db", "of the newer panel"),
                ("admin.db-wal.before-upgrade-from-2.0.0", ""),
                ("admin.db-wal.before-upgrade-from-unknown", ""),
                ("admin.db.before-upgrade-from-2.0.0", "old"),
                ("admin.db.before-upgrade-from-unknown", "of the newer panel"),
            ])
        );
        let recovered = |release| {
            std::fs::remove_file(d.join("admin.db")).expect("rm");
            assert_eq!(f.recover(release), Ok(true));
            std::fs::read_to_string(d.join("admin.db")).expect("read")
        };
        assert_eq!(recovered(Some("2.0.0")), "of the newer panel");
        f.remove(&f.left_of(None).expect("there")).expect("gone");
        assert_eq!(recovered(Some("2.0.0")), "old");
    }

    /// A link that has the name of a copy is no copy: it goes, and what it
    /// leads to stays as it is.
    #[test]
    fn a_link_in_the_place_of_a_left_copy_goes() {
        let outside = tmp("left-outside").join("secret");
        std::fs::write(&outside, "secret").expect("outside");
        let d = tmp("left-link");
        put(&d, "admin.db", "old");
        symlink(&outside, d.join("admin.db.before-upgrade-from-2.0.0")).expect("link");
        let f = folder(&d);
        assert_eq!(f.left_of(Some("2.0.0")), None);
        f.make_way(Some("2.0.0")).expect("it goes");
        assert_eq!(all(&d), owned(&[("admin.db", "old")]));
        assert_eq!(
            std::fs::read_to_string(&outside).expect("outside"),
            "secret"
        );
    }
}
