//! Encrypted backups of the admin database (accounts, history, audit,
//! settings; the gateway configuration is its history).
//!
//! A backup is a consistent copy made with `VACUUM INTO`, sealed with the
//! data directory's key (`file_box`, AES-256-GCM in chunks, its own key per
//! file). Secrets inside (TOTP keys, the SMTP password) are sealed a second
//! time already. The key is not in the backup: keep a copy of `admin.key`
//! somewhere else, or the backups cannot be opened after losing the server.
//!
//! Restoring happens only on the server, with the panel stopped
//! (`ployrix-gateway-admin backup restore`), never over HTTP.

use crate::store::{DB_FILE, Store, StoreError, now};
use serde::Serialize;
use sqlx::Row;
use std::path::{Path, PathBuf};

pub const DIR: &str = "backups";
const SUFFIX: &str = ".pgwb";
/// Between the name of a database that a restore has replaced and the time.
const KEPT: &str = ".before-restore-";
const LABEL: &[u8] = b"ployrix-gateway-admin backup v1";
/// Larger databases are refused rather than held in memory.
const MAX_BYTES: u64 = 256 << 20;
/// Default number of backups kept.
pub const KEEP_DEFAULT: usize = 14;
/// Default hours between automatic backups (0 turns them off).
pub const INTERVAL_DEFAULT: u64 = 24;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Backup {
    pub name: String,
    pub created_at: i64,
    pub bytes: u64,
}

fn err(e: impl std::fmt::Display) -> StoreError {
    StoreError::Other(e.to_string())
}

/// Whether `name` is one of ours (no path, our suffix): names come from
/// requests.
pub fn valid_name(name: &str) -> bool {
    name.len() <= 80
        && name.ends_with(SUFFIX)
        && name.starts_with("admin-")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !name.contains("..")
}

/// The backups folder, held open. The data directory belongs to the
/// panel's account, and these functions also run as root (`backup create`
/// on the server): a `backups` entry that is a link would send root's mode
/// change and files elsewhere. So the folder is opened from the data
/// directory's descriptor without following a link, and everything in it
/// is made, listed, renamed and removed through that descriptor.
struct Folder {
    /// The data directory.
    data: std::fs::File,
    /// `<data>/backups`.
    dir: std::fs::File,
    path: PathBuf,
}

fn io(what: &Path, e: impl std::fmt::Display) -> StoreError {
    err(format!("{}: {e}", what.display()))
}

fn folder(store: &Store) -> Result<Folder, StoreError> {
    folder_in(store.dir())
}

/// The data directory, held open.
fn open_data(data_path: &Path) -> Result<std::fs::File, StoreError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    rustix::fs::open(data_path, flags, Mode::empty())
        .map(std::fs::File::from)
        .map_err(|e| io(data_path, e))
}

fn folder_in(data_path: &Path) -> Result<Folder, StoreError> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::fs::PermissionsExt;
    let path = data_path.join(DIR);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let data = open_data(data_path)?;
    match rustix::fs::mkdirat(&data, DIR, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(io(&path, e)),
    }
    let dir = rustix::fs::openat(&data, DIR, flags | OFlags::NOFOLLOW, Mode::empty())
        .map(std::fs::File::from)
        .map_err(|e| match e {
            Errno::LOOP | Errno::NOTDIR | Errno::MLINK => io(
                &path,
                "not a folder (a link is not followed here); remove it and try again",
            ),
            e => io(&path, e),
        })?;
    dir.set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|e| io(&path, e))?;
    Ok(Folder { data, dir, path })
}

impl Folder {
    /// The size of the regular file `name`, if there is one (a link is
    /// not one).
    fn size(&self, name: &str) -> Option<u64> {
        use rustix::fs::{AtFlags, FileType};
        let st = rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        (FileType::from_raw_mode(st.st_mode) == FileType::RegularFile)
            .then(|| u64::try_from(st.st_size).unwrap_or(0))
    }

    /// The sealed bytes of the backup `name`, read through the folder's
    /// descriptor: `None` when there is no such regular file (a link is
    /// not followed).
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;
        let shown = self.path.join(name);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let f = match rustix::fs::openat(&self.dir, name, flags, Mode::empty()) {
            Ok(f) => std::fs::File::from(f),
            Err(Errno::NOENT | Errno::LOOP | Errno::MLINK) => return Ok(None),
            Err(e) => return Err(io(&shown, e)),
        };
        read_sealed(f, &shown).map(Some)
    }

    /// Writes `data` to the new file `name` (0600) through a part file.
    fn write(&self, name: &str, data: &[u8]) -> Result<(), StoreError> {
        use rustix::fs::{AtFlags, Mode, OFlags};
        use std::io::Write;
        let part = format!(".{name}.part");
        let shown = self.path.join(name);
        let _ = rustix::fs::unlinkat(&self.dir, part.as_str(), AtFlags::empty());
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut f = rustix::fs::openat(&self.dir, part.as_str(), flags, Mode::RUSR | Mode::WUSR)
            .map(std::fs::File::from)
            .map_err(|e| io(&shown, e))?;
        let done = f
            .write_all(data)
            .and_then(|()| f.sync_all())
            .map_err(|e| io(&shown, e))
            .and_then(|()| {
                rustix::fs::renameat(&self.dir, part.as_str(), &self.dir, name)
                    .map_err(|e| io(&shown, e))
            });
        if done.is_err() {
            let _ = rustix::fs::unlinkat(&self.dir, part.as_str(), AtFlags::empty());
        }
        done
    }
}

impl Store {
    /// Makes a backup and removes the oldest beyond `keep`.
    pub async fn backup_create(&self, keep: usize) -> Result<Backup, StoreError> {
        use rustix::fs::{AtFlags, Mode, OFlags};
        use std::io::Read;
        let folder = folder(self)?;
        let at = now();
        let rand = ployrix_security::random_token().map_err(err)?;
        let name = format!("admin-{at}-{}{SUFFIX}", rand[..8].to_ascii_lowercase());
        // SQLite takes a path, not a descriptor: the copy is made in the
        // data directory itself, under a name nobody can know beforehand
        // (so no link can wait there), and read back through the
        // directory's descriptor without following one.
        let copy = format!(".{name}.{}.db", rand[8..].to_ascii_lowercase());
        let copy_path = self.dir().join(&copy);
        sqlx::query("VACUUM INTO ?")
            .bind(copy_path.to_string_lossy().into_owned())
            .execute(&self.pool)
            .await?;
        let result = (|| {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut f = rustix::fs::openat(&folder.data, copy.as_str(), flags, Mode::empty())
                .map(std::fs::File::from)
                .map_err(|e| io(&copy_path, e))?;
            let len = f.metadata().map_err(|e| io(&copy_path, e))?.len();
            if len > MAX_BYTES {
                return Err(err(format!(
                    "the database is {len} bytes; backups are limited to {MAX_BYTES}"
                )));
            }
            let mut plain = zeroize::Zeroizing::new(Vec::new());
            f.read_to_end(&mut plain).map_err(|e| io(&copy_path, e))?;
            let sealed =
                ployrix_security::file_box::seal_bytes(self.keys(), LABEL, &plain).map_err(err)?;
            folder.write(&name, &sealed)?;
            Ok(sealed.len() as u64)
        })();
        let _ = rustix::fs::unlinkat(&folder.data, copy.as_str(), AtFlags::empty());
        let bytes = result?;
        self.backup_prune(keep)?;
        Ok(Backup {
            name,
            created_at: at,
            bytes,
        })
    }

    /// Backups, newest first.
    pub fn backups(&self) -> Result<Vec<Backup>, StoreError> {
        let folder = folder(self)?;
        let mut list = Vec::new();
        for e in rustix::fs::Dir::read_from(&folder.dir).map_err(|e| io(&folder.path, e))? {
            let e = e.map_err(|e| io(&folder.path, e))?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !valid_name(&name) {
                continue;
            }
            let Some(bytes) = folder.size(&name) else {
                continue;
            };
            let created_at = name
                .strip_prefix("admin-")
                .and_then(|s| s.split('-').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            list.push(Backup {
                bytes,
                name,
                created_at,
            });
        }
        list.sort_by(|a, b| (b.created_at, &b.name).cmp(&(a.created_at, &a.name)));
        Ok(list)
    }

    /// The sealed bytes of the backup `name`, if it is a file of the
    /// folder (read off the request workers, through the folder's
    /// descriptor).
    pub async fn backup_read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        if !valid_name(name) {
            return Ok(None);
        }
        let (dir, name) = (self.dir().to_owned(), name.to_owned());
        tokio::task::spawn_blocking(move || folder_in(&dir)?.read(&name))
            .await
            .map_err(err)?
    }

    pub fn backup_delete(&self, name: &str) -> Result<bool, StoreError> {
        if !valid_name(name) {
            return Ok(false);
        }
        let folder = folder(self)?;
        if folder.size(name).is_none() {
            return Ok(false);
        }
        rustix::fs::unlinkat(&folder.dir, name, rustix::fs::AtFlags::empty())
            .map(|()| true)
            .map_err(|e| io(&folder.path.join(name), e))
    }

    fn backup_prune(&self, keep: usize) -> Result<(), StoreError> {
        for b in self.backups()?.into_iter().skip(keep.max(1)) {
            self.backup_delete(&b.name)?;
        }
        Ok(())
    }

    /// Opens the backup `name` and checks it is a sound admin database;
    /// returns what it holds (`None`: no such backup).
    pub async fn backup_verify(&self, name: &str) -> Result<Option<Summary>, StoreError> {
        let Some(sealed) = self.backup_read(name).await? else {
            return Ok(None);
        };
        verify_sealed(self.dir(), sealed).await.map(Some)
    }

    /// Automatic backups: the interval and how many to keep (settings).
    pub async fn backup_policy(&self) -> Result<(u64, usize), StoreError> {
        let hours = self
            .setting("backup_interval_hours")
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(INTERVAL_DEFAULT);
        let keep = self
            .setting("backup_keep")
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(KEEP_DEFAULT);
        Ok((hours, keep))
    }

    /// Time of the newest backup, if any.
    pub fn backup_latest(&self) -> Result<Option<i64>, StoreError> {
        Ok(self.backups()?.first().map(|b| b.created_at))
    }
}

/// What a verified backup holds.
#[derive(Debug, Serialize)]
pub struct Summary {
    pub users: i64,
    pub owners: i64,
    pub config_versions: i64,
    pub audit_entries: i64,
    pub schema_version: i64,
}

/// The whole of an opened backup file: a regular file no larger than a
/// backup can be.
fn read_sealed(mut f: std::fs::File, shown: &Path) -> Result<Vec<u8>, StoreError> {
    use std::io::Read;
    let meta = f.metadata().map_err(|e| io(shown, e))?;
    if !meta.is_file() {
        return Err(io(shown, "not a regular file"));
    }
    let limit = MAX_BYTES + (MAX_BYTES >> 8);
    if meta.len() > limit {
        return Err(err("the file is too large to be a backup"));
    }
    let mut sealed = Vec::new();
    f.by_ref()
        .take(limit + 1)
        .read_to_end(&mut sealed)
        .map_err(|e| io(shown, e))?;
    if sealed.len() as u64 > limit {
        return Err(err("the file is too large to be a backup"));
    }
    Ok(sealed)
}

/// The sealed bytes of the backup file an operator named on the server
/// (`backup verify`, `backup restore`). A file of the data directory's
/// backups folder is read through the folder's descriptor; any other path
/// is the operator's own, and its last part is not followed when it is a
/// link.
fn read_named(dir: &Path, path: &Path) -> Result<Vec<u8>, StoreError> {
    let name = path.file_name().and_then(|n| n.to_str());
    if let Some(name) = name
        && valid_name(name)
        && path.parent() == Some(dir.join(DIR).as_path())
    {
        return folder_in(dir)?
            .read(name)?
            .ok_or_else(|| io(path, "no such backup (a link is not followed here)"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io(path, e))?;
    read_sealed(f, path)
}

fn decrypt(
    keys: &ployrix_security::secret_box::Keyring,
    sealed: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, StoreError> {
    if !ployrix_security::file_box::is_sealed(sealed) {
        return Err(err("not a Ployrix Gateway admin backup"));
    }
    ployrix_security::file_box::open_bytes(keys, LABEL, sealed)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| err("the backup cannot be opened with this server's key (another key, or the file was changed)"))
}

/// Entries of the data directory that hold an opened backup while it is
/// checked.
const SCRATCH_PREFIX: &str = ".verify-";
/// The database inside one.
const SCRATCH_DB: &str = "db";
/// A scratch folder left behind (the process was killed) is removed by the
/// next check once it is this old.
const SCRATCH_STALE_SECS: i64 = 3600;

/// A folder of its own inside the data directory for one opened backup:
/// made new (0700, a random name nobody can know beforehand), reached only
/// through the data directory's descriptor, and removed with what is in it
/// when this value is dropped, however the check ends. The plain database
/// never touches a directory other accounts can write to.
struct Scratch {
    data: std::fs::File,
    dir: std::fs::File,
    name: String,
    path: PathBuf,
}

impl Scratch {
    fn new(data_path: &Path) -> Result<Self, StoreError> {
        use rustix::fs::{Mode, OFlags};
        let data = open_data(data_path)?;
        sweep_scratch(&data);
        let name = format!(
            "{SCRATCH_PREFIX}{}",
            ployrix_security::random_token()
                .map_err(err)?
                .to_ascii_lowercase()
        );
        let path = data_path.join(&name);
        // Fails when the name exists: nothing put there beforehand is used.
        rustix::fs::mkdirat(&data, name.as_str(), Mode::RWXU).map_err(|e| io(&path, e))?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = match rustix::fs::openat(&data, name.as_str(), flags, Mode::empty()) {
            Ok(d) => std::fs::File::from(d),
            Err(e) => {
                let _ = rustix::fs::unlinkat(&data, name.as_str(), rustix::fs::AtFlags::REMOVEDIR);
                return Err(io(&path, e));
            }
        };
        let made = Self {
            data,
            dir,
            name,
            path,
        };
        // The mode asked for, whatever the process's umask.
        rustix::fs::fchmod(&made.dir, Mode::RWXU).map_err(|e| io(&made.path, e))?;
        Ok(made)
    }

    /// Writes the plain database (a new 0600 file) and returns its path.
    fn put(&self, plain: &[u8]) -> Result<PathBuf, StoreError> {
        use rustix::fs::{Mode, OFlags};
        use std::io::Write;
        let shown = self.path.join(SCRATCH_DB);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut f = rustix::fs::openat(&self.dir, SCRATCH_DB, flags, Mode::RUSR | Mode::WUSR)
            .map(std::fs::File::from)
            .map_err(|e| io(&shown, e))?;
        f.write_all(plain)
            .and_then(|()| f.sync_all())
            .map_err(|e| io(&shown, e))?;
        Ok(shown)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        empty_dir(&self.dir);
        let _ = rustix::fs::unlinkat(
            &self.data,
            self.name.as_str(),
            rustix::fs::AtFlags::REMOVEDIR,
        );
    }
}

/// Removes the files of a scratch folder (the database and what SQLite may
/// have put beside it).
fn empty_dir(dir: &std::fs::File) {
    let Ok(entries) = rustix::fs::Dir::read_from(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            let _ = rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty());
        }
    }
}

/// When a file was last written (Unix seconds).
fn changed_at(st: &rustix::fs::Stat) -> i64 {
    // The field's width differs between platforms.
    #[allow(clippy::useless_conversion)]
    i64::from(st.st_mtime)
}

/// Removes scratch folders an earlier process left behind.
fn sweep_scratch(data: &std::fs::File) {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    let Ok(entries) = rustix::fs::Dir::read_from(data) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        if !name.to_bytes().starts_with(SCRATCH_PREFIX.as_bytes()) {
            continue;
        }
        let Ok(st) = rustix::fs::statat(data, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let changed = changed_at(&st);
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || now() - changed < SCRATCH_STALE_SECS
        {
            continue;
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if let Ok(d) = rustix::fs::openat(data, name, flags, Mode::empty()) {
            empty_dir(&std::fs::File::from(d));
        }
        let _ = rustix::fs::unlinkat(data, name, AtFlags::REMOVEDIR);
    }
}

/// Opens sealed backup bytes with the key of the data directory `dir` and
/// checks the database in a scratch folder of that directory. Opening and
/// writing run on the blocking pool; the plain copy is gone when this
/// returns, whatever the outcome.
async fn verify_sealed(dir: &Path, sealed: Vec<u8>) -> Result<Summary, StoreError> {
    let data = dir.to_owned();
    let (scratch, db) = tokio::task::spawn_blocking(move || {
        let keys = crate::store::keyring(&data)?;
        let plain = decrypt(&keys, &sealed)?;
        let scratch = Scratch::new(&data)?;
        let db = scratch.put(&plain)?;
        Ok::<_, StoreError>((scratch, db))
    })
    .await
    .map_err(err)??;
    let checked = check_database(&db).await;
    // Removing is file work too.
    let _ = tokio::task::spawn_blocking(move || drop(scratch)).await;
    checked
}

/// Ends every session in the database at `db`, which nothing else uses. No
/// journal is written beside it: cut off, the file is thrown away.
async fn end_sessions(db: &Path) -> Result<(), StoreError> {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
    use sqlx::{ConnectOptions, Connection};
    use std::str::FromStr;
    let mut c = SqliteConnectOptions::from_str(&format!("sqlite://{}", db.display()))?
        .journal_mode(SqliteJournalMode::Memory)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .pragma("trusted_schema", "OFF")
        .connect()
        .await?;
    sqlx::query("DELETE FROM sessions").execute(&mut c).await?;
    Ok(c.close().await?)
}

/// Opens a database read-only and checks its integrity and schema.
async fn check_database(db: &Path) -> Result<Summary, StoreError> {
    use sqlx::ConnectOptions;
    use sqlx::sqlite::SqliteConnectOptions;
    use std::str::FromStr;
    let mut c = SqliteConnectOptions::from_str(&format!("sqlite://{}", db.display()))?
        .read_only(true)
        .connect()
        .await?;
    let ok: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&mut c)
        .await?;
    if ok != "ok" {
        return Err(err(format!("the database in the backup is damaged: {ok}")));
    }
    let schema_version: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success")
            .fetch_one(&mut c)
            .await
            .map_err(|_| err("not an admin database (no migrations table)"))?;
    let known = sqlx::migrate!("./migrations")
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0);
    if schema_version > known {
        return Err(err(format!(
            "the backup comes from a newer version (schema {schema_version}, this binary knows {known}); upgrade first"
        )));
    }
    let row = sqlx::query(
        "SELECT (SELECT COUNT(*) FROM users) AS u,
                (SELECT COUNT(*) FROM users WHERE role = 'owner' AND disabled = 0) AS o,
                (SELECT COUNT(*) FROM config_versions) AS v,
                (SELECT COUNT(*) FROM audit) AS a",
    )
    .fetch_one(&mut c)
    .await?;
    let s = Summary {
        users: row.try_get("u")?,
        owners: row.try_get("o")?,
        config_versions: row.try_get("v")?,
        audit_entries: row.try_get("a")?,
        schema_version,
    };
    if s.owners == 0 {
        return Err(err(
            "the backup has no active owner account; restoring it would lock everyone out",
        ));
    }
    Ok(s)
}

/// What restores have kept in the data folder: the time in each name,
/// whether it is a log, and the name. (Digits only, so that a name somebody
/// else made up is not printed.)
fn kept_by_restores(data: &std::fs::File) -> Vec<(i64, bool, String)> {
    let entries = rustix::fs::Dir::read_from(data).into_iter().flatten();
    let names = entries.flatten().filter_map(|e| {
        let name = e.file_name().to_str().ok()?.to_owned();
        let time = name.strip_prefix(DB_FILE)?.strip_prefix(KEPT)?;
        let database = time.strip_suffix("-wal");
        let log = database.is_some();
        let time = database.unwrap_or(time).parse().ok()?;
        Some((time, log, name))
    });
    names.collect()
}

/// The names of the databases, and their logs, that restores have kept in
/// `dir`.
pub fn kept_names(dir: &Path) -> Vec<String> {
    let kept = open_data(dir).map(|data| kept_by_restores(&data));
    let mut kept = kept.unwrap_or_default();
    kept.sort();
    kept.into_iter().map(|(.., name)| name).collect()
}

/// The name for the database that a restore replaces. The time in it is not
/// before `since`, and after that of everything restores have kept: also
/// when two come within one second, or when the clock was set back, the
/// last name is that of the last restore.
fn name_to_keep(data: &std::fs::File, since: i64) -> Result<String, String> {
    let mut time = now().max(since);
    if let Some((last, _, name)) = kept_by_restores(data).into_iter().max() {
        let next = last.checked_add(1);
        time = time.max(next.ok_or_else(|| format!("move {name} out of this folder first"))?);
    }
    Ok(format!("{DB_FILE}{KEPT}{time}"))
}

/// The database that a restore had put aside when it was cut off. The
/// incoming one still has its own name then, none is in place, and the time
/// in the name is not before the incoming file's: one that an earlier
/// restore kept is not taken for it.
fn put_aside(data: &std::fs::File, incoming: &str) -> Option<String> {
    use rustix::fs::{AtFlags, statat};
    let at = |name: &str| statat(data, name, AtFlags::SYMLINK_NOFOLLOW);
    if at(DB_FILE).err() != Some(rustix::io::Errno::NOENT) {
        return None;
    }
    let since = changed_at(&at(incoming).ok()?);
    let kept = kept_by_restores(data).into_iter();
    kept.filter(|(time, log, _)| !log && *time >= since)
        .max()
        .map(|(.., name)| name)
}

/// Replaces the database in `dir` with the backup at `path` (the panel
/// must be stopped). The current database is kept next to it as
/// `admin.db.before-restore-<time>`, and its log, if there is one, as
/// `admin.db.before-restore-<time>-wal`. Sessions in the backup are ended.
/// Answers that name too; nothing is there when there was no database.
///
/// This runs as root in a directory that belongs to the panel's account:
/// the incoming database is made, checked, and moved into place through
/// the data directory's descriptor, never by following a link, and it
/// only replaces the database while it is still the file written here.
pub async fn restore(dir: &Path, path: &Path) -> Result<(Summary, PathBuf), StoreError> {
    use rustix::fs::{AtFlags, Mode, OFlags};
    use rustix::io::Errno;
    use std::io::Write;
    let _lock = crate::store::lock(dir)?;
    let keys = crate::store::keyring(dir)?;
    let plain = decrypt(&keys, &read_named(dir, path)?)?;
    let data = open_data(dir)?;
    let incoming = format!(".{DB_FILE}.restore");
    let incoming_path = dir.join(&incoming);
    let rename = |from: &str, to: &str| match rustix::fs::renameat(&data, from, &data, to) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(io(&dir.join(to), e)),
    };
    let log = |db: &str| format!("{db}-wal");
    // A restore that was cut off can have left the log of the database it
    // put aside under the old name. It goes to its database before anything
    // else gets that name.
    let aside = put_aside(&data, &incoming);
    if let Some(db) = &aside
        && rustix::fs::statat(&data, log(db).as_str(), AtFlags::SYMLINK_NOFOLLOW).is_err()
    {
        rename(&log(DB_FILE), &log(db))?;
    }
    let _ = rustix::fs::unlinkat(&data, incoming.as_str(), AtFlags::empty());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut f = rustix::fs::openat(&data, incoming.as_str(), flags, Mode::RUSR | Mode::WUSR)
        .map(std::fs::File::from)
        .map_err(|e| io(&incoming_path, e))?;
    let discard = || {
        let _ = rustix::fs::unlinkat(&data, incoming.as_str(), AtFlags::empty());
    };
    if let Err(e) = f.write_all(&plain).and_then(|()| f.sync_all()) {
        discard();
        return Err(io(&incoming_path, e));
    }
    drop(plain);
    // The sessions of the backup end before it is in place: cut off right
    // after that, one that was ended since would be valid again.
    let checked = async {
        let summary = check_database(&incoming_path).await?;
        end_sessions(&incoming_path).await?;
        f.sync_all().map_err(|e| io(&incoming_path, e))?;
        Ok(summary)
    };
    let summary = match checked.await {
        Ok(s) => s,
        Err(e) => {
            discard();
            return Err(e);
        }
    };
    // What goes into place is the file written above, not something put
    // under its name meanwhile.
    let written = match (
        rustix::fs::fstat(&f),
        rustix::fs::statat(&data, incoming.as_str(), AtFlags::SYMLINK_NOFOLLOW),
    ) {
        (Ok(a), Ok(b)) if a.st_dev == b.st_dev && a.st_ino == b.st_ino => Some(a),
        _ => None,
    };
    let Some(written) = written else {
        discard();
        return Err(io(
            &incoming_path,
            "changed while it was checked; nothing was restored",
        ));
    };
    let mut kept_name = match name_to_keep(&data, changed_at(&written)) {
        Ok(name) => name,
        Err(why) => {
            discard();
            return Err(io(dir, why));
        }
    };
    // The log goes with its database, under the name SQLite looks for
    // beside it: nearly everything can still be in there. The database
    // first: cut off in between, the panel says that it has none, and does
    // not start with one that lost its log.
    if let Err(e) = rename(DB_FILE, &kept_name).and_then(|()| {
        rename(&log(DB_FILE), &log(&kept_name)).inspect_err(|_| {
            let _ = rename(&kept_name, DB_FILE);
        })
    }) {
        discard();
        return Err(e);
    }
    let _ = rustix::fs::unlinkat(&data, format!("{DB_FILE}-shm").as_str(), AtFlags::empty());
    if let Some(db) = aside.filter(|_| !dir.join(&kept_name).exists()) {
        kept_name = db;
    }
    let kept = dir.join(&kept_name);
    let had_one = kept.exists();
    rustix::fs::renameat(&data, incoming.as_str(), &data, DB_FILE)
        .map_err(|e| io(&dir.join(DB_FILE), e))?;
    drop(f);
    // Open once: migrations bring an older schema up to date.
    let store = Store::open(dir).await.map_err(|e| {
        let before = had_one.then(|| format!(" (the database before is {kept_name})"));
        let before = before.unwrap_or_default();
        io(dir, format!("the backup is in place{before}, but: {e}"))
    })?;
    store
        .audit(
            "local-cli",
            "backup.restored",
            &path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            serde_json::json!({"previous_database": had_one.then_some(&kept_name)}),
            "local",
        )
        .await?;
    store.pool.close().await;
    Ok((summary, kept))
}

/// Verifies a backup file with the key in `dir` (CLI).
pub async fn verify(dir: &Path, path: &Path) -> Result<Summary, StoreError> {
    let sealed = read_named(dir, path)?;
    verify_sealed(dir, sealed).await
}

/// Runs automatic backups until the process ends.
pub async fn schedule(store: &Store) {
    loop {
        let empty = store.user_count().await.map_or(true, |n| n == 0);
        let wait = match store.backup_policy().await {
            // Nothing worth keeping before the first account.
            _ if empty => 60,
            Ok((0, _)) => 3600,
            Ok((hours, keep)) => {
                let due = store
                    .backup_latest()
                    .ok()
                    .flatten()
                    .map_or(0, |t| t + hours as i64 * 3600);
                if now() >= due {
                    match store.backup_create(keep).await {
                        Ok(b) => {
                            tracing::info!(backup = %b.name, bytes = b.bytes, "automatic backup");
                            let _ = store
                                .audit(
                                    "system",
                                    "backup.created",
                                    &b.name,
                                    serde_json::json!({"automatic": true}),
                                    "local",
                                )
                                .await;
                            hours * 3600
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "automatic backup failed; retrying in an hour");
                            let _ = store
                                .audit(
                                    "system",
                                    "backup.failed",
                                    "",
                                    serde_json::json!({"error": e.to_string()}),
                                    "local",
                                )
                                .await;
                            3600
                        }
                    }
                } else {
                    (due - now()).clamp(60, 3600) as u64
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "reading the backup policy failed");
                3600
            }
        };
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_requests_cannot_escape() {
        assert!(valid_name("admin-1765400000-abcd1234.pgwb"));
        for bad in [
            "../admin.key",
            "admin-1/../../x.pgwb",
            "admin.key",
            "admin-1.pgwb/",
            ".admin-1.pgwb",
            "admin-1..pgwb",
            "x.pgwb",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[cfg(unix)]
    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-backup-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    /// A link in the place of a backup is no backup: not listed, not
    /// read, not verified, and removing it by name removes nothing it
    /// points at.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_named_like_a_backup_is_not_one() {
        let dir = tmp("link");
        let store = Store::open(&dir).await.expect("store");
        let made = store.backup_create(3).await.expect("backup");
        let secret = dir.join("elsewhere");
        std::fs::write(&secret, b"kept").expect("file");
        let name = "admin-9999999999-aaaaaaaa.pgwb";
        std::os::unix::fs::symlink(&secret, dir.join(DIR).join(name)).expect("link");

        let listed: Vec<String> = store
            .backups()
            .expect("list")
            .into_iter()
            .map(|b| b.name)
            .collect();
        assert_eq!(listed, vec![made.name.clone()]);
        assert_eq!(store.backup_read(name).await.expect("read"), None);
        assert!(store.backup_verify(name).await.expect("verify").is_none());
        assert!(!store.backup_delete(name).expect("delete"));
        assert_eq!(std::fs::read(&secret).expect("read"), b"kept");
        assert!(store.backup_read(&made.name).await.expect("read").is_some());
        assert!(store.backup_delete(&made.name).expect("delete"));
        assert!(store.backups().expect("list").is_empty());
        store.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Scratch entries of the data directory (where an opened backup is
    /// checked).
    #[cfg(unix)]
    fn scratch_entries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("list")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(SCRATCH_PREFIX))
            .collect()
    }

    /// Verifying opens the backup inside the data directory, in a folder
    /// of its own that only the owner can enter, and leaves nothing
    /// behind, whether the backup is sound or not. Nothing is written to
    /// the shared temporary directory.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_backup_is_opened_in_a_private_folder_that_is_removed_afterwards() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("scratch");
        let store = Store::open(&dir).await.expect("store");
        store
            .create_user(
                "o@example.com",
                "blue cactus orbit 2041",
                crate::rbac::Role::Owner,
            )
            .await
            .expect("owner");
        let made = store.backup_create(3).await.expect("backup");

        // While it exists: 0700, a database only the owner reads.
        let scratch = Scratch::new(&dir).expect("scratch");
        let db = scratch.put(b"plain").expect("put");
        assert!(db.starts_with(&dir), "{}", db.display());
        let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(db.parent().expect("folder")), 0o700);
        assert_eq!(mode(&db), 0o600);
        // A second database under the same name is not written over.
        assert!(scratch.put(b"again").is_err());
        drop(scratch);
        assert!(scratch_entries(&dir).is_empty(), "removed on drop");

        let temp_before: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .expect("temp")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with("pgw-verify-"))
            .collect();
        let sound = store
            .backup_verify(&made.name)
            .await
            .expect("verify")
            .expect("found");
        assert_eq!(sound.owners, 1);
        assert!(
            scratch_entries(&dir).is_empty(),
            "removed after a sound one"
        );

        // A file that opens with the key but holds no database.
        let junk = ployrix_security::file_box::seal_bytes(store.keys(), LABEL, b"not a database")
            .expect("seal");
        let name = "admin-9999999998-bbbbbbbb.pgwb";
        std::fs::write(dir.join(DIR).join(name), junk).expect("write");
        assert!(store.backup_verify(name).await.is_err());
        assert!(scratch_entries(&dir).is_empty(), "removed after a bad one");
        // And one that does not open at all.
        let name = "admin-9999999997-cccccccc.pgwb";
        std::fs::write(dir.join(DIR).join(name), b"junk").expect("write");
        assert!(store.backup_verify(name).await.is_err());
        assert!(scratch_entries(&dir).is_empty());

        let temp_after: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .expect("temp")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with("pgw-verify-"))
            .collect();
        assert_eq!(temp_before, temp_after, "nothing in the shared directory");
        store.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A scratch folder a killed process left behind is removed by a later
    /// check once it is old; a fresh one (a check in progress) is left.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_abandoned_scratch_folder_is_removed_once_it_is_old() {
        let dir = tmp("stale");
        let store = Store::open(&dir).await.expect("store");
        let old = dir.join(format!("{SCRATCH_PREFIX}old"));
        let fresh = dir.join(format!("{SCRATCH_PREFIX}fresh"));
        for d in [&old, &fresh] {
            std::fs::create_dir(d).expect("dir");
            std::fs::write(d.join(SCRATCH_DB), b"x").expect("file");
        }
        let then = std::time::SystemTime::now()
            - std::time::Duration::from_secs(SCRATCH_STALE_SECS.unsigned_abs() + 60);
        std::fs::File::open(&old)
            .expect("open")
            .set_modified(then)
            .expect("mtime");
        drop(Scratch::new(&dir).expect("scratch"));
        assert!(!old.exists(), "the old one is gone");
        assert!(fresh.exists(), "the fresh one stays");
        store.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Restoring and verifying on the server read a backup of the data
    /// directory through the folder's descriptor: a `backups` entry that
    /// is a link, or a backup name that is one, is not followed. A link
    /// left where the incoming database is written is replaced, not
    /// written through.
    #[cfg(unix)]
    #[tokio::test]
    async fn restore_and_verify_do_not_follow_links_in_the_data_directory() {
        use std::os::unix::fs::symlink;
        let dir = tmp("restore");
        let store = Store::open(&dir).await.expect("store");
        store
            .create_user(
                "o@example.com",
                "blue cactus orbit 2041",
                crate::rbac::Role::Owner,
            )
            .await
            .expect("owner");
        let made = store.backup_create(3).await.expect("backup");
        store.pool.close().await;
        drop(store);
        let file = dir.join(DIR).join(&made.name);

        // A backup name that is a link to a real backup kept elsewhere.
        let outside = tmp("outside");
        let copy = outside.join(&made.name);
        std::fs::copy(&file, &copy).expect("copy");
        let linked = "admin-9999999996-dddddddd.pgwb";
        symlink(&copy, dir.join(DIR).join(linked)).expect("link");
        let e = verify(&dir, &dir.join(DIR).join(linked))
            .await
            .expect_err("a linked backup was read");
        assert!(e.to_string().contains("link"), "{e}");
        assert!(restore(&dir, &dir.join(DIR).join(linked)).await.is_err());
        // Named by its own path it is the operator's file, and is read.
        verify(&dir, &copy).await.expect("the operator's own file");
        // But not through a link in its last part.
        let alias = outside.join("alias.pgwb");
        symlink(&copy, &alias).expect("link");
        assert!(verify(&dir, &alias).await.is_err());

        // Something else's file, linked where the incoming database goes.
        let victim = outside.join("victim");
        std::fs::write(&victim, b"kept").expect("file");
        symlink(&victim, dir.join(format!(".{DB_FILE}.restore"))).expect("link");
        let (summary, kept) = restore(&dir, &file).await.expect("restore");
        assert_eq!(summary.owners, 1);
        assert!(kept.exists(), "the previous database is kept");
        assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
        assert!(
            std::fs::symlink_metadata(dir.join(DB_FILE))
                .expect("db")
                .file_type()
                .is_file()
        );
        assert!(scratch_entries(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// The files of a panel that was stopped without closing its database:
    /// the second account is in the log only. With a backup that has the
    /// first alone.
    #[cfg(unix)]
    async fn stopped_panel(name: &str) -> (PathBuf, PathBuf) {
        let dir = tmp(name);
        let store = Store::open(&dir).await.expect("store");
        let owner = crate::rbac::Role::Owner;
        store
            .create_user("o@example.com", "blue cactus orbit 2041", owner)
            .await
            .expect("owner");
        let made = store.backup_create(3).await.expect("backup");
        store
            .create_user("later@example.com", "blue cactus orbit 2041", owner)
            .await
            .expect("a later owner");
        let log = dir.join(format!("{DB_FILE}-wal"));
        let left = [&dir.join(DB_FILE), &log].map(|p| std::fs::read(p).expect("read"));
        store.pool.close().await;
        std::fs::write(dir.join(DB_FILE), &left[0]).expect("db");
        std::fs::write(&log, &left[1]).expect("log");
        let file = dir.join(DIR).join(&made.name);
        (dir, file)
    }

    #[cfg(unix)]
    async fn users(dir: &Path) -> i64 {
        let s = Store::open(dir).await.expect("store");
        let n = s.user_count().await.expect("read");
        s.pool.close().await;
        n
    }

    /// The accounts of the database `kept` of `dir`, given back its name
    /// with its log, as the page says.
    #[cfg(unix)]
    async fn users_given_back(dir: &Path, kept: &Path) -> i64 {
        let back = tmp("restore-back");
        let key = crate::store::KEY_FILE;
        std::fs::copy(dir.join(key), back.join(key)).expect("key");
        std::fs::copy(kept, back.join(DB_FILE)).expect("db");
        let log = PathBuf::from(format!("{}-wal", kept.display()));
        std::fs::copy(&log, back.join(format!("{DB_FILE}-wal"))).expect("its log");
        let n = users(&back).await;
        let _ = std::fs::remove_dir_all(back);
        n
    }

    /// The database a restore replaces is kept with its log: after a stop
    /// nearly everything can be in there.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_replaced_database_keeps_its_log() {
        let (dir, file) = stopped_panel("restore-log").await;
        let (_, kept) = restore(&dir, &file).await.expect("restore");
        assert_eq!(users(&dir).await, 1, "as the backup has it");
        assert_eq!(users_given_back(&dir, &kept).await, 2, "as it was before");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Cut off after it has put the database aside, and repeated, as the
    /// panel advises: the log goes to its database, and that is named.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_restore_that_was_cut_off_keeps_the_database_with_its_log() {
        let (dir, file) = stopped_panel("restore-cut").await;
        // Of an earlier restore; its panel had closed the database.
        let earlier = dir.join(format!("{DB_FILE}{KEPT}{}", now() - 60));
        std::fs::write(&earlier, b"earlier").expect("file");
        std::fs::write(dir.join(format!(".{DB_FILE}.restore")), b"half").expect("incoming");
        let aside = dir.join(format!("{DB_FILE}{KEPT}{}", now() + 1));
        std::fs::rename(dir.join(DB_FILE), &aside).expect("first rename");
        let e = Store::open(&dir).await.expect_err("no empty panel");
        assert!(e.to_string().contains("restore the backup again"), "{e}");

        let (_, kept) = restore(&dir, &file).await.expect("restore");
        assert_eq!(kept, aside);
        assert_eq!(users(&dir).await, 1, "as the backup has it");
        assert_eq!(users_given_back(&dir, &kept).await, 2, "as it was before");
        let logs = std::fs::read_dir(&dir).expect("list").flatten();
        let logs = logs.filter(|e| e.file_name().to_string_lossy().ends_with("-wal"));
        assert_eq!(logs.count(), 1, "no log without its database");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A second restore right after the first keeps what that one put in
    /// place under a name of its own.
    #[cfg(unix)]
    #[tokio::test]
    async fn two_restores_in_one_second_keep_both_databases() {
        let (dir, file) = stopped_panel("restore-twice").await;
        let (_, first) = restore(&dir, &file).await.expect("restore");
        let (_, second) = restore(&dir, &file).await.expect("again");
        assert_ne!(first, second);
        assert!(second.exists());
        assert_eq!(users_given_back(&dir, &first).await, 2, "the original");

        // Never before the incoming file, nor before anything that is kept.
        let data = open_data(&dir).expect("folder");
        let named = |time: i64| format!("{DB_FILE}{KEPT}{time}");
        let later = now() + 1_000;
        assert_eq!(name_to_keep(&data, later), Ok(named(later)));
        std::fs::write(dir.join(named(later) + "-wal"), b"log").expect("log");
        assert_eq!(name_to_keep(&data, later), Ok(named(later + 1)));
        // Only names a restore makes are shown.
        std::fs::write(dir.join(format!("{DB_FILE}{KEPT}\u{1b}[31m")), b"").expect("file");
        let kept = kept_names(&dir);
        assert!(kept.iter().all(|name| !name.contains('\u{1b}')), "{kept:?}");
        assert_eq!(kept.last(), Some(&(named(later) + "-wal")));
        // One that leaves no later time is named.
        std::fs::write(dir.join(named(i64::MAX)), b"").expect("file");
        let e = restore(&dir, &file).await.expect_err("no name").to_string();
        assert!(e.contains(&named(i64::MAX)), "{e}");
        assert_eq!(users(&dir).await, 1, "nothing was restored");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The clock was set back after an earlier restore: the log still goes
    /// to the database that the last one put aside.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_clock_that_was_set_back_mixes_up_no_databases() {
        let (dir, file) = stopped_panel("restore-clock").await;
        let earlier = dir.join(format!("{DB_FILE}{KEPT}{}", now() + 500));
        std::fs::write(&earlier, b"earlier").expect("file");
        std::fs::write(dir.join(format!(".{DB_FILE}.restore")), b"half").expect("incoming");
        let data = open_data(&dir).expect("folder");
        let aside = dir.join(name_to_keep(&data, now()).expect("a name"));
        std::fs::rename(dir.join(DB_FILE), &aside).expect("first rename");
        let (_, kept) = restore(&dir, &file).await.expect("restore");
        assert_eq!(kept, aside);
        assert_eq!(users_given_back(&dir, &kept).await, 2, "as it was before");
        assert!(!PathBuf::from(format!("{}-wal", earlier.display())).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A database that somebody took away is no restore that was cut off:
    /// its log is not given to one that an earlier restore kept.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_log_goes_to_no_other_database() {
        let (dir, file) = stopped_panel("restore-other").await;
        let earlier = dir.join(format!("{DB_FILE}{KEPT}{}", now() - 60));
        std::fs::write(&earlier, b"earlier").expect("file");
        std::fs::remove_file(dir.join(DB_FILE)).expect("by hand");
        // Whether or not a restore was killed while it wrote its file.
        for killed in [false, true] {
            if killed {
                std::fs::write(dir.join(format!(".{DB_FILE}.restore")), b"half").expect("file");
                std::fs::remove_file(dir.join(DB_FILE)).expect("by hand");
                std::fs::write(dir.join(format!("{DB_FILE}-wal")), b"log").expect("log");
            }
            let (_, kept) = restore(&dir, &file).await.expect("restore");
            assert!(!kept.exists(), "there was none to keep");
            assert!(!PathBuf::from(format!("{}-wal", earlier.display())).exists());
            assert_eq!(users(&dir).await, 1);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A link where the data directory belongs is not opened, and what it
    /// points at keeps its mode; a real directory gets 0700.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_in_the_place_of_the_data_directory_is_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = tmp("datadir");
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("dir");
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let link = base.join("data");
        symlink(&elsewhere, &link).expect("link");
        let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;

        let e = crate::store::lock(&link).expect_err("a linked directory was used");
        assert!(e.to_string().contains("link"), "{e}");
        assert!(Store::open(&link).await.is_err());
        assert_eq!(mode(&elsewhere), 0o755, "the link's target was changed");
        assert!(
            std::fs::read_dir(&elsewhere)
                .expect("list")
                .next()
                .is_none()
        );

        let real = base.join("real");
        std::fs::create_dir(&real).expect("dir");
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).expect("mode");
        drop(crate::store::lock(&real).expect("lock"));
        assert_eq!(mode(&real), 0o700);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The key file, the lock and the database are not opened through a
    /// link left in the data directory.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_data_directory_is_not_read_through_planted_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        // A key some other program owns, in the key file's place.
        let other = tmp("other");
        let key = other.join("some.key");
        let ring = ployrix_security::secret_box::Keyring::generate().expect("key");
        crate::store::write_private(&key, ring.serialize().as_bytes()).expect("write");

        let dir = tmp("planted-key");
        symlink(&key, dir.join(crate::store::KEY_FILE)).expect("link");
        let e = Store::open(&dir).await.expect_err("a linked key was read");
        assert!(e.to_string().contains("symbolic link"), "{e}");

        let dir = tmp("planted-lock");
        let target = other.join("victim");
        symlink(&target, dir.join("panel.lock")).expect("link");
        let e = crate::store::lock(&dir).expect_err("a linked lock was opened");
        assert!(e.to_string().contains("symbolic link"), "{e}");
        assert!(!target.exists(), "the link's target was created");

        let dir = tmp("planted-db");
        let db = other.join("other.db");
        crate::store::write_private(&db, b"").expect("db");
        symlink(&db, dir.join(DB_FILE)).expect("link");
        let e = Store::open(&dir)
            .await
            .expect_err("a linked database was opened");
        assert!(e.to_string().contains("symbolic link"), "{e}");
        assert_eq!(std::fs::metadata(&db).expect("db").len(), 0);
        assert_eq!(
            std::fs::metadata(&db).expect("db").permissions().mode() & 0o777,
            0o600
        );
        for d in [other, dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
