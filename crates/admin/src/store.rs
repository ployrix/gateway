//! The admin database (SQLite through SQLx) and the key file that seals
//! secrets in it. Both live in the data directory, readable only by the
//! service account (0700 directory, 0600 files): whoever can read them can
//! act as any account, which is why local recovery needs exactly that
//! access (THREAT_MODEL A13).

use crate::rbac::Role;
use ployrix_security::secret_box::{Keyring, Sealed};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const DB_FILE: &str = "admin.db";
pub const KEY_FILE: &str = "admin.key";

/// Largest key file read: one the panel writes is well under 1 KiB.
pub const MAX_KEY_BYTES: u64 = 64 * 1024;
/// Largest database or write-ahead log a read-only open reads or copies
/// ([`Store::open_read_only_in`]): far above what a panel keeps, and a
/// bound on what root copies out of a folder another account wrote.
pub const MAX_READ_DB_BYTES: u64 = 1024 * 1024 * 1024;

/// The words a refusal of kept data ends with.
const START_ANEW: &str = "if this is kept data an installer is looking at, start anew with --fresh";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("{0}")]
    Other(String),
    /// Too much expensive work at once (see [`crate::limits`]).
    #[error("the server is busy; try again in a moment")]
    Busy,
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The database and the keyring that seals its secrets.
pub struct Store {
    pub pool: SqlitePool,
    keys: Keyring,
    dir: PathBuf,
    /// Bounds on hashing and sign-in floods, per process.
    pub limits: crate::limits::Limits,
    /// How the exchange of counts with each gateway goes.
    pub shared_usage: crate::shared_usage::Outcomes,
    /// One configuration change at a time: base check, record, push and
    /// mark happen under it (see [`Store::lock_apply`]).
    apply_lock: tokio::sync::Mutex<()>,
    /// The small writes of a sign-in, first come, first served (see
    /// [`Store::write_turn`]).
    write_turns: tokio::sync::Mutex<()>,
    /// A single opt-in post-apply observation per panel, independent of ordinary edits.
    pub(crate) health_slot: std::sync::Arc<tokio::sync::Semaphore>,
    /// The panel's sites folder (`--sites-dir`), whose releases rollouts
    /// copy to nodes with a content folder.
    sites: std::sync::OnceLock<std::sync::Arc<crate::sites::Sites>>,
    /// [`Store::open_read_only`] of a database with a write-ahead log, and
    /// every [`Store::open_read_only_in`]: the private copy it reads,
    /// removed when the store goes.
    _copy: Option<PrivateCopy>,
}

/// A private folder (0700, a new random name in a folder the caller
/// chose) holding copies of a database and its write-ahead log; removed
/// with everything in it when dropped.
#[derive(Debug)]
pub(crate) struct PrivateCopy(PathBuf);

/// The start of the name of each [`PrivateCopy`] folder, so a caller that
/// gives the folder can recognise copies a crash left behind.
pub const READ_COPY_PREFIX: &str = "pgw-admin-read-";

impl PrivateCopy {
    /// A copy in `scratch` of the database `db` and its log `wal`, judged
    /// as [`Store::open_read_only_in`] does; answers it and the path of the
    /// database's copy (its log's is beside it).
    pub(crate) fn judged(
        db: &Path,
        wal: &Path,
        scratch: &Path,
        owners: &[u32],
    ) -> Result<(Self, PathBuf)> {
        let (data, log) = open_judged(db, wal, Some(owners))?;
        Self::of((db, data), log.map(|l| (wal, l)), scratch)
    }

    /// Copies the database at `db`, already opened as `data`, and its
    /// write-ahead log at `wal`, already opened as `log` when there is one,
    /// into a new private folder in `scratch`; answers it and the copy of
    /// the database. Only the descriptors given are read: what was judged
    /// is what is copied.
    fn of(
        (db, data): (&Path, std::fs::File),
        wal: Option<(&Path, std::fs::File)>,
        scratch: &Path,
    ) -> Result<(Self, PathBuf)> {
        let shown = |p: &Path, e: &dyn std::fmt::Display| {
            StoreError::Other(format!("{}: {e}", p.display()))
        };
        let token =
            ployrix_security::random_token().map_err(|e| StoreError::Other(e.to_string()))?;
        let dir = scratch.join(format!("{READ_COPY_PREFIX}{}", &token[..16]));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        // A new name, never one that is there: nobody else's folder is used.
        b.create(&dir).map_err(|e| shown(&dir, &e))?;
        let copy = Self(dir);
        let to = copy.0.join(DB_FILE);
        let sources = std::iter::once((data, db.to_path_buf(), DB_FILE.to_owned()))
            .chain(wal.map(|(p, log)| (log, p.to_path_buf(), format!("{DB_FILE}-wal"))));
        for (mut src, from, name) in sources {
            let dst_path = copy.0.join(name);
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut dst = o.open(&dst_path).map_err(|e| shown(&dst_path, &e))?;
            copy_capped(&mut src, &mut dst, &from, MAX_READ_DB_BYTES)?;
        }
        Ok((copy, to))
    }
}

/// Copies at most `limit` bytes of `src` (opened for `from`) to `dst`, and
/// refuses one that holds more: the file may grow after its size was
/// judged.
fn copy_capped(
    src: &mut std::fs::File,
    dst: &mut std::fs::File,
    from: &Path,
    limit: u64,
) -> Result<()> {
    use std::io::Read;
    let n = std::io::copy(&mut src.take(limit.saturating_add(1)), dst)
        .map_err(|e| StoreError::Other(format!("{}: {e}", from.display())))?;
    if n > limit {
        return Err(too_large(from, limit));
    }
    Ok(())
}

/// The refusal of a file larger than `limit` bytes.
fn too_large(path: &Path, limit: u64) -> StoreError {
    StoreError::Other(format!(
        "{} is larger than {}, which is not read; {START_ANEW}",
        path.display(),
        shown_size(limit)
    ))
}

/// `bytes` in KiB, MiB or GiB, whichever divides it.
fn shown_size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 && b % (1 << 30) == 0 => format!("{} GiB", b >> 30),
        b if b >= 1 << 20 && b % (1 << 20) == 0 => format!("{} MiB", b >> 20),
        b if b >= 1 << 10 && b % (1 << 10) == 0 => format!("{} KiB", b >> 10),
        b => format!("{b} bytes"),
    }
}

/// Refuses, through the metadata `m` of the descriptor opened for `path`,
/// a file larger than `limit` bytes and, when `owners` is given, a file
/// with more than one name (a hard link could make someone else's file
/// look like this one) or owned by a user id not in `owners`.
fn check_opened(
    path: &Path,
    m: &std::fs::Metadata,
    limit: u64,
    owners: Option<&[u32]>,
) -> Result<()> {
    if m.len() > limit {
        return Err(too_large(path, limit));
    }
    #[cfg(unix)]
    if let Some(owners) = owners {
        use std::os::unix::fs::MetadataExt;
        if m.nlink() != 1 {
            return Err(StoreError::Other(format!(
                "{} has {} names (a hard link), so it is not read; {START_ANEW}",
                path.display(),
                m.nlink()
            )));
        }
        if !owners.contains(&m.uid()) {
            let want = owners
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" or ");
            return Err(StoreError::Other(format!(
                "{} belongs to user id {}, not to the panel's account (user id {want}), so it is not read; {START_ANEW}",
                path.display(),
                m.uid()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = owners;
    Ok(())
}

/// Opens `path` to read without following a link and without waiting (a
/// FIFO put in a file's place must not hold the reader), and refuses
/// anything but a regular file. `Ok(None)`: it is not there.
fn open_regular_if_there(path: &Path) -> Result<Option<std::fs::File>> {
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    let f = open_nofollow_nonblocking(&mut o, path)?;
    let m = f
        .metadata()
        .map_err(|e| StoreError::Other(format!("{}: {e}", path.display())))?;
    if !m.is_file() {
        return Err(StoreError::Other(format!(
            "{} is not a regular file, so it is not read",
            path.display()
        )));
    }
    Ok(Some(f))
}

/// Opens the database `db` and its write-ahead log `wal` (`None`: there is
/// none, or an empty one) to read them, each judged through the descriptor
/// it is then read from ([`Store::open_read_only_in`] says how).
fn open_judged(
    db: &Path,
    wal: &Path,
    owners: Option<&[u32]>,
) -> Result<(std::fs::File, Option<std::fs::File>)> {
    let judged = |p: &Path, f: &std::fs::File| -> Result<u64> {
        let m = f
            .metadata()
            .map_err(|e| StoreError::Other(format!("{}: {e}", p.display())))?;
        check_opened(p, &m, MAX_READ_DB_BYTES, owners)?;
        Ok(m.len())
    };
    let data = open_regular(db)?;
    check_private_open(db, &data)?;
    judged(db, &data)?;
    let log = match open_regular_if_there(wal)? {
        Some(f) if judged(wal, &f)? > 0 => Some(f),
        _ => None,
    };
    Ok((data, log))
}

/// [`open_regular_if_there`] for a file that must be there.
fn open_regular(path: &Path) -> Result<std::fs::File> {
    open_regular_if_there(path)?
        .ok_or_else(|| StoreError::Other(format!("{}: not found", path.display())))
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store(..)")
    }
}

/// Creates the data directory (0700) if needed. The mode is set on the
/// directory that was opened, and a last path part that is a link is not
/// opened: this also runs as root (`backup`, `user` commands on the
/// server), and a link put where the directory belongs would otherwise
/// have root change the mode of what it points to.
fn ensure_dir(dir: &Path) -> Result<()> {
    let shown = |e: &dyn std::fmt::Display| StoreError::Other(format!("{}: {e}", dir.display()));
    std::fs::create_dir_all(dir).map_err(|e| shown(&e))?;
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let d = rustix::fs::open(dir, flags, Mode::empty()).map_err(|e| match e {
            rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::MLINK => {
                shown(&"not a folder (a link is not followed here); give the real path")
            }
            e => shown(&e),
        })?;
        rustix::fs::fchmod(&d, Mode::RWXU).map_err(|e| shown(&e))?;
    }
    Ok(())
}

/// Refuses `dir`, which has no database, when files of one are there (its
/// log, a copy): an undone upgrade or a restore was cut off after it took
/// the one away and before it put the other in its place. An empty
/// database there would be a panel without accounts, and SQLite would
/// remove the log, which can hold nearly all of the lost one.
fn refuse_beside_another(dir: &Path) -> Result<()> {
    let shown = |e: std::io::Error| StoreError::Other(format!("{}: {e}", dir.display()));
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).map_err(shown)? {
        let name = e.map_err(shown)?.file_name();
        // (`-shm` holds nothing of its own.)
        if let Some(n) = name.to_str().filter(|n| n.starts_with(DB_FILE))
            && n != DB_FILE
            && !n.ends_with("-shm")
        {
            files.push(n.to_owned());
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    files.sort();
    Err(StoreError::Other(format!(
        "{} is missing, but files of a database are there ({}): an upgrade or a restore was cut off, or it was removed by hand. No empty one is made in its place. After an upgrade, `sudo ployrix-gateway-installer repair` puts it back; after a restore, restore the backup again. To begin with an empty panel, remove these files first",
        dir.join(DB_FILE).display(),
        files.join(", ")
    )))
}

/// Writes `data` to a new file only the owner can read.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .map_err(|e| StoreError::Other(format!("{}: {e}", path.display())))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| StoreError::Other(format!("{}: {e}", path.display())))
}

/// Refuses a file that others may read (a key or database left world
/// readable by hand).
/// [`check_private`] through the descriptor `f` opened for `path`: what
/// was opened is what is judged.
fn check_private_open(path: &Path, f: &std::fs::File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = f
            .metadata()
            .map_err(|e| StoreError::Other(format!("{}: {e}", path.display())))?;
        if m.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::Other(format!(
                "{} is readable by other users; chmod 600 it",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, f);
    Ok(())
}

fn check_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(path)
            .map_err(|e| StoreError::Other(format!("{}: {e}", path.display())))?;
        if m.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::Other(format!(
                "{} is readable by other users; chmod 600 it",
                path.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn keyring(dir: &Path) -> Result<Keyring> {
    let path = dir.join(KEY_FILE);
    if !path.exists() {
        let k = Keyring::generate().map_err(|e| StoreError::Other(e.to_string()))?;
        write_private(&path, k.serialize().as_bytes())?;
    }
    read_keyring(&path, None)
}

/// The key file at `path`, which must exist: at most [`MAX_KEY_BYTES`],
/// and, when `owners` is given, with one name and owned by one of them
/// ([`check_opened`]).
fn read_keyring(path: &Path, owners: Option<&[u32]>) -> Result<Keyring> {
    let path = path.to_path_buf();
    // Opened without following a link and judged through the descriptor:
    // the directory belongs to the panel's account, and a command run as
    // root must not read whatever a link there points at.
    let shown = |e: &dyn std::fmt::Display| StoreError::Other(format!("{}: {e}", path.display()));
    // Without waiting too: a FIFO in the key's place must not hold the
    // reader (the installer reads a kept key as root).
    let mut f = open_nofollow_nonblocking(std::fs::OpenOptions::new().read(true), &path)?;
    let m = f.metadata().map_err(|e| shown(&e))?;
    if !m.is_file() {
        return Err(shown(&"not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::Other(format!(
                "{} is readable by other users; chmod 600 it",
                path.display()
            )));
        }
    }
    check_opened(&path, &m, MAX_KEY_BYTES, owners)?;
    // The size can change after the look: the read is bounded too.
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(&mut f, MAX_KEY_BYTES + 1),
        &mut text,
    )
    .map_err(|e| shown(&e))?;
    if text.len() as u64 > MAX_KEY_BYTES {
        return Err(too_large(&path, MAX_KEY_BYTES));
    }
    Keyring::parse(&text).map_err(|e| shown(&e))
}

/// Opens `path` with `options`, refusing a symbolic link in its last
/// component (the data directory is writable by the panel's account, and
/// its files are also opened by commands run as root).
fn open_nofollow(options: &mut std::fs::OpenOptions, path: &Path) -> Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path).map_err(|e| {
        let link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        StoreError::Other(if link {
            format!(
                "{} is a symbolic link; it is not followed. Remove it and look at how it got there",
                path.display()
            )
        } else {
            format!("{}: {e}", path.display())
        })
    })
}

/// [`open_nofollow`], also without waiting (`O_NONBLOCK`): opening a FIFO
/// to read would otherwise wait for a writer.
fn open_nofollow_nonblocking(
    options: &mut std::fs::OpenOptions,
    path: &Path,
) -> Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // One call: `custom_flags` replaces what an earlier call set.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path).map_err(|e| {
        let link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        StoreError::Other(if link {
            format!(
                "{} is a symbolic link; it is not followed. Remove it and look at how it got there",
                path.display()
            )
        } else {
            format!("{}: {e}", path.display())
        })
    })
}

/// One schema object as [`Store::foreign_schema`] compares it: type, name,
/// table and its text with every run of white space made one space. Rows of
/// SQLite's list of tables come as type `table_list`, with its own kind
/// (`table`, `view`, `virtual`, `shadow`) in place of the table.
type SchemaRow = (String, String, String, String);

/// `sql` with every run of white space made one space, trimmed.
fn normalised(sql: &str) -> String {
    sql.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every object of the main schema (sorted): each row of `sqlite_master`,
/// and each entry of [`tables_of`].
async fn schema_of(pool: &SqlitePool) -> Result<Vec<SchemaRow>> {
    let rows: Vec<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT type, name, tbl_name, sql FROM sqlite_master")
            .fetch_all(pool)
            .await?;
    let mut out: Vec<SchemaRow> = rows
        .into_iter()
        .map(|(kind, name, table, sql)| (kind, name, table, normalised(&sql.unwrap_or_default())))
        .collect();
    out.extend(
        tables_of(pool)
            .await?
            .into_iter()
            .map(|(name, kind)| ("table_list".to_owned(), name, kind, String::new())),
    );
    out.sort();
    Ok(out)
}

/// Every table with SQLite's own kind for it, which tells a virtual or
/// shadow table and a view whatever their text looks like. Asked by the
/// statement: a view could have the name of the function that lists them,
/// and to read a view is to run what its maker wrote, for as long as that
/// likes.
async fn tables_of(pool: &SqlitePool) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query("PRAGMA main.table_list")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("name")?, r.try_get("type")?)))
        .collect()
}

/// A database in memory, as the panel opens its own.
async fn memory() -> Result<SqlitePool> {
    Ok(SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true))
        .await?)
}

/// The schema each count of the panel's migrations leaves: entry `n` holds
/// the versions of the first `n` migrations and the schema they make (with
/// sqlx's table of applied migrations, as sqlx makes it, once one ran).
/// Replayed in databases in memory, so it is exactly what the migrations
/// produce on this build.
async fn own_schemas() -> Result<Vec<(Vec<i64>, Vec<SchemaRow>)>> {
    let migrator = sqlx::migrate!("./migrations");
    let full = memory().await?;
    migrator.run(&full).await?;
    let books: Vec<SchemaRow> = schema_of(&full)
        .await?
        .into_iter()
        .filter(|r| r.1 == "_sqlx_migrations" || r.2 == "_sqlx_migrations")
        .collect();
    full.close().await;
    let pool = memory().await?;
    let mut out = vec![(Vec::new(), schema_of(&pool).await?)];
    let mut versions = Vec::new();
    for m in migrator.iter() {
        sqlx::raw_sql(m.sql.clone()).execute(&pool).await?;
        versions.push(m.version);
        let mut rows = schema_of(&pool).await?;
        rows.extend(books.iter().cloned());
        rows.sort();
        out.push((versions.clone(), rows));
    }
    pool.close().await;
    Ok(out)
}

/// Whether the database `pool` has open has the table `name`. A view or a
/// virtual table in its place is none ([`tables_of`]).
pub(crate) async fn has_table(pool: &SqlitePool, name: &str) -> Result<bool> {
    let tables = tables_of(pool).await?;
    Ok(tables.iter().any(|(n, kind)| n == name && kind == "table"))
}

/// [`Store::foreign_schema`] of the database `pool` has open.
pub(crate) async fn foreign_schema_of(pool: &SqlitePool) -> Result<Vec<String>> {
    let kept = schema_of(pool).await?;
    let applied: Vec<i64> = if has_table(pool, "_sqlx_migrations").await? {
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?
    } else {
        Vec::new()
    };
    let own = own_schemas().await?;
    let Some((_, want)) = own.iter().find(|(v, _)| *v == applied) else {
        return Ok(vec![format!(
            "a record of applied migrations ({}) that no release of the panel makes",
            applied
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )]);
    };
    let key = |r: &SchemaRow| (r.0.clone(), r.1.clone());
    let mut found: Vec<String> = Vec::new();
    let mut push = |s: String| {
        if !found.contains(&s) {
            found.push(s);
        }
    };
    for r in &kept {
        if !want.contains(r) {
            push(shown_object(r));
        }
    }
    for r in want {
        if !kept.contains(r) && !kept.iter().any(|k| key(k) == key(r)) {
            push(format!("{} (missing)", shown_object(r)));
        }
    }
    found.sort();
    Ok(found)
}

/// How a schema object is named to people: `view x`, `virtual table x`.
fn shown_object(r: &SchemaRow) -> String {
    if r.0 == "table_list" {
        match r.2.as_str() {
            "table" => format!("table {}", r.1),
            "view" => format!("view {}", r.1),
            kind => format!("{kind} table {}", r.1),
        }
    } else {
        format!("{} {}", r.0, r.1)
    }
}

/// The panel holds this lock (an exclusive `flock` on `panel.lock`) while
/// it runs; a restore takes it too, so it never replaces the database under
/// a running panel. Released when the file is dropped or the process ends.
pub fn lock(dir: &Path) -> Result<std::fs::File> {
    ensure_dir(dir)?;
    let path = dir.join("panel.lock");
    let f = open_nofollow(
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true),
        &path,
    )?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(StoreError::Other(
            "the panel is running on this data directory: stop it first (systemctl stop ployrix-gateway-admin)".into(),
        )),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(StoreError::Other(format!("{}: {e}", path.display())))
        }
    }
}

/// One audit entry, on a connection of the caller's: in a transaction it
/// stands or falls with the change it tells of.
pub(crate) async fn audit_in(
    conn: &mut sqlx::SqliteConnection,
    actor: &str,
    action: &str,
    target: &str,
    detail: &serde_json::Value,
    ip: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit (at, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(now())
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(detail.to_string())
    .bind(ip)
    .execute(conn)
    .await?;
    Ok(())
}

impl Store {
    /// Opens (creating on first use) the database and key in `dir`, and
    /// brings the schema up to date. No new database is made beside files
    /// of another one ([`refuse_beside_another`]).
    pub async fn open(dir: &Path) -> Result<Self> {
        ensure_dir(dir)?;
        let keys = keyring(dir)?;
        let db: PathBuf = dir.join(DB_FILE);
        if !db.exists() {
            refuse_beside_another(dir)?;
            write_private(&db, b"")?;
        }
        // SQLite opens by path. A link in the database's place is refused
        // here (a swap after this line is not covered: the panel's account
        // owns the folder; run recovery commands with the panel stopped).
        drop(open_nofollow(std::fs::OpenOptions::new().read(true), &db)?);
        check_private(&db)?;
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db.display()))?
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            // Functions with side effects never run from the schema (a
            // trigger or view someone else put in the file): commands run
            // as root open this database too.
            .pragma("trusted_schema", "OFF")
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self {
            pool,
            keys,
            dir: dir.to_path_buf(),
            limits: crate::limits::Limits::default(),
            shared_usage: Default::default(),
            apply_lock: tokio::sync::Mutex::new(()),
            write_turns: tokio::sync::Mutex::new(()),
            health_slot: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            sites: std::sync::OnceLock::new(),
            _copy: None,
        })
    }

    /// Opens the database and key in `dir` to read them only: nothing is
    /// created (neither the folder, the database nor the key), the schema
    /// is not brought up to date, and nothing is written in `dir`. Without
    /// a write-ahead log the database is opened immutable. With one, SQLite
    /// would make or update `admin.db-shm` beside it even when reading
    /// only, so the database and its log are copied to a private folder
    /// and the copy is read (it holds what the log adds; the folder goes
    /// with the store). For a look at data before it is adopted, as the
    /// installer's summary and checks of kept data. Without a key file the
    /// keyring is a throwaway one: nothing sealed can be opened, nothing is
    /// sealed.
    pub async fn open_read_only(dir: &Path) -> Result<Self> {
        Self::read_only(dir, &std::env::temp_dir(), false, None).await
    }

    /// [`Store::open_read_only`] for a folder whose owner may still change
    /// it while it is read (the installer's look at kept panel data before
    /// the operator decides, while the folder is still the panel account's):
    /// the database is always read from a private copy made in `scratch` (a
    /// folder only the caller can reach; the copy's folder name starts with
    /// [`READ_COPY_PREFIX`]). The key, the database and its log are each
    /// opened once, without following a link or waiting
    /// (`O_NOFOLLOW|O_NONBLOCK`), must be regular files, and are judged and
    /// copied through those descriptors: SQLite never opens a file in
    /// `dir`, so a name swapped after the check is never read. Each must
    /// also have one name and belong to one of the user ids `owners` (the
    /// panel's account, or root), the key be at most [`MAX_KEY_BYTES`] and
    /// the database and its log at most [`MAX_READ_DB_BYTES`] each, also
    /// while they are copied.
    pub async fn open_read_only_in(dir: &Path, scratch: &Path, owners: &[u32]) -> Result<Self> {
        Self::read_only(dir, scratch, true, Some(owners)).await
    }

    async fn read_only(
        dir: &Path,
        scratch: &Path,
        always_copy: bool,
        owners: Option<&[u32]>,
    ) -> Result<Self> {
        let shown =
            |e: &dyn std::fmt::Display| StoreError::Other(format!("{}: {e}", dir.display()));
        if !std::fs::symlink_metadata(dir)
            .map_err(|e| shown(&e))?
            .is_dir()
        {
            return Err(shown(&"not a folder"));
        }
        let key = dir.join(KEY_FILE);
        let keys = if std::fs::symlink_metadata(&key).is_ok() {
            read_keyring(&key, owners)?
        } else {
            Keyring::generate().map_err(|e| StoreError::Other(e.to_string()))?
        };
        let db: PathBuf = dir.join(DB_FILE);
        let wal = dir.join(format!("{DB_FILE}-wal"));
        let (data, log) = open_judged(&db, &wal, owners)?;
        let (copy, read) = if always_copy || log.is_some() {
            let (c, at) = PrivateCopy::of((&db, data), log.map(|l| (wal.as_path(), l)), scratch)?;
            (Some(c), at)
        } else {
            drop(data);
            (None, db)
        };
        let opts = SqliteConnectOptions::new()
            .filename(&read)
            .read_only(true)
            .create_if_missing(false)
            .immutable(copy.is_none())
            .pragma("trusted_schema", "OFF")
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        Ok(Self {
            pool,
            keys,
            dir: dir.to_path_buf(),
            limits: crate::limits::Limits::default(),
            shared_usage: Default::default(),
            apply_lock: tokio::sync::Mutex::new(()),
            write_turns: tokio::sync::Mutex::new(()),
            health_slot: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            sites: std::sync::OnceLock::new(),
            _copy: copy,
        })
    }

    /// Every way the database's schema differs from the one the panel's own
    /// migrations make (each as `type name`, `type name (missing)` for an
    /// object they make that is not there; empty when it is exactly theirs).
    /// A database that differs came from somewhere else: whoever opens it
    /// (root, in the installer) could run code its author chose, in a
    /// trigger, a view or a virtual table. Every object of `sqlite_master`
    /// (type, name, table and text, white space aside) and of SQLite's list
    /// of tables is compared with what the migrations it records as applied
    /// leave when replayed in memory; migrations it records that no release
    /// makes in that order are a difference too.
    pub async fn foreign_schema(&self) -> Result<Vec<String>> {
        foreign_schema_of(&self.pool).await
    }

    /// Sets the sites folder (once, when the panel starts serving).
    pub fn set_sites(&self, sites: std::sync::Arc<crate::sites::Sites>) {
        let _ = self.sites.set(sites);
    }

    pub fn sites(&self) -> Option<&std::sync::Arc<crate::sites::Sites>> {
        self.sites.get()
    }

    pub(crate) fn keys(&self) -> &Keyring {
        &self.keys
    }

    /// The data directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn seal(&self, scope: &str, name: &str, plain: &[u8]) -> Result<String> {
        let s = self
            .keys
            .seal(scope, name, plain)
            .map_err(|e| StoreError::Other(e.to_string()))?;
        Ok(format!(
            "{}:{}:{}",
            s.key_version,
            hex::encode(s.nonce),
            hex::encode(&s.ciphertext)
        ))
    }

    pub fn open_sealed(&self, scope: &str, name: &str, text: &str) -> Result<Vec<u8>> {
        let bad = || StoreError::Other(format!("sealed {scope} value is damaged"));
        let mut it = text.splitn(3, ':');
        let (Some(v), Some(n), Some(c)) = (it.next(), it.next(), it.next()) else {
            return Err(bad());
        };
        let nonce: Vec<u8> = hex::decode(n).map_err(|_| bad())?;
        let sealed = Sealed {
            key_version: v.parse().map_err(|_| bad())?,
            nonce: nonce.try_into().map_err(|_| bad())?,
            ciphertext: hex::decode(c).map_err(|_| bad())?,
        };
        self.keys
            .open(scope, name, &sealed)
            .map_err(|e| StoreError::Other(e.to_string()))
    }

    /// Appends to the audit log (never fails the caller's operation
    /// silently: the error is returned).
    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: serde_json::Value,
        ip: &str,
    ) -> Result<()> {
        let _turn = self.write_turn().await;
        let mut conn = self.pool.acquire().await?;
        audit_in(&mut conn, actor, action, target, &detail, ip).await
    }

    /// As [`Self::audit`] for a change that already happened or was already
    /// answered: a row that cannot be written is logged (action and error
    /// only, never the detail) and never turns the outcome into an error.
    pub async fn audit_best_effort(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: serde_json::Value,
        ip: &str,
    ) {
        if let Err(e) = self.audit(actor, action, target, detail, ip).await {
            tracing::error!(action, error = %e, "the audit entry could not be written");
        }
    }

    /// Serialises configuration changes of the whole panel: hold it from
    /// reading the current version to marking the new one applied, so a
    /// second writer starting from the same base sees the first one's
    /// result and is told to reload instead of overwriting it.
    pub async fn lock_apply(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.apply_lock.lock().await
    }

    /// A turn to write, for the single statements every sign-in makes (its
    /// counters, its audit entry, its session). SQLite lets one connection
    /// write at a time and does not queue the others: with many sign-ins at
    /// once on a slow disk some were passed over until the busy timeout and
    /// answered 500. Held for one statement, never across a transaction or
    /// another call that takes a turn.
    /// After 30 s without a turn the write goes ahead without one, so a
    /// flood of sign-ins does not hold up an administrator's change.
    pub(crate) async fn write_turn(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
        tokio::time::timeout(WAIT, self.write_turns.lock())
            .await
            .ok()
    }

    pub async fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// An account as the rest of the code sees it (no secrets).
#[derive(Debug, Clone, serde::Serialize)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub role: Role,
    pub mfa_enabled: bool,
    pub disabled: bool,
    pub created_at: i64,
    /// A sign-in found the password in the breached-password corpus.
    pub password_breached: bool,
}

impl User {
    pub(crate) fn from_row(r: &sqlx::sqlite::SqliteRow) -> Result<Self> {
        let role: String = r.try_get("role")?;
        Ok(Self {
            id: r.try_get("id")?,
            email: r.try_get("email")?,
            role: Role::parse(&role)
                .ok_or_else(|| StoreError::Other(format!("unknown role {role}")))?,
            mfa_enabled: r.try_get::<Option<String>, _>("totp_sealed")?.is_some(),
            disabled: r.try_get::<i64, _>("disabled")? != 0,
            created_at: r.try_get("created_at")?,
            password_breached: r.try_get::<i64, _>("password_breached")? != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "pgw-store-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ))
    }

    /// The user id that owns `p` (the account running the tests).
    #[cfg(unix)]
    fn owner_of(p: &Path) -> u32 {
        std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(p).expect("meta"))
    }

    fn listing(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .expect("ls")
            .filter_map(std::result::Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// The panel's own triggers pass; a trigger, a view or a changed own
    /// trigger someone else put in the database is named. Schema code
    /// never runs functions with side effects (`trusted_schema` off).
    #[tokio::test]
    async fn objects_the_migrations_never_make_are_named() {
        let d = tmp("foreign");
        let s = Store::open(&d).await.expect("store");
        let trusted: i64 = sqlx::query_scalar("PRAGMA trusted_schema")
            .fetch_one(&s.pool)
            .await
            .expect("pragma");
        assert_eq!(trusted, 0, "trusted_schema is off");
        assert!(s.foreign_schema().await.expect("q").is_empty());
        for sql in [
            "CREATE TRIGGER planted AFTER INSERT ON settings BEGIN DELETE FROM users; END",
            "CREATE VIEW peek AS SELECT email FROM users",
            "DROP TRIGGER audit_no_update; CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT 1; END",
        ] {
            sqlx::raw_sql(sql).execute(&s.pool).await.expect(sql);
        }
        s.pool.close().await;
        let r = Store::open_read_only(&d).await.expect("read only");
        let mut found = r.foreign_schema().await.expect("q");
        found.sort();
        assert_eq!(
            found,
            ["trigger audit_no_update", "trigger planted", "view peek"]
        );
        r.pool.close().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The whole schema is compared, whatever the text looks like: a
    /// virtual table written with odd spacing, and a table or index the
    /// migrations make whose definition was changed, are named; so is a
    /// record of applied migrations no release makes.
    #[tokio::test]
    async fn any_difference_from_the_migrations_schema_is_named() {
        let cases: [(&str, &str, &[&str]); 6] = [
            (
                "vtab",
                "CREATE  VIRTUAL\tTABLE notes_fts USING fts5(body)",
                &["virtual table notes_fts"],
            ),
            (
                "table-body",
                "ALTER TABLE settings ADD COLUMN planted TEXT",
                &["table settings"],
            ),
            ("index-gone", "", &["(missing)"]),
            (
                "history",
                "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (999, 'planted', 1, x'00', 0)",
                &["no release of the panel makes"],
            ),
            // Neither is run to see what it says: it would fail.
            (
                "history-view",
                "DROP TABLE _sqlx_migrations; CREATE VIEW _sqlx_migrations AS SELECT abs(-9223372036854775808) AS version",
                &["view _sqlx_migrations"],
            ),
            (
                "list-view",
                "CREATE VIEW pragma_table_list AS SELECT abs(-9223372036854775808) AS name, 'table' AS type, 'main' AS schema",
                &["view pragma_table_list"],
            ),
        ];
        for (tag, sql, want) in cases {
            let d = tmp(tag);
            let s = Store::open(&d).await.expect("store");
            if tag == "index-gone" {
                // Any index the migrations make will do.
                let idx: String = sqlx::query_scalar(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL LIMIT 1",
                )
                .fetch_one(&s.pool)
                .await
                .expect("an index");
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP INDEX \"{idx}\"")))
                    .execute(&s.pool)
                    .await
                    .expect("drop");
            } else {
                sqlx::raw_sql(sql).execute(&s.pool).await.expect(sql);
            }
            s.pool.close().await;
            let r = Store::open_read_only(&d).await.expect("read only");
            let found = r.foreign_schema().await.expect("q").join("; ");
            r.pool.close().await;
            for w in want {
                assert!(found.contains(w), "{tag}: {found}");
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// With a write-ahead log the read-only open reads a private copy: what
    /// the log holds is seen, and nothing in the folder is made or touched
    /// (no `admin.db-shm`).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_open_with_a_write_ahead_log_writes_nothing_beside_it() {
        use std::os::unix::fs::MetadataExt;
        let d = tmp("wal");
        let s = Store::open(&d).await.expect("store");
        s.create_user("o@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        s.pool.close().await;
        // A database and a log as a panel that stopped without a
        // checkpoint leaves them: copied while the writer is open.
        let s = Store::open(&d).await.expect("store");
        s.create_user(
            "p@example.com",
            "a long enough password 2",
            Role::Administrator,
        )
        .await
        .expect("user");
        let wal = d.join(format!("{DB_FILE}-wal"));
        let (db_bytes, wal_bytes) = (
            std::fs::read(d.join(DB_FILE)).expect("db"),
            std::fs::read(&wal).expect("wal"),
        );
        s.pool.close().await;
        let _ = std::fs::remove_file(d.join(format!("{DB_FILE}-shm")));
        std::fs::write(d.join(DB_FILE), &db_bytes).expect("db");
        std::fs::write(&wal, &wal_bytes).expect("wal");
        assert!(!wal_bytes.is_empty(), "the log holds the second account");
        let before: Vec<(String, i64, u64)> = listing(&d)
            .into_iter()
            .map(|n| {
                let m = std::fs::metadata(d.join(&n)).expect("meta");
                (n, m.mtime_nsec(), m.len())
            })
            .collect();
        let r = Store::open_read_only(&d).await.expect("read only");
        assert_eq!(r.users().await.expect("q").len(), 2, "the log is read");
        assert!(r.foreign_schema().await.expect("q").is_empty());
        r.pool.close().await;
        drop(r);
        let after: Vec<(String, i64, u64)> = listing(&d)
            .into_iter()
            .map(|n| {
                let m = std::fs::metadata(d.join(&n)).expect("meta");
                (n, m.mtime_nsec(), m.len())
            })
            .collect();
        assert_eq!(
            after, before,
            "nothing beside the database was made or changed"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A read-only open makes nothing: no folder, key or database, no file
    /// beside the database, and it cannot write.
    #[tokio::test]
    async fn a_read_only_open_writes_nothing() {
        let d = tmp("ro");
        assert!(Store::open_read_only(&d).await.is_err(), "no folder");
        assert!(!d.exists(), "the folder was not made");
        let s = Store::open(&d).await.expect("store");
        s.create_user("o@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        s.pool.close().await;
        std::fs::remove_file(d.join(KEY_FILE)).expect("rm key");
        let before = listing(&d);
        let r = Store::open_read_only(&d).await.expect("read only");
        assert_eq!(r.users().await.expect("q").len(), 1);
        assert!(
            r.set_setting("public_url", "http://x").await.is_err(),
            "cannot write"
        );
        r.pool.close().await;
        assert_eq!(listing(&d), before, "nothing was made beside it");
        std::fs::remove_file(d.join(DB_FILE)).expect("rm db");
        assert!(Store::open_read_only(&d).await.is_err(), "no database");
        assert!(!d.join(DB_FILE).exists(), "none was made");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The private copy of a database with a log is made in the folder the
    /// caller gives and goes with the store; a FIFO in the database's or
    /// the log's place is refused at once instead of holding the reader.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_open_copies_into_the_given_folder_and_refuses_a_fifo() {
        let d = tmp("scratch-db");
        let scratch = tmp("scratch");
        std::fs::create_dir_all(&scratch).expect("scratch");
        let s = Store::open(&d).await.expect("store");
        s.create_user("o@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        let wal = d.join(format!("{DB_FILE}-wal"));
        let (db_bytes, wal_bytes) = (
            std::fs::read(d.join(DB_FILE)).expect("db"),
            std::fs::read(&wal).expect("wal"),
        );
        s.pool.close().await;
        std::fs::write(d.join(DB_FILE), &db_bytes).expect("db");
        std::fs::write(&wal, &wal_bytes).expect("wal");
        let r = Store::open_read_only_in(&d, &scratch, &[owner_of(&d)])
            .await
            .expect("read only");
        let copies = listing(&scratch);
        assert!(
            copies.len() == 1 && copies[0].starts_with(READ_COPY_PREFIX),
            "{copies:?}"
        );
        r.pool.close().await;
        drop(r);
        assert!(listing(&scratch).is_empty(), "the copy went with the store");

        let fifo = |p: &Path| {
            let _ = std::fs::remove_file(p);
            let ok = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("mkfifo")
                .success();
            assert!(ok, "mkfifo");
        };
        // In a thread of its own: an open that waits would hold the test's
        // runtime, and a timeout there would never fire.
        let open = || {
            let (d, scratch) = (d.clone(), scratch.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let r = rt.block_on(async {
                    Store::open_read_only_in(&d, &scratch, &[owner_of(&d)])
                        .await
                        .map(drop)
                        .map_err(|e| e.to_string())
                });
                let _ = tx.send(r);
            });
            rx.recv_timeout(std::time::Duration::from_secs(10))
        };
        fifo(&wal);
        let e = open().expect("not held").expect_err("a FIFO log");
        assert!(e.contains("not a regular file"), "{e}");
        std::fs::remove_file(&wal).expect("rm");
        fifo(&d.join(DB_FILE));
        let e = open().expect("not held").expect_err("a FIFO database");
        assert!(e.contains("not a regular file"), "{e}");
        assert!(listing(&scratch).is_empty());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// For a folder its owner may still change (the installer's summary of
    /// kept data): the database is read from a private copy made from the
    /// descriptor that was judged even without a log, so SQLite never
    /// opens a name in the folder (a name swapped after the check is never
    /// read); and a FIFO in the key's place is refused at once.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_open_in_a_scratch_folder_always_reads_a_copy() {
        let d = tmp("always-copy");
        let scratch = tmp("always-copy-scratch");
        std::fs::create_dir_all(&scratch).expect("scratch");
        let s = Store::open(&d).await.expect("store");
        s.create_user("o@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        s.pool.close().await;
        let _ = std::fs::remove_file(d.join(format!("{DB_FILE}-wal")));
        let _ = std::fs::remove_file(d.join(format!("{DB_FILE}-shm")));
        let r = Store::open_read_only_in(&d, &scratch, &[owner_of(&d)])
            .await
            .expect("read only");
        let copies = listing(&scratch);
        assert!(
            copies.len() == 1 && copies[0].starts_with(READ_COPY_PREFIX),
            "a copy without a log too: {copies:?}"
        );
        assert_eq!(r.users().await.expect("q").len(), 1);
        r.pool.close().await;
        drop(r);
        assert!(listing(&scratch).is_empty(), "the copy went with the store");

        let key = d.join(KEY_FILE);
        std::fs::remove_file(&key).expect("rm key");
        let ok = std::process::Command::new("mkfifo")
            .arg(&key)
            .status()
            .expect("mkfifo")
            .success();
        assert!(ok, "mkfifo");
        let (dd, sc) = (d.clone(), scratch.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let r = rt.block_on(async {
                Store::open_read_only_in(&dd, &sc, &[owner_of(&dd)])
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(r);
        });
        let e = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("not held")
            .expect_err("a FIFO key");
        assert!(e.contains("not a regular file"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A kept panel folder for the tests below: a database without a log,
    /// its key, and a private folder for the copy.
    #[cfg(unix)]
    async fn kept(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmp(tag);
        let scratch = tmp(&format!("{tag}-scratch"));
        std::fs::create_dir_all(&scratch).expect("scratch");
        let s = Store::open(&d).await.expect("store");
        s.create_user("o@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        s.pool.close().await;
        let _ = std::fs::remove_file(d.join(format!("{DB_FILE}-wal")));
        let _ = std::fs::remove_file(d.join(format!("{DB_FILE}-shm")));
        (d, scratch)
    }

    /// The key, the database and its log are read only within their
    /// limits, judged through the descriptor: a key over 64 KiB, a
    /// database or log over 1 GiB (sparse files here) are refused before
    /// anything is read or copied, naming the file, the limit and
    /// `--fresh`; and a file that grows past the limit while it is copied
    /// is refused too.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_open_refuses_files_over_their_limits() {
        let (d, scratch) = kept("limits").await;
        let me = owner_of(&d);
        let refused = |e: String, name: &str, limit: &str| {
            assert!(
                e.contains(name) && e.contains(limit) && e.contains("--fresh"),
                "{e}"
            );
        };

        let key = d.join(KEY_FILE);
        let kept_key = std::fs::read(&key).expect("key");
        std::fs::write(&key, vec![b'k'; MAX_KEY_BYTES as usize + 1]).expect("big key");
        let e = Store::open_read_only_in(&d, &scratch, &[me])
            .await
            .map(drop)
            .expect_err("a key over its limit");
        refused(e.to_string(), KEY_FILE, "64 KiB");
        std::fs::write(&key, &kept_key).expect("key back");

        for name in [DB_FILE.to_owned(), format!("{DB_FILE}-wal")] {
            let p = d.join(&name);
            let had = std::fs::read(&p).ok();
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&p)
                .expect("open");
            f.set_len(MAX_READ_DB_BYTES + 1).expect("sparse");
            drop(f);
            let e = Store::open_read_only_in(&d, &scratch, &[me])
                .await
                .map(drop)
                .expect_err("over the limit");
            refused(e.to_string(), &name, "1 GiB");
            assert!(listing(&scratch).is_empty(), "{name}: nothing copied");
            match had {
                Some(b) => std::fs::write(&p, b).expect("back"),
                None => std::fs::remove_file(&p).expect("rm"),
            }
        }
        let r = Store::open_read_only_in(&d, &scratch, &[me])
            .await
            .expect("within the limits");
        r.pool.close().await;
        drop(r);

        // Grown after the look: the copy stops one byte past the limit.
        let src_path = d.join(DB_FILE);
        let dst_path = scratch.join("grown");
        let mut src = std::fs::File::open(&src_path).expect("src");
        let mut dst = std::fs::File::create(&dst_path).expect("dst");
        let len = std::fs::metadata(&src_path).expect("meta").len();
        let e =
            copy_capped(&mut src, &mut dst, &src_path, len - 1).expect_err("more than the limit");
        assert!(e.to_string().contains("--fresh"), "{e}");
        assert_eq!(std::fs::metadata(&dst_path).expect("meta").len(), len);
        let mut src = std::fs::File::open(&src_path).expect("src");
        let mut dst = std::fs::File::create(&dst_path).expect("dst");
        copy_capped(&mut src, &mut dst, &src_path, len).expect("exactly the limit");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The key, the database and its log must each have one name and
    /// belong to one of the user ids given (the panel's account or root):
    /// a hard link, or another owner, is refused before it is read.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_open_refuses_hard_links_and_other_owners() {
        let (d, scratch) = kept("links-owners").await;
        let me = owner_of(&d);
        let other = me.wrapping_add(1);
        for name in [KEY_FILE, DB_FILE] {
            let e = Store::open_read_only_in(&d, &scratch, &[other])
                .await
                .map(drop)
                .expect_err("another owner");
            let e = e.to_string();
            assert!(
                e.contains("belongs to user id") && e.contains(&other.to_string()),
                "{e}"
            );
            let second = d.join(format!("{name}.second"));
            std::fs::hard_link(d.join(name), &second).expect("hard link");
            let e = Store::open_read_only_in(&d, &scratch, &[me])
                .await
                .map(drop)
                .expect_err("a hard link");
            let e = e.to_string();
            assert!(
                e.contains(name) && e.contains("hard link") && e.contains("--fresh"),
                "{e}"
            );
            std::fs::remove_file(&second).expect("rm");
        }
        let wal = d.join(format!("{DB_FILE}-wal"));
        std::fs::write(&wal, b"x").expect("wal");
        std::fs::hard_link(&wal, d.join("wal.second")).expect("hard link");
        let e = Store::open_read_only_in(&d, &scratch, &[me])
            .await
            .map(drop)
            .expect_err("a linked log");
        assert!(e.to_string().contains("admin.db-wal"), "{e}");
        std::fs::remove_file(d.join("wal.second")).expect("rm");
        std::fs::remove_file(&wal).expect("rm");
        let r = Store::open_read_only_in(&d, &scratch, &[other, me])
            .await
            .expect("one name, an owner given");
        r.pool.close().await;
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&scratch);
    }
}
