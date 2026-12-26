//! The panel's database when another release's panel is to open it: the
//! installer asks here whether that panel can, and has the database that
//! was kept of an earlier release made ready to be used again.
//!
//! This runs as root and the database lies in a folder of the panel's
//! account, so it is only ever opened as a copy in a folder nobody else
//! reaches.

use crate::accounts::AUDIT_KEEP_SECS;
use crate::store::{PrivateCopy, Result, StoreError, audit_in, foreign_schema_of, has_table};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::path::{Path, PathBuf};

/// A step that brought a database to its present form: its number, and the
/// checksum of its text.
pub type Step = (i64, Vec<u8>);

/// How long the checksum of a step is (SHA-384).
const SUM: usize = 48;

/// A database of the panel's, by its two files, and who they may belong to.
#[derive(Debug)]
pub struct Files<'a> {
    pub db: &'a Path,
    /// Its write-ahead log (it need not be there).
    pub log: &'a Path,
    /// The user ids of the panel's account and of root.
    pub owners: &'a [u32],
}

/// The steps this program brings a database through.
pub fn own_steps() -> Vec<Step> {
    let own = sqlx::migrate!("./migrations");
    own.iter()
        .map(|m| (m.version, m.checksum.to_vec()))
        .collect()
}

/// The steps recorded in a database, read from a copy in `scratch`.
pub async fn steps(files: &Files<'_>, scratch: &Path) -> Result<Vec<Step>> {
    read(files, scratch, async |pool| steps_in(pool, files.db).await).await
}

/// [`steps`] of a database that is to be used again; an error when
/// [`ready_again`] would refuse it. To be asked before anything is changed.
pub async fn usable(files: &Files<'_>, scratch: &Path) -> Result<Vec<Step>> {
    read(files, scratch, async |pool| {
        judge(pool, files.db).await?;
        steps_in(pool, files.db).await
    })
    .await
}

/// Whether the database `now` went on from what is in `then`: the last
/// entry of that one's history is in its own too, or was until the panel
/// removed it for its age. `None`: nothing was ever done with `then`, so
/// its history cannot tell.
pub async fn went_on(then: &Files<'_>, now: &Files<'_>, scratch: &Path) -> Result<Option<bool>> {
    Ok(match since(then, now, scratch).await? {
        None => Some(false),
        Some(since) => since.used.then_some(true),
    })
}

/// Whether the database `now` is `then`, made ready to be used again
/// ([`ready_again`]), with what came after that. One that was never taken
/// out of use went on from it in another way.
pub async fn put_back(then: &Files<'_>, now: &Files<'_>, scratch: &Path) -> Result<bool> {
    let since = since(then, now, scratch).await?;
    Ok(since.is_some_and(|since| since.first.as_deref() == Some(PUT_BACK)))
}

/// What the history of a database has after all that is in another one's.
struct Since {
    /// That one's history has, or had, an entry.
    used: bool,
    /// What came first after that.
    first: Option<String>,
}

/// What the history of `now` says came after all that is in the one of
/// `then`; `None`: it did not go on from that.
async fn since(then: &Files<'_>, now: &Files<'_>, scratch: &Path) -> Result<Option<Since>> {
    type Entry = (i64, i64, String, String, String, String);
    let (last, number): (Option<Entry>, i64) = read(then, scratch, async |pool| {
        table(pool, "audit", then.db).await?;
        let last = sqlx::query_as(
            "SELECT id, at, actor, action, target, detail FROM audit ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(pool)
        .await?;
        Ok((last, last_number(pool, then.db).await?))
    })
    .await?;
    read(now, scratch, async |pool| {
        table(pool, "audit", now.db).await?;
        if last_number(pool, now.db).await? < number {
            return Ok(None);
        }
        // Without an entry left in `then`, the numbers are all there is.
        if let Some(last) = &last {
            let same: Option<Entry> = sqlx::query_as(
                "SELECT id, at, actor, action, target, detail FROM audit WHERE id = ?",
            )
            .bind(last.0)
            .fetch_optional(pool)
            .await?;
            let has_it = match &same {
                Some(same) => same == last,
                None => last.1 < crate::store::now() - AUDIT_KEEP_SECS,
            };
            if !has_it {
                return Ok(None);
            }
        }
        let first = sqlx::query_scalar("SELECT action FROM audit WHERE id > ? ORDER BY id LIMIT 1")
            .bind(number)
            .fetch_optional(pool)
            .await?;
        Ok(Some(Since {
            used: number > 0,
            first,
        }))
    })
    .await
}

/// The number of the last entry the history ever had, also of one that was
/// removed since; 0: it never had one.
async fn last_number(pool: &SqlitePool, db: &Path) -> Result<i64> {
    table(pool, "sqlite_sequence", db).await?;
    let number = sqlx::query_scalar("SELECT seq FROM sqlite_sequence WHERE name = 'audit'")
        .fetch_optional(pool)
        .await?;
    Ok(number.unwrap_or(0))
}

async fn read<T>(
    files: &Files<'_>,
    scratch: &Path,
    what: impl AsyncFnOnce(&SqlitePool) -> Result<T>,
) -> Result<T> {
    let (_copy, db) = PrivateCopy::judged(files.db, files.log, scratch, files.owners)?;
    let r = async {
        let pool = open(&db, true).await?;
        let r = what(&pool).await;
        pool.close().await;
        r
    };
    // SQLite does not say which file it means.
    r.await.map_err(|e| match e {
        StoreError::Db(e) => StoreError::Other(format!("{}: {e}", files.db.display())),
        e => e,
    })
}

/// Refuses a database in which `name` is not a table ([`has_table`]). `db`
/// is the name it is shown by.
async fn table(pool: &SqlitePool, name: &str, db: &Path) -> Result<()> {
    if has_table(pool, name).await? {
        return Ok(());
    }
    Err(StoreError::Other(format!(
        "{} has no table {name}",
        db.display()
    )))
}

async fn steps_in(pool: &SqlitePool, db: &Path) -> Result<Vec<Step>> {
    table(pool, "_sqlx_migrations", db).await?;
    Ok(
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?,
    )
}

/// Refuses a database that is not as the panel's own releases make it, and
/// one of a newer release than this program's, which cannot know what is
/// right in it. `db` is the name it is shown by.
async fn judge(pool: &SqlitePool, db: &Path) -> Result<()> {
    let last = own_steps().iter().map(|(version, _)| *version).max();
    // Without a record of steps it is no newer one: its form says what it is.
    let taken = steps_in(pool, db).await.unwrap_or_default();
    if taken.last().map(|(version, _)| *version) > last {
        return Err(StoreError::Other(format!(
            "{} is of a newer release than this program ({}): only that release's own programs, or later ones, can make it ready",
            db.display(),
            env!("CARGO_PKG_VERSION")
        )));
    }
    let foreign = foreign_schema_of(pool).await?;
    if foreign.is_empty() {
        return Ok(());
    }
    Err(StoreError::Other(format!(
        "{} holds {}, which the panel's own releases never make, so it is not used",
        db.display(),
        foreign.join(", ")
    )))
}

/// Whether the panel program `program` opens a database with these steps:
/// it refuses one that a newer release brought further. Each step's
/// checksum is in every program that knows the step, as it is in the
/// database. Only a sure no is a no: a program without even the first one
/// keeps them in another way.
pub fn opens(program: &[u8], steps: &[Step]) -> bool {
    if steps.iter().any(|(_, sum)| sum.len() != SUM) {
        return true;
    }
    let missing = unknown_to(program, steps.iter().collect());
    missing
        .first()
        .is_none_or(|first| Some(*first) == steps.first())
}

/// Whether a database with these steps is as the panel program `program`
/// leaves one: it opens it, and has brought it through every step it knows.
/// One that lacks some (a backup of an older release that was restored) was
/// never used by that panel. Of the steps only this program's own are asked
/// for: of a later one's it knows nothing.
pub fn leaves(program: &[u8], steps: &[Step]) -> bool {
    let own = own_steps();
    let lacks: Vec<&Step> = own.iter().filter(|own| !steps.contains(own)).collect();
    let n = lacks.len();
    opens(program, steps) && unknown_to(program, lacks).len() == n
}

/// Those of `steps` whose checksum is not in `program`.
fn unknown_to<'a>(program: &[u8], mut steps: Vec<&'a Step>) -> Vec<&'a Step> {
    let mut begins = [false; 256];
    for (_, sum) in &steps {
        if let Some(first) = sum.first() {
            begins[usize::from(*first)] = true;
        }
    }
    for (n, b) in program.iter().enumerate() {
        if steps.is_empty() {
            break;
        }
        if begins[usize::from(*b)] {
            steps.retain(|(_, sum)| !program[n..].starts_with(sum));
        }
    }
    steps
}

/// How the history of a database says that [`ready_again`] made it ready.
const PUT_BACK: &str = "database.put_back";

/// A database made ready by [`ready_again`]: one file, in a folder that
/// goes when this is dropped.
#[derive(Debug)]
pub struct Ready {
    pub path: PathBuf,
    _copy: PrivateCopy,
}

/// Copies a database that was kept of an earlier release into `scratch` and
/// makes the copy ready to be the panel's again, in the form that release
/// left it in:
///
/// - every session is ended, as after a restore: one that was ended since
///   would be alive again;
/// - the next version of the configuration gets a number above `pushed`,
///   the last one the gateway took. It refuses older ones.
///
/// The history says so, with `detail`.
pub async fn ready_again(
    files: &Files<'_>,
    scratch: &Path,
    pushed: Option<u64>,
    release: &str,
    detail: &serde_json::Value,
) -> Result<Ready> {
    let (copy, path) = PrivateCopy::judged(files.db, files.log, scratch, files.owners)?;
    let pool = open(&path, false).await?;
    let made: Result<()> = async {
        judge(&pool, files.db).await?;
        let mut tx = pool.begin().await?;
        sqlx::query("DELETE FROM sessions")
            .execute(&mut *tx)
            .await?;
        if let Some(n) = pushed.and_then(|n| i64::try_from(n).ok()) {
            let known = sqlx::query(
                "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'config_versions'",
            )
            .bind(n)
            .execute(&mut *tx)
            .await?;
            // No version was ever recorded.
            if known.rows_affected() == 0 {
                sqlx::query(
                    "INSERT INTO sqlite_sequence (name, seq) VALUES ('config_versions', ?)",
                )
                .bind(n)
                .execute(&mut *tx)
                .await?;
            }
        }
        audit_in(&mut tx, "local-cli", PUT_BACK, release, detail, "local").await?;
        tx.commit().await?;
        // All of it in the one file that is moved.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await?;
        Ok(())
    }
    .await;
    pool.close().await;
    made?;
    let log = PathBuf::from(format!("{}-wal", path.display()));
    if std::fs::metadata(&log).is_ok_and(|m| m.len() > 0) {
        return Err(StoreError::Other(format!(
            "{}: its log could not be taken in",
            files.db.display()
        )));
    }
    Ok(Ready { path, _copy: copy })
}

/// The database at `path`, a private copy, as it is: no step is taken.
async fn open(path: &Path, read_only: bool) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(read_only)
        .create_if_missing(false)
        .pragma("trusted_schema", "OFF");
    Ok(SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::store::{DB_FILE, Store};
    use std::os::unix::fs::MetadataExt;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-earlier-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    /// The files of a panel that was stopped without closing its database,
    /// under the names an upgrade keeps them by.
    async fn kept(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let (from, d) = (tmp("open"), tmp(tag));
        let s = Store::open(&from).await.expect("store");
        let owner = crate::rbac::Role::Owner;
        let user = s
            .create_user("o@example.com", "blue cactus orbit 2041", owner)
            .await
            .expect("owner");
        s.session_create(user.id, true, "127.0.0.1", "test")
            .await
            .expect("session");
        let (db, log) = (d.join("admin.db.kept"), d.join("admin.db-wal.kept"));
        std::fs::copy(from.join(DB_FILE), &db).expect("db");
        std::fs::copy(from.join(format!("{DB_FILE}-wal")), &log).expect("log");
        s.pool.close().await;
        std::fs::copy(
            from.join(crate::store::KEY_FILE),
            d.join(crate::store::KEY_FILE),
        )
        .expect("key");
        (d, db, log)
    }

    #[tokio::test]
    async fn a_kept_database_is_made_ready_with_all_it_had() {
        let (d, db, log) = kept("ready").await;
        let scratch = tmp("ready-scratch");
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let files = Files {
            db: &db,
            log: &log,
            owners: &owners,
        };
        let before = [&db, &log].map(|p| std::fs::read(p).expect("read"));
        let ready = ready_again(&files, &scratch, Some(57), "2.0.0", &serde_json::json!({}))
            .await
            .expect("ready");
        assert_eq!(
            [&db, &log].map(|p| std::fs::read(p).expect("read")),
            before,
            "the kept one is only read"
        );
        std::fs::copy(&ready.path, d.join(DB_FILE)).expect("in place");
        drop(ready);
        assert_eq!(std::fs::read_dir(&scratch).expect("list").count(), 0);
        for f in [&db, &log] {
            std::fs::remove_file(f).expect("rm");
        }

        let s = Store::open(&d).await.expect("store");
        assert_eq!(s.user_count().await.expect("read"), 1);
        let count = async |sql: &'static str| {
            sqlx::query_scalar::<_, i64>(sql)
                .fetch_one(&s.pool)
                .await
                .expect("count")
        };
        assert_eq!(count("SELECT COUNT(*) FROM sessions").await, 0);
        let said = "SELECT COUNT(*) FROM audit WHERE action = 'database.put_back'";
        assert_eq!(count(said).await, 1);
        let next = "INSERT INTO config_versions (document, author, note, created_at) VALUES ('{}', 'a', '', 0) RETURNING id";
        assert_eq!(count(next).await, 58, "the gateway took 57");
        s.pool.close().await;
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A number the gateway is behind of stays as it is.
    #[tokio::test]
    async fn a_version_number_never_goes_down() {
        let (d, db, log) = kept("number").await;
        let scratch = tmp("number-scratch");
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let files = Files {
            db: &db,
            log: &log,
            owners: &owners,
        };
        let none = serde_json::json!({});
        let up = ready_again(&files, &scratch, Some(9), "2.0.0", &none)
            .await
            .expect("ready");
        let again = Files {
            db: &up.path,
            log: Path::new("/nonexistent"),
            owners: &owners,
        };
        for pushed in [Some(3), None] {
            let r = ready_again(&again, &scratch, pushed, "2.0.0", &none)
                .await
                .expect("ready");
            let pool = open(&r.path, true).await.expect("open");
            let seq: i64 = sqlx::query_scalar(
                "SELECT seq FROM sqlite_sequence WHERE name = 'config_versions'",
            )
            .fetch_one(&pool)
            .await
            .expect("read");
            assert_eq!(seq, 9);
            pool.close().await;
        }
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// What someone else put into the kept database is not run.
    #[tokio::test]
    async fn a_kept_database_with_code_of_others_is_not_used() {
        let (d, db, _) = kept("foreign").await;
        let scratch = tmp("foreign-scratch");
        let log = d.join("none");
        // Without its log the copy has nothing the panel made.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&db))
            .await
            .expect("open");
        sqlx::query("CREATE VIEW sessions AS SELECT 1")
            .execute(&pool)
            .await
            .expect("view");
        pool.close().await;
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let files = Files {
            db: &db,
            log: &log,
            owners: &owners,
        };
        for e in [
            usable(&files, &scratch).await.expect_err("said before"),
            ready_again(&files, &scratch, None, "2.0.0", &serde_json::json!({}))
                .await
                .expect_err("not the panel's"),
        ] {
            assert!(e.to_string().contains("view sessions"), "{e}");
        }
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A view in the place of a table that is read would run what its maker
    /// wrote, for as long as that likes. This one fails when it is run.
    #[tokio::test]
    async fn a_view_in_the_place_of_a_table_is_not_run() {
        let (d, db, log) = kept("view").await;
        let scratch = tmp("view-scratch");
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let with_view = async |table: &str| {
            let to = d.join(table);
            std::fs::copy(&db, &to).expect("db");
            std::fs::copy(&log, d.join(format!("{table}-wal"))).expect("log");
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(SqliteConnectOptions::new().filename(&to))
                .await
                .expect("open");
            let sql = format!(
                "DROP TABLE {table}; CREATE VIEW {table} AS SELECT abs(-9223372036854775808) AS version, x'' AS checksum, abs(-9223372036854775808) AS id, 0 AS at, '' AS actor, '' AS action, '' AS target, '' AS detail"
            );
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&pool)
                .await
                .expect("a view");
            pool.close().await;
            to
        };
        let none = d.join("none");
        let (steps_as_view, history_as_view) = (
            with_view("_sqlx_migrations").await,
            with_view("audit").await,
        );
        let files = |db| Files {
            db,
            log: &none,
            owners: &owners,
        };
        let e = steps(&files(&steps_as_view), &scratch)
            .await
            .expect_err("no steps");
        assert!(e.to_string().contains("no table _sqlx_migrations"), "{e}");
        let e = usable(&files(&steps_as_view), &scratch)
            .await
            .expect_err("not the panel's");
        assert!(e.to_string().contains("view _sqlx_migrations"), "{e}");
        let e = went_on(&files(&history_as_view), &files(&history_as_view), &scratch)
            .await
            .expect_err("no history");
        assert!(e.to_string().contains("no table audit"), "{e}");
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A database went on from a copy when the end of the copy's history is
    /// in its own. Another one that has as much history did not.
    #[tokio::test]
    async fn a_database_that_went_on_from_a_copy_is_told_from_another() {
        let (d, db, log) = kept("went-on").await;
        let scratch = tmp("went-on-scratch");
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let files = |db, log| Files {
            db,
            log,
            owners: &owners,
        };
        // Each time with one more entry in the history.
        let next = async |from: &Files<'_>, detail: &str| {
            let detail = serde_json::json!({ "from": detail });
            ready_again(from, &scratch, None, "2.0.0", &detail)
                .await
                .expect("ready")
        };
        let (without_history, none) = (files(&db, &log), d.join("none"));
        let one = next(&without_history, "1.0.0").await;
        let other = next(&without_history, "3.0.0").await;
        let (one, other) = (files(&one.path, &none), files(&other.path, &none));
        let later = next(&one, "4.0.0").await;
        let later = files(&later.path, &none);
        for (then, now, answer) in [
            (&one, &one, true),
            (&one, &later, true),
            (&one, &other, false),
            (&later, &one, false),
        ] {
            assert_eq!(
                went_on(then, now, &scratch).await.expect("read"),
                Some(answer),
                "{then:?} {now:?}"
            );
        }
        // Nothing can be told, so nothing is claimed.
        let r = went_on(&without_history, &later, &scratch).await;
        assert_eq!(r.expect("read"), None);
        // `one` was made ready from that, and `later` from `one`; what a
        // panel does with a database is another entry.
        for (then, now, answer) in [
            (&without_history, &without_history, false),
            (&without_history, &one, true),
            (&one, &one, false),
            (&one, &later, true),
            (&one, &other, false),
        ] {
            let r = put_back(then, now, &scratch).await.expect("read");
            assert_eq!(r, answer, "{then:?} {now:?}");
        }
        let used = d.join("used");
        std::fs::copy(one.db, &used).expect("copy");
        let pool = open(&used, false).await.expect("open");
        for action in ["settings.changed", PUT_BACK] {
            sqlx::query("INSERT INTO audit (at, actor, action) VALUES (0, 'o', ?)")
                .bind(action)
                .execute(&pool)
                .await
                .expect("an entry");
        }
        pool.close().await;
        let used = files(&used, &none);
        let r = went_on(&one, &used, &scratch).await;
        assert_eq!(r.expect("read"), Some(true));
        assert!(
            !put_back(&one, &used, &scratch).await.expect("read"),
            "it was used first"
        );
        // Nor of one that cannot be read; which of the two it is, is said.
        let damaged = d.join("damaged");
        std::fs::write(&damaged, "x".repeat(8192)).expect("write");
        let damaged = files(&damaged, &none);
        for (then, now) in [(&damaged, &one), (&one, &damaged)] {
            let e = went_on(then, now, &scratch).await.expect_err("not read");
            let shown = damaged.db.display().to_string();
            assert!(e.to_string().starts_with(&shown), "{e}");
        }
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// The panel removes the entries of its history after 400 days. That the
    /// last one of a copy is gone for its age does not make the database
    /// another one; an entry that should still be there does.
    #[tokio::test]
    async fn an_entry_that_was_removed_for_its_age_is_not_missed() {
        let (d, db, log) = kept("aged").await;
        let scratch = tmp("aged-scratch");
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let none = d.join("none");
        let long_ago = crate::store::now() - crate::accounts::AUDIT_KEEP_SECS - 1000;
        let lately = crate::store::now() - 1000;
        // With entries of these times, the first `removed` of them gone.
        let with = async |name: &str, entries: &[i64], removed: i64| {
            let to = d.join(name);
            std::fs::copy(&db, &to).expect("db");
            std::fs::copy(&log, d.join(format!("{name}-wal"))).expect("log");
            let pool = open(&to, false).await.expect("open");
            for at in entries {
                sqlx::query("INSERT INTO audit (at, actor, action) VALUES (?, 'o', 'login')")
                    .bind(at)
                    .execute(&pool)
                    .await
                    .expect("an entry");
            }
            sqlx::query("DELETE FROM audit WHERE id <= ?")
                .bind(removed)
                .execute(&pool)
                .await
                .expect("removed");
            pool.close().await;
            to
        };
        let one = with("one", &[long_ago], 0).await;
        let removed = with("removed", &[long_ago], 1).await;
        let later = with("later", &[long_ago, lately], 1).await;
        let recent = with("recent", &[lately], 0).await;
        let two = with("two", &[long_ago, long_ago], 2).await;
        let new = with("new", &[], 0).await;
        let files = |db| Files {
            db,
            log: &none,
            owners: &owners,
        };
        for (then, now, answer) in [
            (&one, &removed, true),
            (&one, &later, true),
            (&removed, &removed, true),
            (&removed, &later, true),
            (&recent, &removed, false),
            (&two, &later, true),
            (&two, &recent, false),
            (&one, &new, false),
            (&removed, &new, false),
        ] {
            let r = went_on(&files(then), &files(now), &scratch).await;
            assert_eq!(r.expect("read"), Some(answer), "{then:?} {now:?}");
        }
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// Nor is one changed that a newer release made: this program does not
    /// know its form.
    #[tokio::test]
    async fn a_kept_database_of_a_newer_release_is_left_to_that_release() {
        let from = tmp("newer-open");
        let s = Store::open(&from).await.expect("store");
        sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (9999, 'later', 1, x'00', 0)")
            .execute(&s.pool)
            .await
            .expect("a later step");
        s.pool.close().await;
        let scratch = tmp("newer-scratch");
        let owners = [std::fs::metadata(&from).expect("dir").uid()];
        let files = Files {
            db: &from.join(DB_FILE),
            log: &from.join("none"),
            owners: &owners,
        };
        let read = steps(&files, &scratch).await.expect("only read");
        assert_eq!(read.last().map(|(version, _)| *version), Some(9999));
        for e in [
            usable(&files, &scratch).await.expect_err("said before"),
            ready_again(&files, &scratch, None, "9.0.0", &serde_json::json!({}))
                .await
                .expect_err("not known"),
        ] {
            assert!(e.to_string().contains("of a newer release"), "{e}");
        }
        for d in [from, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A program that knows every step opens the database, one that lacks
    /// a later one does not, and one without any is not judged.
    #[tokio::test]
    async fn a_program_says_which_databases_it_opens() {
        let (d, db, log) = kept("opens").await;
        let scratch = tmp("opens-scratch");
        let owners = [std::fs::metadata(&d).expect("dir").uid()];
        let files = Files {
            db: &db,
            log: &log,
            owners: &owners,
        };
        let steps = steps(&files, &scratch).await.expect("steps");
        assert!(steps.len() >= 10, "{}", steps.len());
        let program = |n: usize| {
            let mut p = b"\x7fELF".to_vec();
            for (_, sum) in &steps[..n] {
                p.extend(sum);
                p.push(sum[0]);
            }
            p
        };
        assert!(opens(&program(steps.len()), &steps));
        assert!(!opens(&program(steps.len() - 1), &steps));
        assert!(!opens(&program(1), &steps));
        assert!(opens(&program(0), &steps), "not known, so not refused");
        assert!(opens(&program(1), &[]), "a database without steps");

        // The form in which a program leaves a database is that of its own
        // last step, not one it only opens.
        let all = steps.len();
        assert!(leaves(&program(all), &steps));
        assert!(leaves(&program(all - 1), &steps[..all - 1]));
        assert!(!leaves(&program(all), &steps[..all - 1]), "of an older one");
        assert!(!leaves(&program(all - 1), &steps), "of a newer one");
        assert!(leaves(&program(0), &steps[..1]), "not known");
        for d in [d, scratch] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
