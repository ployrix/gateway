//! The installer's only ways to change the system: files under a root
//! directory and typed commands (no shell). Tests swap in a fake runner and
//! a temporary root.

use std::path::{Path, PathBuf};

/// What a command printed and how it ended.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs programs with typed arguments.
pub trait Runner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Output;
}

/// The one variable of the installer's own environment that commands
/// inherit (see [`System`]).
pub const IGNORE_CHROOT: &str = "SYSTEMD_IGNORE_CHROOT";

/// The real system: `PATH` limited to the system directories, those the
/// distribution fills first (`/usr/local` may belong to a group), the rest
/// of the environment cleared, nothing read from the terminal.
#[derive(Debug, Default)]
pub struct System;

impl Runner for System {
    fn run(&self, program: &str, args: &[&str]) -> Output {
        let mut c = std::process::Command::new(program);
        c.args(args)
            .env_clear()
            .env(
                "PATH",
                "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
            )
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null());
        // Ctrl-C reaches every program of the terminal's foreground group:
        // a step of a run that goes on ([`outlive_signals`]) must not be
        // ended by it.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut c, 0);
        // The host-request unit sets this for `systemctl`: without
        // CAP_SYS_PTRACE it cannot compare its root with PID 1's, and older
        // systemd then takes the service for a chroot and ignores commands.
        if std::env::var_os(IGNORE_CHROOT).is_some_and(|v| v == "1") {
            c.env(IGNORE_CHROOT, "1");
        }
        let r = c.output();
        match r {
            Ok(o) => Output {
                ok: o.status.success(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            },
            Err(e) => Output {
                ok: false,
                stdout: String::new(),
                stderr: format!("{program}: {e}"),
            },
        }
    }
}

/// The system the installer works on: a root directory (`/` normally) and
/// a runner. Paths given to it are absolute system paths.
pub struct Host {
    pub root: PathBuf,
    pub runner: Box<dyn Runner>,
    /// Commands that change services (`systemctl`, `useradd`) run only
    /// when the root is `/`; with another root they are recorded instead.
    pub live: bool,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Host({}, live={})", self.root.display(), self.live)
    }
}

impl Host {
    pub fn real() -> Self {
        Self {
            root: PathBuf::from("/"),
            runner: Box::new(System),
            live: true,
        }
    }

    /// `path` (absolute) under the root.
    pub fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn exists(&self, path: &str) -> bool {
        self.path(path).exists()
    }

    pub fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(self.path(path))
    }

    pub fn run(&self, program: &str, args: &[&str]) -> Output {
        self.runner.run(program, args)
    }

    /// Runs and fails with the command's own message.
    pub fn must(&self, program: &str, args: &[&str]) -> Result<Output, String> {
        let o = self.run(program, args);
        if o.ok {
            Ok(o)
        } else {
            Err(format!("{program} {}: {}", args.join(" "), o.stderr.trim()))
        }
    }
}

/// From here on Ctrl-C, a closed terminal and a plain `kill` do not end
/// this process: half of an upgrade, or of its undo, is worse than waiting
/// for its end. For the rest of the process's life.
pub fn outlive_signals() -> Result<(), String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        for kind in [
            SignalKind::interrupt(),
            SignalKind::hangup(),
            SignalKind::terminate(),
        ] {
            // The handler stays when the listener goes, and nobody listens.
            signal(kind)
                .map(drop)
                .map_err(|e| format!("signals: {e}"))?;
        }
    }
    Ok(())
}

/// Held by a run of the installer while it changes the server
/// ([`Host::lock`]). A run that is killed leaves the file, not the lock.
pub const LOCK: &str = "/etc/ployrix-gateway/installer.lock";

/// One run of the installer at a time changes the server; let go when this
/// is dropped.
#[derive(Debug)]
pub struct RunLock {
    /// Holds the lock while it is open.
    _file: std::fs::File,
    path: PathBuf,
    /// Folders that go with it if nothing else is in them, the inner first.
    folders: Vec<PathBuf>,
}

impl RunLock {
    /// The installation is gone: the folder of its records goes with the
    /// lock, if nothing is left in it.
    pub fn with_its_folder(&mut self) {
        if let Some(d) = self.path.parent() {
            self.folders.insert(0, d.to_path_buf());
        }
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        // While the lock is still held: a run that has the file open sees
        // that it lost its name, and does not go on with it.
        let _ = std::fs::remove_file(&self.path);
        for d in &self.folders {
            let _ = std::fs::remove_dir(d);
        }
    }
}

impl Host {
    /// Makes this the one run that changes the server; `run` is its command,
    /// for the refusal of another one. It does not wait: while another run
    /// has the lock, the error says which. The lock's file is only root's
    /// (another account could otherwise hold every run off) and is not
    /// reached through a link; it is in the one folder that every kind of
    /// installation has and the root service of the panel's requests may
    /// write to.
    pub fn lock(&self, run: &str) -> Result<RunLock, String> {
        let path = self.path(LOCK);
        let failed = |e: std::io::Error| format!("{}: {e}\nNothing was changed.", path.display());
        let dir = path.parent().unwrap_or(&self.root);
        // A first installation makes this folder: not left by one that
        // fails, and open to the services' accounts whatever the umask is.
        let mut missing: Vec<&Path> = dir.ancestors().take_while(|d| !d.exists()).collect();
        for d in missing.iter().rev() {
            std::fs::create_dir(d)
                .and_then(|()| open_to_all(d))
                .or_else(|e| match e.kind() {
                    std::io::ErrorKind::AlreadyExists => Ok(()),
                    _ => Err(e),
                })
                .map_err(failed)?;
        }
        let taken = take(dir, &path, run);
        if taken.is_err() {
            // The other run's now.
            missing.clear();
        }
        let lock = RunLock {
            _file: taken.map_err(|e| match e {
                Taken::By(who) => format!(
                    "another run of the installer is changing this server ({who}). Wait until it has ended and run this again.\nNothing was changed."
                ),
                Taken::Failed(e) => failed(e),
            })?,
            path: path.clone(),
            folders: missing.into_iter().map(Path::to_path_buf).collect(),
        };
        self.remove_unfinished();
        Ok(lock)
    }

    /// Removes the files that a killed run was writing ([`write_owned`]):
    /// a program takes the room that the next upgrade needs, and nothing
    /// else would ever remove it. For the one run that has the lock: no
    /// other is writing now. Only regular files of this process's user go;
    /// what cannot be removed is left.
    fn remove_unfinished(&self) {
        for path in crate::plan::WRITTEN {
            let path = self.path(path);
            let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
                continue;
            };
            let name = name.to_string_lossy();
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let unfinished = e
                    .file_name()
                    .to_str()
                    .and_then(|n| n.strip_prefix('.')?.strip_prefix(&*name))
                    .map(|n| n.strip_prefix(".bak").unwrap_or(n))
                    .and_then(|n| n.strip_prefix(".tmp-"))
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                if unfinished && e.metadata().is_ok_and(|m| m.is_file() && is_own(&m)) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
}

/// Whether a file is this process's user's.
fn is_own(_m: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        _m.uid() == rustix::process::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    true
}

impl Host {
    /// The run that is changing the server now, for one that only looks
    /// (root alone can tell).
    pub fn changed_by(&self) -> Option<String> {
        let mut f = std::fs::File::open(self.path(LOCK)).ok()?;
        matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock))
            .then(|| holder(&mut f))
    }
}

/// Who holds the lock of the file `f`.
fn holder(f: &mut std::fs::File) -> String {
    use std::io::Read;
    let mut who = String::new();
    let _ = f.take(200).read_to_string(&mut who);
    match who.trim() {
        "" => "it has just begun".into(),
        who => who.to_owned(),
    }
}

/// Gives a folder just made the mode 0755.
fn open_to_all(_d: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(_d, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Why [`take`] has no lock.
enum Taken {
    By(String),
    Failed(std::io::Error),
}

impl From<std::io::Error> for Taken {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(e)
    }
}

/// Opens (or makes) the lock's file `path` in `dir` and takes its lock.
#[cfg(unix)]
fn take(dir: &Path, path: &Path, run: &str) -> Result<std::fs::File, Taken> {
    use rustix::fs::{Mode, OFlags};
    use std::fs::{File, TryLockError};
    use std::io::{Error, Write};
    use std::os::unix::fs::MetadataExt;
    let name = path.file_name().unwrap_or_default();
    let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(dir, folder, Mode::empty()).map_err(Error::from)?;
    let open = |flags: OFlags| {
        let safe = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        rustix::fs::openat(&dir, name, flags | safe, Mode::RUSR | Mode::WUSR)
            .map(File::from)
            .map_err(Error::from)
    };
    // Again only when the run before took the file away between two lines.
    for _ in 0..100 {
        let mut f = open(OFlags::RDWR | OFlags::CREATE)?;
        let m = f.metadata()?;
        if !m.is_file() {
            return Err(Error::other("is not a regular file").into());
        }
        // More than once within a moment: a look at who holds it
        // ([`Host::changed_by`]) is no run.
        let mut locked = f.try_lock();
        for _ in 0..4 {
            if !matches!(locked, Err(TryLockError::WouldBlock)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            locked = f.try_lock();
        }
        match locked {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Taken::By(holder(&mut f))),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        // Without its name another run would make a new file and lock that.
        let named = open(OFlags::RDONLY).and_then(|f| f.metadata());
        if named.is_ok_and(|n| (n.dev(), n.ino()) == (m.dev(), m.ino())) {
            f.set_len(0)?;
            f.write_all(format!("{run}, process {}\n", std::process::id()).as_bytes())?;
            return Ok(f);
        }
    }
    Err(Error::other("another file has its name each time").into())
}

#[cfg(not(unix))]
fn take(_: &Path, path: &Path, _: &str) -> Result<std::fs::File, Taken> {
    let f = std::fs::File::create(path)?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(Taken::By("it runs now".into())),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Writes `data` to `path` atomically (temporary file, fsync, rename, fsync
/// of the folder) with `mode`.
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    write_owned(path, data, mode, None)
}

/// [`write_file`] for the user and group `owner`; without one the file is
/// this process's.
pub fn write_owned(
    path: &Path,
    data: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no parent directory"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        std::process::id()
    ));
    let written = (|| {
        // Whatever has this name, a link above all, is never written
        // through. What a killed run left has its own number in the name:
        // the next run with the lock removes that ([`Host::lock`]).
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(mode);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            // Last: root without CAP_FOWNER changes no mode after it.
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
            }
        }
        #[cfg(not(unix))]
        let _ = owner;
        std::fs::rename(&tmp, path)?;
        // What is done after this counts on it, also after a power cut. Not
        // every file system can do that for a folder.
        #[cfg(unix)]
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        Ok(())
    })();
    if written.is_err() {
        // No stray temporary file next to the target.
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-sys-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    /// A link in the temporary file's place is replaced, not followed.
    #[cfg(unix)]
    #[test]
    fn a_planted_link_is_not_written_through() {
        let dir = tmp("planted");
        let (target, victim) = (dir.join("unit"), dir.join("victim"));
        std::fs::write(&victim, "keep").expect("victim");
        let name = format!(".unit.tmp-{}", std::process::id());
        std::os::unix::fs::symlink(&victim, dir.join(name)).expect("link");
        write_file(&target, b"new", 0o644).expect("written");
        assert_eq!(std::fs::read(&victim).expect("victim"), b"keep");
        assert_eq!(std::fs::read(&target).expect("target"), b"new");
        assert!(
            !std::fs::symlink_metadata(&target)
                .expect("meta")
                .is_symlink()
        );
        std::fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file_behind() {
        let d = tmp("write");
        // A directory where the file should go: the rename fails.
        let target = d.join("unit.service");
        std::fs::create_dir(&target).expect("dir");
        assert!(write_file(&target, b"data", 0o644).is_err());
        let names: Vec<_> = std::fs::read_dir(&d)
            .expect("list")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("unit.service")]);
        assert!(target.is_dir(), "what was there is left alone");

        // A normal write replaces the file with the asked mode.
        let file = d.join("token");
        std::fs::write(&file, b"old").expect("old");
        write_file(&file, b"new", 0o640).expect("write");
        assert_eq!(std::fs::read(&file).expect("read"), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&file).expect("meta").permissions().mode();
            assert_eq!(m & 0o777, 0o640);
        }
        std::fs::remove_dir_all(&d).expect("clean");
    }

    fn under(root: &Path) -> Host {
        Host {
            root: root.to_path_buf(),
            runner: Box::new(System),
            live: false,
        }
    }

    /// One run at a time: the second is refused at once and says who is at
    /// it. When the first has ended nothing of the lock is left.
    #[test]
    fn a_second_run_is_refused_and_says_who_holds_the_lock() {
        let root = tmp("lock");
        let h = under(&root);
        let first = h.lock("upgrade").expect("the first");
        let e = h.lock("repair").expect_err("the second");
        let who = format!("upgrade, process {}", std::process::id());
        assert!(e.contains(&who) && e.contains("Nothing was changed"), "{e}");
        assert!(h.exists(LOCK), "still the first one's");
        assert_eq!(h.changed_by(), Some(who), "also for one that only looks");
        drop(first);
        assert_eq!(h.changed_by(), None);
        assert!(!root.join("etc").exists(), "the folders it made too");

        // A folder that was there stays, but goes with an installation.
        std::fs::create_dir_all(root.join("etc/ployrix-gateway")).expect("dir");
        drop(h.lock("repair").expect("free again"));
        assert!(root.join("etc/ployrix-gateway").exists());
        let mut last = h.lock("uninstall").expect("free again");
        last.with_its_folder();
        drop(last);
        assert!(!root.join("etc/ployrix-gateway").exists());
        std::fs::remove_dir_all(&root).expect("clean");
    }

    /// What a killed run left is no obstacle, and a link in the file's
    /// place is not followed.
    #[cfg(unix)]
    #[test]
    fn a_lock_a_killed_run_left_is_taken_and_a_link_is_not() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp("lock-left");
        let h = under(&root);
        let file = h.path(LOCK);
        std::fs::create_dir_all(file.parent().expect("dir")).expect("dir");
        std::fs::write(&file, "upgrade, process 1").expect("left");
        let lock = h.lock("repair").expect("nobody holds it");
        let text = std::fs::read_to_string(&file).expect("read");
        assert!(text.starts_with("repair, process "), "{text}");
        drop(lock);
        drop(h.lock("repair").expect("a new file"));

        let lock = h.lock("repair").expect("a new file");
        let mode = std::fs::metadata(&file).expect("file").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "nobody else can hold it");
        drop(lock);
        let victim = root.join("victim");
        std::fs::write(&victim, "kept").expect("victim");
        std::os::unix::fs::symlink(&victim, &file).expect("link");
        let e = h.lock("repair").expect_err("a link");
        assert!(e.contains(LOCK), "{e}");
        assert_eq!(std::fs::read(&victim).expect("victim"), b"kept");
        std::fs::remove_dir_all(&root).expect("clean");
    }

    /// Many runs at once: never two at the same time, whenever one lets go
    /// and takes the file with it.
    #[test]
    fn two_runs_never_hold_the_lock_together() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let root = tmp("lock-race");
        std::fs::create_dir_all(root.join("etc/ployrix-gateway")).expect("dir");
        let (inside, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let h = under(&root);
                    for _ in 0..50 {
                        let _ = h.changed_by();
                        if let Ok(lock) = h.lock("race") {
                            assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0);
                            // Long enough for the others to try.
                            std::thread::sleep(std::time::Duration::from_micros(200));
                            done.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(inside.fetch_sub(1, Ordering::SeqCst), 1);
                            drop(lock);
                        }
                    }
                });
            }
        });
        assert!(done.load(Ordering::SeqCst) > 0);
        std::fs::remove_dir_all(&root).expect("clean");
    }

    #[test]
    fn host_paths_stay_under_the_root() {
        let h = Host {
            root: PathBuf::from("/tmp/root"),
            runner: Box::new(System),
            live: false,
        };
        assert_eq!(
            h.path("/etc/ployrix-gateway/gateway.json"),
            PathBuf::from("/tmp/root/etc/ployrix-gateway/gateway.json")
        );
        assert_eq!(format!("{h:?}"), "Host(/tmp/root, live=false)");
    }
}
