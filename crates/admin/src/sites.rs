//! Static sites the panel manages (`--sites-dir`): uploaded archives
//! become immutable releases, and a route serves one by pointing its
//! `static` root at it. Activation and rollback are therefore ordinary,
//! versioned configuration changes: the gateway switches roots atomically
//! when the new document is applied, and an older version brings the older
//! release back.
//!
//! Layout, all below the sites folder:
//!
//! ```text
//! <site>/releases/<id>/…        the files (read-only for the gateway)
//! <site>/releases/<id>.json     who uploaded it, when, sizes, SHA-256
//! <site>/releases/<id>.files    the content manifest: `<sha256> <size> <path>` per file
//! <site>/releases/<id>.digest   `sha256:<hex>` of the manifest (the content digest)
//! <site>/.staging-<id>/         an upload being unpacked
//! .deleted-<site>/, <site>/releases/.deleted-<id>/   being deleted
//! ```
//!
//! Unpacking is confined by file descriptor, never by path strings: each
//! folder is opened with `openat(O_NOFOLLOW | O_DIRECTORY)` below the
//! staging folder and each file is created with `O_CREAT | O_EXCL |
//! O_NOFOLLOW`. Archives may hold only regular files and folders: links,
//! hard links, devices, pipes, absolute names and `..` refuse the whole
//! upload. Files get mode 0640 and folders 0750 whatever the archive says
//! or the panel's umask is, and each is given the group of the folder it
//! is made in, explicitly on its own handle (the installer gives the sites
//! folder the gateway's group; no mode the panel sets carries a setgid
//! bit, which the admin unit's sandbox refuses): the gateway can read every release,
//! other accounts nothing, and nothing uploaded is executable; hidden names (`.env`, `.git`, macOS
//! `._*`) are left out, `.well-known` excepted. Sizes, counts, depth and
//! name lengths are bounded, and a release becomes visible only by renaming
//! its finished staging folder. A staging folder left by a crash is removed
//! when the panel starts.

use flate2::read::{DeflateDecoder, GzDecoder};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

/// The largest archive accepted.
pub const MAX_ARCHIVE: u64 = 256 << 20;
/// How long an archive may take to arrive: a sender that stalls gives its
/// upload slot back.
pub const UPLOAD_TIME: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// Uploads received and unpacked at once.
pub const UPLOADS_AT_ONCE: usize = 2;
/// Bytes of all files of one release together, unpacked.
pub const MAX_UNPACKED: u64 = 1 << 30;
/// Bytes of one file, unpacked.
pub const MAX_FILE: u64 = 256 << 20;
/// Files and folders in one release.
pub const MAX_ENTRIES: usize = 20_000;
/// Releases kept per site (delete old ones to upload more).
pub const MAX_RELEASES: usize = 20;
/// Sites in the folder.
pub const MAX_SITES: usize = 200;
const MAX_DEPTH: usize = 32;
const MAX_NAME: usize = 255;
const MAX_PATH: usize = 1_024;

/// A refused or failed operation, with a message for the operator.
#[derive(Debug, thiserror::Error)]
pub enum SiteError {
    /// The request itself is wrong (400): a bad name or archive.
    #[error("{0}")]
    Bad(String),
    /// Not found (404).
    #[error("{0}")]
    Missing(String),
    /// Refused in the current state (409): in use, limits reached.
    #[error("{0}")]
    Conflict(String),
    /// The disk has no room for it (507).
    #[error("{0}")]
    Full(String),
    /// The disk refused (500).
    #[error("{0}")]
    Io(String),
}

fn io_err(what: &str, e: impl std::fmt::Display) -> SiteError {
    SiteError::Io(format!("{what}: {e}"))
}

/// Bytes that may still be written below `dir`. Some of the disk is left
/// free, 512 MiB or a twentieth of a small one: the panel's database and
/// the gateway's logs are often on it too.
pub fn room(dir: &Path) -> u64 {
    let Ok(s) = rustix::fs::statvfs(dir) else {
        return u64::MAX;
    };
    let all = s.f_blocks.saturating_mul(s.f_frsize);
    let free = s.f_bavail.saturating_mul(s.f_frsize);
    free.saturating_sub((all / 20).min(512 << 20))
}

pub fn full() -> SiteError {
    SiteError::Full(
        "The disk has no room for this release; delete old releases or make room first.".into(),
    )
}

/// A site's name: lower-case letters, digits and `-`, 1-63 characters.
pub fn check_name(name: &str) -> Result<(), SiteError> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(SiteError::Bad(format!(
            "site name {name:?}: use 1-63 lower-case letters, digits and '-'"
        )))
    }
}

fn check_release_id(id: &str) -> Result<(), SiteError> {
    let ok = id.len() == 20
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(SiteError::Missing(format!("no release {id:?}")))
    }
}

/// What is recorded about a release.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Release {
    pub id: String,
    /// Unix seconds.
    pub created: i64,
    pub by: String,
    pub files: u64,
    pub bytes: u64,
    /// SHA-256 of the uploaded archive, hex.
    pub sha256: String,
    /// Archive entries left out: hidden names and the folder a single
    /// top-level folder was unpacked from.
    #[serde(default)]
    pub skipped: u64,
    /// The folder the archive was unpacked from when everything was in
    /// one top-level folder (`dist/`), else empty.
    #[serde(default)]
    pub stripped: String,
    /// The document root to give a `static` route.
    #[serde(default)]
    pub root: String,
    /// `sha256:<hex>` of the release's content manifest (`<id>.files`);
    /// empty for a release uploaded before manifests until a node needs it.
    #[serde(default)]
    pub content_digest: String,
}

/// A release's content manifest: what a node must hold to serve it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The canonical text: `<sha256-hex> <size> <path>\n` per file, sorted
    /// by path (bytes).
    pub text: Vec<u8>,
    /// `sha256:<hex>` of `text`.
    pub digest: String,
    /// Path (below the release root, `/`-separated) and size of each file.
    pub files: Vec<(String, u64)>,
}

/// `sha256:<hex>` of a manifest text.
pub fn content_digest(text: &[u8]) -> String {
    format!(
        "sha256:{}",
        hex::encode(ring::digest::digest(&ring::digest::SHA256, text))
    )
}

/// The manifest text of `files` (path, size, SHA-256 hex), sorted by path.
fn manifest_text(files: &mut [(String, u64, String)]) -> Vec<u8> {
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (path, size, sha) in files.iter() {
        out.push_str(&format!("{sha} {size} {path}\n"));
    }
    out.into_bytes()
}

/// Reads a manifest this panel wrote; `None` when it is damaged.
fn parse_own_manifest(text: &[u8]) -> Option<Vec<(String, u64)>> {
    let t = std::str::from_utf8(text).ok()?;
    let mut out = Vec::new();
    for line in t.strip_suffix('\n')?.split('\n') {
        let mut it = line.splitn(3, ' ');
        let (sha, size, path) = (it.next()?, it.next()?, it.next()?);
        if sha.len() != 64 {
            return None;
        }
        out.push((path.to_owned(), size.parse().ok()?));
    }
    Some(out)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Site {
    pub name: String,
    /// Newest first.
    pub releases: Vec<Release>,
}

/// The sites folder.
#[derive(Debug)]
pub struct Sites {
    dir: PathBuf,
    /// One change at a time (uploads, deletes).
    lock: tokio::sync::Mutex<()>,
    /// How long an archive may take to arrive.
    upload_time: std::time::Duration,
    /// Uploads received and unpacked at once.
    upload_slots: tokio::sync::Semaphore,
}

/// The release folder `id` of `site` below `dir`, as a route's root.
pub fn release_root(dir: &Path, site: &str, id: &str) -> PathBuf {
    dir.join(site).join("releases").join(id)
}

fn open_dir_at(parent: impl AsFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The group of the sites folder `root`: the only group [`share`] gives.
fn root_gid(root: impl AsFd) -> Result<u32, SiteError> {
    rustix::fs::fstat(root)
        .map(|st| st.st_gid)
        .map_err(|e| io_err("sites folder", e))
}

fn open_root(dir: &Path) -> Result<OwnedFd, SiteError> {
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err(&format!("open {}", dir.display()), e))
}

/// Mode of every folder the panel makes below the sites folder.
const DIR_MODE: Mode = Mode::RWXU.union(Mode::RGRP).union(Mode::XGRP);
/// Mode of every file the panel makes below the sites folder.
const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::RGRP);

/// Whether `raw` (an `st_mode`) is the mode [`share`] gives: [`FILE_MODE`]
/// for a file; [`DIR_MODE`] for a folder, with or without a setgid bit it
/// took over from a setgid parent (the kernel sets that one, the panel
/// never asks for it).
fn shared_mode(raw: rustix::fs::RawMode, dir: bool) -> bool {
    let m = Mode::from_raw_mode(raw);
    if dir {
        m.difference(Mode::SGID) == DIR_MODE
    } else {
        m == FILE_MODE
    }
}

/// `fchmod` as the admin unit's `RestrictSUIDSGID=yes` allows it: a mode
/// with the setuid or setgid bit is refused with `EPERM` here as it is by
/// systemd's seccomp filter, so a mode the sandbox refuses fails in every
/// test, not only on an installed host.
fn set_mode(fd: impl AsFd, mode: Mode) -> Result<(), Errno> {
    if mode.intersects(Mode::SUID | Mode::SGID) {
        return Err(Errno::PERM);
    }
    rustix::fs::fchmod(fd, mode)
}

/// Gives `fd` (a folder or file the panel made in `parent`) the group of
/// `parent`, which must be `gid` (the sites folder's group), and an
/// explicit mode, [`DIR_MODE`] or [`FILE_MODE`]. Set on the
/// open handle, so no link is followed, and set whatever the umask was: the
/// admin unit's `UMask=0077` would otherwise make releases unreadable for
/// the gateway. The group is set explicitly rather than taken over through
/// a setgid parent, and no mode carries a setuid or setgid bit: the admin
/// unit's `RestrictSUIDSGID=yes` refuses such a mode (`EPERM`). The unit
/// allows the `@chown` system calls for this when site uploads are on
/// (`~@privileged` alone refuses `fchown`).
///
/// A parent with another group than the sites folder is refused
/// (`EPERM`): the group is pinned, never copied from whatever group a
/// folder in the tree was given, so nothing below the sites folder is
/// handed to a group the gateway does not run as.
fn share(fd: impl AsFd, parent: impl AsFd, gid: u32, dir: bool) -> Result<(), Errno> {
    let p = rustix::fs::fstat(&parent)?;
    if p.st_gid != gid {
        tracing::warn!(
            found = p.st_gid,
            expected = gid,
            "refusing to share below a folder with another group than the sites folder"
        );
        return Err(Errno::PERM);
    }
    let st = rustix::fs::fstat(&fd)?;
    if st.st_gid != p.st_gid {
        rustix::fs::fchown(&fd, None, Some(rustix::fs::Gid::from_raw(p.st_gid)))?;
    }
    if !shared_mode(st.st_mode, dir) {
        set_mode(&fd, if dir { DIR_MODE } else { FILE_MODE })?;
    }
    Ok(())
}

/// Opens `name` below `parent`, creating it when missing, and gives it
/// the folder mode and group ([`share`]).
fn ensure_dir_at(parent: impl AsFd + Copy, name: &str, gid: u32) -> Result<OwnedFd, Errno> {
    make_dir_at(parent, name, gid).map(|(fd, _)| fd)
}

/// The same, and whether it was missing.
fn make_dir_at(parent: impl AsFd + Copy, name: &str, gid: u32) -> Result<(OwnedFd, bool), Errno> {
    let made = match rustix::fs::mkdirat(parent, name, DIR_MODE) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(e),
    };
    let fd = open_dir_at(parent, name)?;
    share(&fd, parent, gid, true)?;
    Ok((fd, made))
}

/// Gives what an earlier version wrote below `fd` (a release folder or
/// the releases folder) the modes and group [`share`] sets now, following
/// no link and skipping anything that is not a folder or a regular file.
/// A file with more than one link is skipped too: its other names may be
/// outside the release, and the gateway's group would read them as well.
/// A folder whose group is not `gid` (the sites folder's) is skipped with
/// a warning, with everything below it: [`share`] gives only that group.
fn reshare_tree(fd: &OwnedFd, gid: u32, depth: usize) -> Result<(), Errno> {
    if depth > MAX_DEPTH + 4 {
        return Err(Errno::LOOP);
    }
    let found = rustix::fs::fstat(fd)?.st_gid;
    if found != gid {
        tracing::warn!(
            found,
            expected = gid,
            "left unchanged in a release: a folder with another group than the sites folder"
        );
        return Ok(());
    }
    for (n, kind) in names_in(fd)? {
        match kind {
            FileType::Directory => {
                let sub = open_dir_at(fd, &n)?;
                share(&sub, fd, gid, true)?;
                reshare_tree(&sub, gid, depth + 1)?;
            }
            FileType::RegularFile => {
                let f = rustix::fs::openat(
                    fd,
                    n.as_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                let st = rustix::fs::fstat(&f)?;
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_nlink != 1
                {
                    tracing::warn!(
                        file = %n,
                        links = st.st_nlink,
                        "left unchanged in a release: not a regular file with one link"
                    );
                    continue;
                }
                share(&f, fd, gid, false)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether the folder `fd` (made in `parent`) lacks the group or mode
/// [`share`] gives.
fn unshared(fd: impl AsFd, parent: impl AsFd) -> bool {
    match (rustix::fs::fstat(&fd), rustix::fs::fstat(&parent)) {
        (Ok(st), Ok(p)) => st.st_gid != p.st_gid || !shared_mode(st.st_mode, true),
        _ => false,
    }
}

/// Removes `name` below `parent` and everything in it, following no link.
fn remove_tree(parent: impl AsFd, name: &str, depth: usize) -> Result<(), Errno> {
    let st = rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return rustix::fs::unlinkat(&parent, name, AtFlags::empty());
    }
    if depth > MAX_DEPTH + 4 {
        return Err(Errno::LOOP);
    }
    let fd = open_dir_at(&parent, name)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&fd)? {
        let entry = entry?;
        let n = entry.file_name().to_string_lossy().into_owned();
        if n != "." && n != ".." {
            names.push(n);
        }
    }
    for n in names {
        remove_tree(&fd, &n, depth + 1)?;
    }
    drop(fd);
    rustix::fs::unlinkat(&parent, name, AtFlags::REMOVEDIR)
}

/// What is being deleted is called this and its name.
const DELETED: &str = ".deleted-";

/// Gives `name` below `parent` the name of something that is being deleted:
/// that name.
fn set_aside(parent: impl AsFd, name: &str) -> Result<String, Errno> {
    let gone = format!("{DELETED}{name}");
    match remove_tree(&parent, &gone, 0) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e),
    }
    rustix::fs::renameat(&parent, name, &parent, gone.as_str())?;
    Ok(gone)
}

/// Removes what a crash left of deletions below `parent`.
fn finish_deletions(parent: impl AsFd) -> Result<(), Errno> {
    for (name, _) in names_in(&parent)? {
        if name.starts_with(DELETED) {
            remove_tree(&parent, &name, 0)?;
        }
    }
    Ok(())
}

fn names_in(fd: impl AsFd) -> Result<Vec<(String, FileType)>, Errno> {
    let mut out = Vec::new();
    for entry in Dir::read_from(&fd)? {
        let entry = entry?;
        let n = entry.file_name().to_string_lossy().into_owned();
        if n == "." || n == ".." {
            continue;
        }
        let st = rustix::fs::statat(&fd, n.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        out.push((n, FileType::from_raw_mode(st.st_mode)));
    }
    Ok(out)
}

/// A release id that sorts by upload time: `YYYYMMDD-HHMMSS-mmmR`
/// (milliseconds and one random hex digit), 20 characters.
fn new_id() -> String {
    let now = time::OffsetDateTime::now_utc();
    let mut rnd = [0u8; 1];
    let _ = getrandom::fill(&mut rnd);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}-{:03}{:x}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond(),
        rnd[0] & 0xf
    )
}

impl Sites {
    /// The sites folder: absolute, an existing folder reached without a
    /// link. Removes what a crash left (staging folders, records without
    /// their release).
    pub fn open(dir: &Path) -> Result<Self, String> {
        if !dir.is_absolute() {
            return Err(format!("--sites-dir {}: an absolute path", dir.display()));
        }
        let c = std::fs::canonicalize(dir)
            .map_err(|e| format!("--sites-dir {}: {e}", dir.display()))?;
        if c != dir {
            return Err(format!(
                "--sites-dir {}: give the real path {} (no link in it)",
                dir.display(),
                c.display()
            ));
        }
        if !c.is_dir() {
            return Err(format!("--sites-dir {}: not a folder", c.display()));
        }
        let s = Self {
            dir: c,
            lock: tokio::sync::Mutex::new(()),
            upload_time: UPLOAD_TIME,
            upload_slots: tokio::sync::Semaphore::new(UPLOADS_AT_ONCE),
        };
        s.recover().map_err(|e| format!("--sites-dir: {e}"))?;
        Ok(s)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How long an archive may take to arrive ([`UPLOAD_TIME`] unless
    /// [`Sites::with_upload_time`] set another).
    pub fn upload_time(&self) -> std::time::Duration {
        self.upload_time
    }

    /// A place among the uploads in progress, or `None` when there are
    /// [`UPLOADS_AT_ONCE`] already; given back when the permit is dropped.
    pub fn upload_slot(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.upload_slots.try_acquire().ok()
    }

    /// The same folder with another time allowed for an archive to arrive.
    pub fn with_upload_time(mut self, time: std::time::Duration) -> Self {
        self.upload_time = time;
        self
    }

    /// Removes staging folders and records whose release folder is gone.
    fn recover(&self) -> Result<(), SiteError> {
        let root = open_root(&self.dir)?;
        let gid = root_gid(&root)?;
        match remove_tree(&root, ".uploads", 0) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(io_err("remove unfinished uploads", e)),
        }
        finish_deletions(&root).map_err(|e| io_err("remove deleted sites", e))?;
        for (site, kind) in names_in(&root).map_err(|e| io_err("list sites", e))? {
            if kind != FileType::Directory || check_name(&site).is_err() {
                continue;
            }
            let Ok(sfd) = open_dir_at(&root, &site) else {
                continue;
            };
            // Releases written before folders and files got explicit modes
            // (under the panel's umask 0077) are made readable for the
            // gateway's group once; a tree already right is not walked.
            if unshared(&sfd, &root)
                || open_dir_at(&sfd, "releases").is_ok_and(|rfd| unshared(&rfd, &sfd))
            {
                let fixed = share(&sfd, &root, gid, true).and_then(|()| {
                    match open_dir_at(&sfd, "releases") {
                        Ok(rfd) => {
                            share(&rfd, &sfd, gid, true).and_then(|()| reshare_tree(&rfd, gid, 0))
                        }
                        Err(Errno::NOENT) => Ok(()),
                        Err(e) => Err(e),
                    }
                });
                if let Err(e) = fixed {
                    tracing::warn!(site = %site, error = %e, "the releases of this site could not be made readable for the gateway");
                }
            }
            for (n, _) in names_in(&sfd).map_err(|e| io_err("list", e))? {
                if n.starts_with(".staging-") {
                    tracing::warn!(site = %site, staging = %n, "removing an unfinished upload");
                    remove_tree(&sfd, &n, 0).map_err(|e| io_err("remove staging", e))?;
                }
            }
            if let Ok(rfd) = open_dir_at(&sfd, "releases") {
                finish_deletions(&rfd).map_err(|e| io_err("remove deleted releases", e))?;
                let entries = names_in(&rfd).map_err(|e| io_err("list releases", e))?;
                for (n, kind) in &entries {
                    let orphan = [".json", ".files", ".digest"]
                        .iter()
                        .find_map(|s| n.strip_suffix(s))
                        .is_some_and(|id| {
                            !entries
                                .iter()
                                .any(|(m, k)| m == id && *k == FileType::Directory)
                        });
                    if (orphan && *kind == FileType::RegularFile) || n.starts_with(".tmp-") {
                        let _ = rustix::fs::unlinkat(&rfd, n.as_str(), AtFlags::empty());
                    }
                }
            }
        }
        Ok(())
    }

    /// Every site with its releases, newest first.
    pub fn list(&self) -> Result<Vec<Site>, SiteError> {
        let root = open_root(&self.dir)?;
        let mut out = Vec::new();
        let mut names: Vec<String> = names_in(&root)
            .map_err(|e| io_err("list sites", e))?
            .into_iter()
            .filter(|(n, k)| *k == FileType::Directory && check_name(n).is_ok())
            .map(|(n, _)| n)
            .collect();
        names.sort();
        for name in names {
            out.push(Site {
                releases: self.releases(&name)?,
                name,
            });
        }
        Ok(out)
    }

    fn releases(&self, site: &str) -> Result<Vec<Release>, SiteError> {
        let root = open_root(&self.dir)?;
        let sfd = match open_dir_at(&root, site) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Err(SiteError::Missing(format!("no site {site:?}"))),
            Err(e) => return Err(io_err("open site", e)),
        };
        let rfd = match open_dir_at(&sfd, "releases") {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(Vec::new()),
            Err(e) => return Err(io_err("open releases", e)),
        };
        let mut out = Vec::new();
        for (n, kind) in names_in(&rfd).map_err(|e| io_err("list releases", e))? {
            if kind != FileType::Directory || check_release_id(&n).is_err() {
                continue;
            }
            let meta = rustix::fs::openat(
                &rfd,
                format!("{n}.json").as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()
            .and_then(|fd| {
                let mut s = String::new();
                File::from(fd).take(64 * 1024).read_to_string(&mut s).ok()?;
                serde_json::from_str::<Release>(&s).ok()
            });
            let mut r = meta.unwrap_or(Release {
                id: n.clone(),
                created: 0,
                by: String::new(),
                files: 0,
                bytes: 0,
                sha256: String::new(),
                skipped: 0,
                stripped: String::new(),
                root: String::new(),
                content_digest: String::new(),
            });
            if r.content_digest.is_empty()
                && let Some(d) = read_stamp(&rfd, &n)
            {
                r.content_digest = d;
            }
            r.id = n.clone();
            r.root = release_root(&self.dir, site, &n).display().to_string();
            out.push(r);
        }
        out.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(out)
    }

    /// The folder for a caller that others wait for: not after an upload
    /// that takes minutes to unpack.
    async fn soon(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, SiteError> {
        let soon = std::time::Duration::from_secs(2);
        let lock = tokio::time::timeout(soon, self.lock.lock()).await;
        lock.map_err(|_| {
            SiteError::Conflict("an upload is being unpacked; try again when it is done".into())
        })
    }

    /// How many sites there are.
    fn sites_in(&self, root: &OwnedFd) -> Result<usize, SiteError> {
        let all = names_in(root).map_err(|e| io_err("list sites", e))?;
        let sites = all
            .iter()
            .filter(|(n, k)| *k == FileType::Directory && check_name(n).is_ok());
        Ok(sites.count())
    }

    /// Creates an empty site.
    pub async fn create(&self, site: &str) -> Result<(), SiteError> {
        check_name(site)?;
        let _g = self.lock.lock().await;
        let root = open_root(&self.dir)?;
        let gid = root_gid(&root)?;
        let count = self.sites_in(&root)?;
        match rustix::fs::mkdirat(&root, site, DIR_MODE) {
            Ok(()) if count >= MAX_SITES => {
                let _ = rustix::fs::unlinkat(&root, site, AtFlags::REMOVEDIR);
                Err(SiteError::Conflict(format!(
                    "at most {MAX_SITES} sites; delete one first"
                )))
            }
            Ok(()) => {
                let shared = open_dir_at(&root, site).and_then(|fd| share(&fd, &root, gid, true));
                if let Err(e) = shared {
                    let _ = rustix::fs::unlinkat(&root, site, AtFlags::REMOVEDIR);
                    return Err(io_err("create site", e));
                }
                Ok(())
            }
            Err(Errno::EXIST) => Err(SiteError::Conflict(format!("site {site:?} exists"))),
            Err(e) => Err(io_err("create site", e)),
        }
    }

    /// Unpacks the archive in `archive` (a file the caller wrote and
    /// removes) as a new release of `site`, created if missing.
    pub async fn upload(&self, site: &str, archive: &Path, by: &str) -> Result<Release, SiteError> {
        check_name(site)?;
        let _g = self.lock.lock().await;
        let dir = self.dir.clone();
        let (site_s, by_s, archive) = (site.to_owned(), by.to_owned(), archive.to_owned());
        let (existing, new_site) = match self.releases(site) {
            Ok(r) => (r.len(), false),
            Err(SiteError::Missing(_)) => (0, true),
            Err(e) => return Err(e),
        };
        if new_site && self.sites_in(&open_root(&self.dir)?)? >= MAX_SITES {
            return Err(SiteError::Conflict(format!(
                "at most {MAX_SITES} sites; delete one first"
            )));
        }
        if existing >= MAX_RELEASES {
            return Err(SiteError::Conflict(format!(
                "site {site:?} has {MAX_RELEASES} releases; delete old ones first"
            )));
        }
        let done =
            tokio::task::spawn_blocking(move || unpack_release(&dir, &site_s, &archive, &by_s))
                .await
                .map_err(|e| io_err("unpack", e))?;
        // A refused first upload leaves no empty site behind. The lock is
        // held, so the folder holds nothing but what this call made.
        if done.is_err()
            && new_site
            && let Ok(fd) = open_root(&self.dir)
            && let Err(e) = remove_tree(&fd, site, 0)
        {
            tracing::warn!(site, error = %e, "the empty site of a refused upload could not be removed");
        }
        done
    }

    /// Deletes a release that `in_use` does not name.
    pub async fn delete_release(
        &self,
        site: &str,
        id: &str,
        in_use: impl Fn(&Path) -> bool,
    ) -> Result<(), SiteError> {
        check_name(site)?;
        check_release_id(id)?;
        let _g = self.soon().await?;
        let root = release_root(&self.dir, site, id);
        if in_use(&root) {
            return Err(SiteError::Conflict(format!(
                "release {id} is served by the running configuration; activate another release first"
            )));
        }
        let fd = open_root(&self.dir)?;
        let sfd =
            open_dir_at(&fd, site).map_err(|_| SiteError::Missing(format!("no site {site:?}")))?;
        let rfd = open_dir_at(&sfd, "releases")
            .map_err(|_| SiteError::Missing(format!("no release {id:?}")))?;
        match rustix::fs::statat(&rfd, id, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Err(SiteError::Missing(format!("no release {id:?}"))),
            Err(e) => return Err(io_err("release", e)),
            Ok(_) => {}
        }
        // Out of the way in one step: what a crash leaves of it is no
        // release that would get a new stamp.
        let gone = set_aside(&rfd, id).map_err(|e| io_err("remove release", e))?;
        for ext in ["digest", "files", "json"] {
            let _ = rustix::fs::unlinkat(&rfd, format!("{id}.{ext}").as_str(), AtFlags::empty());
        }
        remove_tree(&rfd, &gone, 0).map_err(|e| io_err("remove release", e))
    }

    /// Deletes a site with no release `in_use` names.
    pub async fn delete_site(
        &self,
        site: &str,
        in_use: impl Fn(&Path) -> bool,
    ) -> Result<(), SiteError> {
        check_name(site)?;
        let _g = self.soon().await?;
        let served = self.dir.join(site);
        if in_use(&served) {
            return Err(SiteError::Conflict(format!(
                "site {site:?} is served by the running configuration; remove its routes first"
            )));
        }
        let fd = open_root(&self.dir)?;
        match rustix::fs::statat(&fd, site, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Err(SiteError::Missing(format!("no site {site:?}"))),
            Err(e) => Err(io_err("site", e)),
            Ok(_) => set_aside(&fd, site)
                .and_then(|gone| remove_tree(&fd, &gone, 0))
                .map_err(|e| io_err("remove site", e)),
        }
    }
}

impl Sites {
    /// A route of `doc` whose root is in the sites folder but is not an
    /// existing release (deleted, or never uploaded): the gateway would
    /// serve nothing there, so the document is refused with this message.
    pub fn missing_release(&self, doc: &serde_json::Value) -> Option<String> {
        for r in doc["routes"].as_array().into_iter().flatten() {
            let Some(root) = r["action"]["root"].as_str() else {
                continue;
            };
            let p = Path::new(root);
            if !p.starts_with(&self.dir) {
                continue;
            }
            let rel: Vec<_> = p
                .strip_prefix(&self.dir)
                .map(|r| r.components().collect())
                .unwrap_or_default();
            let release = match rel.as_slice() {
                [site, std::path::Component::Normal(rs), id] if rs.to_str() == Some("releases") => {
                    let (site, id) = (
                        site.as_os_str().to_string_lossy(),
                        id.as_os_str().to_string_lossy(),
                    );
                    check_name(&site).is_ok()
                        && check_release_id(&id).is_ok()
                        && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
                }
                _ => false,
            };
            if !release {
                return Some(format!(
                    "route {}: {root} is not a release in the sites folder (deleted, or never uploaded); upload it again or choose an existing release",
                    r["id"].as_str().unwrap_or("")
                ));
            }
        }
        None
    }
}

/// Writes `name` in the releases folder: a temporary file, synced, renamed.
fn write_record(rfd: &OwnedFd, gid: u32, name: &str, bytes: &[u8]) -> Result<(), SiteError> {
    let tmp = format!(".tmp-{name}");
    let _ = rustix::fs::unlinkat(rfd, tmp.as_str(), AtFlags::empty());
    let fd = rustix::fs::openat(
        rfd,
        tmp.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FILE_MODE,
    )
    .map_err(|e| io_err(name, e))?;
    share(&fd, rfd, gid, false).map_err(|e| io_err(name, e))?;
    let mut f = File::from(fd);
    f.write_all(bytes).map_err(|e| io_err(name, e))?;
    f.sync_all().map_err(|e| io_err(name, e))?;
    rustix::fs::renameat(rfd, tmp.as_str(), rfd, name).map_err(|e| io_err(name, e))
}

/// Reads a small regular file below `fd` without following a link.
fn read_at(fd: impl AsFd, name: &str, limit: u64) -> Option<Vec<u8>> {
    let f = rustix::fs::openat(
        fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut v = Vec::new();
    File::from(f).take(limit).read_to_end(&mut v).ok()?;
    Some(v)
}

/// The content digest stamped beside a release (`<id>.digest`).
fn read_stamp(rfd: impl AsFd, id: &str) -> Option<String> {
    let v = read_at(rfd, &format!("{id}.digest"), 128)?;
    let s = String::from_utf8(v).ok()?.trim().to_owned();
    (s.starts_with("sha256:") && s.len() == 71).then_some(s)
}

/// Every regular file below `fd` (path, size, SHA-256), following no link;
/// anything else (a link, a device, a hidden name) is refused.
fn walk_release(
    fd: &OwnedFd,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, u64, String)>,
) -> Result<(), SiteError> {
    if depth > MAX_DEPTH {
        return Err(SiteError::Conflict("the release is too deep".into()));
    }
    for (n, kind) in names_in(fd).map_err(|e| io_err("read release", e))? {
        let path = if prefix.is_empty() {
            n.clone()
        } else {
            format!("{prefix}/{n}")
        };
        if (n.starts_with('.') && n != ".well-known")
            || n.contains('\\')
            || n.chars().any(char::is_control)
        {
            return Err(SiteError::Conflict(format!(
                "the release holds {path:?}, which a node cannot take"
            )));
        }
        match kind {
            FileType::Directory => {
                let sub = open_dir_at(fd, &n).map_err(|e| io_err("read release", e))?;
                walk_release(&sub, &path, depth + 1, out)?;
            }
            FileType::RegularFile => {
                let f = rustix::fs::openat(
                    fd,
                    n.as_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| io_err("read release", e))?;
                let mut f = File::from(f);
                let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
                let mut buf = vec![0u8; 64 * 1024];
                let mut size = 0u64;
                loop {
                    let k = f.read(&mut buf).map_err(|e| io_err("read release", e))?;
                    if k == 0 {
                        break;
                    }
                    size += k as u64;
                    ctx.update(&buf[..k]);
                }
                out.push((path, size, hex::encode(ctx.finish())));
            }
            _ => {
                return Err(SiteError::Conflict(format!(
                    "the release holds {path:?}, which is not a file or folder"
                )));
            }
        }
    }
    Ok(())
}

impl Sites {
    /// The release `(site, id)` a root names, when it is one in this folder.
    pub fn release_of(&self, root: &Path) -> Option<(String, String)> {
        let rel: Vec<_> = root.strip_prefix(&self.dir).ok()?.components().collect();
        match rel.as_slice() {
            [
                std::path::Component::Normal(site),
                std::path::Component::Normal(rs),
                std::path::Component::Normal(id),
            ] if rs.to_str() == Some("releases") => {
                let (site, id) = (site.to_str()?, id.to_str()?);
                (check_name(site).is_ok() && check_release_id(id).is_ok())
                    .then(|| (site.to_owned(), id.to_owned()))
            }
            _ => None,
        }
    }

    /// The releases of this folder `doc` serves, sorted, once each.
    pub fn needed_releases(&self, doc: &serde_json::Value) -> Vec<(String, String)> {
        let mut v: Vec<_> = served_roots(doc)
            .iter()
            .filter_map(|r| self.release_of(r))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// The content digest of a release when its manifest was made.
    pub fn stamped_digest(&self, site: &str, id: &str) -> Option<String> {
        check_name(site).ok()?;
        check_release_id(id).ok()?;
        let root = open_root(&self.dir).ok()?;
        let sfd = open_dir_at(&root, site).ok()?;
        let rfd = open_dir_at(&sfd, "releases").ok()?;
        read_stamp(&rfd, id)
    }

    /// The manifest of a release; made (and stamped) the first time for a
    /// release uploaded before manifests existed.
    pub async fn manifest(&self, site: &str, id: &str) -> Result<Manifest, SiteError> {
        check_name(site)?;
        check_release_id(id)?;
        self.manifest_or(site, id, true).await
    }

    /// Makes the manifests of those releases that have none. Changes of the
    /// configuration wait for the caller, so not after an upload that is
    /// being unpacked.
    pub async fn make_manifests(&self, releases: impl IntoIterator<Item = (String, String)>) {
        for (site, id) in releases {
            if let Err(e) = self.manifest(&site, &id).await {
                tracing::warn!(site, id, error = %e, "no content manifest for a served release");
                if matches!(e, SiteError::Conflict(_)) {
                    return;
                }
            }
        }
    }

    /// The stored manifest, read beside an upload that is unpacked; else one
    /// made now, and kept with `write`.
    async fn manifest_or(&self, site: &str, id: &str, write: bool) -> Result<Manifest, SiteError> {
        let dir = self.dir.clone();
        let (site, id) = (site.to_owned(), id.to_owned());
        let (d, s, i) = (dir.clone(), site.clone(), id.clone());
        let stored = tokio::task::spawn_blocking(move || {
            let site = open_dir_at(&open_root(&d).ok()?, &s).ok()?;
            let releases = open_dir_at(&site, "releases").ok()?;
            open_dir_at(&releases, &i).ok()?;
            stored_manifest(&releases, &i)
        });
        if let Ok(Some(m)) = stored.await {
            return Ok(m);
        }
        let _g = self.soon().await?;
        tokio::task::spawn_blocking(move || manifest_of(&dir, &site, &id, write))
            .await
            .map_err(|e| io_err("manifest", e))?
    }

    /// Whether [`Sites::manifest`] would succeed, writing nothing: the
    /// release exists and its files can be listed (a dry run's check).
    pub async fn check_manifest(&self, site: &str, id: &str) -> Result<(), SiteError> {
        check_name(site)?;
        check_release_id(id)?;
        self.manifest_or(site, id, false).await.map(drop)
    }

    /// Opens a file of a release for reading, following no link.
    pub fn open_file(&self, site: &str, id: &str, path: &str) -> Result<File, SiteError> {
        check_name(site)?;
        check_release_id(id)?;
        let parts = match entry_path(path)? {
            Some(p) if !p.is_empty() => p,
            _ => {
                return Err(SiteError::Bad(format!(
                    "{path:?} is not a file of a release"
                )));
            }
        };
        let missing = |e| SiteError::Missing(format!("{site}/{id}/{path}: {e}"));
        let root = open_root(&self.dir)?;
        let mut fd = open_dir_at(&root, site).map_err(missing)?;
        for p in ["releases", id] {
            fd = open_dir_at(&fd, p).map_err(missing)?;
        }
        let (name, folders) = parts.split_last().ok_or_else(|| missing(Errno::INVAL))?;
        for p in folders {
            fd = open_dir_at(&fd, p).map_err(missing)?;
        }
        let f = rustix::fs::openat(
            &fd,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(missing)?;
        Ok(File::from(f))
    }
}

/// The manifest beside a release, when its digest is the stamped one.
fn stored_manifest(releases: &OwnedFd, id: &str) -> Option<Manifest> {
    let text = read_at(releases, &format!("{id}.files"), 32 << 20)?;
    let digest = read_stamp(releases, id).filter(|d| *d == content_digest(&text))?;
    let files = parse_own_manifest(&text)?;
    Some(Manifest {
        text,
        digest,
        files,
    })
}

/// See [`Sites::manifest`] (called with the folder's lock held). With
/// `write` false a missing manifest is made in memory only.
fn manifest_of(dir: &Path, site: &str, id: &str, write: bool) -> Result<Manifest, SiteError> {
    let missing = || SiteError::Missing(format!("no release {site}/{id}"));
    let root = open_root(dir)?;
    let gid = root_gid(&root)?;
    let sfd = open_dir_at(&root, site).map_err(|_| missing())?;
    let rfd = open_dir_at(&sfd, "releases").map_err(|_| missing())?;
    let release = open_dir_at(&rfd, id).map_err(|_| missing())?;
    if let Some(m) = stored_manifest(&rfd, id) {
        return Ok(m);
    }
    let mut listed = Vec::new();
    walk_release(&release, "", 0, &mut listed)?;
    if listed.is_empty() {
        return Err(SiteError::Conflict(format!(
            "release {site}/{id} has no files"
        )));
    }
    let text = manifest_text(&mut listed);
    let digest = content_digest(&text);
    if !write {
        return Ok(Manifest {
            files: listed.into_iter().map(|(p, s, _)| (p, s)).collect(),
            text,
            digest,
        });
    }
    write_record(&rfd, gid, &format!("{id}.files"), &text)?;
    write_record(&rfd, gid, &format!("{id}.digest"), digest.as_bytes())?;
    // The record learns its digest too (best effort: the stamp is what counts).
    if let Some(v) = read_at(&rfd, &format!("{id}.json"), 64 * 1024)
        && let Ok(mut r) = serde_json::from_slice::<Release>(&v)
    {
        r.content_digest = digest.clone();
        if let Ok(t) = serde_json::to_vec_pretty(&r) {
            let _ = write_record(&rfd, gid, &format!("{id}.json"), &t);
        }
    }
    tracing::info!(
        site,
        id,
        files = listed.len(),
        "made the content manifest of an older release"
    );
    Ok(Manifest {
        files: listed.into_iter().map(|(p, s, _)| (p, s)).collect(),
        text,
        digest,
    })
}

/// Paths of the document roots `doc` serves (`static` and `php` routes).
pub fn served_roots(doc: &serde_json::Value) -> Vec<PathBuf> {
    doc["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["action"]["root"].as_str())
        .map(PathBuf::from)
        .collect()
}

/// Points `route` at the folder of a release. A static action keeps its other
/// settings. Any other goes, and with it what only an application's answers
/// can have: that is named in the answer. What protects the route stays, and
/// the gateway's rules say so where files cannot have it.
///
/// A route that sends its visitors away is refused: a redirect answers before
/// any file. The other name of a domain has the site's files behind its
/// redirect, though, and may have the new ones: the old release could never be
/// deleted otherwise.
pub fn serve_on(route: &mut serde_json::Value, root: &str) -> Result<Vec<&'static str>, String> {
    use serde_json::{Value, json};
    let has_files = route["action"]["type"] == "static";
    if !has_files && let Some((to, _)) = crate::topology::away(route) {
        return Err(format!(
            "redirects to {}; serve the release on the route it redirects to, or take the redirect off first",
            crate::client::sanitize(to)
        ));
    }
    let was_set = |v: Option<Value>| v.is_some_and(|v| !v.is_null());
    let mut gone = Vec::new();
    if !has_files && let Some(route) = route.as_object_mut() {
        route.insert("action".into(), json!({"type": "static"}));
        for name in ["retry", "mirror"] {
            if was_set(route.remove(name)) {
                gone.push(name);
            }
        }
        let middlewares = route.get_mut("middlewares").and_then(Value::as_object_mut);
        if let Some(mw) = middlewares
            && was_set(mw.remove("cache"))
        {
            gone.push("cache");
            // What is not there cannot be switched off either.
            if let Some(off) = mw.get_mut("disabled").and_then(Value::as_array_mut) {
                off.retain(|name| name != "cache");
                if off.is_empty() {
                    mw.remove("disabled");
                }
            }
        }
    }
    route["action"]["root"] = json!(root);
    Ok(gone)
}

/// What [`serve_release`] did besides.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Along {
    /// Settings taken off the route ([`serve_on`]).
    pub taken_off: Vec<&'static str>,
    /// The other routes that have the release now.
    pub routes: Vec<String>,
}

impl Along {
    /// What to say of it, and of the route `id` in the document as it is now.
    pub fn said(&self, doc: &serde_json::Value, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        if !self.taken_off.is_empty() {
            out.push(format!(
                "taken off the route, as only an application can have it: {}",
                self.taken_off.join(", ")
            ));
        }
        for other in &self.routes {
            out.push(format!(
                "route {other}, which redirects to it, has the release too"
            ));
        }
        let mut routes = doc["routes"].as_array().into_iter().flatten();
        let route = routes.find(|r| r["id"] == id);
        if let Some((to, _)) = route.and_then(crate::topology::away) {
            out.push(format!(
                "nobody gets these files there: its redirect to {} answers first",
                crate::client::sanitize(to)
            ));
        }
        out
    }
}

/// [`serve_on`] for the route `id` of a document, and for the other names of
/// its site: the routes that redirect to one of its hosts and have files
/// behind that, whichever folder they are in. The old release could never be
/// deleted otherwise. (The web panel does the same: `serveRelease`.)
pub fn serve_release(doc: &mut serde_json::Value, id: &str, root: &str) -> Result<Along, String> {
    let name = crate::client::sanitize(id);
    let route = || doc["routes"].as_array()?.iter().find(|r| r["id"] == id);
    let main = route().cloned().ok_or_else(|| format!("no route {name}"))?;
    let mut along = Along::default();
    for r in doc["routes"].as_array_mut().into_iter().flatten() {
        if r["id"] == id {
            along.taken_off = serve_on(r, root).map_err(|why| format!("route {name} {why}"))?;
        } else if r["action"]["type"] == "static"
            && r["action"]["root"] != root
            && is_other_name(r, &main)
        {
            r["action"]["root"] = serde_json::json!(root);
            along
                .routes
                .extend(r["id"].as_str().map(crate::client::sanitize));
        }
    }
    Ok(along)
}

/// Whether `route` has files behind a redirect to the site of the route
/// `main`, of the same tenant: to one of its hosts, or with the same folder.
pub(crate) fn is_other_name(route: &serde_json::Value, main: &serde_json::Value) -> bool {
    let Some((to, _)) = crate::topology::away(route) else {
        return false;
    };
    let host = to.split_once("://").map_or(to, |(_, rest)| rest);
    let host = match host.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => host,
    };
    let root = &route["action"]["root"];
    let mut hosts = main["hosts"].as_array().into_iter().flatten();
    root.is_string()
        && route["tenant"] == main["tenant"]
        && (*root == main["action"]["root"] || hosts.any(|h| h == host))
}

/// Unpacks `archive` into `<dir>/<site>/.staging-<id>`, then renames it to
/// `releases/<id>` with its record.
fn unpack_release(dir: &Path, site: &str, archive: &Path, by: &str) -> Result<Release, SiteError> {
    let root = open_root(dir)?;
    let gid = root_gid(&root)?;
    let sfd = ensure_dir_at(&root, site, gid).map_err(|e| io_err("site folder", e))?;
    let rfd = ensure_dir_at(&sfd, "releases", gid).map_err(|e| io_err("releases folder", e))?;
    // Uploads are serialized (`Sites::lock`): an id taken by an earlier
    // release, or not newer than the newest, is drawn again.
    let newest = names_in(&rfd)
        .map_err(|e| io_err("list releases", e))?
        .into_iter()
        .filter(|(n, k)| *k == FileType::Directory && check_release_id(n).is_ok())
        .map(|(n, _)| n)
        .max()
        .unwrap_or_default();
    let mut id = new_id();
    while id <= newest {
        std::thread::sleep(std::time::Duration::from_millis(1));
        id = new_id();
    }
    let staging = format!(".staging-{id}");
    rustix::fs::mkdirat(&sfd, staging.as_str(), DIR_MODE)
        .map_err(|e| io_err("staging folder", e))?;
    let result = (|| {
        let stage = open_dir_at(&sfd, &staging).map_err(|e| io_err("staging folder", e))?;
        share(&stage, &sfd, gid, true).map_err(|e| io_err("staging folder", e))?;
        let mut file = File::open(archive).map_err(|e| io_err("archive", e))?;
        let len = file.metadata().map_err(|e| io_err("archive", e))?.len();
        if len > MAX_ARCHIVE {
            return Err(SiteError::Bad(format!(
                "the archive is larger than {} MiB",
                MAX_ARCHIVE >> 20
            )));
        }
        let sha256 = {
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).map_err(|e| io_err("archive", e))?;
                if n == 0 {
                    break;
                }
                ctx.update(&buf[..n]);
            }
            hex::encode(ctx.finish())
        };
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err("archive", e))?;
        let mut head = [0u8; 512];
        let got = read_full(&mut file, &mut head).map_err(|e| io_err("archive", e))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err("archive", e))?;
        let mut w = Writer::new(stage, gid, room(dir));
        if got >= 2 && head[..2] == [0x1f, 0x8b] {
            read_tar(&mut GzDecoder::new(io::BufReader::new(file)), &mut w)?;
        } else if got >= 4 && head[..4] == *b"PK\x03\x04" {
            read_zip(&mut file, len, &mut w)?;
        } else if got == 512 && &head[257..262] == b"ustar" {
            read_tar(&mut io::BufReader::new(file), &mut w)?;
        } else {
            return Err(SiteError::Bad("not a .tar.gz, .tar or .zip archive".into()));
        }
        if w.files == 0 {
            return Err(SiteError::Bad("the archive has no files to serve".into()));
        }
        Ok((w, sha256))
    })();
    let (w, sha256) = match result {
        Ok(w) => w,
        Err(e) => {
            let _ = remove_tree(&sfd, &staging, 0);
            return Err(e);
        }
    };
    // Everything in one top-level folder (an archive of `dist/`): that
    // folder becomes the release.
    let stage = open_dir_at(&sfd, &staging).map_err(|e| io_err("staging folder", e))?;
    let top = names_in(&stage).map_err(|e| io_err("staging folder", e))?;
    let (from_fd, from_name, stripped) = match top.as_slice() {
        [(only, FileType::Directory)] if only != ".well-known" => {
            (stage, only.clone(), format!("{only}/"))
        }
        _ => {
            drop(stage);
            (
                sfd.try_clone().map_err(|e| io_err("site folder", e))?,
                staging.clone(),
                String::new(),
            )
        }
    };
    // The manifest lists paths below the release root: without the folder
    // that became the release.
    let mut listed: Vec<(String, u64, String)> = w
        .written
        .iter()
        .map(|(p, size, sha)| {
            let p = p.strip_prefix(stripped.as_str()).unwrap_or(p);
            (p.to_owned(), *size, sha.clone())
        })
        .collect();
    let manifest = manifest_text(&mut listed);
    let content = content_digest(&manifest);
    let release = Release {
        content_digest: content.clone(),
        id: id.clone(),
        created: time::OffsetDateTime::now_utc().unix_timestamp(),
        by: by.to_owned(),
        files: w.files,
        bytes: w.bytes,
        sha256,
        skipped: w.skipped,
        stripped,
        root: release_root(dir, site, &id).display().to_string(),
    };
    let finish = || -> Result<(), SiteError> {
        let tmp = format!(".tmp-{id}.json");
        let fd = rustix::fs::openat(
            &rfd,
            tmp.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FILE_MODE,
        )
        .map_err(|e| io_err("release record", e))?;
        share(&fd, &rfd, gid, false).map_err(|e| io_err("release record", e))?;
        let mut f = File::from(fd);
        let text = serde_json::to_vec_pretty(&release).map_err(|e| io_err("release record", e))?;
        f.write_all(&text)
            .map_err(|e| io_err("release record", e))?;
        f.sync_all().map_err(|e| io_err("release record", e))?;
        rustix::fs::renameat(&rfd, tmp.as_str(), &rfd, format!("{id}.json").as_str())
            .map_err(|e| io_err("release record", e))?;
        write_record(&rfd, gid, &format!("{id}.files"), &manifest)?;
        write_record(&rfd, gid, &format!("{id}.digest"), content.as_bytes())?;
        rustix::fs::renameat(&from_fd, from_name.as_str(), &rfd, id.as_str())
            .map_err(|e| io_err("activate release folder", e))?;
        let _ = rustix::fs::fsync(&rfd);
        Ok(())
    };
    let out = finish();
    drop(from_fd);
    let _ = remove_tree(&sfd, &staging, 0);
    match out {
        Ok(()) => Ok(release),
        Err(e) => {
            for ext in ["digest", "files", "json"] {
                let _ =
                    rustix::fs::unlinkat(&rfd, format!("{id}.{ext}").as_str(), AtFlags::empty());
            }
            Err(e)
        }
    }
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..])? {
            0 => break,
            n => got += n,
        }
    }
    Ok(got)
}

/// Writes the entries of one archive below the staging folder.
struct Writer {
    stage: OwnedFd,
    /// The sites folder's group, the only one [`share`] gives.
    gid: u32,
    files: u64,
    bytes: u64,
    entries: usize,
    /// Folders made, those an entry only names on its way included.
    folders: usize,
    /// Bytes of the archive passed, unpacked: files, headers and padding.
    passed: u64,
    /// Bytes the disk has room for.
    room: u64,
    skipped: u64,
    /// Each written file: path below the staging folder, size, SHA-256.
    written: Vec<(String, u64, String)>,
}

/// Hashes what passes through to the file.
struct Hashing<'a> {
    f: &'a mut File,
    ctx: ring::digest::Context,
}

impl Write for Hashing<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.f.write(buf)?;
        self.ctx.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

/// An archive entry's name, checked and split; `None`: left out (hidden).
fn entry_path(raw: &str) -> Result<Option<Vec<String>>, SiteError> {
    let bad = |why: &str| SiteError::Bad(format!("archive entry {raw:?}: {why}"));
    if raw.len() > MAX_PATH {
        return Err(bad("name too long"));
    }
    // The file macOS keeps a folder's icon in: metadata, like those below.
    if raw.rsplit('/').next() == Some("Icon\r") {
        return Ok(None);
    }
    // The gateways refuse such names, so no node would take the release.
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(bad("unsupported character in the name"));
    }
    if raw.starts_with('/') {
        return Err(bad("absolute names are refused"));
    }
    let mut parts = Vec::new();
    for c in raw.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(bad("'..' is refused")),
            c if c.len() > MAX_NAME => return Err(bad("a name part is too long")),
            c => parts.push(c.to_owned()),
        }
    }
    if parts.len() > MAX_DEPTH {
        return Err(bad("too deep"));
    }
    // Hidden names are never served; macOS metadata is not part of a site.
    if parts
        .iter()
        .any(|p| (p.starts_with('.') && p != ".well-known") || p == "__MACOSX")
    {
        return Ok(None);
    }
    Ok(Some(parts))
}

impl Writer {
    fn new(stage: OwnedFd, gid: u32, room: u64) -> Self {
        Self {
            stage,
            gid,
            files: 0,
            bytes: 0,
            entries: 0,
            folders: 0,
            passed: 0,
            room,
            skipped: 0,
            written: Vec::new(),
        }
    }

    fn count(&mut self) -> Result<(), SiteError> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            return Err(SiteError::Bad(format!(
                "more than {MAX_ENTRIES} files and folders"
            )));
        }
        Ok(())
    }

    /// Counts `n` bytes of the archive, whatever they are: a packed archive
    /// can hold thousands of millions of bytes of headers and nothing else.
    fn pass(&mut self, n: u64) -> Result<(), SiteError> {
        self.passed = self.passed.saturating_add(n);
        if self.passed > MAX_UNPACKED + MAX_UNPACKED / 4 {
            return Err(SiteError::Bad(format!(
                "the archive is larger than {} MiB unpacked",
                (MAX_UNPACKED + MAX_UNPACKED / 4) >> 20
            )));
        }
        Ok(())
    }

    /// Opens (creating) the folders of `parts`.
    fn folder(&mut self, parts: &[String]) -> Result<OwnedFd, SiteError> {
        let mut fd = self
            .stage
            .try_clone()
            .map_err(|e| io_err("staging folder", e))?;
        for p in parts {
            let made;
            (fd, made) = make_dir_at(&fd, p, self.gid).map_err(|e| match e {
                Errno::LOOP | Errno::NOTDIR => SiteError::Bad(format!(
                    "archive entry {}: a file and a folder share this name",
                    parts.join("/")
                )),
                e => io_err("create folder", e),
            })?;
            self.folders += usize::from(made);
            if self.folders > MAX_ENTRIES {
                return Err(SiteError::Bad(format!("more than {MAX_ENTRIES} folders")));
            }
        }
        Ok(fd)
    }

    fn dir(&mut self, raw: &str) -> Result<(), SiteError> {
        self.count()?;
        match entry_path(raw)? {
            None => self.skipped += 1,
            Some(parts) => {
                self.folder(&parts)?;
            }
        }
        Ok(())
    }

    /// Writes `size` bytes from `r` as the file `raw`. Reads exactly
    /// `size` bytes whether or not the entry is kept.
    fn file(&mut self, raw: &str, size: u64, r: &mut impl Read) -> Result<(), SiteError> {
        self.count()?;
        if size > MAX_FILE {
            return Err(SiteError::Bad(format!(
                "archive entry {raw:?}: larger than {} MiB",
                MAX_FILE >> 20
            )));
        }
        // Every entry counts, kept or left out: a left-out one is still
        // read (and inflated) in full.
        self.bytes += size;
        if self.bytes > MAX_UNPACKED {
            return Err(SiteError::Bad(format!(
                "the files are larger than {} MiB together",
                MAX_UNPACKED >> 20
            )));
        }
        // A file takes a block at least, a folder too.
        let made = (self.written.len() + self.folders) as u64;
        if self.bytes.saturating_add(made.saturating_mul(4_096)) > self.room {
            return Err(full());
        }
        let Some(parts) = entry_path(raw)? else {
            self.skipped += 1;
            io::copy(&mut r.take(size), &mut io::sink()).map_err(|e| io_err("archive", e))?;
            return Ok(());
        };
        let Some((name, folders)) = parts.split_last() else {
            return Err(SiteError::Bad(format!("archive entry {raw:?}: no name")));
        };
        let parent = self.folder(folders)?;
        let fd = rustix::fs::openat(
            &parent,
            name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FILE_MODE,
        )
        .map_err(|e| match e {
            Errno::EXIST => SiteError::Bad(format!("archive entry {raw:?}: listed twice")),
            e => io_err("create file", e),
        })?;
        share(&fd, &parent, self.gid, false).map_err(|e| io_err("create file", e))?;
        let mut f = File::from(fd);
        let mut h = Hashing {
            f: &mut f,
            ctx: ring::digest::Context::new(&ring::digest::SHA256),
        };
        let n = io::copy(&mut r.take(size), &mut h).map_err(|e| io_err("write file", e))?;
        if n != size {
            return Err(SiteError::Bad(format!(
                "archive entry {raw:?}: the archive ends early"
            )));
        }
        let sha = hex::encode(h.ctx.finish());
        f.sync_data().map_err(|e| io_err("write file", e))?;
        self.files += 1;
        self.written.push((parts.join("/"), size, sha));
        Ok(())
    }
}

fn octal(field: &[u8]) -> Result<u64, SiteError> {
    let s: String = field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| *b as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| SiteError::Bad("a damaged tar header".into()))
}

/// The `path` and `size` of a PAX extended header. Records are
/// `<length> <key>=<value>\n` with the length in bytes, and values may be
/// binary (macOS `tar` stores extended attributes as `SCHILY.xattr.*`), so
/// the block is read as bytes; only the two records used here must be UTF-8.
fn pax_records(mut rest: &[u8]) -> Result<(Option<String>, Option<u64>), SiteError> {
    let bad = |what: &str| SiteError::Bad(format!("a damaged tar extended header ({what})"));
    let (mut path, mut size) = (None, None);
    while !rest.is_empty() && rest[0] != 0 {
        let space = rest
            .iter()
            .position(|b| *b == b' ')
            .ok_or_else(|| bad("no record length"))?;
        let n: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| bad("record length"))?;
        if n <= space + 1 || n > rest.len() {
            return Err(bad("record length"));
        }
        let record = &rest[space + 1..n];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|b| *b == b'=') {
            let (key, value) = (&record[..eq], &record[eq + 1..]);
            match key {
                b"path" => {
                    let v = std::str::from_utf8(value).map_err(|_| bad("path is not UTF-8"))?;
                    path = Some(v.to_owned());
                }
                b"size" => {
                    let v = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                    size = Some(v.ok_or_else(|| bad("size"))?);
                }
                _ => {}
            }
        }
        rest = &rest[n..];
    }
    Ok((path, size))
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// A tar stream (ustar, pax and GNU long names): regular files and folders
/// only.
fn read_tar(r: &mut impl Read, w: &mut Writer) -> Result<(), SiteError> {
    let mut block = [0u8; 512];
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    loop {
        let got = read_full(r, &mut block).map_err(|e| io_err("archive", e))?;
        if got == 0 {
            return Ok(());
        }
        if got < 512 {
            return Err(SiteError::Bad("the tar archive ends early".into()));
        }
        if block.iter().all(|b| *b == 0) {
            return Ok(());
        }
        let sum = octal(&block[148..156])?;
        let actual: u64 = block
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if sum != actual {
            return Err(SiteError::Bad("a damaged tar header (checksum)".into()));
        }
        if block[124] & 0x80 != 0 {
            return Err(SiteError::Bad("a tar entry is too large".into()));
        }
        let size = octal(&block[124..136])?;
        let kind = block[156];
        // A forged size near u64::MAX must be refused, not wrap.
        let padded = size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or_else(|| SiteError::Bad("an archive entry has an impossible size".into()))?;
        w.pass(512)?;
        if matches!(kind, b'x' | b'g' | b'L') {
            w.pass(padded)?;
        }
        let mut data_read = |w_size: u64| -> Result<Vec<u8>, SiteError> {
            if w_size > 1 << 20 {
                return Err(SiteError::Bad("a tar extended header is too large".into()));
            }
            let mut v = vec![0u8; usize::try_from(padded).unwrap_or(0)];
            let n = read_full(r, &mut v).map_err(|e| io_err("archive", e))?;
            if n as u64 != padded {
                return Err(SiteError::Bad("the tar archive ends early".into()));
            }
            v.truncate(usize::try_from(w_size).unwrap_or(0));
            Ok(v)
        };
        match kind {
            b'x' => {
                let data = data_read(size)?;
                let (path, size) = pax_records(&data)?;
                if path.is_some() {
                    pax_path = path;
                }
                if size.is_some() {
                    pax_size = size;
                }
                continue;
            }
            b'g' => {
                data_read(size)?;
                continue;
            }
            b'L' => {
                let data = data_read(size)?;
                long_name = Some(cstr(&data));
                continue;
            }
            _ => {}
        }
        let name = pax_path.take().or(long_name.take()).unwrap_or_else(|| {
            let prefix = cstr(&block[345..500]);
            let base = cstr(&block[0..100]);
            if &block[257..262] == b"ustar" && !prefix.is_empty() {
                format!("{prefix}/{base}")
            } else {
                base
            }
        });
        let size = pax_size.take().unwrap_or(size);
        // A forged size near u64::MAX must be refused, not wrap.
        let padded = size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or_else(|| SiteError::Bad("an archive entry has an impossible size".into()))?;
        w.pass(padded)?;
        match kind {
            b'0' | 0 | b'7' => {
                w.file(&name, size, r)?;
                let pad = padded - size;
                io::copy(&mut r.take(pad), &mut io::sink()).map_err(|e| io_err("archive", e))?;
            }
            b'5' if size > 0 => {
                return Err(SiteError::Bad(format!(
                    "archive entry {name:?}: a folder with contents of its own"
                )));
            }
            b'5' => w.dir(&name)?,
            b'1' | b'2' => {
                return Err(SiteError::Bad(format!(
                    "archive entry {name:?}: links are refused"
                )));
            }
            _ => {
                return Err(SiteError::Bad(format!(
                    "archive entry {name:?}: only files and folders are accepted"
                )));
            }
        }
    }
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// A zip archive (stored or deflated, no zip64, no encryption): regular
/// files and folders only, each checked against its CRC-32.
fn read_zip(f: &mut File, len: u64, w: &mut Writer) -> Result<(), SiteError> {
    let bad = |why: &str| SiteError::Bad(format!("zip archive: {why}"));
    let tail_len = len.min(65_557);
    f.seek(SeekFrom::Start(len - tail_len))
        .map_err(|e| io_err("archive", e))?;
    let mut tail = vec![0u8; usize::try_from(tail_len).unwrap_or(0)];
    f.read_exact(&mut tail).map_err(|e| io_err("archive", e))?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| u32_at(&tail, i) == 0x0605_4b50)
        .ok_or_else(|| bad("no central directory"))?;
    let e = &tail[eocd..];
    if u16_at(e, 4) != 0 || u16_at(e, 6) != 0 {
        return Err(bad("split archives are not supported"));
    }
    let count = u16_at(e, 10);
    let cd_size = u32_at(e, 12);
    let cd_offset = u32_at(e, 16);
    if count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        return Err(bad("zip64 is not supported"));
    }
    if usize::from(count) > MAX_ENTRIES {
        return Err(SiteError::Bad(format!(
            "more than {MAX_ENTRIES} files and folders"
        )));
    }
    if u64::from(cd_offset) + u64::from(cd_size) > len {
        return Err(bad("damaged central directory"));
    }
    // 20,000 of the longest names there are; read into memory.
    if cd_size > 32 << 20 {
        return Err(bad("the central directory is too large"));
    }
    f.seek(SeekFrom::Start(u64::from(cd_offset)))
        .map_err(|e| io_err("archive", e))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).map_err(|e| io_err("archive", e))?;
    struct Entry {
        name: String,
        method: u16,
        crc: u32,
        comp: u64,
        size: u64,
        offset: u64,
        dir: bool,
    }
    let mut entries = Vec::with_capacity(usize::from(count));
    let mut i = 0usize;
    for _ in 0..count {
        if i + 46 > cd.len() || u32_at(&cd, i) != 0x0201_4b50 {
            return Err(bad("damaged central directory"));
        }
        let made_by = u16_at(&cd, i + 4) >> 8;
        let flags = u16_at(&cd, i + 8);
        let method = u16_at(&cd, i + 10);
        let crc = u32_at(&cd, i + 16);
        let comp = u32_at(&cd, i + 20);
        let size = u32_at(&cd, i + 24);
        let name_len = usize::from(u16_at(&cd, i + 28));
        let extra_len = usize::from(u16_at(&cd, i + 30));
        let comment_len = usize::from(u16_at(&cd, i + 32));
        let external = u32_at(&cd, i + 38);
        let offset = u32_at(&cd, i + 42);
        let end = i + 46 + name_len;
        if end > cd.len() {
            return Err(bad("damaged central directory"));
        }
        let name = String::from_utf8_lossy(&cd[i + 46..end]).into_owned();
        if flags & 1 != 0 {
            return Err(SiteError::Bad(format!("archive entry {name:?}: encrypted")));
        }
        if comp == 0xffff_ffff || size == 0xffff_ffff || offset == 0xffff_ffff {
            return Err(bad("zip64 is not supported"));
        }
        // Unix modes, when the archive was made on Unix.
        let mode = external >> 16;
        let kind = mode & 0o170_000;
        let dir = name.ends_with('/');
        if dir && size > 0 {
            return Err(SiteError::Bad(format!(
                "archive entry {name:?}: a folder with contents of its own"
            )));
        }
        if made_by == 3 && kind != 0 && kind != 0o100_000 && kind != 0o040_000 {
            return Err(SiteError::Bad(if kind == 0o120_000 {
                format!("archive entry {name:?}: links are refused")
            } else {
                format!("archive entry {name:?}: only files and folders are accepted")
            }));
        }
        if !dir && method != 0 && method != 8 {
            return Err(SiteError::Bad(format!(
                "archive entry {name:?}: compression method {method} is not supported"
            )));
        }
        entries.push(Entry {
            name,
            method,
            crc,
            comp: u64::from(comp),
            size: u64::from(size),
            offset: u64::from(offset),
            dir,
        });
        i = end + extra_len + comment_len;
    }
    for e in entries {
        if e.dir {
            w.dir(&e.name)?;
            continue;
        }
        let mut local = [0u8; 30];
        f.seek(SeekFrom::Start(e.offset))
            .map_err(|er| io_err("archive", er))?;
        f.read_exact(&mut local).map_err(|_| bad("damaged entry"))?;
        if u32_at(&local, 0) != 0x0403_4b50 {
            return Err(bad("damaged entry"));
        }
        let data = e.offset + 30 + u64::from(u16_at(&local, 26)) + u64::from(u16_at(&local, 28));
        if data + e.comp > len {
            return Err(bad("damaged entry"));
        }
        f.seek(SeekFrom::Start(data))
            .map_err(|er| io_err("archive", er))?;
        let raw = (&mut *f).take(e.comp);
        let mut checked = Crc32Reader::new(match e.method {
            0 => Box::new(raw) as Box<dyn Read + '_>,
            _ => Box::new(DeflateDecoder::new(raw)),
        });
        w.file(&e.name, e.size, &mut checked)?;
        // Nothing may follow the declared size, and the bytes must match.
        let mut extra = [0u8; 1];
        let more = checked.read(&mut extra).map_err(|_| bad("damaged entry"))?;
        if more != 0 || (entry_path(&e.name)?.is_some() && checked.crc() != e.crc) {
            return Err(SiteError::Bad(format!(
                "archive entry {:?}: its contents do not match its checksum",
                e.name
            )));
        }
    }
    Ok(())
}

struct Crc32Reader<R> {
    inner: R,
    crc: flate2::Crc,
}

impl<R: Read> Crc32Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            crc: flate2::Crc::new(),
        }
    }
    fn crc(&self) -> u32 {
        self.crc.sum()
    }
}

impl<R: Read> Read for Crc32Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.crc.update(&buf[..n]);
        Ok(n)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Nobody would get files that stand behind a redirect. Only a route that
    /// has some there already, as the other name of a domain, may change them.
    #[test]
    fn a_release_behind_a_redirect_takes_the_place_of_another_only() {
        use serde_json::json;
        let of = |action: serde_json::Value| {
            json!({"id": "r", "action": action,
                   "middlewares": {"redirect": {"to": "https://new.test"}, "compress": true}})
        };
        let mut other = of(json!({"type": "static", "root": "/srv/a", "fallback": "/i.html"}));
        assert_eq!(serve_on(&mut other, "/srv/b"), Ok(vec![]));
        assert_eq!(
            other,
            of(json!({"type": "static", "root": "/srv/b", "fallback": "/i.html"}))
        );
        for action in [
            json!({"type": "respond", "status": 404}),
            json!({"type": "forward", "upstream": "app"}),
            json!(null),
        ] {
            let mut route = of(action);
            let before = route.clone();
            let why = serve_on(&mut route, "/srv/b").unwrap_err();
            assert!(why.contains("redirects to https://new.test"), "{why}");
            assert_eq!(route, before);
        }
    }

    /// What protects a route is never taken off to make files possible.
    #[test]
    fn a_release_keeps_what_protects_its_route() {
        use serde_json::json;
        let mut protected = json!({
            "id": "r", "action": {"type": "forward", "upstream": "app"},
            "waf": {"mode": "detect"}, "retry": {"attempts": 2}, "mirror": null,
            "middlewares": {
                "basic_auth": [{"username": "u", "hash": "h"}], "ip_allowlist": ["10.0.0.0/8"],
                "api_key": {}, "cache": {"preset": "static"},
                "disabled": ["ip_allowlist", "cache"]}});
        assert_eq!(
            serve_on(&mut protected, "/srv/x"),
            Ok(vec!["retry", "cache"])
        );
        assert_eq!(
            protected,
            json!({
                "id": "r", "action": {"type": "static", "root": "/srv/x"},
                "waf": {"mode": "detect"},
                "middlewares": {
                    "basic_auth": [{"username": "u", "hash": "h"}],
                    "ip_allowlist": ["10.0.0.0/8"], "api_key": {},
                    "disabled": ["ip_allowlist"]}})
        );
        // The rules refuse by name what files cannot have.
        let of = |more: serde_json::Value| {
            let mut route = json!({"id": "r", "tenant": "t", "listeners": ["web"],
                "hosts": ["r.test"], "action": {"type": "forward", "upstream": "app"}});
            for (k, v) in more.as_object().expect("fields") {
                route[k] = v.clone();
            }
            serve_on(&mut route, "/srv/x").expect("served");
            let doc = json!({"version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "waf": {"address": "127.0.0.1:9000", "health_port": 9001},
                "routes": [route]});
            let cfg: ployrix_gateway_config::GatewayConfig =
                serde_json::from_value(doc).expect("document");
            cfg.validate().map_err(|e| e.to_string())
        };
        let why = of(json!({"waf": {"mode": "detect"}})).expect_err("waf");
        assert!(
            why.contains("only forward routes can go through the WAF"),
            "{why}"
        );
        let why = of(json!({"middlewares": {"api_key": {}}})).expect_err("sign-in");
        assert!(why.contains("API authentication needs a forward"), "{why}");
        assert_eq!(of(json!({"retry": {"attempts": 2}})), Ok(()));
    }

    /// A ustar entry (regular file `0`, folder `5`, symlink `2`, …).
    pub fn tar_entry(out: &mut Vec<u8>, name: &str, kind: u8, data: &[u8]) {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }

    pub fn tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (n, k, d) in entries {
            tar_entry(&mut v, n, *k, d);
        }
        v.extend_from_slice(&[0u8; 1024]);
        v
    }

    pub fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).expect("gz");
        e.finish().expect("gz")
    }

    /// A zip with stored entries; `mode` is the Unix mode (0: none).
    pub fn zip(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, mode, data) in entries {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&crc.sum().to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&[20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&crc.sum().to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&(mode << 16).to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> Tmp {
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).expect("random");
        let p = std::env::temp_dir().join(format!("pgw-sites-{tag}-{}", hex::encode(r)));
        std::fs::create_dir_all(&p).expect("tmp");
        Tmp(std::fs::canonicalize(&p).expect("canonical"))
    }

    async fn upload(
        s: &Sites,
        base: &Path,
        site: &str,
        bytes: &[u8],
    ) -> Result<Release, SiteError> {
        let f = base.join("upload.bin");
        std::fs::write(&f, bytes).expect("write");
        s.upload(site, &f, "alice").await
    }

    #[tokio::test]
    async fn a_release_is_unpacked_confined_and_listed() {
        let t = tmp("ok");
        let dir = t.0.join("sites");
        std::fs::create_dir(&dir).expect("dir");
        let s = Sites::open(&dir).expect("open");
        let archive = gz(&tar(&[
            ("dist/", b'5', b""),
            ("dist/index.html", b'0', b"<h1>hi</h1>"),
            ("dist/assets/app.js", b'0', b"x"),
            ("dist/.env", b'0', b"SECRET=1"),
            ("dist/.well-known/security.txt", b'0', b"c"),
        ]));
        let r = upload(&s, &t.0, "blog", &archive).await.expect("upload");
        assert_eq!((r.files, r.skipped, r.stripped.as_str()), (3, 1, "dist/"));
        assert_eq!(r.by, "alice");
        assert_eq!(r.sha256.len(), 64);
        let root = PathBuf::from(&r.root);
        assert_eq!(
            std::fs::read(root.join("index.html")).expect("index"),
            b"<h1>hi</h1>"
        );
        assert!(root.join(".well-known/security.txt").exists());
        assert!(!root.join(".env").exists(), "hidden files are left out");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(root.join("assets/app.js"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "never executable");
        let sites = s.list().expect("list");
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].releases[0], r);
        // No staging folder is left behind.
        let left: Vec<_> = std::fs::read_dir(dir.join("blog"))
            .expect("read")
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("releases")]);
    }

    fn mode_gid(p: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p).expect("meta");
        (m.mode() & 0o7777, m.gid())
    }

    /// A group this process may give a file other than `than`: another of
    /// its groups, or any as root. `None` when it has no other.
    fn other_group(than: u32) -> Option<u32> {
        if rustix::process::geteuid().is_root() {
            return Some(than.wrapping_add(1));
        }
        rustix::process::getgroups()
            .ok()?
            .into_iter()
            .map(rustix::fs::Gid::as_raw)
            .find(|g| *g != than)
    }

    fn chgrp(p: &Path, gid: u32) {
        std::os::unix::fs::lchown(p, None, Some(gid)).expect("chgrp");
    }

    /// Below a folder that has another group than the sites folder, nothing
    /// gets that group: [`share`] refuses, and the start-up walk leaves the
    /// folder and what is in it as they are, with a warning.
    #[test]
    fn only_the_sites_folders_group_is_ever_given() {
        use std::os::unix::fs::PermissionsExt;
        let t = tmp("group");
        let dir = t.0.join("sites");
        std::fs::create_dir_all(dir.join("docs/releases/r1/css")).expect("dir");
        let (_, gid) = mode_gid(&dir);
        let Some(other) = other_group(gid) else {
            eprintln!("skipped: this user has one group only");
            return;
        };
        let rel = dir.join("docs/releases/r1");
        for p in [rel.clone(), rel.join("css")] {
            chgrp(&p, other);
        }
        std::fs::write(rel.join("index.html"), b"hi").expect("file");
        std::fs::write(rel.join("css/site.css"), b"a").expect("file");
        for f in [rel.join("index.html"), rel.join("css/site.css")] {
            chgrp(&f, gid);
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }

        let parent = open_root(&rel).expect("open");
        let child = open_dir_at(&parent, "css").expect("open");
        assert_eq!(share(&child, &parent, gid, true), Err(Errno::PERM));
        let f = rustix::fs::openat(
            &parent,
            "index.html",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open");
        assert_eq!(share(&f, &parent, gid, false), Err(Errno::PERM));
        assert_eq!(mode_gid(&rel.join("index.html")), (0o600, gid));

        reshare_tree(&parent, gid, 0).expect("walk");
        for f in [rel.join("index.html"), rel.join("css/site.css")] {
            assert_eq!(mode_gid(&f), (0o600, gid), "{}", f.display());
        }
        assert_eq!(mode_gid(&rel.join("css")).1, other);
    }

    /// The folder modes [`share`] accepts: 0750, or 02750 when the kernel
    /// carried a setgid parent's bit over (Linux does, macOS does not).
    fn folder_mode(mode: u32) -> u32 {
        mode & !0o2000
    }

    /// In the installer's plain 0750 sites folder and in the setgid 2750
    /// one earlier installers made, every folder and file of a release gets
    /// the sites folder's group and 0750/0640, and no mode the panel sets
    /// asks for a setgid bit (the admin unit's `RestrictSUIDSGID=yes`
    /// refuses that with EPERM; [`set_mode`] refuses it the same way).
    #[tokio::test]
    async fn releases_are_readable_by_the_sites_folders_group_and_nobody_else() {
        use std::os::unix::fs::PermissionsExt;
        for (tag, sites_mode) in [("modes", 0o750), ("modes-sgid", 0o2750)] {
            let t = tmp(tag);
            let dir = t.0.join("sites");
            std::fs::create_dir(&dir).expect("dir");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(sites_mode))
                .expect("chmod");
            let (_, gid) = mode_gid(&dir);
            let s = Sites::open(&dir).expect("open");
            let archive = gz(&tar(&[
                ("index.html", b'0', b"<h1>hi</h1>"),
                ("assets/app.js", b'0', b"x"),
                ("deep/er/x.css", b'0', b"y"),
            ]));
            let r = upload(&s, &t.0, "docs", &archive).await.expect("upload");
            let root = PathBuf::from(&r.root);
            for d in [
                dir.join("docs"),
                dir.join("docs/releases"),
                root.clone(),
                root.join("assets"),
                root.join("deep/er"),
            ] {
                let (m, g) = mode_gid(&d);
                assert_eq!((folder_mode(m), g), (0o750, gid), "{}", d.display());
            }
            let rel = dir.join("docs/releases");
            for f in [
                root.join("index.html"),
                root.join("assets/app.js"),
                rel.join(format!("{}.json", r.id)),
                rel.join(format!("{}.files", r.id)),
                rel.join(format!("{}.digest", r.id)),
            ] {
                assert_eq!(mode_gid(&f), (0o640, gid), "{}", f.display());
            }
            s.create("empty").await.expect("create");
            let (m, g) = mode_gid(&dir.join("empty"));
            assert_eq!((folder_mode(m), g), (0o750, gid));
            // Opened again (the start-up check), nothing is changed or refused.
            Sites::open(&dir).expect("open again");
            assert_eq!(mode_gid(&dir.join("empty")), (m, g));
        }
    }

    #[test]
    fn no_mode_with_a_setuid_or_setgid_bit_is_set() {
        let t = tmp("setmode");
        let f = File::create(t.0.join("f")).expect("file");
        for m in [Mode::SGID, Mode::SUID] {
            assert_eq!(set_mode(&f, DIR_MODE | m), Err(Errno::PERM));
        }
        assert_eq!(set_mode(&f, FILE_MODE), Ok(()));
    }

    /// A file of an old release with a second link (here to a private file
    /// outside the sites folder) keeps its mode and group: changing them
    /// would let the gateway's group read the other name too.
    #[tokio::test]
    async fn a_hard_linked_file_in_an_old_release_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let t = tmp("hardlink");
        let dir = t.0.join("sites");
        let root = dir.join("docs/releases/20260101-000000-0001");
        std::fs::create_dir_all(&root).expect("dir");
        let private = t.0.join("private");
        std::fs::write(&private, b"secret").expect("file");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::fs::hard_link(&private, root.join("linked.html")).expect("link");
        std::fs::write(root.join("index.html"), b"hi").expect("file");
        std::fs::set_permissions(
            root.join("index.html"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let before = mode_gid(&private);
        Sites::open(&dir).expect("open");
        assert_eq!(mode_gid(&private), before, "the other link is untouched");
        assert_eq!(mode_gid(&root.join("index.html")).0, 0o640);
    }

    #[tokio::test]
    async fn releases_written_under_a_private_umask_are_made_readable_when_the_panel_starts() {
        use std::os::unix::fs::PermissionsExt;
        let t = tmp("umask");
        let dir = t.0.join("sites");
        let root = dir.join("docs/releases/20260101-000000-0001");
        std::fs::create_dir_all(root.join("css")).expect("dir");
        std::fs::write(root.join("index.html"), b"hi").expect("file");
        std::fs::write(root.join("css/site.css"), b"a").expect("file");
        std::os::unix::fs::symlink("/etc/passwd", root.join("css/link")).expect("link");
        // What the panel's `UMask=0077` made of them before.
        for d in [
            dir.join("docs"),
            dir.join("docs/releases"),
            root.clone(),
            root.join("css"),
        ] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        for f in [root.join("index.html"), root.join("css/site.css")] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let (_, gid) = mode_gid(&dir);
        Sites::open(&dir).expect("open");
        for d in [
            dir.join("docs"),
            dir.join("docs/releases"),
            root.clone(),
            root.join("css"),
        ] {
            assert_eq!(mode_gid(&d).0, 0o750, "{}", d.display());
        }
        for f in [root.join("index.html"), root.join("css/site.css")] {
            assert_eq!(mode_gid(&f), (0o640, gid), "{}", f.display());
        }
        let passwd = std::fs::metadata("/etc/passwd")
            .expect("passwd")
            .permissions()
            .mode();
        assert!(
            std::fs::symlink_metadata(root.join("css/link"))
                .expect("link")
                .file_type()
                .is_symlink()
                && std::fs::metadata("/etc/passwd")
                    .expect("passwd")
                    .permissions()
                    .mode()
                    == passwd,
            "a link is neither followed nor changed"
        );
    }

    /// One PAX record: `<length> <key>=<value>\n`, the length counting itself.
    fn pax(key: &str, value: &[u8]) -> Vec<u8> {
        let body = [key.as_bytes(), b"=", value, b"\n"].concat();
        let mut n = body.len() + 2;
        while format!("{n} ").len() + body.len() != n {
            n += 1;
        }
        [format!("{n} ").as_bytes(), &body].concat()
    }

    #[tokio::test]
    async fn macos_tar_archives_with_binary_attributes_are_accepted() {
        // macOS `tar` adds extended attributes as raw bytes; they are not
        // UTF-8 and must neither break the record lengths nor panic.
        let t = tmp("pax");
        let dir = t.0.join("sites");
        std::fs::create_dir(&dir).expect("dir");
        let s = Sites::open(&dir).expect("open");
        let xattr = [0xff, 0xfe, 0x00, 0x80, b'\n', b' ', 0xc3];
        let header = [
            pax("SCHILY.xattr.com.apple.provenance", &xattr),
            pax("path", "dist/ünïcode.html".as_bytes()),
        ]
        .concat();
        let archive = gz(&tar(&[
            ("PaxHeader/x", b'x', &header),
            ("ignored-name", b'0', b"<p>pax</p>"),
            ("dist/index.html", b'0', b"<h1>hi</h1>"),
        ]));
        let r = upload(&s, &t.0, "mac", &archive).await.expect("upload");
        let root = PathBuf::from(&r.root);
        assert_eq!(
            std::fs::read(root.join("ünïcode.html")).expect("pax path"),
            b"<p>pax</p>"
        );
        assert!(root.join("index.html").exists());

        // A damaged record length is refused, never sliced.
        for broken in [
            &b"99 path=x\n"[..],
            b"x path=y\n",
            b"3 path=y\n",
            b"no-space",
        ] {
            let archive = tar(&[("PaxHeader/x", b'x', broken), ("a.html", b'0', b"x")]);
            let e = upload(&s, &t.0, "broken", &archive).await.unwrap_err();
            assert!(e.to_string().contains("extended header"), "{e}");
        }
        // A path that is not UTF-8 is refused.
        let archive = tar(&[
            ("PaxHeader/x", b'x', &pax("path", &[b'a', 0xff])),
            ("a.html", b'0', b"x"),
        ]);
        assert!(upload(&s, &t.0, "broken", &archive).await.is_err());
    }

    #[test]
    fn pax_records_never_panic_on_arbitrary_bytes() {
        // Release builds abort on a panic: no input may cause one.
        let mut seed = [0u8; 4096];
        for round in 0..2000 {
            getrandom::fill(&mut seed).expect("random");
            let len = usize::from(seed[0]) * 16 % seed.len();
            let mut data = seed[1..=len.max(1)].to_vec();
            if round % 2 == 0 {
                // Plausible shapes: a length prefix and a key.
                let n = usize::from(seed[1]) % 80;
                data = [format!("{n} path=").as_bytes(), &data].concat();
            }
            let _ = pax_records(&data);
        }
    }

    #[tokio::test]
    async fn dangerous_archives_are_refused_and_leave_nothing() {
        let t = tmp("bad");
        let dir = t.0.join("sites");
        std::fs::create_dir(&dir).expect("dir");
        let s = Sites::open(&dir).expect("open");
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (tar(&[("../escape.html", b'0', b"x")]), "'..'"),
            (tar(&[("/etc/passwd", b'0', b"x")]), "absolute"),
            (tar(&[("a/link", b'2', b"")]), "links"),
            (tar(&[("a/hard", b'1', b"")]), "links"),
            (tar(&[("dev", b'3', b"")]), "only files"),
            (tar(&[("fifo", b'6', b"")]), "only files"),
            (tar(&[("a", b'0', b"1"), ("a", b'0', b"2")]), "twice"),
            (tar(&[("a", b'0', b"1"), ("a/b", b'0', b"2")]), "share"),
            (
                zip(&[("ok.html", 0o100_644, b"x"), ("l", 0o120_777, b"/etc")]),
                "links",
            ),
            (zip(&[("../x", 0o100_644, b"x")]), "'..'"),
            (b"not an archive at all".to_vec(), "not a .tar.gz"),
            (tar(&[(".env", b'0', b"x")]), "no files"),
        ];
        for (bytes, why) in cases {
            let e = upload(&s, &t.0, "site", &bytes)
                .await
                .expect_err(why)
                .to_string();
            assert!(e.contains(why), "{why}: {e}");
            assert!(!t.0.join("escape.html").exists());
            // A refused first upload leaves no site, staging or not.
            assert!(
                !dir.join("site").exists(),
                "{why}: an empty site left behind"
            );
        }
        assert!(s.list().expect("list").is_empty());

        // A refused upload to a site that has releases removes nothing.
        let good = tar(&[("index.html", b'0', b"ok")]);
        let kept = upload(&s, &t.0, "site", &good).await.expect("upload");
        let bad = tar(&[("../escape.html", b'0', b"x")]);
        assert!(upload(&s, &t.0, "site", &bad).await.is_err());
        assert!(PathBuf::from(&kept.root).join("index.html").exists());
        assert_eq!(s.list().expect("list")[0].releases.len(), 1);
        let staging = std::fs::read_dir(dir.join("site"))
            .expect("read")
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with(".staging"));
        assert!(!staging, "staging left behind");
    }

    #[tokio::test]
    async fn zip_uploads_are_checked_against_their_crc() {
        let t = tmp("zip");
        let dir = t.0.join("sites");
        std::fs::create_dir(&dir).expect("dir");
        let s = Sites::open(&dir).expect("open");
        let good = zip(&[
            ("index.html", 0o100_644, b"<p>z</p>"),
            ("img/", 0o040_755, b""),
            ("img/a.png", 0, b"png"),
        ]);
        let r = upload(&s, &t.0, "z", &good).await.expect("zip");
        assert_eq!(r.files, 2);
        let mut broken = good.clone();
        let at = broken
            .windows(8)
            .position(|w| w == b"<p>z</p>")
            .expect("data");
        broken[at] = b'X';
        let e = upload(&s, &t.0, "z", &broken)
            .await
            .expect_err("crc")
            .to_string();
        assert!(e.contains("checksum"), "{e}");
        assert_eq!(s.list().expect("list")[0].releases.len(), 1);
    }

    #[tokio::test]
    async fn a_crash_leftover_is_removed_and_served_releases_are_kept() {
        let t = tmp("crash");
        let dir = t.0.join("sites");
        std::fs::create_dir_all(dir.join("x/.staging-20260101-000000-abcd/deep")).expect("dir");
        std::fs::create_dir_all(dir.join("x/releases")).expect("dir");
        std::fs::write(dir.join("x/releases/20260101-000000-ffff.json"), b"{}").expect("orphan");
        let s = Sites::open(&dir).expect("open");
        assert!(!dir.join("x/.staging-20260101-000000-abcd").exists());
        assert!(!dir.join("x/releases/20260101-000000-ffff.json").exists());
        let r = upload(&s, &t.0, "x", &tar(&[("i.html", b'0', b"1")]))
            .await
            .expect("upload");
        let root = PathBuf::from(&r.root);
        let e = s
            .delete_release("x", &r.id, |p| p == root)
            .await
            .expect_err("in use");
        assert!(matches!(e, SiteError::Conflict(_)));
        let e = s
            .delete_site("x", |p| root.starts_with(p))
            .await
            .expect_err("in use");
        assert!(matches!(e, SiteError::Conflict(_)));
        // An upload being unpacked: those who hold up others do not wait.
        let unpacking = s.lock.lock().await;
        let e = s.delete_release("x", &r.id, |_| false).await;
        assert!(matches!(e, Err(SiteError::Conflict(_))), "{e:?}");
        let e = s.delete_site("x", |_| false).await;
        assert!(matches!(e, Err(SiteError::Conflict(_))), "{e:?}");
        assert!(s.manifest("x", &r.id).await.is_ok(), "read all the same");
        assert!(s.check_manifest("x", &r.id).await.is_ok());
        let releases = dir.join("x/releases");
        let stamp = releases.join(format!("{}.digest", r.id));
        std::fs::remove_file(&stamp).expect("stamp");
        let e = s.check_manifest("x", &r.id).await;
        assert!(matches!(e, Err(SiteError::Conflict(_))), "{e:?}");
        let e = s.manifest("x", &r.id).await;
        assert!(matches!(e, Err(SiteError::Conflict(_))), "{e:?}");
        s.make_manifests([("x".to_owned(), r.id.clone())]).await;
        drop(unpacking);
        s.check_manifest("x", &r.id).await.expect("can be made");
        assert!(!stamp.exists(), "only looked at");
        s.make_manifests([("x".to_owned(), r.id.clone())]).await;
        assert!(stamp.exists());

        // Stopped in the middle of deleting: what is left is no release, and
        // goes when the panel starts. So does a site's.
        let gone = releases.join(format!(".deleted-{}", r.id));
        std::fs::rename(&root, &gone).expect("rename");
        assert!(s.releases("x").expect("list").is_empty());
        assert!(s.manifest("x", &r.id).await.is_err());
        std::fs::create_dir_all(dir.join(".deleted-y/releases/deep")).expect("dir");
        let names = |s: &Sites| -> Vec<_> {
            let all = s.list().expect("list").into_iter();
            all.map(|site| site.name).collect()
        };
        assert_eq!(names(&s), ["x"]);
        let s = Sites::open(&dir).expect("open again");
        assert!(!gone.exists() && !dir.join(".deleted-y").exists());
        assert!(!stamp.exists(), "nor its records");

        let archive = tar(&[("index.html", b'0', b"again")]);
        let r = upload(&s, &t.0, "x", &archive).await.expect("upload");
        // Left by a deletion that failed.
        let gone = releases.join(format!(".deleted-{}", r.id));
        std::fs::create_dir_all(gone.join("a")).expect("dir");
        s.delete_release("x", &r.id, |_| false)
            .await
            .expect("delete");
        assert!(!PathBuf::from(&r.root).exists() && !gone.exists());
        assert!(
            names_in(open_root(&releases).expect("dir"))
                .expect("names")
                .is_empty()
        );
        s.delete_site("x", |_| false).await.expect("delete site");
        assert!(s.list().expect("list").is_empty());
    }

    #[tokio::test]
    async fn releases_get_a_manifest_now_or_when_first_needed() {
        let t = tmp("manifest");
        let dir = t.0.join("sites");
        std::fs::create_dir(&dir).expect("dir");
        let s = Sites::open(&dir).expect("open");
        let archive = tar(&[
            ("dist/", b'5', b""),
            ("dist/z.html", b'0', b"zz"),
            ("dist/a/b.css", b'0', b"b"),
            ("dist/.env", b'0', b"SECRET"),
        ]);
        let r = upload(&s, &t.0, "m", &archive).await.expect("upload");
        let rel = dir.join("m/releases");
        let text = std::fs::read(rel.join(format!("{}.files", r.id))).expect("manifest");
        let sha = |b: &[u8]| hex::encode(ring::digest::digest(&ring::digest::SHA256, b));
        // Sorted, below the release root (`dist/` stripped), hidden names left out.
        assert_eq!(
            String::from_utf8(text.clone()).expect("utf-8"),
            format!("{} 1 a/b.css\n{} 2 z.html\n", sha(b"b"), sha(b"zz"))
        );
        assert_eq!(r.content_digest, content_digest(&text));
        assert_eq!(s.stamped_digest("m", &r.id), Some(r.content_digest.clone()));
        let m = s.manifest("m", &r.id).await.expect("manifest");
        assert_eq!(
            (m.digest.as_str(), m.files.len()),
            (r.content_digest.as_str(), 2)
        );

        // A release from before manifests: made from its files, the same.
        for ext in ["files", "digest"] {
            std::fs::remove_file(rel.join(format!("{}.{ext}", r.id))).expect("rm");
        }
        assert_eq!(s.stamped_digest("m", &r.id), None);
        let again = s.manifest("m", &r.id).await.expect("made");
        assert_eq!(again, m);
        assert_eq!(s.stamped_digest("m", &r.id), Some(m.digest.clone()));
        // A link inside a release is never followed into a manifest.
        let root = PathBuf::from(&r.root);
        std::os::unix::fs::symlink("/etc/passwd", root.join("link")).expect("link");
        std::fs::remove_file(rel.join(format!("{}.digest", r.id))).expect("rm");
        assert!(s.manifest("m", &r.id).await.is_err());
        // Files open below the release only, without links.
        assert!(s.open_file("m", &r.id, "a/b.css").is_ok());
        assert!(s.open_file("m", &r.id, "link").is_err());
        assert!(s.open_file("m", &r.id, "../../x").is_err());
        // Needed releases come from roots in the folder only.
        let doc = serde_json::json!({"routes": [
            {"action": {"type": "static", "root": r.root}},
            {"action": {"type": "static", "root": "/var/www"}},
            {"action": {"type": "static", "root": r.root}}
        ]});
        assert_eq!(
            s.needed_releases(&doc),
            vec![("m".to_owned(), r.id.clone())]
        );
    }

    #[test]
    fn names_and_paths() {
        assert!(check_name("blog-2").is_ok());
        for n in ["", "-a", "Blog", "a/b", "a.b", &"a".repeat(64)] {
            assert!(check_name(n).is_err(), "{n}");
        }
        assert_eq!(
            entry_path("./a//b/").expect("ok"),
            Some(vec!["a".into(), "b".into()])
        );
        assert_eq!(entry_path("a/.git/config").expect("ok"), None);
        assert_eq!(entry_path("__MACOSX/._a").expect("ok"), None);
        assert!(entry_path("a/../../b").is_err());
        assert!(entry_path("a\\b").is_err());
        // What macOS puts in a folder with an icon; nothing else of the kind.
        assert_eq!(entry_path("dist/Icon\r").expect("ok"), None);
        for bad in ["a\nb", "a\0", "x\u{1b}[2J", "Icon\r/x", "a\u{85}"] {
            assert!(entry_path(bad).is_err(), "{bad:?}");
        }
    }

    fn writer(t: &Tmp, room: u64) -> Writer {
        let stage = open_root(&t.0).expect("folder");
        let gid = root_gid(&stage).expect("group");
        Writer::new(stage, gid, room)
    }

    #[test]
    fn everything_in_an_archive_counts() {
        let t = tmp("counts");
        let read = |w: &mut Writer, a: &[u8]| read_tar(&mut &a[..], w).map_err(|e| e.to_string());
        // Headers alone, with nothing to unpack.
        for kind in *b"gxL" {
            let one = (0..40).map(|_| ("h", kind, &b""[..])).collect::<Vec<_>>();
            let mut w = writer(&t, u64::MAX);
            w.passed = MAX_UNPACKED + MAX_UNPACKED / 4 - 20 * 512;
            let e = read(&mut w, &tar(&one)).expect_err("too large");
            assert!(e.contains("larger than"), "{e}");
            assert_eq!(w.files, 0);
        }
        // Folders nobody listed.
        let mut w = writer(&t, u64::MAX);
        w.folders = MAX_ENTRIES - 5;
        assert!(read(&mut w, &tar(&[("a/b/c/x", b'0', b"1")])).is_ok());
        assert!(read(&mut w, &tar(&[("a/b/c/y", b'0', b"1")])).is_ok());
        assert_eq!(w.folders, MAX_ENTRIES - 2, "each once");
        let e = read(&mut w, &tar(&[("1/2/3/4/x", b'0', b"1")])).expect_err("too many");
        assert!(e.contains("folders"), "{e}");
        // Folders with contents.
        let mut w = writer(&t, u64::MAX);
        let e = read(&mut w, &tar(&[("d/", b'5', b"data")])).expect_err("contents");
        assert!(e.contains("contents of its own"), "{e}");
        // A full disk.
        let mut w = writer(&t, 8_192);
        assert!(read(&mut w, &tar(&[("f1", b'0', b"1")])).is_ok());
        let all = [("f2", b'0', &b"1"[..]), ("f3", b'0', b"1")];
        let e = read(&mut w, &tar(&all)).expect_err("full");
        assert!(e.contains("no room"), "{e}");
        assert!(room(&t.0) > 0);
    }

    #[tokio::test]
    async fn an_upload_makes_no_more_sites_than_there_may_be() {
        let t = tmp("many");
        let dir = t.0.join("sites");
        std::fs::create_dir(&dir).expect("dir");
        let s = Sites::open(&dir).expect("open");
        for i in 0..MAX_SITES {
            s.create(&format!("s{i}")).await.expect("site");
        }
        let archive = tar(&[("index.html", b'0', b"x")]);
        let e = upload(&s, &t.0, "one-more", &archive).await;
        assert!(matches!(e, Err(SiteError::Conflict(_))), "{e:?}");
        assert!(!dir.join("one-more").exists());
        assert!(upload(&s, &t.0, "s7", &archive).await.is_ok());
    }
}
