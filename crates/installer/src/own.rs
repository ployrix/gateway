//! Giving a file or a whole tree to a service account, as root, when the
//! tree may already belong to that account.
//!
//! The account can rename, link and replace entries while this runs, so
//! nothing below the top is reached by path: every entry is opened from its
//! parent's descriptor without following a link, then judged and changed
//! through its own descriptor. Symbolic links and special files are left
//! alone. A regular file of another owner that has a second name (a hard
//! link) is left alone too and reported: where the kernel does not stop
//! unprivileged hard links (`fs.protected_hardlinks=0`), the account could
//! give a name inside its tree to a file of root's, and a change of owner
//! by name or by descriptor would hand that file over.

use std::path::Path;

/// Deeper than any folder the services make; bounds the open descriptors.
const MAX_DEPTH: usize = 64;

/// What [`give`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Given {
    /// Files and folders whose owner was changed.
    pub changed: usize,
    /// Files left with their owner because they have more than one name.
    pub linked: Vec<String>,
    /// Entries passed over below the top: symbolic links and special files
    /// (and names swapped for one while the walk ran).
    pub skipped: Vec<String>,
}

impl Given {
    /// Every entry left with the owner it had, for a caller that treats
    /// any as an error (trees reused from an earlier installation).
    pub fn left_alone(&self) -> Vec<String> {
        self.linked.iter().chain(&self.skipped).cloned().collect()
    }
}

/// Why [`check_kept`] refuses a tree, in plain words for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Untrusted {
    /// The entry that is not as the installer leaves it.
    pub path: String,
    pub why: String,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.path, self.why)
    }
}

/// Judges a tree an earlier installation left (`path` and everything in
/// it) before root opens or changes anything in it. Nothing is followed
/// and nothing is opened but folders (no file is read). Every entry must
/// be a regular file or a folder (no symbolic link, no FIFO, socket or
/// device), owned by user `owner.0` or root and by group `owner.1` or root,
/// on the same file system as `path` (nothing mounted inside), not
/// writable by group or others and without setuid or setgid bits (the
/// services write their data with umask 077), and a file must have one
/// name only (a second name could make a file of someone else's look like
/// part of the tree). Answers the first entry that is not.
pub fn check_kept(path: &Path, owner: (u32, u32)) -> Result<(), Untrusted> {
    check_kept_groups(path, owner.0, &[owner.1])
}

/// [`check_kept`] for a tree whose entries may belong to any of the groups
/// `gids` (or root): a folder the installer gives to another account's
/// group, as the panel's folder of country databases (the gateway's group).
#[cfg(unix)]
pub fn check_kept_groups(path: &Path, uid: u32, gids: &[u32]) -> Result<(), Untrusted> {
    use rustix::fs::{Mode, OFlags};
    let owner = (uid, gids);
    use rustix::io::Errno;

    let bad = |p: &Path, why: &str| Untrusted {
        path: p.display().to_string(),
        why: why.to_owned(),
    };
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let top = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(f) => std::fs::File::from(f),
        Err(Errno::LOOP | Errno::MLINK) => {
            return Err(bad(path, "is a symbolic link, not a folder"));
        }
        // Some systems (macOS) answer a link with "not a folder" here.
        Err(Errno::NOTDIR)
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            return Err(bad(path, "is a symbolic link, not a folder"));
        }
        Err(Errno::NOTDIR) => return Err(bad(path, "is not a folder")),
        Err(e) => return Err(bad(path, &format!("cannot be opened ({e})"))),
    };
    let st = rustix::fs::fstat(&top).map_err(|e| bad(path, &format!("cannot be read ({e})")))?;
    judge(path, &st, owner, None)?;
    walk(&top, path, owner, dev_of(&st), 0)
}

#[cfg(not(unix))]
pub fn check_kept_groups(path: &Path, _uid: u32, _gids: &[u32]) -> Result<(), Untrusted> {
    Err(Untrusted {
        path: path.display().to_string(),
        why: "cannot be checked on this system (Linux only)".into(),
    })
}

/// One entry of [`check_kept`] (`dev`: the top's file system, `None` for
/// the top itself).
#[cfg(unix)]
fn judge(
    path: &Path,
    st: &rustix::fs::Stat,
    owner: (u32, &[u32]),
    dev: Option<u64>,
) -> Result<(), Untrusted> {
    use rustix::fs::{FileType, Mode};
    let bad = |why: String| {
        Err(Untrusted {
            path: path.display().to_string(),
            why,
        })
    };
    let kind = FileType::from_raw_mode(st.st_mode);
    match kind {
        FileType::Directory | FileType::RegularFile => {}
        FileType::Symlink => return bad("is a symbolic link".into()),
        _ => return bad("is a special file (a FIFO, socket or device)".into()),
    }
    if st.st_uid != owner.0 && st.st_uid != 0 {
        return bad(format!(
            "belongs to user id {}, not to the service account (user id {}) or root",
            st.st_uid, owner.0
        ));
    }
    if !owner.1.contains(&st.st_gid) && st.st_gid != 0 {
        let ids: Vec<String> = owner.1.iter().map(u32::to_string).collect();
        return bad(format!(
            "belongs to group id {}, not to the service accounts' group (group id {}) or root",
            st.st_gid,
            ids.join(" or ")
        ));
    }
    let mode = Mode::from_raw_mode(st.st_mode);
    if mode.intersects(Mode::WGRP | Mode::WOTH) {
        return bad("can be changed by other accounts (it is group- or world-writable)".into());
    }
    if mode.intersects(Mode::SUID | Mode::SGID) {
        return bad("has a setuid or setgid bit".into());
    }
    if kind == FileType::RegularFile && st.st_nlink != 1 {
        return bad("has more than one name (a hard link)".into());
    }
    if let Some(d) = dev
        && dev_of(st) != d
    {
        return bad("is on another file system (something is mounted there)".into());
    }
    Ok(())
}

/// The device of an entry, as one integer type on every Unix.
#[cfg(unix)]
fn dev_of(st: &rustix::fs::Stat) -> u64 {
    // `st_dev` is unsigned on Linux and signed on macOS: compared as bits.
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    let d = st.st_dev as u64;
    d
}

/// One folder of [`check_kept`], through its descriptor `d`.
#[cfg(unix)]
fn walk(
    d: &std::fs::File,
    path: &Path,
    owner: (u32, &[u32]),
    top_dev: u64,
    depth: usize,
) -> Result<(), Untrusted> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;

    let bad = |p: &Path, why: String| Untrusted {
        path: p.display().to_string(),
        why,
    };
    if depth > MAX_DEPTH {
        return Err(bad(path, "has folders nested too deep".into()));
    }
    for item in Dir::read_from(d).map_err(|e| bad(path, format!("cannot be listed ({e})")))? {
        let item = item.map_err(|e| bad(path, format!("cannot be listed ({e})")))?;
        let name = item.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let shown = path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        let st = rustix::fs::statat(d, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| bad(&shown, format!("cannot be read ({e})")))?;
        judge(&shown, &st, owner, Some(top_dev))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            continue;
        }
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
        let sub = rustix::fs::openat(d, name, flags, Mode::empty())
            .map(std::fs::File::from)
            .map_err(|e| bad(&shown, format!("changed while it was checked ({e})")))?;
        // The folder opened is the one judged, not one swapped in.
        let again =
            rustix::fs::fstat(&sub).map_err(|e| bad(&shown, format!("cannot be read ({e})")))?;
        if again.st_ino != st.st_ino || dev_of(&again) != dev_of(&st) {
            return Err(bad(&shown, "changed while it was checked".into()));
        }
        walk(&sub, &shown, owner, top_dev, depth + 1)?;
    }
    Ok(())
}

/// The owner, group and mode a folder had before [`set_top`] changed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Top {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Judges what a kept folder had before [`set_top`] gave it to root alone,
/// as [`check_kept_groups`] judges a tree's top: owned by `uid` or root, by
/// one of `gids` or root's group, not group- or world-writable, no setuid
/// or setgid bit.
pub fn judge_top(path: &Path, was: &Top, uid: u32, gids: &[u32]) -> Result<(), Untrusted> {
    let bad = |why: String| {
        Err(Untrusted {
            path: path.display().to_string(),
            why,
        })
    };
    if was.uid != uid && was.uid != 0 {
        return bad(format!(
            "belongs to user id {}, not to the service account (user id {uid}) or root",
            was.uid
        ));
    }
    if !gids.contains(&was.gid) && was.gid != 0 {
        let ids: Vec<String> = gids.iter().map(u32::to_string).collect();
        return bad(format!(
            "belongs to group id {}, not to the service accounts' group (group id {}) or root",
            was.gid,
            ids.join(" or ")
        ));
    }
    if was.mode & 0o022 != 0 {
        return bad("can be changed by other accounts (it is group- or world-writable)".into());
    }
    if was.mode & 0o6000 != 0 {
        return bad("has a setuid or setgid bit".into());
    }
    Ok(())
}

/// Gives the folder `path` itself (not what is in it) the owner `owner`
/// (when given) and the mode `mode`, through a descriptor opened without
/// following a link; answers what it had.
pub fn set_top(path: &Path, owner: Option<(u32, u32)>, mode: u32) -> Result<Top, String> {
    set_top_noting(path, owner, mode, |_| {})
}

/// [`set_top`], telling `before` what the folder had once that is read and
/// before anything is changed: a caller that must undo the change learns
/// what to put back even when the owner is changed and the mode then is
/// not.
#[cfg(unix)]
pub fn set_top_noting(
    path: &Path,
    owner: Option<(u32, u32)>,
    mode: u32,
    before: impl FnOnce(Top),
) -> Result<Top, String> {
    use rustix::fs::{Mode, OFlags};
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let d = rustix::fs::open(path, flags, Mode::empty()).map_err(|e| match e {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::MLINK => {
            at(&"is not a folder (a link?); left as it is")
        }
        e => at(&e),
    })?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
    let d = std::fs::File::from(d);
    let m = d.metadata().map_err(|e| at(&e))?;
    let was = Top {
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode() & 0o7777,
    };
    before(was);
    if let Some((uid, gid)) = owner
        && (uid, gid) != (was.uid, was.gid)
    {
        fchown(&d, Some(uid), Some(gid)).map_err(|e| at(&e))?;
    }
    d.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| at(&e))?;
    Ok(was)
}

#[cfg(not(unix))]
pub fn set_top_noting(
    path: &Path,
    _: Option<(u32, u32)>,
    _: u32,
    _: impl FnOnce(Top),
) -> Result<Top, String> {
    Err(format!(
        "{}: owners are changed on Linux only",
        path.display()
    ))
}

/// Whether an entry is left with the owner it has: a regular file that is
/// someone else's and has more than one name.
fn kept(is_file: bool, nlink: u64, owner: (u32, u32), want: (u32, u32)) -> bool {
    is_file && nlink > 1 && owner != want
}

/// Gives `path` (a regular file, or a folder with everything in it) to
/// `uid:gid`. `path` itself must not be a link.
#[cfg(unix)]
pub fn give(path: &Path, uid: u32, gid: u32) -> Result<Given, String> {
    give_files(path, uid, gid, None)
}

/// [`give`], also giving every regular file it gives the mode `file_mode`
/// (when given), through the same descriptor: a file is left neither with
/// a mode its new owner's readers cannot use nor with one it had for
/// another owner. Folders keep their modes.
#[cfg(unix)]
pub fn give_files(
    path: &Path,
    uid: u32,
    gid: u32,
    file_mode: Option<u32>,
) -> Result<Given, String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::fs::{MetadataExt, fchown};

    let at = |err: &dyn std::fmt::Display| format!("{}: {err}", path.display());
    // NONBLOCK: a FIFO in the path's place cannot hold the installer.
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let top = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(f) => std::fs::File::from(f),
        Err(Errno::LOOP | Errno::MLINK) => {
            return Err(at(&"it is a symbolic link; its owner was not changed"));
        }
        Err(err) => return Err(at(&err)),
    };
    let m = top.metadata().map_err(|err| at(&err))?;
    if !(m.is_dir() || m.is_file()) {
        return Err(at(
            &"neither a regular file nor a folder; its owner was not changed",
        ));
    }
    let mut given = Given::default();
    if kept(m.is_file(), m.nlink(), (m.uid(), m.gid()), (uid, gid)) {
        given.linked.push(path.display().to_string());
        return Ok(given);
    }
    if (m.uid(), m.gid()) != (uid, gid) {
        fchown(&top, Some(uid), Some(gid)).map_err(|err| at(&err))?;
        given.changed += 1;
    }
    if m.is_file() {
        file_mode_of(&top, &m, file_mode).map_err(|err| at(&err))?;
    }
    if m.is_dir() {
        folder(&top, path, (uid, gid), file_mode, 0, &mut given)?;
    }
    Ok(given)
}

/// Gives the regular file opened as `f` (with metadata `m`) the mode
/// `mode`, when given and it has another.
#[cfg(unix)]
fn file_mode_of(
    f: &std::fs::File,
    m: &std::fs::Metadata,
    mode: Option<u32>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match mode {
        Some(mode) if m.permissions().mode() & 0o7777 != mode => {
            f.set_permissions(std::fs::Permissions::from_mode(mode))
        }
        _ => Ok(()),
    }
}

/// One folder of [`give`], through its descriptor `d` (`path` is for
/// messages only).
#[cfg(unix)]
fn folder(
    d: &std::fs::File,
    path: &Path,
    want: (u32, u32),
    file_mode: Option<u32>,
    depth: usize,
    given: &mut Given,
) -> Result<(), String> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, fchown};

    let at = |p: &Path, err: &dyn std::fmt::Display| format!("{}: {err}", p.display());
    if depth > MAX_DEPTH {
        return Err(at(path, &"folders nested too deep to change their owner"));
    }
    let shared = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    for item in Dir::read_from(d).map_err(|err| at(path, &err))? {
        let item = item.map_err(|err| at(path, &err))?;
        let name = item.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let shown = path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        // What the name is now, without following it. It may be replaced a
        // moment later, so the descriptor opened below decides.
        let st = match rustix::fs::statat(d, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(err) => return Err(at(&shown, &err)),
        };
        let flags = match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => shared | OFlags::DIRECTORY,
            FileType::RegularFile => shared | OFlags::NONBLOCK | OFlags::NOCTTY,
            // Links, sockets, FIFOs, devices: not the installer's to touch.
            _ => {
                given.skipped.push(shown.display().to_string());
                continue;
            }
        };
        let f = match rustix::fs::openat(d, name, flags, Mode::empty()) {
            Ok(f) => std::fs::File::from(f),
            Err(Errno::NOENT) => continue,
            // Swapped for a link or another kind in between.
            Err(Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => {
                given.skipped.push(shown.display().to_string());
                continue;
            }
            Err(err) => return Err(at(&shown, &err)),
        };
        let m = f.metadata().map_err(|err| at(&shown, &err))?;
        if !(m.is_dir() || m.is_file()) {
            given.skipped.push(shown.display().to_string());
            continue;
        }
        if kept(m.is_file(), m.nlink(), (m.uid(), m.gid()), want) {
            given.linked.push(shown.display().to_string());
            continue;
        }
        if (m.uid(), m.gid()) != want {
            fchown(&f, Some(want.0), Some(want.1)).map_err(|err| at(&shown, &err))?;
            given.changed += 1;
        }
        if m.is_file() {
            file_mode_of(&f, &m, file_mode).map_err(|err| at(&shown, &err))?;
        }
        if m.is_dir() {
            folder(&f, &shown, want, file_mode, depth + 1, given)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn give(path: &Path, _uid: u32, _gid: u32) -> Result<Given, String> {
    Err(format!(
        "{}: owners are changed on Linux only",
        path.display()
    ))
}

#[cfg(not(unix))]
pub fn give_files(
    path: &Path,
    _uid: u32,
    _gid: u32,
    _file_mode: Option<u32>,
) -> Result<Given, String> {
    give(path, _uid, _gid)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-own-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    fn owner(p: &Path) -> (u32, u32) {
        let m = std::fs::symlink_metadata(p).expect("meta");
        (m.uid(), m.gid())
    }

    fn is_root() -> bool {
        rustix::process::geteuid().is_root()
    }

    #[test]
    fn only_a_foreign_file_with_a_second_name_is_kept() {
        let want = (990, 990);
        assert!(kept(true, 2, (0, 0), want), "root's file, linked");
        assert!(kept(true, 2, (990, 0), want), "another group, linked");
        assert!(!kept(true, 1, (0, 0), want), "root's file, one name");
        assert!(!kept(true, 2, want, want), "the account's own, linked");
        assert!(
            !kept(false, 5, (0, 0), want),
            "a folder's count is its subfolders"
        );
    }

    #[test]
    fn a_link_in_the_tops_place_is_refused() {
        let d = tmp("top-link");
        let outside = d.join("outside");
        std::fs::write(&outside, b"x").expect("file");
        let link = d.join("link");
        std::os::unix::fs::symlink(&outside, &link).expect("link");
        let (uid, gid) = owner(&outside);
        let e = give(&link, uid, gid).expect_err("a link");
        assert!(e.contains("symbolic link"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A tree with links out of it, a FIFO and a nested folder is walked
    /// without following a link and without waiting on the FIFO. As root,
    /// the tree changes owner and everything a link names keeps its own.
    #[test]
    fn links_and_special_files_in_the_tree_are_passed_over() {
        let d = tmp("walk");
        let tree = d.join("tree");
        std::fs::create_dir_all(tree.join("sub/deeper")).expect("tree");
        std::fs::write(tree.join("a"), b"a").expect("a");
        std::fs::write(tree.join("sub/deeper/b"), b"b").expect("b");
        let outside_file = d.join("outside-file");
        let outside_dir = d.join("outside-dir");
        std::fs::write(&outside_file, b"secret").expect("outside");
        std::fs::create_dir(&outside_dir).expect("outside dir");
        std::fs::write(outside_dir.join("inner"), b"inner").expect("inner");
        std::os::unix::fs::symlink(&outside_file, tree.join("to-file")).expect("link");
        std::os::unix::fs::symlink(&outside_dir, tree.join("sub/to-dir")).expect("link");
        let fifo = std::process::Command::new("mkfifo")
            .arg(tree.join("fifo"))
            .status()
            .expect("mkfifo runs");
        assert!(fifo.success(), "mkfifo");

        let before = owner(&outside_file);
        let (uid, gid) = if is_root() {
            (65_534, 65_534)
        } else {
            owner(&tree)
        };
        let given = give(&tree, uid, gid).expect("walk");
        assert!(given.linked.is_empty(), "{given:?}");
        let mut skipped = given.skipped.clone();
        skipped.sort();
        assert_eq!(
            skipped,
            ["fifo", "sub/to-dir", "to-file"]
                .map(|p| tree.join(p).display().to_string())
                .to_vec(),
            "what was passed over is named"
        );
        for p in ["", "a", "sub", "sub/deeper", "sub/deeper/b"] {
            assert_eq!(owner(&tree.join(p)), (uid, gid), "{p}");
        }
        for p in [&outside_file, &outside_dir, &outside_dir.join("inner")] {
            assert_eq!(
                owner(p),
                before,
                "{} was reached through a link",
                p.display()
            );
        }
        if is_root() {
            assert_eq!(given.changed, 5);
            assert_eq!(owner(&tree.join("to-file")), before, "the link itself");
            assert_eq!(owner(&tree.join("fifo")), before, "the FIFO");
        } else {
            eprintln!("note: not root, so no owner could change; only the walk was checked");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A kept tree as the services leave it passes; each thing the
    /// installer never leaves there is refused, named, without following
    /// it (the link's target and a FIFO are never opened).
    #[test]
    fn a_kept_tree_passes_only_as_the_installer_leaves_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("kept");
        let fresh = |tag: &str| {
            let t = d.join(tag);
            std::fs::create_dir_all(t.join("sub/deeper")).expect("tree");
            std::fs::write(t.join("admin.db"), b"db").expect("db");
            std::fs::write(t.join("sub/deeper/cert.pem"), b"pem").expect("pem");
            t
        };
        let me = owner(&d);
        let ok = fresh("ok");
        check_kept(&ok, me).expect("as the installer leaves it");

        let outside = d.join("outside");
        std::fs::write(&outside, b"x").expect("outside");
        let refused = |t: &Path, owner: (u32, u32), why: &str| {
            let e = check_kept(t, owner).expect_err(why);
            assert!(e.why.contains(why), "{e}");
            e
        };

        let t = fresh("link");
        std::os::unix::fs::symlink(&outside, t.join("sub/planted")).expect("link");
        let e = refused(&t, me, "symbolic link");
        assert_eq!(e.path, t.join("sub/planted").display().to_string());

        let t = fresh("top-link");
        let top = d.join("top-link-to");
        std::os::unix::fs::symlink(&t, &top).expect("link");
        refused(&top, me, "symbolic link");

        let t = fresh("hard");
        std::fs::hard_link(&outside, t.join("planted")).expect("hard link");
        refused(&t, me, "more than one name");

        let t = fresh("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(t.join("sub/fifo"))
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        refused(&t, me, "special file");

        let t = fresh("writable");
        std::fs::set_permissions(t.join("sub"), std::fs::Permissions::from_mode(0o777))
            .expect("chmod");
        refused(&t, me, "group- or world-writable");

        let t = fresh("setuid");
        std::fs::set_permissions(t.join("admin.db"), std::fs::Permissions::from_mode(0o4700))
            .expect("chmod");
        refused(&t, me, "setuid");

        // Another account's tree (root's entries are allowed).
        if me.0 != 0 {
            let t = fresh("foreign");
            refused(&t, (me.0 + 1, me.1), "belongs to user id");
            refused(&t, (me.0, me.1.wrapping_add(1)), "belongs to group id");
            // A second group the caller names is accepted too.
            check_kept_groups(&t, me.0, &[me.1.wrapping_add(1), me.1]).expect("either group");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Root only: a file of root's that got a second name inside the tree
    /// keeps its owner and is reported; the account's own linked files and
    /// root's files with one name are handed over.
    #[test]
    fn a_foreign_file_with_a_second_name_in_the_tree_keeps_its_owner() {
        if !is_root() {
            eprintln!("note: skipped, needs root (run in a container)");
            return;
        }
        let d = tmp("hardlink");
        let tree = d.join("tree");
        std::fs::create_dir(&tree).expect("tree");
        let roots = d.join("roots-file");
        std::fs::write(&roots, b"root's").expect("file");
        std::fs::hard_link(&roots, tree.join("planted")).expect("hard link");
        std::fs::write(tree.join("journal"), b"made by a command run as root").expect("file");
        let given = give(&tree, 65_534, 65_534).expect("walk");
        assert_eq!(owner(&roots), (0, 0), "root's file was handed over");
        assert_eq!(
            given.linked,
            vec![tree.join("planted").display().to_string()]
        );
        assert_eq!(owner(&tree.join("journal")), (65_534, 65_534));
        assert_eq!(owner(&tree), (65_534, 65_534));

        // A single file in the same state is kept as well.
        let again = give(&tree.join("planted"), 65_534, 65_534).expect("file");
        assert_eq!(again.changed, 0);
        assert_eq!(again.linked.len(), 1);
        assert_eq!(owner(&roots), (0, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What a folder had is told before anything is changed, so a caller
    /// can journal the undo even when the change then fails half-way.
    #[test]
    fn what_a_folder_had_is_told_before_it_is_changed() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("noting");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        let mut told = None;
        let was = set_top_noting(&d, None, 0o700, |w| {
            // Nothing is changed yet when it is told.
            assert_eq!(
                std::fs::metadata(&d).expect("meta").permissions().mode() & 0o7777,
                0o750
            );
            told = Some(w);
        })
        .expect("changed");
        assert_eq!(told, Some(was));
        assert_eq!(was.mode, 0o750);
        // A folder this process cannot change: the change fails, and what
        // it had was told all the same. Asked for the mode it has, so even
        // as root nothing changes.
        let root = Path::new("/");
        let mode = std::fs::metadata(root).expect("meta").permissions().mode() & 0o7777;
        let mut told = None;
        let r = set_top_noting(root, None, mode, |w| told = Some(w));
        assert_eq!(told.map(|t| t.mode), Some(mode));
        assert_eq!(r.is_err(), !is_root(), "{r:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
