//! What is mounted where, as the kernel tells without asking any storage.
//!
//! A thread that waits for storage which was taken away since is never
//! answered. That there is something else now shows in the numbers of the
//! mounts: one that a thread waits for keeps its own as long.

use crate::clock::coarse_ms;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// How long what was read holds. (Many ask while storage is silent.)
const HOLDS_MS: u64 = if cfg!(test) { 0 } else { 500 };

/// One line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    number: u64,
    at: PathBuf,
    /// It is in this machine's memory or on its disks.
    is_here: bool,
}

/// The mounts, in the order the kernel has them in: of two at one place the
/// later one is on top.
fn all() -> Arc<Vec<Mount>> {
    static KNOWN: Mutex<Option<(u64, Arc<Vec<Mount>>)>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let now = coarse_ms();
    if let Some((until, mounts)) = &*known
        && now < *until
    {
        return mounts.clone();
    }
    // (What cannot be read has not changed. Not on Linux: there is none.)
    let mounts = std::fs::read("/proc/self/mountinfo").map_or_else(
        |_| known.take().map(|k| k.1).unwrap_or_default(),
        |text| Arc::new(text.split(|b| *b == b'\n').filter_map(parse).collect()),
    );
    *known = Some((now + HOLDS_MS, mounts.clone()));
    mounts
}

fn parse(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|b| *b == b' ');
    let number = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let at = path(fields.nth(3)?);
    let kind = fields.skip_while(|f| *f != b"-").nth(1)?;
    let is_here = matches!(
        kind,
        b"rootfs"
            | b"overlay"
            | b"tmpfs"
            | b"ramfs"
            | b"ext2"
            | b"ext3"
            | b"ext4"
            | b"xfs"
            | b"btrfs"
            | b"f2fs"
            | b"zfs"
            | b"bcachefs"
            | b"jfs"
            | b"reiserfs"
            | b"ntfs3"
            | b"vfat"
            | b"msdos"
            | b"exfat"
            | b"erofs"
            | b"squashfs"
            | b"iso9660"
    );
    Some(Mount {
        number,
        at,
        is_here,
    })
}

/// A path as the kernel writes it: a space is `\040`.
fn path(text: &[u8]) -> PathBuf {
    let digit = |b: &u8| matches!(b, b'0'..=b'7').then(|| u32::from(b - b'0'));
    let (mut plain, mut rest) = (Vec::with_capacity(text.len()), text);
    while let Some((&first, after)) = rest.split_first() {
        let code = after.get(..3).filter(|_| first == b'\\').and_then(|d| {
            let code = d.iter().try_fold(0, |n, b| Some(n * 8 + digit(b)?))?;
            u8::try_from(code).ok()
        });
        plain.push(code.unwrap_or(first));
        rest = if code.is_some() { &after[3..] } else { after };
    }
    #[cfg(unix)]
    return PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(plain));
    #[cfg(not(unix))]
    PathBuf::from(String::from_utf8_lossy(&plain).into_owned())
}

fn numbers(which: impl Fn(&Path) -> bool) -> Vec<u64> {
    let all = all();
    let those = all.iter().filter(|m| which(&m.at));
    those.map(|m| m.number).collect()
}

/// The numbers of what is mounted at `path` and at the folders above it.
/// When they are others than before, `path` may lead to other storage.
pub(crate) fn over(path: &Path) -> Vec<u64> {
    #[cfg(test)]
    if let Some(put) = tests::put_at(path) {
        return put;
    }
    numbers(|at| path.starts_with(at))
}

/// The same with what is mounted below `path`.
#[cfg(feature = "hosting")]
pub(crate) fn about(path: &Path) -> Vec<u64> {
    #[cfg(test)]
    if let Some(put) = tests::put_at(path) {
        return put;
    }
    numbers(|at| path.starts_with(at) || at.starts_with(path))
}

/// The number of the mount that `path` is on (a link on the way is not
/// followed) and where that is, if it is not known to be this machine's.
pub(crate) fn elsewhere(path: &Path) -> Option<(u64, PathBuf)> {
    let all = all();
    let over = all.iter().filter(|m| path.starts_with(&m.at));
    // (Of several that are as deep this is the last.)
    let on = over.max_by_key(|m| m.at.as_os_str().len())?;
    (!on.is_here).then(|| (on.number, on.at.clone()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Mounts that a test has at a path.
    static PUT: Mutex<BTreeMap<PathBuf, Vec<u64>>> = Mutex::new(BTreeMap::new());

    pub(super) fn put_at(path: &Path) -> Option<Vec<u64>> {
        let put = PUT.lock().unwrap_or_else(PoisonError::into_inner);
        put.get(path).cloned()
    }

    pub(crate) fn put(path: &Path, number: u64) {
        let mut put = PUT.lock().unwrap_or_else(PoisonError::into_inner);
        put.insert(path.to_owned(), vec![number]);
    }

    #[test]
    fn a_line_of_the_kernel_is_read() {
        let line = br"36 35 0:98 / /mnt/a\040b\134c rw,noatime master:1 shared:2 - fuse.share a rw";
        let share = Mount {
            number: 36,
            at: PathBuf::from(r"/mnt/a b\c"),
            is_here: false,
        };
        assert_eq!(parse(line), Some(share));
        let disk = parse(b"1 0 8:1 / / rw - ext4 /dev/root rw").expect("a mount");
        assert!(disk.is_here);
        assert_eq!(parse(b""), None);
        assert_eq!(path(br"/a\9b\04"), Path::new(r"/a\9b\04"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_mounted_is_known() {
        let (top, proc) = (over(Path::new("/")), over(Path::new("/proc/self")));
        assert!(!top.is_empty() && proc.starts_with(&top) && proc.len() > top.len());
        assert_eq!(
            elsewhere(Path::new("/proc/self")).expect("proc").1,
            Path::new("/proc")
        );
        assert_eq!(elsewhere(&std::env::temp_dir()), None);
    }
}
