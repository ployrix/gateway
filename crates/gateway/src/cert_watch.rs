//! Certificate files changed on disk by an outside tool (certbot,
//! cert-manager's mounted secrets, a script) are picked up without SIGHUP
//! or an apply: every `certificate_watch_interval_ms` the files of the
//! document's `certificates` are looked at (modification time, size and,
//! on Unix, device and inode, so a rename over the file counts too). A
//! changed pair is loaded; it then serves new handshakes while open
//! connections keep their session. A pair that does not load (half
//! written, key and certificate from different renewals, not valid for its
//! hosts) is reported in the status and metrics and the loaded certificate
//! stays; it is tried again when either file changes again.

use ployrix_gateway_config::Certificate;
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

/// What identifies one version of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    id: (u64, u64),
}

impl FileStamp {
    /// `None` when the file cannot be looked at (missing, no access, on
    /// storage that does not answer).
    pub fn of(path: &Path) -> Option<Self> {
        crate::waiting::within(path, |p| std::fs::metadata(p))
            .and_then(|m| m)
            .ok()
            .map(|m| Self::from_metadata(&m))
    }

    /// The stamp of a file already open.
    pub fn from_metadata(m: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            modified: m.modified().ok(),
            len: m.len(),
            #[cfg(unix)]
            id: (m.dev(), m.ino()),
        }
    }
}

/// The stamps of a certificate's two files.
pub type PairStamp = (Option<FileStamp>, Option<FileStamp>);

pub fn stamp(c: &Certificate) -> PairStamp {
    (FileStamp::of(&c.cert_path), FileStamp::of(&c.key_path))
}

/// One document certificate as the watch knows it.
#[derive(Debug, Clone)]
pub struct Watched {
    /// The files as they were when last loaded or tried.
    pub stamp: PairStamp,
    /// The key that serves the certificate now.
    pub key: Arc<CertifiedKey>,
    /// Why the files on disk were refused (the served certificate is the
    /// previous one), with the time of the try.
    pub problem: Option<(String, u64)>,
}

/// A certificate whose changed files were refused, for the status.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertFileProblem {
    pub name: String,
    pub error: String,
    pub at_unix: u64,
}

/// What one look at the files found for a certificate.
#[derive(Debug)]
pub enum Change {
    Unchanged,
    Reloaded(PairStamp, Arc<CertifiedKey>),
    Refused(PairStamp, String),
    /// The storage does not answer: nobody knows.
    Silent,
}

/// What the status says of a [`Change::Silent`].
pub const SILENT: &str = "the storage the files are on does not answer; changes are not seen";

/// How many files are waited for in one look: the others are looked at the
/// next time, when these are not waited for any more.
const WAITS: usize = 2;

/// Looks at every certificate's files and loads the changed ones (blocking
/// file work: run it off the async workers). Of the files on storage that
/// does not answer a few are waited for, and not each of them.
pub fn look(certs: &[(Certificate, PairStamp)], provider: &CryptoProvider) -> Vec<Change> {
    use crate::waiting::is_stuck;
    let files = |c: &Certificate| [c.cert_path.clone(), c.key_path.clone()];
    let mut silent = Silent::default();
    let mut waits = 0;
    for path in certs.iter().flat_map(|(c, _)| files(c)) {
        if is_stuck(&path) {
            silent.add(&path);
        }
    }
    let mut look = |c: &Certificate, was: &PairStamp| {
        if files(c).iter().any(|f| silent.holds(f)) {
            return Change::Silent;
        }
        if waits >= WAITS {
            return Change::Unchanged;
        }
        // A look by path, then the files read and stamped through
        // the same open files: a change after the read is seen at the
        // next look.
        // (The second file is not waited for when the first does not answer.)
        let is_silent = || files(c).into_iter().find(|f| is_stuck(f));
        let cert = FileStamp::of(&c.cert_path);
        let mut stuck = is_silent();
        if stuck.is_none() {
            if (cert, FileStamp::of(&c.key_path)) == *was {
                return Change::Unchanged;
            }
            stuck = is_silent();
        }
        if stuck.is_none() {
            match crate::tls::load_stamped(c, provider) {
                (Ok(k), now) => return Change::Reloaded(now, Arc::new(k)),
                (Err(e), now) if !e.is_silence() => return Change::Refused(now, e.to_string()),
                _ => stuck = is_silent(),
            }
        }
        waits += 1;
        silent.add(&stuck.unwrap_or_else(|| c.cert_path.clone()));
        Change::Silent
    };
    certs.iter().map(|(c, was)| look(c, was)).collect()
}

/// Where files do not answer: the folders they are in, and what is mounted
/// there if that is not this machine's own. (Not what they were on when they
/// were last seen: something else may be mounted there by now.)
#[derive(Debug, Default)]
struct Silent {
    folders: BTreeSet<PathBuf>,
    mounts: BTreeSet<u64>,
}

impl Silent {
    fn add(&mut self, file: &Path) {
        self.folders.extend(file.parent().map(Path::to_owned));
        self.mounts
            .extend(crate::mounts::elsewhere(file).map(|m| m.0));
    }

    fn holds(&self, file: &Path) -> bool {
        (file.parent()).is_some_and(|f| self.folders.contains(f))
            || (!self.mounts.is_empty()
                && crate::mounts::elsewhere(file).is_some_and(|m| self.mounts.contains(&m.0)))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::waiting::{PATIENCE, is_stuck, tests::silence};

    fn certificate(dir: &Path, name: &str) -> (Certificate, PairStamp) {
        std::fs::create_dir_all(dir).expect("folder");
        let path = |what: &str| {
            let path = dir.join(format!("{name}.{what}"));
            std::fs::write(&path, "x").expect("write");
            path
        };
        let c = Certificate {
            name: name.to_owned(),
            hosts: Vec::new(),
            cert_path: path("crt"),
            key_path: path("key"),
            default: false,
        };
        let was = stamp(&c);
        (c, was)
    }

    /// A certificate that goes silent says nothing about those in other
    /// folders of this machine's disk, and all of them are looked at soon
    /// however many are silent.
    #[test]
    fn a_silent_file_does_not_speak_for_other_folders() {
        let dir = std::env::temp_dir().join(format!("pgw-watch-apart-{}", std::process::id()));
        let name = |i: usize| format!("c{i}");
        let mut all: Vec<_> = (0..WAITS + 2)
            .map(|i| certificate(&dir.join(name(i)), &name(i)))
            .collect();
        let provider = crate::tls::provider();
        let (renewed, silent) = all.split_last_mut().expect("some");
        // (Not a certificate: that it was looked at shows in the refusal.)
        std::fs::write(&renewed.0.cert_path, "renewed").expect("write");
        let answers: Vec<_> = silent.iter().map(|c| silence(&c.0.cert_path)).collect();
        let began = std::time::Instant::now();
        let first = look(&all, &provider);
        assert!(began.elapsed() < PATIENCE * 4, "{:?}", began.elapsed());
        let of = |what: &[Change]| what.iter().filter(|c| matches!(c, Change::Silent)).count();
        assert_eq!(of(&first), WAITS, "{first:?}");
        let second = look(&all, &provider);
        assert_eq!(of(&second), WAITS + 1, "{second:?}");
        assert!(
            matches!(second.last(), Some(Change::Refused(..))),
            "{second:?}"
        );
        drop(answers);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Of the files on storage that does not answer one is waited for, and
    /// what is known of all of them stays as it is.
    #[test]
    fn one_silent_file_speaks_for_its_storage() {
        let dir = std::env::temp_dir().join(format!("pgw-watch-{}", std::process::id()));
        let all: Vec<_> = (0..20)
            .map(|i| certificate(&dir, &format!("c{i}")))
            .collect();
        let provider = crate::tls::provider();
        let unchanged = |c: &Change| matches!(c, Change::Unchanged);
        assert!(look(&all, &provider).iter().all(unchanged));
        let answers = silence(&all[1].0.cert_path);
        let began = std::time::Instant::now();
        for _ in 0..5 {
            let changes = look(&all, &provider);
            let silent = |c: &&Change| matches!(c, Change::Silent);
            assert!(changes.iter().filter(silent).count() >= 19, "{changes:?}");
        }
        assert!(began.elapsed() < PATIENCE * 3, "{:?}", began.elapsed());
        answers.send(()).expect("it waits");
        while is_stuck(&all[1].0.cert_path) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(look(&all, &provider).iter().all(unchanged));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
