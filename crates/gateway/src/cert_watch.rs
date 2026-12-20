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
use std::path::Path;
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
    /// `None` when the file cannot be looked at (missing, no access).
    pub fn of(path: &Path) -> Option<Self> {
        std::fs::metadata(path)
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
}

/// Looks at every certificate's files and loads the changed ones (blocking
/// file work: run it off the async workers).
pub fn look(certs: &[(Certificate, PairStamp)], provider: &CryptoProvider) -> Vec<Change> {
    certs
        .iter()
        .map(|(c, was)| {
            // A look by path, then the files read and stamped through
            // the same open files: a change after the read is seen at the
            // next look.
            if stamp(c) == *was {
                return Change::Unchanged;
            }
            match crate::tls::load_stamped(c, provider) {
                (Ok(k), now) => Change::Reloaded(now, Arc::new(k)),
                (Err(e), now) => Change::Refused(now, e.to_string()),
            }
        })
        .collect()
}
