//! Versioned static content on a node (`--content-dir`): the management
//! panel copies the releases a document serves to each node before it
//! pushes the document, and the node refuses a document whose static or
//! PHP root lies in this folder but is not a release committed here.
//!
//! Layout, all below the content folder (the same as the panel's sites
//! folder, so roots in a document are the same paths on every node):
//!
//! ```text
//! <site>/releases/<id>/…          the files
//! <site>/releases/<id>.files      the manifest (one line per file)
//! <site>/releases/<id>.digest     `sha256:<hex>` of the manifest; written at commit
//! <site>/.incoming-<id>/          an upload in progress (`.manifest` inside)
//! ```
//!
//! A manifest lists every file of a release, sorted by path:
//! `<sha256-hex> <size> <path>\n`. A release is uploaded in three steps
//! (`PUT /content/{site}/{id}` with the manifest, `PUT …/files/<path>` per
//! file, `POST …/commit`); each file is checked against its size and
//! SHA-256 before it takes its name, and the release becomes visible by
//! renaming the finished folder (atomic on one file system). Only the
//! panel's management API can write here: the bearer token, and only over
//! mutual TLS, the admin socket or loopback (`admin::Channel`). PHP roots
//! in this folder need `--content-php`. Paths follow the panel's archive rules: relative, no `..`,
//! no hidden names (`.well-known` excepted); files are written 0644 with
//! `O_NOFOLLOW | O_EXCL`, folders 0755, and nothing is followed through a
//! link when removing.

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use ployrix_gateway_config::{ConfigError, GatewayConfig, RouteAction};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Largest manifest accepted.
pub const MAX_MANIFEST: usize = 32 << 20;
/// Bytes of one file (the panel's archive limit).
pub const MAX_FILE: u64 = 256 << 20;
/// Bytes of all files of one release.
pub const MAX_TOTAL: u64 = 1 << 30;
/// Files in one release.
pub const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 32;
const MAX_NAME: usize = 255;
const MAX_PATH: usize = 1_024;
/// Uploads whose manifest is kept in memory (others are read again).
const MAX_STAGED: usize = 8;
/// Files named in a refusal.
const LIST_AT_MOST: usize = 20;

/// A refused or failed content operation, with a message for the operator.
#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    /// The request is wrong (400).
    #[error("{0}")]
    Bad(String),
    /// Not found (404).
    #[error("{0}")]
    Missing(String),
    /// Refused in the current state (409).
    #[error("{0}")]
    Conflict(String),
    /// The disk refused (500).
    #[error("{0}")]
    Io(String),
}

impl ContentError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Bad(_) => StatusCode::BAD_REQUEST,
            Self::Missing(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

fn io_err(what: &str, e: impl std::fmt::Display) -> ContentError {
    ContentError::Io(format!("{what}: {e}"))
}

/// A site's name, as the panel's: lower-case letters, digits and `-`,
/// 1-63 characters, not starting with `-`.
pub fn check_site(name: &str) -> Result<(), ContentError> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(ContentError::Bad(format!(
            "site name {name:?}: use 1-63 lower-case letters, digits and '-'"
        )))
    }
}

/// A release id, as the panel's: 20 lower-case letters, digits and `-`.
pub fn check_release(id: &str) -> Result<(), ContentError> {
    let ok = id.len() == 20
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(ContentError::Bad(format!(
            "release id {id:?}: 20 lower-case letters, digits and '-'"
        )))
    }
}

/// A file's path in a release, checked with the panel's archive rules and
/// required in canonical form (`a/b.html`, no `./`, `//` or trailing `/`).
pub fn check_path(raw: &str) -> Result<Vec<&str>, ContentError> {
    let bad = |why: &str| ContentError::Bad(format!("path {raw:?}: {why}"));
    if raw.is_empty() {
        return Err(bad("empty"));
    }
    if raw.len() > MAX_PATH {
        return Err(bad("too long"));
    }
    if raw.contains('\0') || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(bad("unsupported character"));
    }
    if raw.starts_with('/') {
        return Err(bad("absolute paths are refused"));
    }
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.len() > MAX_DEPTH {
        return Err(bad("too deep"));
    }
    for p in &parts {
        match *p {
            "" | "." => return Err(bad("not in canonical form")),
            ".." => return Err(bad("'..' is refused")),
            p if p.len() > MAX_NAME => return Err(bad("a name part is too long")),
            p if (p.starts_with('.') && p != ".well-known") || p == "__MACOSX" => {
                return Err(bad("hidden names are never served"));
            }
            _ => {}
        }
    }
    Ok(parts)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}

/// `sha256:<hex>` of `bytes` (a manifest's digest).
pub fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
    )
}

/// One file of a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// SHA-256, lower-case hex.
    pub sha256: String,
    pub size: u64,
}

/// A parsed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub digest: String,
    pub files: BTreeMap<String, FileEntry>,
    pub bytes: u64,
}

/// Parses a manifest: sorted, unique, canonical paths, no file that is also
/// a folder of another, within the size and count limits.
pub fn parse_manifest(text: &[u8]) -> Result<Manifest, ContentError> {
    let bad = |line: usize, why: &str| ContentError::Bad(format!("manifest line {line}: {why}"));
    if text.len() > MAX_MANIFEST {
        return Err(ContentError::Bad(format!(
            "the manifest is larger than {} MiB",
            MAX_MANIFEST >> 20
        )));
    }
    let text = std::str::from_utf8(text)
        .map_err(|_| ContentError::Bad("the manifest is not UTF-8".into()))?;
    let Some(body) = text.strip_suffix('\n') else {
        return Err(ContentError::Bad(
            "the manifest must list at least one file and end with a new line".into(),
        ));
    };
    let mut files = BTreeMap::new();
    let mut bytes: u64 = 0;
    let mut last: Option<&str> = None;
    for (i, line) in body.split('\n').enumerate() {
        let n = i + 1;
        let mut it = line.splitn(3, ' ');
        let (Some(sha), Some(size), Some(path)) = (it.next(), it.next(), it.next()) else {
            return Err(bad(n, "expected '<sha256> <size> <path>'"));
        };
        if sha.len() != 64
            || !sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad(n, "the SHA-256 must be 64 lower-case hex digits"));
        }
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) || size.len() > 12 {
            return Err(bad(n, "bad size"));
        }
        let size: u64 = size.parse().map_err(|_| bad(n, "bad size"))?;
        if size > MAX_FILE {
            return Err(bad(n, &format!("larger than {} MiB", MAX_FILE >> 20)));
        }
        check_path(path).map_err(|e| bad(n, &e.to_string()))?;
        if last.is_some_and(|l| l >= path) {
            return Err(bad(n, "paths must be sorted and unique"));
        }
        last = Some(path);
        bytes += size;
        if bytes > MAX_TOTAL {
            return Err(ContentError::Bad(format!(
                "the files are larger than {} MiB together",
                MAX_TOTAL >> 20
            )));
        }
        files.insert(
            path.to_owned(),
            FileEntry {
                sha256: sha.to_owned(),
                size,
            },
        );
        if files.len() > MAX_FILES {
            return Err(ContentError::Bad(format!("more than {MAX_FILES} files")));
        }
    }
    // A file may not also be a folder of another file.
    for path in files.keys() {
        let mut at = 0;
        while let Some(i) = path[at..].find('/') {
            let folder = &path[..at + i];
            if files.contains_key(folder) {
                return Err(ContentError::Bad(format!(
                    "manifest: {folder:?} is both a file and a folder"
                )));
            }
            at += i + 1;
        }
    }
    Ok(Manifest {
        digest: digest(text.as_bytes()),
        files,
        bytes,
    })
}

/// A release committed on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Committed {
    pub site: String,
    pub release: String,
    pub digest: String,
}

/// What an upload still needs (`PUT /content/{site}/{id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Staged {
    pub committed: bool,
    pub digest: String,
    /// Files not uploaded yet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub needed: Vec<String>,
}

/// Limits of one file upload (`PUT …/files/<path>`): the body must keep
/// arriving (`idle`) and be finished within `floor` plus the time the
/// entry's size takes at `min_rate` bytes per second.
#[derive(Debug, Clone, Copy)]
pub struct UploadLimits {
    pub idle: Duration,
    pub floor: Duration,
    pub min_rate: u64,
}

impl Default for UploadLimits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30),
            floor: Duration::from_secs(60),
            min_rate: 256 << 10,
        }
    }
}

impl UploadLimits {
    /// The whole upload of `size` bytes must end within this.
    fn deadline_for(&self, size: u64) -> Duration {
        self.floor
            .saturating_add(Duration::from_secs(size / self.min_rate.max(1)))
    }
}

/// How long the manifest of a release may take to arrive.
const MANIFEST_WITHIN: Duration = Duration::from_secs(120);

/// The content folder.
///
/// File work runs on the blocking pool with the lock's guard moved into
/// the task, so a request dropped half-way never releases the lock while
/// its disk work still runs. Bodies of uploaded files are streamed without
/// the lock; it is taken only to create the temporary file and, after the
/// size and SHA-256 were checked, to re-check the manifest and rename it.
#[derive(Debug)]
pub struct ContentStore {
    inner: Arc<Inner>,
    /// Staging, commits and deletes take it alone; file placements and
    /// applies that check roots take it shared: a release is never
    /// removed while a document naming it is applied.
    lock: Arc<tokio::sync::RwLock<()>>,
    /// `--content-php`: PHP roots may lie in this folder.
    php: bool,
    limits: UploadLimits,
}

#[derive(Debug)]
struct Inner {
    dir: PathBuf,
    /// Manifests of uploads in progress, newest last.
    staged: std::sync::Mutex<Vec<(String, Arc<Manifest>)>>,
}

/// Creates `p` (0755) unless it exists; it must be a real folder.
fn ensure_dir(p: &Path) -> Result<(), ContentError> {
    match std::fs::DirBuilder::new().mode(0o755).create(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err(&format!("create {}", p.display()), e)),
    }
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(ContentError::Conflict(format!(
            "{} exists and is not a folder",
            p.display()
        ))),
        Err(e) => Err(io_err(&p.display().to_string(), e)),
    }
}

fn is_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

fn read_small(p: &Path, limit: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut v = Vec::new();
    f.take(limit).read_to_end(&mut v).ok()?;
    Some(v)
}

/// Writes `bytes` to `name` beside a temporary file, synced, renamed.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), ContentError> {
    let tmp = dir.join(format!(".tmp-{name}"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| io_err(&format!("write {name}"), e))?;
    let done = f
        .write_all(bytes)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, dir.join(name)));
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(&format!("write {name}"), e));
    }
    Ok(())
}

fn sync_dir(p: &Path) {
    if let Ok(f) = std::fs::File::open(p) {
        let _ = f.sync_all();
    }
}

/// Removes `p` (a folder, its contents, or a file) without following links.
fn remove_any(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The temporary file of one upload: removed when dropped unless it took
/// its name, so an upload that fails, times out or whose request is
/// dropped leaves nothing behind.
#[derive(Debug)]
struct PartFile(Option<PathBuf>);

impl PartFile {
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }

    fn placed(mut self) {
        self.0 = None;
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Why a folder on the way to the content folder is unsafe, if it is.
/// `me` is the account the gateway writes files as. The folder itself
/// must be that account's and writable by nobody else; a folder above it
/// must be that account's or root's, and writable by others only when
/// sticky (`/tmp`), where nobody else can rename or remove what is ours.
fn ownership_problem(uid: u32, mode: u32, me: u32, itself: bool) -> Option<String> {
    if itself {
        if uid != me {
            return Some(format!(
                "owned by uid {uid}, not by the gateway's account (uid {me})"
            ));
        }
        if mode & 0o022 != 0 {
            return Some("writable by group or others (chmod go-w)".into());
        }
        return None;
    }
    if uid != me && uid != 0 {
        return Some(format!("owned by uid {uid}, not by uid {me} or root"));
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Some("writable by group or others and not sticky".into());
    }
    None
}

/// Checks that only the gateway's account (and root) can change what the
/// content folder holds: files there are served and, with
/// `--content-php`, run. The account is learned from a file created in the
/// folder (no libc call), which also proves the folder is writable.
fn check_ownership(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let shown = dir.display();
    let mut rnd = [0u8; 8];
    getrandom_fill(&mut rnd);
    let probe = dir.join(format!(".owner-check-{}", hex(&rnd)));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&probe)
        .map_err(|e| format!("--content-dir {shown}: the gateway cannot write in it: {e}"))?;
    let me = f.metadata().map(|m| m.uid());
    drop(f);
    let _ = std::fs::remove_file(&probe);
    let me = me.map_err(|e| format!("--content-dir {shown}: {e}"))?;
    for (i, d) in dir.ancestors().enumerate() {
        let m = std::fs::symlink_metadata(d)
            .map_err(|e| format!("--content-dir {shown}: {}: {e}", d.display()))?;
        if let Some(why) = ownership_problem(m.uid(), m.mode(), me, i == 0) {
            return Err(format!(
                "--content-dir {shown}: {} is {why}; files in the content folder are served (and may run), so only the gateway's account may change them",
                d.display()
            ));
        }
    }
    Ok(())
}

/// Runs file work on the blocking pool.
async fn blocking<T, F>(f: F) -> Result<T, ContentError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ContentError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| io_err("content task", e))?
}

impl ContentStore {
    /// The content folder: absolute, an existing folder reached without a
    /// link, owned by the gateway's account and writable by nobody else
    /// (nor any folder above it, unless sticky). Uploads left by a crash
    /// are removed.
    pub fn open(dir: &Path) -> Result<Self, String> {
        if !dir.is_absolute() {
            return Err(format!("--content-dir {}: an absolute path", dir.display()));
        }
        let c = std::fs::canonicalize(dir)
            .map_err(|e| format!("--content-dir {}: {e}", dir.display()))?;
        if c != dir {
            return Err(format!(
                "--content-dir {}: give the real path {} (no link in it)",
                dir.display(),
                c.display()
            ));
        }
        if !c.is_dir() {
            return Err(format!("--content-dir {}: not a folder", c.display()));
        }
        check_ownership(&c)?;
        if let Ok(sites) = std::fs::read_dir(&c) {
            for site in sites.flatten() {
                let Ok(inner) = std::fs::read_dir(site.path()) else {
                    continue;
                };
                for e in inner.flatten() {
                    if e.file_name().to_string_lossy().starts_with(".incoming-") {
                        tracing::warn!(path = %e.path().display(), "removing an unfinished content upload");
                        let _ = remove_any(&e.path());
                    }
                }
            }
        }
        Ok(Self {
            inner: Arc::new(Inner {
                dir: c,
                staged: std::sync::Mutex::new(Vec::new()),
            }),
            lock: Arc::new(tokio::sync::RwLock::new(())),
            php: false,
            limits: UploadLimits::default(),
        })
    }

    /// `--content-php`: PHP roots may lie in this folder. Off by default,
    /// because then the admin token (with mutual TLS for remote nodes)
    /// would be enough to run code on the node.
    #[must_use]
    pub fn allow_php(mut self, yes: bool) -> Self {
        self.php = yes;
        self
    }

    /// Other upload limits (tests).
    #[must_use]
    pub fn with_limits(mut self, limits: UploadLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.inner.dir
    }

    /// Whether PHP roots may lie in this folder (`--content-php`).
    pub fn php_allowed(&self) -> bool {
        self.php
    }

    /// Shared hold for an apply that checks roots: no release is removed
    /// or replaced while it runs.
    pub async fn hold(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.lock.read().await
    }

    /// Committed releases, by site and id.
    pub async fn list(&self) -> Result<Vec<Committed>, ContentError> {
        let g = self.lock.clone().read_owned().await;
        let inner = self.inner.clone();
        blocking(move || {
            let _g = g;
            inner.list()
        })
        .await
    }

    /// Starts (or resumes) the upload of a release from its manifest.
    /// `claimed` must be the manifest's digest. A release committed with
    /// the same digest answers `committed`.
    pub async fn stage(
        &self,
        site: &str,
        release: &str,
        text: &[u8],
        claimed: Option<&str>,
    ) -> Result<Staged, ContentError> {
        check_site(site)?;
        check_release(release)?;
        let m = parse_manifest(text)?;
        if claimed != Some(m.digest.as_str()) {
            return Err(ContentError::Bad(
                "the manifest does not match x-content-digest; nothing was staged".into(),
            ));
        }
        let g = self.lock.clone().write_owned().await;
        let inner = self.inner.clone();
        let (site, release, text) = (site.to_owned(), release.to_owned(), text.to_vec());
        blocking(move || {
            let _g = g;
            inner.stage(&site, &release, &text, m)
        })
        .await
    }

    /// Writes one file of an upload in progress from `body`: it must be in
    /// the manifest and match its size and SHA-256, else nothing is kept.
    /// The body is streamed without the lock, within the upload limits.
    pub async fn put_file<B>(
        &self,
        site: &str,
        release: &str,
        path: &str,
        body: B,
    ) -> Result<(), ContentError>
    where
        B: http_body::Body<Data = Bytes> + Unpin,
        B::Error: std::fmt::Display,
    {
        check_site(site)?;
        check_release(release)?;
        check_path(path)?;
        let (site, release, path) = (site.to_owned(), release.to_owned(), path.to_owned());
        // 1. Under the lock: the manifest entry and a new temporary file.
        let g = self.lock.clone().read_owned().await;
        let inner = self.inner.clone();
        let (s, r, p) = (site.clone(), release.clone(), path.clone());
        let (file, part, digest, entry) = blocking(move || {
            let _g = g;
            inner.begin_file(&s, &r, &p)
        })
        .await?;
        // 2. Without the lock: the body, checked against the entry.
        let deadline = tokio::time::Instant::now() + self.limits.deadline_for(entry.size);
        write_checked(file, body, &entry, self.limits.idle, deadline).await?;
        // 3. Under the lock: the same upload still wants this file.
        let g = self.lock.clone().read_owned().await;
        let inner = self.inner.clone();
        blocking(move || {
            let _g = g;
            inner.place_file(&site, &release, &path, part, &digest, &entry)
        })
        .await
    }

    /// Makes a finished upload a release: every file present with its
    /// size, then the manifest and stamp are written and the folder is
    /// renamed into `releases/` (atomic on one file system).
    pub async fn commit(&self, site: &str, release: &str) -> Result<Committed, ContentError> {
        check_site(site)?;
        check_release(release)?;
        let g = self.lock.clone().write_owned().await;
        let inner = self.inner.clone();
        let (site, release) = (site.to_owned(), release.to_owned());
        blocking(move || {
            let _g = g;
            inner.commit(&site, &release)
        })
        .await
    }

    /// Removes a release (and an upload of it) unless a root that
    /// `in_use` answers lies inside it. `in_use` is asked once the store
    /// is locked, so an apply that starts serving the release either
    /// finished before (and its roots are seen) or waits until the release
    /// is gone (and is refused).
    pub async fn delete<F>(&self, site: &str, release: &str, in_use: F) -> Result<(), ContentError>
    where
        F: FnOnce() -> Vec<PathBuf>,
    {
        check_site(site)?;
        check_release(release)?;
        let g = self.lock.clone().write_owned().await;
        let roots = in_use();
        let inner = self.inner.clone();
        let (site, release) = (site.to_owned(), release.to_owned());
        blocking(move || {
            let _g = g;
            inner.delete(&site, &release, &roots)
        })
        .await
    }

    /// Problems with `cfg`'s static and PHP roots that lie in this folder:
    /// each must be a committed release, and a PHP root needs
    /// `--content-php`. Call with [`Self::hold`] held.
    pub fn check(&self, cfg: &GatewayConfig) -> Vec<ConfigError> {
        let dir = &self.inner.dir;
        let mut errors = Vec::new();
        for (i, r) in cfg.routes.iter().enumerate() {
            let (root, php) = match &r.action {
                RouteAction::Static(s) => (&s.root, false),
                RouteAction::Php(s) => (&s.root, true),
                _ => continue,
            };
            let path = format!("routes[{i}].action.root");
            // `..` or `.` would let a root that names another place reach
            // this folder (or one that names this folder leave it).
            if has_dot_parts(root) {
                errors.push(ConfigError {
                    path,
                    message: "must not contain '.' or '..' parts".into(),
                });
                continue;
            }
            if !root.starts_with(dir) {
                continue;
            }
            if php && !self.php {
                errors.push(ConfigError {
                    path,
                    message: format!(
                        "{} is a PHP root in the content folder; files uploaded there would run as code, so this node needs --content-php to allow it",
                        root.display()
                    ),
                });
                continue;
            }
            let rel: Vec<Component<'_>> = root
                .strip_prefix(dir)
                .map(|p| p.components().collect())
                .unwrap_or_default();
            let ok = match rel.as_slice() {
                [
                    Component::Normal(site),
                    Component::Normal(rs),
                    Component::Normal(id),
                ] if rs.to_str() == Some("releases") => match (site.to_str(), id.to_str()) {
                    (Some(site), Some(id)) => {
                        check_site(site).is_ok()
                            && check_release(id).is_ok()
                            && self.inner.committed(site, id).is_some()
                    }
                    _ => false,
                },
                _ => false,
            };
            if !ok {
                errors.push(ConfigError {
                    path,
                    message: format!(
                        "{} is in the content folder but is not a release committed on this node; upload it first (the panel does this before it pushes)",
                        root.display()
                    ),
                });
            }
        }
        errors
    }
}

/// Whether a path has a `.` or `..` part (as written, before the parts
/// are normalized away).
fn has_dot_parts(p: &Path) -> bool {
    p.as_os_str()
        .as_encoded_bytes()
        .split(|b| *b == b'/')
        .any(|c| c == b"." || c == b"..")
}

impl Inner {
    fn releases(&self, site: &str) -> PathBuf {
        self.dir.join(site).join("releases")
    }

    fn staging(&self, site: &str, release: &str) -> PathBuf {
        self.dir.join(site).join(format!(".incoming-{release}"))
    }

    /// The committed digest of a release: its folder and stamp exist.
    fn committed(&self, site: &str, release: &str) -> Option<String> {
        let rel = self.releases(site);
        if !is_dir(&rel.join(release)) {
            return None;
        }
        let stamp = read_small(&rel.join(format!("{release}.digest")), 128)?;
        let s = String::from_utf8(stamp).ok()?;
        let s = s.trim();
        (s.starts_with("sha256:") && s.len() == 71).then(|| s.to_owned())
    }

    fn list(&self) -> Result<Vec<Committed>, ContentError> {
        let mut out = Vec::new();
        let sites = std::fs::read_dir(&self.dir).map_err(|e| io_err("list sites", e))?;
        for site in sites.flatten() {
            let site = site.file_name().to_string_lossy().into_owned();
            if check_site(&site).is_err() {
                continue;
            }
            let Ok(rels) = std::fs::read_dir(self.releases(&site)) else {
                continue;
            };
            for r in rels.flatten() {
                let id = r.file_name().to_string_lossy().into_owned();
                if check_release(&id).is_err() {
                    continue;
                }
                if let Some(digest) = self.committed(&site, &id) {
                    out.push(Committed {
                        site: site.clone(),
                        release: id,
                        digest,
                    });
                }
            }
        }
        out.sort_by(|a, b| (&a.site, &a.release).cmp(&(&b.site, &b.release)));
        Ok(out)
    }

    fn remember(&self, key: String, m: Arc<Manifest>) {
        let mut g = self.staged.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|(k, _)| *k != key);
        g.push((key, m));
        if g.len() > MAX_STAGED {
            g.remove(0);
        }
    }

    fn forget(&self, key: &str) {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(k, _)| k != key);
    }

    /// The manifest of an upload in progress.
    fn staged(&self, site: &str, release: &str) -> Result<Arc<Manifest>, ContentError> {
        let key = format!("{site}/{release}");
        if let Some((_, m)) = self
            .staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(k, _)| *k == key)
        {
            return Ok(m.clone());
        }
        let text = read_small(
            &self.staging(site, release).join(".manifest"),
            MAX_MANIFEST as u64 + 1,
        )
        .ok_or_else(|| {
            ContentError::Conflict(format!(
                "no upload of {key} is in progress; send its manifest first"
            ))
        })?;
        let m = Arc::new(parse_manifest(&text)?);
        self.remember(key, m.clone());
        Ok(m)
    }

    fn stage(
        &self,
        site: &str,
        release: &str,
        text: &[u8],
        m: Manifest,
    ) -> Result<Staged, ContentError> {
        if let Some(d) = self.committed(site, release) {
            return if d == m.digest {
                Ok(Staged {
                    committed: true,
                    digest: d,
                    needed: Vec::new(),
                })
            } else {
                Err(ContentError::Conflict(format!(
                    "release {site}/{release} is committed here with another digest ({d}); delete it first"
                )))
            };
        }
        let rel = self.releases(site);
        if std::fs::symlink_metadata(rel.join(release)).is_ok() {
            return Err(ContentError::Conflict(format!(
                "{} exists but was not committed here; remove it",
                rel.join(release).display()
            )));
        }
        // A stamp without its folder (a crash between the two): stale.
        let _ = std::fs::remove_file(rel.join(format!("{release}.digest")));
        ensure_dir(&self.dir.join(site))?;
        let staging = self.staging(site, release);
        let same = read_small(&staging.join(".manifest"), MAX_MANIFEST as u64 + 1)
            .is_some_and(|t| t == text);
        if same {
            // Resumed: temporary files of earlier attempts are stale (an
            // upload still streaming into one fails when it is placed).
            if let Ok(rd) = std::fs::read_dir(&staging) {
                for e in rd.flatten() {
                    if e.file_name().to_string_lossy().starts_with(".part-") {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
        } else {
            remove_any(&staging).map_err(|e| io_err("reset the upload", e))?;
            ensure_dir(&staging)?;
            write_atomic(&staging, ".manifest", text)?;
        }
        let needed = m
            .files
            .iter()
            .filter(|(p, f)| {
                !std::fs::symlink_metadata(staging.join(p))
                    .is_ok_and(|md| md.is_file() && md.len() == f.size)
            })
            .map(|(p, _)| p.clone())
            .collect();
        let digest = m.digest.clone();
        self.remember(format!("{site}/{release}"), Arc::new(m));
        Ok(Staged {
            committed: false,
            digest,
            needed,
        })
    }

    /// The entry of `path` in the upload's manifest, its folders, and a new
    /// temporary file in the upload's folder.
    fn begin_file(
        &self,
        site: &str,
        release: &str,
        path: &str,
    ) -> Result<(std::fs::File, PartFile, String, FileEntry), ContentError> {
        let m = self.staged(site, release)?;
        let entry = m.files.get(path).cloned().ok_or_else(|| {
            ContentError::Bad(format!(
                "{path:?} is not in the manifest of {site}/{release}"
            ))
        })?;
        let staging = self.staging(site, release);
        self.folders_of(&staging, path)?;
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let tmp = staging.join(format!(".part-{}", hex(&rnd)));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| io_err("create file", e))?;
        Ok((file, PartFile(Some(tmp)), m.digest.clone(), entry))
    }

    fn folders_of(&self, staging: &Path, path: &str) -> Result<(), ContentError> {
        let parts = check_path(path)?;
        let mut parent = staging.to_path_buf();
        for p in &parts[..parts.len().saturating_sub(1)] {
            parent.push(p);
            ensure_dir(&parent)?;
        }
        Ok(())
    }

    /// Gives a checked temporary file its name, if the upload it was
    /// written for is still the one in progress.
    fn place_file(
        &self,
        site: &str,
        release: &str,
        path: &str,
        part: PartFile,
        digest: &str,
        entry: &FileEntry,
    ) -> Result<(), ContentError> {
        let m = self.staged(site, release)?;
        if m.digest != digest || m.files.get(path) != Some(entry) {
            return Err(ContentError::Conflict(format!(
                "the upload of {site}/{release} changed while {path:?} was sent; send it again"
            )));
        }
        let staging = self.staging(site, release);
        self.folders_of(&staging, path)?;
        std::fs::rename(part.path(), staging.join(path)).map_err(|e| io_err("place file", e))?;
        part.placed();
        Ok(())
    }

    fn commit(&self, site: &str, release: &str) -> Result<Committed, ContentError> {
        let key = format!("{site}/{release}");
        let m = match self.staged(site, release) {
            Ok(m) => m,
            Err(e) => {
                return match self.committed(site, release) {
                    Some(digest) => Ok(Committed {
                        site: site.into(),
                        release: release.into(),
                        digest,
                    }),
                    None => Err(e),
                };
            }
        };
        let staging = self.staging(site, release);
        let missing: Vec<&String> = m
            .files
            .iter()
            .filter(|(p, f)| {
                !std::fs::symlink_metadata(staging.join(p))
                    .is_ok_and(|md| md.is_file() && md.len() == f.size)
            })
            .map(|(p, _)| p)
            .collect();
        if !missing.is_empty() {
            let names: Vec<&str> = missing
                .iter()
                .take(LIST_AT_MOST)
                .map(|s| s.as_str())
                .collect();
            return Err(ContentError::Conflict(format!(
                "{} of {} files are missing: {}{}",
                missing.len(),
                m.files.len(),
                names.join(", "),
                if missing.len() > LIST_AT_MOST {
                    ", …"
                } else {
                    ""
                }
            )));
        }
        let text =
            read_small(&staging.join(".manifest"), MAX_MANIFEST as u64 + 1).ok_or_else(|| {
                ContentError::Conflict(format!("the upload of {key} has no manifest"))
            })?;
        // Only listed files and their folders may remain.
        if let Ok(rd) = std::fs::read_dir(&staging) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with('.') {
                    remove_any(&e.path()).map_err(|e| io_err("clean the upload", e))?;
                }
            }
        }
        let rel = self.releases(site);
        ensure_dir(&rel)?;
        write_atomic(&rel, &format!("{release}.files"), &text)?;
        write_atomic(&rel, &format!("{release}.digest"), m.digest.as_bytes())?;
        if let Err(e) = std::fs::rename(&staging, rel.join(release)) {
            let _ = std::fs::remove_file(rel.join(format!("{release}.digest")));
            return Err(io_err("activate the release", e));
        }
        sync_dir(&rel);
        self.forget(&key);
        tracing::info!(site, release, digest = %m.digest, files = m.files.len(), "content release committed");
        Ok(Committed {
            site: site.into(),
            release: release.into(),
            digest: m.digest.clone(),
        })
    }

    fn delete(&self, site: &str, release: &str, in_use: &[PathBuf]) -> Result<(), ContentError> {
        let rel = self.releases(site);
        let root = rel.join(release);
        if in_use.iter().any(|r| r.starts_with(&root)) {
            return Err(ContentError::Conflict(format!(
                "release {site}/{release} is served by the running configuration"
            )));
        }
        let staging = self.staging(site, release);
        let stamp = rel.join(format!("{release}.digest"));
        let exists = [&root, &staging, &stamp]
            .iter()
            .any(|p| std::fs::symlink_metadata(p).is_ok());
        if !exists {
            return Err(ContentError::Missing(format!(
                "no release {site}/{release} here"
            )));
        }
        // The stamp goes first: without it the release is no longer usable.
        remove_any(&stamp).map_err(|e| io_err("remove the stamp", e))?;
        let _ = remove_any(&rel.join(format!("{release}.files")));
        remove_any(&root).map_err(|e| io_err("remove the release", e))?;
        remove_any(&staging).map_err(|e| io_err("remove the upload", e))?;
        self.forget(&format!("{site}/{release}"));
        tracing::info!(site, release, "content release deleted");
        Ok(())
    }
}

fn getrandom_fill(buf: &mut [u8]) {
    // ring's system random source; a failure only makes the temporary name
    // predictable, which `create_new` still keeps safe.
    use ring::rand::SecureRandom as _;
    let _ = ring::rand::SystemRandom::new().fill(buf);
}

/// Streams `body` into `file`, refusing more bytes than the manifest says,
/// a pause longer than `idle` and an end later than `deadline`, and checks
/// the size and SHA-256 at the end.
async fn write_checked<B>(
    file: std::fs::File,
    mut body: B,
    entry: &FileEntry,
    idle: Duration,
    deadline: tokio::time::Instant,
) -> Result<(), ContentError>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    use tokio::io::AsyncWriteExt as _;
    let mut f = tokio::fs::File::from_std(file);
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut total: u64 = 0;
    loop {
        let wait = deadline.min(tokio::time::Instant::now() + idle);
        let frame = match tokio::time::timeout_at(wait, body.frame()).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) if tokio::time::Instant::now() >= deadline => {
                return Err(ContentError::Bad(
                    "the upload took too long; nothing was kept".into(),
                ));
            }
            Err(_) => {
                return Err(ContentError::Bad(format!(
                    "no data for {} s; nothing was kept",
                    idle.as_secs_f32()
                )));
            }
        };
        let frame = frame.map_err(|e| ContentError::Bad(format!("upload: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        total = total.saturating_add(data.len() as u64);
        if total > entry.size {
            return Err(ContentError::Bad(format!(
                "the file is larger than the manifest says ({} bytes)",
                entry.size
            )));
        }
        ctx.update(&data);
        f.write_all(&data)
            .await
            .map_err(|e| io_err("write file", e))?;
    }
    if total != entry.size {
        return Err(ContentError::Bad(format!(
            "the file has {total} bytes, the manifest says {}",
            entry.size
        )));
    }
    if hex(ctx.finish().as_ref()) != entry.sha256 {
        return Err(ContentError::Bad(
            "the file does not match its SHA-256 in the manifest".into(),
        ));
    }
    f.sync_data().await.map_err(|e| io_err("write file", e))?;
    Ok(())
}

/// Decodes `%XX` escapes of a URL path; `None` when malformed or not UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn error(status: StatusCode, message: &str) -> (StatusCode, serde_json::Value) {
    (status, serde_json::json!({ "error": message }))
}

/// The static and PHP roots the running configuration serves.
fn running_roots(gw: &crate::control::Gateway) -> Vec<PathBuf> {
    gw.snapshot()
        .config
        .routes
        .iter()
        .filter_map(|r| match &r.action {
            RouteAction::Static(s) => Some(s.root.clone()),
            RouteAction::Php(s) => Some(s.root.clone()),
            _ => None,
        })
        .collect()
}

/// `/content` and below on the admin API (the caller checked the token).
pub async fn handle(
    req: Request<hyper::body::Incoming>,
    gw: &crate::control::Gateway,
) -> (StatusCode, serde_json::Value) {
    let Some(store) = gw.content() else {
        return error(
            StatusCode::NOT_FOUND,
            "this gateway has no content folder (start it with --content-dir)",
        );
    };
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let rest = path.strip_prefix("/content").unwrap_or("");
    let segs: Vec<&str> = rest
        .strip_prefix('/')
        .unwrap_or(rest)
        .splitn(4, '/')
        .collect();
    let done = |r: Result<serde_json::Value, ContentError>| match r {
        Ok(v) => (StatusCode::OK, v),
        Err(e) => error(e.status(), &e.to_string()),
    };
    match (&method, segs.as_slice()) {
        (&Method::GET, [""]) => done(
            store
                .list()
                .await
                .map(|l| serde_json::json!({ "dir": store.dir(), "releases": l })),
        ),
        (&Method::PUT, [site, release]) => {
            let claimed = req
                .headers()
                .get("x-content-digest")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_ascii_lowercase());
            let (site, release) = ((*site).to_owned(), (*release).to_owned());
            let body = Limited::new(req.into_body(), MAX_MANIFEST).collect();
            let text = match tokio::time::timeout(MANIFEST_WITHIN, body).await {
                Ok(Ok(b)) => b.to_bytes(),
                Ok(Err(_)) => {
                    return error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "the manifest is too large or unreadable",
                    );
                }
                Err(_) => {
                    return error(
                        StatusCode::REQUEST_TIMEOUT,
                        "the manifest did not arrive in time; nothing was staged",
                    );
                }
            };
            done(
                store
                    .stage(&site, &release, &text, claimed.as_deref())
                    .await
                    .map(|s| serde_json::to_value(s).unwrap_or_default()),
            )
        }
        (&Method::PUT, [site, release, "files", file]) => {
            let Some(file) = percent_decode(file) else {
                return error(StatusCode::BAD_REQUEST, "the file path is not valid UTF-8");
            };
            let (site, release) = ((*site).to_owned(), (*release).to_owned());
            done(
                store
                    .put_file(&site, &release, &file, req.into_body())
                    .await
                    .map(|()| serde_json::json!({ "written": file })),
            )
        }
        (&Method::POST, [site, release, "commit"]) => done(
            store
                .commit(site, release)
                .await
                .map(|c| serde_json::to_value(c).unwrap_or_default()),
        ),
        (&Method::DELETE, [site, release]) => {
            // The running roots are read under the store's lock (an apply
            // holds it shared across its swap), never before it.
            done(
                store
                    .delete(site, release, || running_roots(gw))
                    .await
                    .map(|()| serde_json::json!({ "deleted": format!("{site}/{release}") })),
            )
        }
        (_, [""] | [_, _] | [_, _, "files", _] | [_, _, "commit"]) => {
            error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => error(StatusCode::NOT_FOUND, "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;

    fn sha(b: &[u8]) -> String {
        hex(ring::digest::digest(&ring::digest::SHA256, b).as_ref())
    }

    fn manifest(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut v: Vec<_> = files.to_vec();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v.iter()
            .map(|(p, d)| format!("{} {} {p}\n", sha(d), d.len()))
            .collect::<String>()
            .into_bytes()
    }

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> Tmp {
        let mut r = [0u8; 6];
        getrandom_fill(&mut r);
        let p = std::env::temp_dir().join(format!("pgw-content-{tag}-{}", hex(&r)));
        std::fs::create_dir_all(&p).expect("tmp");
        Tmp(std::fs::canonicalize(&p).expect("canonical"))
    }

    const ID: &str = "20261216-120000-0001";

    #[test]
    fn names_and_paths_follow_the_panels_rules() {
        assert!(check_site("blog-2").is_ok());
        for n in ["", "-a", "Blog", "a/b", "a.b", &"a".repeat(64)] {
            assert!(check_site(n).is_err(), "{n}");
        }
        assert!(check_release(ID).is_ok());
        assert!(check_release("../../../../etc/pass").is_err());
        assert!(check_release("2026").is_err());
        assert_eq!(check_path("a/b.html").expect("ok"), vec!["a", "b.html"]);
        assert!(check_path(".well-known/security.txt").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "a/../b",
            "..",
            "./a",
            "a//b",
            "a/",
            ".env",
            "a/.git/x",
            "__MACOSX/a",
            "a\\b",
            "a\0b",
            "a\nb",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        assert!(check_path(&"a/".repeat(40)).is_err(), "too deep");
    }

    #[test]
    fn manifests_are_strict_and_digested() {
        let text = manifest(&[("index.html", b"hi"), ("a/b.js", b"x")]);
        let m = parse_manifest(&text).expect("parse");
        assert_eq!(m.files.len(), 2);
        assert_eq!(m.bytes, 3);
        assert_eq!(m.digest, digest(&text));
        assert!(m.digest.starts_with("sha256:") && m.digest.len() == 71);
        let h = sha(b"x");
        for (bad, why) in [
            (format!("{h} 1 b\n{h} 1 a\n"), "sorted"),
            (format!("{h} 1 a\n{h} 1 a\n"), "sorted"),
            (format!("{h} 1 a\n{h} 1 a/b\n"), "both a file and a folder"),
            (format!("{h} 1 ../x\n"), "'..'"),
            (format!("{h} 1 .env\n"), "hidden"),
            (format!("{} 1 a\n", h.to_uppercase()), "64 lower-case"),
            (format!("{h} -1 a\n"), "bad size"),
            (format!("{h} 1 a"), "end with a new line"),
            (format!("{h} {} a\n", MAX_FILE + 1), "larger than"),
            (String::new(), "end with a new line"),
            (format!("{h} 1\n"), "expected"),
        ] {
            let e = parse_manifest(bad.as_bytes()).expect_err(why).to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn percent_escapes_decode_strictly() {
        assert_eq!(
            percent_decode("a%20b/%C3%BC.html").as_deref(),
            Some("a b/ü.html")
        );
        assert_eq!(percent_decode("%2e%2e/x").as_deref(), Some("../x"));
        assert!(percent_decode("%zz").is_none());
        assert!(percent_decode("%4").is_none());
        assert!(percent_decode("%ff").is_none());
    }

    async fn put(s: &ContentStore, path: &str, data: &[u8]) -> Result<(), ContentError> {
        s.put_file("blog", ID, path, Full::new(Bytes::copy_from_slice(data)))
            .await
    }

    #[tokio::test]
    async fn staging_files_commit_and_delete() {
        let t = tmp("flow");
        let s = ContentStore::open(&t.0).expect("open");
        let files: &[(&str, &[u8])] = &[("index.html", b"<h1>hi</h1>"), ("css/a.css", b"body{}")];
        let text = manifest(files);
        let d = digest(&text);

        // The digest must match.
        let e = s
            .stage("blog", ID, &text, Some("sha256:00"))
            .await
            .expect_err("digest");
        assert!(matches!(e, ContentError::Bad(_)), "{e}");
        let st = s.stage("blog", ID, &text, Some(&d)).await.expect("stage");
        assert!(!st.committed);
        assert_eq!(st.needed, vec!["css/a.css", "index.html"]);

        // Files outside the manifest, wrong sizes and wrong bytes are refused.
        assert!(put(&s, "other.html", b"x").await.is_err());
        assert!(put(&s, "index.html", b"<h1>hi</h1>!").await.is_err());
        assert!(put(&s, "index.html", b"<h1>h</h1>").await.is_err());
        assert!(put(&s, "index.html", b"<h1>ho</h1>").await.is_err());
        let e = s.commit("blog", ID).await.expect_err("missing");
        assert!(e.to_string().contains("2 of 2 files are missing"), "{e}");
        assert!(s.check_root_ok(ID).is_err(), "not committed yet");

        put(&s, "index.html", b"<h1>hi</h1>").await.expect("index");
        // Resuming the same manifest keeps what arrived.
        let st = s.stage("blog", ID, &text, Some(&d)).await.expect("resume");
        assert_eq!(st.needed, vec!["css/a.css"]);
        put(&s, "css/a.css", b"body{}").await.expect("css");
        let c = s.commit("blog", ID).await.expect("commit");
        assert_eq!(c.digest, d);
        let root = t.0.join("blog/releases").join(ID);
        assert_eq!(
            std::fs::read(root.join("index.html")).expect("read"),
            b"<h1>hi</h1>"
        );
        assert!(!root.join(".manifest").exists());
        assert!(!t.0.join("blog").join(format!(".incoming-{ID}")).exists());
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(root.join("css/a.css"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
        assert_eq!(s.list().await.expect("list"), vec![c.clone()]);
        assert!(s.check_root_ok(ID).is_ok());

        // Idempotent; another digest for the same id is refused.
        let st = s.stage("blog", ID, &text, Some(&d)).await.expect("again");
        assert!(st.committed);
        let other = manifest(&[("index.html", b"other")]);
        let e = s
            .stage("blog", ID, &other, Some(&digest(&other)))
            .await
            .expect_err("other");
        assert!(matches!(e, ContentError::Conflict(_)), "{e}");

        // Not deleted while served; deleted otherwise, links not followed.
        let e = s
            .delete("blog", ID, || vec![root.clone()])
            .await
            .expect_err("served");
        assert!(matches!(e, ContentError::Conflict(_)), "{e}");
        let outside = tmp("outside");
        std::fs::write(outside.0.join("keep"), b"k").expect("write");
        std::os::unix::fs::symlink(&outside.0, root.join("link")).expect("link");
        s.delete("blog", ID, Vec::new).await.expect("delete");
        assert!(!root.exists());
        assert!(outside.0.join("keep").exists(), "a link is never followed");
        assert!(s.list().await.expect("list").is_empty());
        assert!(matches!(
            s.delete("blog", ID, Vec::new).await,
            Err(ContentError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn a_stale_stamp_or_a_foreign_folder_is_handled() {
        let t = tmp("stale");
        let s = ContentStore::open(&t.0).expect("open");
        let text = manifest(&[("i.html", b"1")]);
        let d = digest(&text);
        // A stamp without its folder is not a release and is cleared.
        std::fs::create_dir_all(t.0.join("blog/releases")).expect("dir");
        std::fs::write(t.0.join(format!("blog/releases/{ID}.digest")), &d).expect("stamp");
        assert!(s.list().await.expect("list").is_empty());
        let st = s.stage("blog", ID, &text, Some(&d)).await.expect("stage");
        assert!(!st.committed);
        // A folder this gateway did not commit is never replaced.
        let other = "20261216-120000-0002";
        std::fs::create_dir_all(t.0.join("blog/releases").join(other)).expect("dir");
        let e = s
            .stage("blog", other, &text, Some(&d))
            .await
            .expect_err("foreign");
        assert!(matches!(e, ContentError::Conflict(_)), "{e}");
        // A crash leftover is removed at start.
        drop(s);
        let s = ContentStore::open(&t.0).expect("reopen");
        assert!(!t.0.join("blog").join(format!(".incoming-{ID}")).exists());
        assert!(matches!(
            s.commit("blog", ID).await,
            Err(ContentError::Conflict(_))
        ));
    }

    #[test]
    fn the_folder_must_be_absolute_and_real() {
        assert!(ContentStore::open(Path::new("relative")).is_err());
        let t = tmp("real");
        let link = t.0.join("link");
        std::fs::create_dir(t.0.join("real")).expect("dir");
        std::os::unix::fs::symlink(t.0.join("real"), &link).expect("link");
        let e = ContentStore::open(&link).expect_err("link");
        assert!(e.contains("real path"), "{e}");
    }

    impl ContentStore {
        fn check_root_ok(&self, id: &str) -> Result<(), Vec<ConfigError>> {
            let root = self.dir().join("blog/releases").join(id);
            self.check_action(serde_json::json!({"type": "static", "root": root}))
        }

        fn check_action(&self, action: serde_json::Value) -> Result<(), Vec<ConfigError>> {
            // Parsed, not validated: an apply checks content first.
            let cfg: GatewayConfig = serde_json::from_value(serde_json::json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "routes": [{"id": "s", "tenant": "t", "listeners": ["web"], "hosts": ["s.test"],
                            "action": action}]
            }))
            .expect("cfg");
            let e = self.check(&cfg);
            if e.is_empty() { Ok(()) } else { Err(e) }
        }
    }

    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// A request body that never sends anything (a stalled client).
    struct Stall;
    impl http_body::Body for Stall {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            Poll::Pending
        }
    }

    /// A body whose only chunk arrives when the test sends it.
    struct Gate(Option<tokio::sync::oneshot::Receiver<Bytes>>);
    impl http_body::Body for Gate {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            use std::future::Future as _;
            let Some(rx) = self.0.as_mut() else {
                return Poll::Ready(None);
            };
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(b)) => {
                    self.0 = None;
                    Poll::Ready(Some(Ok(http_body::Frame::data(b))))
                }
                Poll::Ready(Err(_)) => {
                    self.0 = None;
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    fn parts(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with(".part-"))
                    .map(|e| e.path())
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn wait_for_part(dir: &Path) {
        for _ in 0..200 {
            if !parts(dir).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no temporary file appeared in {}", dir.display());
    }

    const SHORT: UploadLimits = UploadLimits {
        idle: Duration::from_millis(400),
        floor: Duration::from_secs(5),
        min_rate: 1 << 20,
    };

    async fn staged_store(tag: &str) -> (Tmp, Arc<ContentStore>, Vec<u8>, PathBuf) {
        let t = tmp(tag);
        let s = Arc::new(ContentStore::open(&t.0).expect("open").with_limits(SHORT));
        let text = manifest(&[("index.html", b"<h1>hi</h1>"), ("a.css", b"x")]);
        s.stage("blog", ID, &text, Some(&digest(&text)))
            .await
            .expect("stage");
        let staging = t.0.join("blog").join(format!(".incoming-{ID}"));
        (t, s, text, staging)
    }

    /// A client that stops sending in the middle of a file holds no lock:
    /// applies, listings, commits and deletes go on, and the upload ends
    /// after the idle limit with its temporary file removed.
    #[tokio::test]
    async fn a_stalled_upload_blocks_neither_writers_nor_applies() {
        let (_t, s, _, staging) = staged_store("stall").await;
        let up = {
            let s = s.clone();
            tokio::spawn(async move { s.put_file("blog", ID, "index.html", Stall).await })
        };
        wait_for_part(&staging).await;
        let within = Duration::from_secs(2);
        drop(
            tokio::time::timeout(within, s.hold())
                .await
                .expect("apply hold"),
        );
        tokio::time::timeout(within, s.list())
            .await
            .expect("list in time")
            .expect("list");
        let e = tokio::time::timeout(within, s.commit("blog", ID))
            .await
            .expect("commit in time")
            .expect_err("files missing");
        assert!(e.to_string().contains("missing"), "{e}");
        let e = up.await.expect("join").expect_err("idle");
        assert!(e.to_string().contains("no data for"), "{e}");
        assert!(parts(&staging).is_empty(), "temporary file removed");
        assert!(!staging.join("index.html").exists());
    }

    #[tokio::test]
    async fn a_dropped_upload_leaves_no_temporary_file() {
        let (_t, s, _, staging) = staged_store("dropped").await;
        let up = {
            let s = s.clone();
            tokio::spawn(async move { s.put_file("blog", ID, "index.html", Stall).await })
        };
        wait_for_part(&staging).await;
        up.abort();
        assert!(up.await.is_err(), "aborted");
        assert!(
            parts(&staging).is_empty(),
            "removed when the request is dropped"
        );
    }

    #[tokio::test]
    async fn resuming_an_upload_clears_stale_temporary_files() {
        let (_t, s, text, staging) = staged_store("resume").await;
        std::fs::write(staging.join(".part-0011223344556677"), b"half").expect("write");
        let st = s
            .stage("blog", ID, &text, Some(&digest(&text)))
            .await
            .expect("resume");
        assert_eq!(st.needed.len(), 2);
        assert!(parts(&staging).is_empty());
        assert!(staging.join(".manifest").exists(), "the manifest stays");
    }

    /// A file streamed while its upload was deleted and started again with
    /// another manifest never takes a name in the new upload.
    #[tokio::test]
    async fn a_file_is_placed_only_in_the_upload_it_was_sent_for() {
        let (_t, s, _, staging) = staged_store("changed").await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let up = {
            let s = s.clone();
            tokio::spawn(async move { s.put_file("blog", ID, "index.html", Gate(Some(rx))).await })
        };
        wait_for_part(&staging).await;
        s.delete("blog", ID, Vec::new).await.expect("delete");
        let other = manifest(&[("index.html", b"<h1>hi</h1>")]);
        s.stage("blog", ID, &other, Some(&digest(&other)))
            .await
            .expect("stage again");
        tx.send(Bytes::from_static(b"<h1>hi</h1>")).expect("send");
        assert!(up.await.expect("join").is_err(), "not placed");
        assert!(!staging.join("index.html").exists());
        assert!(parts(&staging).is_empty());
    }

    #[test]
    fn upload_deadlines_grow_with_the_size() {
        let l = UploadLimits::default();
        assert_eq!(l.deadline_for(0), Duration::from_secs(60));
        assert_eq!(l.deadline_for(MAX_FILE), Duration::from_secs(60 + 1024));
        let odd = UploadLimits {
            min_rate: 0,
            ..UploadLimits::default()
        };
        assert!(odd.deadline_for(u64::MAX) >= Duration::from_secs(60));
    }

    /// The running roots are read once the store is locked: an apply that
    /// starts serving the release while a delete waits is seen.
    #[tokio::test]
    async fn delete_reads_the_running_roots_under_the_lock() {
        let (t, s, _, _) = staged_store("race").await;
        put(&s, "index.html", b"<h1>hi</h1>").await.expect("index");
        put(&s, "a.css", b"x").await.expect("css");
        s.commit("blog", ID).await.expect("commit");
        let root = t.0.join("blog/releases").join(ID);
        let running = Arc::new(std::sync::Mutex::new(Vec::<PathBuf>::new()));
        // An apply holds the store while it swaps documents.
        let apply = s.hold().await;
        let del = {
            let (s, running) = (s.clone(), running.clone());
            tokio::spawn(async move {
                s.delete("blog", ID, move || running.lock().expect("roots").clone())
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        running.lock().expect("roots").push(root.clone());
        drop(apply);
        let e = del.await.expect("join").expect_err("now served");
        assert!(matches!(e, ContentError::Conflict(_)), "{e}");
        assert!(root.exists());
    }

    #[tokio::test]
    async fn php_roots_in_the_folder_need_content_php() {
        let (t, s, _, _) = staged_store("php").await;
        put(&s, "index.html", b"<h1>hi</h1>").await.expect("index");
        put(&s, "a.css", b"x").await.expect("css");
        s.commit("blog", ID).await.expect("commit");
        let root = t.0.join("blog/releases").join(ID);
        let php = serde_json::json!({"type": "php", "root": root, "fpm": "127.0.0.1:9000"});
        let e = s.check_action(php.clone()).expect_err("off by default");
        assert!(e[0].message.contains("--content-php"), "{e:?}");
        // PHP roots elsewhere are not the content folder's business.
        assert!(
            s.check_action(
                serde_json::json!({"type": "php", "root": "/srv/app", "fpm": "127.0.0.1:9000"})
            )
            .is_ok()
        );
        let s = ContentStore::open(&t.0).expect("open").allow_php(true);
        assert!(s.php_allowed());
        assert!(s.check_action(php).is_ok(), "allowed with --content-php");
        // Still only committed releases.
        let other = t.0.join("blog/releases/20261216-120000-0009");
        assert!(
            s.check_action(
                serde_json::json!({"type": "php", "root": other, "fpm": "127.0.0.1:9000"})
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn roots_with_dot_parts_are_refused() {
        let (t, s, _, _) = staged_store("dots").await;
        // Lexically outside the folder, really inside it.
        let sneaky = format!("/nowhere/..{}/blog/releases/{ID}", t.0.display());
        let e = s
            .check_action(serde_json::json!({"type": "static", "root": sneaky}))
            .expect_err("..");
        assert!(e[0].message.contains("'..'"), "{e:?}");
        let dotted = format!("{}/./blog/releases/{ID}", t.0.display());
        assert!(
            s.check_action(serde_json::json!({"type": "static", "root": dotted}))
                .is_err()
        );
        assert!(has_dot_parts(Path::new("/a/../b")));
        assert!(has_dot_parts(Path::new("/a/.")));
        assert!(!has_dot_parts(Path::new("/a/.well-known/..b")));
    }

    #[test]
    fn only_the_gateways_account_may_change_the_folder() {
        use std::os::unix::fs::PermissionsExt as _;
        let me = 1000;
        assert_eq!(ownership_problem(me, 0o40755, me, true), None);
        assert!(
            ownership_problem(0, 0o40755, me, true).is_some(),
            "root's, not ours"
        );
        assert!(ownership_problem(1001, 0o40700, me, true).is_some());
        assert!(
            ownership_problem(me, 0o40775, me, true).is_some(),
            "group-writable"
        );
        assert!(
            ownership_problem(me, 0o40757, me, true).is_some(),
            "world-writable"
        );
        assert!(
            ownership_problem(me, 0o41777, me, true).is_some(),
            "sticky is not enough"
        );
        assert_eq!(
            ownership_problem(0, 0o40755, me, false),
            None,
            "root-owned above"
        );
        assert_eq!(ownership_problem(0, 0o41777, me, false), None, "/tmp");
        assert!(ownership_problem(0, 0o40777, me, false).is_some());
        assert!(ownership_problem(1001, 0o40755, me, false).is_some());

        let t = tmp("owner");
        let dir = t.0.join("content");
        std::fs::create_dir(&dir).expect("dir");
        let chmod = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod")
        };
        chmod(&dir, 0o755);
        ContentStore::open(&dir).expect("ours, 0755");
        assert!(
            std::fs::read_dir(&dir).expect("ls").next().is_none(),
            "the probe file is removed"
        );
        chmod(&dir, 0o775);
        let e = ContentStore::open(&dir).expect_err("group-writable");
        assert!(e.contains("writable by group or others"), "{e}");
        chmod(&dir, 0o755);
        chmod(&t.0, 0o777);
        let e = ContentStore::open(&dir).expect_err("a folder above is world-writable");
        assert!(e.contains("not sticky"), "{e}");
        chmod(&t.0, 0o1777);
        ContentStore::open(&dir).expect("sticky above");
        chmod(&t.0, 0o755);
        // Root writes through any mode; only an ordinary account is refused.
        use std::os::unix::fs::MetadataExt as _;
        if std::fs::metadata(&dir).expect("meta").uid() != 0 {
            chmod(&dir, 0o555);
            let e = ContentStore::open(&dir).expect_err("not writable");
            assert!(e.contains("cannot write"), "{e}");
            chmod(&dir, 0o755);
        }
    }
}
