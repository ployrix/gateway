//! Static files (the hosting engine's first half).
//!
//! Every lookup opens the site's root and resolves the request path beneath
//! that directory handle with `cap-std`: `..`, absolute paths and symbolic
//! links that lead outside the root fail like a missing file. Hidden files
//! (a path segment starting with `.`) are never served, `/.well-known/`
//! excepted. Blocking file-system calls run on Tokio's blocking pool.

use crate::client::{Body, BoxError, empty, full};
use crate::proxy::status;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::{Frame, SizeHint};
use ployrix_gateway_config::StaticSite;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncSeekExt, ReadBuf};

/// A static site, compiled from its configuration.
#[derive(Debug)]
pub struct Site {
    root: PathBuf,
    /// The root's directory handle, reopened when older than
    /// [`ROOT_REOPEN`] so a directory replaced at the same path is picked
    /// up within that time.
    handle: std::sync::Mutex<Option<(Arc<cap_std::fs::Dir>, std::time::Instant)>>,
    /// When a root that cannot be opened was last logged.
    warned: std::sync::Mutex<Option<std::time::Instant>>,
    index: Box<[Box<str>]>,
    fallback: Option<Box<str>>,
    cache_control: Option<HeaderValue>,
    /// Mark 304s as the gateway's own (the route has a browser cache
    /// policy, which treats them like the 200 they stand for).
    mark_not_modified: bool,
}

/// What a lookup found.
enum Lookup {
    File {
        file: std::fs::File,
        /// The whole content, for small files: read in the same blocking
        /// call as the lookup, so serving needs no second one.
        data: Option<Bytes>,
        len: u64,
        modified: Option<SystemTime>,
        /// Path relative to the root (`docs/index.html`).
        rel: String,
    },
    /// A directory asked for without its trailing slash.
    AddSlash,
    Missing,
    /// A link to a name that is never sent: 404, and no fallback.
    Refused,
}

/// The error [`resolve`] refuses a link with.
#[derive(Debug)]
struct RefusedLink;
impl std::fmt::Display for RefusedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("link to a name that is never served")
    }
}
impl std::error::Error for RefusedLink {}

impl Site {
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn new(s: &StaticSite) -> Self {
        Self {
            // Resolved once, now; links in it later are refused.
            root: std::fs::canonicalize(&s.root).unwrap_or_else(|_| s.root.clone()),
            handle: std::sync::Mutex::new(None),
            warned: std::sync::Mutex::new(None),
            index: s.index.iter().map(|i| i.as_str().into()).collect(),
            fallback: s.fallback.as_deref().map(Into::into),
            // Validated: printable ASCII.
            cache_control: s
                .cache_control
                .as_deref()
                .and_then(|c| HeaderValue::from_str(c).ok()),
            mark_not_modified: false,
        }
    }

    /// Marks this site's 304s with [`crate::browser_cache::GatewayMade`].
    pub fn mark_not_modified(&mut self) {
        self.mark_not_modified = true;
    }

    pub async fn serve<B>(&self, req: &Request<B>) -> Response<Body> {
        match self.route(req, None).await {
            Outcome::Done(r) => r,
            // Without PHP rules nothing is a script.
            Outcome::Script { .. } => status(StatusCode::NOT_FOUND),
        }
    }

    /// Resolves a request: a response, or (for PHP sites) the script to
    /// run, relative to the root.
    pub(crate) async fn route<B>(&self, req: &Request<B>, php: Option<&PhpRules>) -> Outcome {
        Outcome::Done(match self.route_inner(req, php).await {
            Ok(o) => return o,
            Err(r) => r,
        })
    }

    async fn route_inner<B>(
        &self,
        req: &Request<B>,
        php: Option<&PhpRules>,
    ) -> Result<Outcome, Response<Body>> {
        let head = req.method() == Method::HEAD;
        let raw = req.uri().path();
        let Some(rel) = decode(raw) else {
            return Err(status(StatusCode::BAD_REQUEST));
        };
        if hidden(&rel) {
            return Err(status(StatusCode::NOT_FOUND));
        }
        let mut found = self.lookup(rel, raw.ends_with('/')).await;
        if matches!(found, Lookup::Missing)
            && let Some(fb) = &self.fallback
        {
            found = self.lookup(fb.to_string(), false).await;
            if matches!(found, Lookup::AddSlash) {
                found = Lookup::Missing;
            }
        }
        // Whatever the configuration (index, fallback, uploads): sources,
        // keys, databases, backups and secret files are never sent, and on
        // a site that does not run PHP no PHP source is either.
        if let Lookup::File { rel, .. } = &found
            && (sensitive(rel) || (php.is_none() && php_source(rel)))
        {
            return Err(status(StatusCode::NOT_FOUND));
        }
        let found = match (found, php) {
            (Lookup::File { rel, .. }, Some(rules)) if is_script(&rel) => {
                return if rules.runs(&rel) {
                    Ok(Outcome::Script { rel })
                } else {
                    Err(status(StatusCode::NOT_FOUND))
                };
            }
            // PHP sources under other names (`.phtml`, `wp-config.php.bak`,
            // `.inc`) are never sent as files.
            (Lookup::File { rel, .. }, Some(_)) if php_source(&rel) => {
                return Err(status(StatusCode::NOT_FOUND));
            }
            (Lookup::Missing, Some(PhpRules { front: Some(f), .. })) => {
                return Ok(Outcome::Script {
                    rel: f.trim_start_matches('/').to_owned(),
                });
            }
            (f, _) => f,
        };
        if !matches!(found, Lookup::AddSlash) && req.method() != Method::GET && !head {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Err(r);
        }
        Err(match found {
            Lookup::Missing | Lookup::Refused => status(StatusCode::NOT_FOUND),
            Lookup::AddSlash => {
                // Leading slashes collapsed: never a protocol-relative URL.
                let mut to = format!("/{}/", raw.trim_start_matches('/'));
                if let Some(q) = req.uri().query() {
                    to.push('?');
                    to.push_str(q);
                }
                match HeaderValue::try_from(to) {
                    Ok(loc) => {
                        let mut r = Response::new(empty());
                        *r.status_mut() = StatusCode::MOVED_PERMANENTLY;
                        r.headers_mut().insert(header::LOCATION, loc);
                        r
                    }
                    Err(_) => status(StatusCode::BAD_REQUEST),
                }
            }
            Lookup::File {
                file,
                data,
                len,
                modified,
                rel,
            } => {
                let name = rel.rsplit('/').next().unwrap_or(&rel);
                self.respond(req.headers(), head, file, data, len, modified, name)
                    .await
            }
        })
    }

    /// Resolves a path on the calling worker, like Nginx's event loop: a
    /// lookup is a few metadata calls and at most one 64 KiB read, which
    /// on local storage cost less than handing them to another thread
    /// (and far less under a CPU quota). Larger files stream from the
    /// blocking pool. A site root on slow network storage would stall a
    /// worker for as long as each call takes.
    async fn lookup(&self, rel: String, slash: bool) -> Lookup {
        let found = self
            .root_dir()
            .and_then(|dir| open(&dir, &rel, slash, &self.index));
        match found {
            Ok(l) => l,
            Err(e) if e.get_ref().is_some_and(|i| i.is::<RefusedLink>()) => Lookup::Refused,
            Err(e) => {
                use std::io::ErrorKind::*;
                // Clients can cause these (a name too long, a symlink
                // loop): debug only, so requests cannot flood the log.
                if !matches!(e.kind(), NotFound | PermissionDenied | NotADirectory) {
                    tracing::debug!(root = %self.root.display(), error = %e, "static file lookup failed");
                }
                Lookup::Missing
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn respond(
        &self,
        req: &HeaderMap,
        head: bool,
        file: std::fs::File,
        data: Option<Bytes>,
        len: u64,
        modified: Option<SystemTime>,
        name: &str,
    ) -> Response<Body> {
        let mtime = modified.and_then(|m| m.duration_since(UNIX_EPOCH).ok());
        let etag = format!("\"{:x}-{:x}\"", mtime.map_or(0, |d| d.as_secs()), len);
        let last_modified = mtime.map(|d| UNIX_EPOCH + std::time::Duration::from_secs(d.as_secs()));
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::try_from(etag.as_str()) {
            h.insert(header::ETAG, v);
        }
        if let Some(lm) = last_modified
            && let Ok(v) = HeaderValue::try_from(httpdate::fmt_http_date(lm))
        {
            h.insert(header::LAST_MODIFIED, v);
        }
        if let Some(cc) = &self.cache_control {
            h.insert(header::CACHE_CONTROL, cc.clone());
        }
        if not_modified(req, &etag, last_modified) {
            let mut r = Response::new(empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            *r.headers_mut() = h;
            if self.mark_not_modified {
                r.extensions_mut().insert(crate::browser_cache::GatewayMade);
            }
            return r;
        }
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(media_type(name)),
        );
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let range = if if_range_holds(req, &etag, last_modified) {
            req.get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .map(|v| parse_range(v, len))
        } else {
            None
        };
        let (code, start, count) = match range {
            None | Some(RangeSpec::Ignored) => (StatusCode::OK, 0, len),
            Some(RangeSpec::Unsatisfiable) => {
                let mut r = status(StatusCode::RANGE_NOT_SATISFIABLE);
                if let Ok(v) = HeaderValue::try_from(format!("bytes */{len}")) {
                    r.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return r;
            }
            Some(RangeSpec::Bytes(a, b)) => {
                if let Ok(v) = HeaderValue::try_from(format!("bytes {a}-{b}/{len}")) {
                    h.insert(header::CONTENT_RANGE, v);
                }
                (StatusCode::PARTIAL_CONTENT, a, b - a + 1)
            }
        };
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
        let body = if head || count == 0 {
            empty()
        } else if let Some(d) = data
            && let (Ok(a), Ok(n)) = (usize::try_from(start), usize::try_from(count))
            && let Some(part) = a.checked_add(n).filter(|&e| e <= d.len())
        {
            full(d.slice(a..part))
        } else {
            let mut f = tokio::fs::File::from_std(file);
            if start > 0 && f.seek(SeekFrom::Start(start)).await.is_err() {
                return status(StatusCode::INTERNAL_SERVER_ERROR);
            }
            Body::wrap(FileBody {
                file: f,
                remaining: count,
                scratch: vec![0; CHUNK].into_boxed_slice(),
            })
        };
        let mut r = Response::new(body);
        *r.status_mut() = code;
        *r.headers_mut() = h;
        r
    }
}

/// Opens without blocking: a FIFO a site's own code made under the root
/// would otherwise hold a worker forever. Regular files and directories
/// ignore the flag.
///
/// Linux: one `openat2` that refuses a link anywhere in the path (the
/// common case, no extra call). A path with links, and every path
/// elsewhere, is resolved part by part ([`resolve`]) and named as
/// resolved (the second value), so every rule judges where it really
/// leads; links never leave the root (`cap-std`).
fn open_file(
    dir: &cap_std::fs::Dir,
    path: &str,
) -> std::io::Result<(cap_std::fs::File, Option<String>)> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, ResolveFlags};
        use rustix::io::Errno;
        match rustix::fs::openat2(
            dir,
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => {
                return Ok((cap_std::fs::File::from_std(std::fs::File::from(fd)), None));
            }
            // A link somewhere in the path; a kernel without openat2
            // (before 5.6); a rename racing the lookup: resolved below.
            Err(Errno::LOOP | Errno::NOSYS | Errno::AGAIN) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let real = resolve(dir, path)?;
    let f = open_raw(dir, &real, NOFOLLOW)?;
    Ok((f, (real != path).then_some(real)))
}

#[cfg(target_os = "linux")]
const NOFOLLOW: i32 = libc::O_NOFOLLOW;
// cap-std ignores custom O_NOFOLLOW off Linux; `resolve` checked each part.
#[cfg(not(target_os = "linux"))]
const NOFOLLOW: i32 = 0;

fn open_raw(
    dir: &cap_std::fs::Dir,
    path: &str,
    #[allow(unused_variables)] flags: i32,
) -> std::io::Result<cap_std::fs::File> {
    let mut o = cap_std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        o.custom_flags(libc::O_NONBLOCK | flags);
    }
    dir.open_with(path, &o)
}

/// `path` with every link in it replaced by what it points to, within the
/// root (at most [`MAX_LINKS`] links). Each name a link brings in is
/// judged like a requested name: `site -> .git` (then `/site/config`),
/// `logo.png -> wp-config.php` and links to backups or keys are refused.
/// The caller judges the resolved path again (PHP's `runs`, sources), so
/// `u -> wp-content/uploads` does not make `/u/shell.php` runnable.
fn resolve(dir: &cap_std::fs::Dir, path: &str) -> std::io::Result<String> {
    use std::path::Component;
    let refused = || std::io::Error::other(RefusedLink);
    // Parts still to walk, last first; whether each came from a link.
    let mut todo: Vec<(String, bool)> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .rev()
        .map(|p| (p.to_owned(), false))
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut links = 0;
    while let Some((part, linked)) = todo.pop() {
        if part == ".." {
            out.pop().ok_or_else(refused)?;
            continue;
        }
        if linked
            && ((part.starts_with('.') && part != ".well-known")
                || sensitive(&part)
                || php_source(&part))
        {
            return Err(refused());
        }
        out.push(part);
        let here = out.join("/");
        match dir.symlink_metadata(&here) {
            Ok(m) if m.is_symlink() => {}
            // Missing or not a link: the open that follows decides.
            _ => continue,
        }
        links += 1;
        if links > MAX_LINKS {
            return Err(refused());
        }
        let to = dir.read_link(&here)?;
        out.pop();
        for c in to.components().rev() {
            match c {
                Component::Normal(n) => {
                    todo.push((n.to_str().ok_or_else(refused)?.to_owned(), true))
                }
                Component::ParentDir => todo.push(("..".to_owned(), true)),
                Component::CurDir => {}
                // An absolute target leaves the root.
                Component::RootDir | Component::Prefix(_) => return Err(refused()),
            }
        }
    }
    if out.is_empty() {
        return Ok(".".to_owned());
    }
    Ok(out.join("/"))
}

/// Links followed in a row before a path counts as missing.
const MAX_LINKS: usize = 8;

const ROOT_REOPEN: std::time::Duration = std::time::Duration::from_secs(1);

/// Opens a document root without following a symbolic link in any of its
/// components: a tenant who can write the root's parent must not be able
/// to swap the root for a link to `/` or another tenant's root. `root` is
/// the path as resolved when the configuration was applied (links the
/// operator put in the path are resolved then). Each component is checked
/// not to be a link, opened, and the opened directory compared by device
/// and inode with the one checked, so a swap in between is caught.
fn open_root(root: &Path) -> std::io::Result<cap_std::fs::Dir> {
    use std::path::Component;
    let refused = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "document root path changed",
        )
    };
    let mut dir = cap_std::fs::Dir::open_ambient_dir("/", cap_std::ambient_authority())?;
    for c in root.components() {
        let name = match c {
            Component::RootDir => continue,
            Component::Normal(n) => n,
            _ => return Err(refused()),
        };
        let seen = dir.symlink_metadata(name)?;
        if !seen.is_dir() {
            return Err(refused());
        }
        let next = dir.open_dir(name)?;
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt as _;
            let got = next.dir_metadata()?;
            if (got.dev(), got.ino()) != (seen.dev(), seen.ino()) {
                return Err(refused());
            }
        }
        dir = next;
    }
    Ok(dir)
}

impl Site {
    fn root_dir(&self) -> std::io::Result<Arc<cap_std::fs::Dir>> {
        if let Ok(h) = self.handle.lock()
            && let Some((d, at)) = h.as_ref()
            && at.elapsed() < ROOT_REOPEN
        {
            return Ok(d.clone());
        }
        let d = match open_root(&self.root) {
            Ok(d) => Arc::new(d),
            Err(e) => {
                // Operators must hear of a root that is gone or was
                // swapped for a link, but not once per request.
                if let Ok(mut w) = self.warned.lock()
                    && w.is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(60))
                {
                    *w = Some(std::time::Instant::now());
                    tracing::warn!(root = %self.root.display(), error = %e, "document root cannot be opened");
                }
                return Err(e);
            }
        };
        if let Ok(mut h) = self.handle.lock() {
            *h = Some((d.clone(), std::time::Instant::now()));
        }
        Ok(d)
    }
}

/// Resolves `rel` beneath `dir` (blocking calls, see [`Site::lookup`]).
fn open(
    dir: &cap_std::fs::Dir,
    rel: &str,
    slash: bool,
    index: &[Box<str>],
) -> std::io::Result<Lookup> {
    let rel = rel.trim_start_matches('/');
    let target = if rel.is_empty() {
        "."
    } else {
        rel.trim_end_matches('/')
    };
    // One open, then the handle's own metadata: no separate stat. A path
    // through links is named as resolved from here on.
    let (f, real) = open_file(dir, target)?;
    let target = real.as_deref().unwrap_or(target);
    let md = f.metadata()?;
    if md.is_dir() {
        if !slash && !rel.is_empty() {
            return Ok(Lookup::AddSlash);
        }
        let sub = cap_std::fs::Dir::from_std_file(f.into_std());
        for name in index {
            let found = match open_file(&sub, name) {
                Ok(f) => f,
                Err(e) if e.get_ref().is_some_and(|i| i.is::<RefusedLink>()) => return Err(e),
                Err(_) => continue,
            };
            let name = found.1.as_deref().unwrap_or(name);
            let rel = if target == "." {
                name.to_string()
            } else {
                format!("{target}/{name}")
            };
            if let Some(l) = file_lookup(found.0, rel)? {
                return Ok(l);
            }
        }
        return Ok(Lookup::Missing);
    }
    Ok(file_with(f, md, target.to_owned())?.unwrap_or(Lookup::Missing))
}

/// A regular file's lookup; `None` for anything else. The metadata comes
/// from the open handle, so a path swapped after the check is not read.
fn file_lookup(f: cap_std::fs::File, rel: String) -> std::io::Result<Option<Lookup>> {
    let md = f.metadata()?;
    file_with(f, md, rel)
}

fn file_with(
    f: cap_std::fs::File,
    md: cap_std::fs::Metadata,
    rel: String,
) -> std::io::Result<Option<Lookup>> {
    if !md.is_file() {
        return Ok(None);
    }
    let len = md.len();
    let mut file = f.into_std();
    // Scripts and PHP sources are never sent, so never read here.
    let data = if len <= INLINE as u64 && !is_script(&rel) && !php_source(&rel) && !sensitive(&rel)
    {
        use std::io::Read;
        let mut buf = Vec::with_capacity(len as usize);
        (&mut file).take(len).read_to_end(&mut buf)?;
        // A file that changed size between the stat and the read is
        // served from the handle instead.
        if buf.len() as u64 == len {
            Some(Bytes::from(buf))
        } else {
            std::io::Seek::seek(&mut file, SeekFrom::Start(0))?;
            None
        }
    } else {
        None
    };
    Ok(Some(Lookup::File {
        len,
        data,
        modified: md.modified().ok().map(cap_std::time::SystemTime::into_std),
        file,
        rel,
    }))
}

/// What a request resolved to.
pub(crate) enum Outcome {
    Done(Response<Body>),
    /// A PHP script to run, relative to the root.
    Script {
        rel: String,
    },
}

/// How a PHP site treats scripts.
#[derive(Debug)]
pub(crate) struct PhpRules {
    /// Root-relative script for paths with no file.
    pub front: Option<Box<str>>,
    /// Prefixes (`/wp-content/uploads`) under which no script runs.
    pub no_php_under: Box<[Box<str>]>,
}

impl PhpRules {
    fn runs(&self, rel: &str) -> bool {
        let path = format!("/{rel}");
        !self.no_php_under.iter().any(|p| {
            path.strip_prefix(&**p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || p.ends_with('/'))
        })
    }
}

/// The last path segment in ASCII lower case; borrowed (no allocation)
/// when it has no upper-case letters, as nearly every file name.
fn last_segment_lower(rel: &str) -> std::borrow::Cow<'_, str> {
    let seg = rel.rsplit('/').next().unwrap_or(rel);
    if seg.bytes().any(|b| b.is_ascii_uppercase()) {
        seg.to_ascii_lowercase().into()
    } else {
        seg.into()
    }
}

fn is_script(rel: &str) -> bool {
    last_segment_lower(rel).ends_with(".php")
}

/// Names PHP source hides under.
fn php_source(rel: &str) -> bool {
    let n = last_segment_lower(rel);
    let n = n.trim_end_matches(['.', ' ']);
    n.contains(".php")
        || n.ends_with(".pht")
        || n.ends_with(".phtml")
        || n.ends_with(".phar")
        || n.ends_with(".inc")
        || n.ends_with(".user.ini")
}

/// Names a static site never sends, on any site: private keys and key
/// stores, databases and dumps, editor and backup copies, logs,
/// environment and secret files, and PHP's own settings. Compared without
/// case and without the trailing dots and spaces some file systems drop.
/// PHP sources are [`php_source`]; hidden names are [`hidden`].
fn sensitive(rel: &str) -> bool {
    let n = last_segment_lower(rel);
    let n = n.trim_end_matches(['.', ' ']);
    #[rustfmt::skip]
    const EXTENSIONS: &[&str] = &[
        // Keys and key stores (certificates, `.crt`, are public).
        ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx",
        // Databases and dumps.
        ".sqlite", ".sqlite3", ".db", ".db3", ".sdb", ".mdb", ".accdb", ".sql", ".dump", ".rdb",
        // Editor and backup copies.
        ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".swn", ".tmp",
        // Logs and environment files.
        ".log", ".env",
    ];
    const NAMES: &[&str] = &[
        "web.config",
        "php.ini",
        "htpasswd",
        "secrets.json",
        "secrets.yml",
        "secrets.yaml",
        "secrets.toml",
        "credentials.json",
        "credentials.yml",
        "credentials.yaml",
        "credentials.xml",
    ];
    EXTENSIONS.iter().any(|e| n.ends_with(e))
        || NAMES.contains(&n)
        // `dump.sql.gz`, `site.sql.zip`.
        || n.contains(".sql.")
        || n.ends_with('~')
        || (n.len() > 1 && n.starts_with('#') && n.ends_with('#'))
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .iter()
            .any(|k| n.starts_with(k) && !n.ends_with(".pub"))
}

/// The percent-decoded request path; `None` if it is not UTF-8 or holds
/// characters no file name here should have.
fn decode(path: &str) -> Option<String> {
    let b = path.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            ) else {
                return None;
            };
            out.push(u8::try_from(h * 16 + l).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    if s.contains(['\\', '\0']) || s.chars().any(char::is_control) {
        return None;
    }
    // Checked again after decoding (the caller's check saw the raw path).
    if s.split('/').any(|seg| seg == "." || seg == "..") {
        return None;
    }
    // One slash per separator, as the file system resolves it: rules that
    // compare prefixes (`no_php_under`) must see the path the file is
    // opened by (`/uploads//x.php` is `/uploads/x.php`).
    if s.contains("//") {
        let mut c = String::with_capacity(s.len());
        for ch in s.chars() {
            if !(ch == '/' && c.ends_with('/')) {
                c.push(ch);
            }
        }
        return Some(c);
    }
    Some(s)
}

/// Whether a segment is hidden (`.git`, `.env`, `.htpasswd`, ...).
fn hidden(rel: &str) -> bool {
    let mut segs = rel.split('/').filter(|s| !s.is_empty());
    match segs.next() {
        Some(".well-known") => {}
        Some(s) if s.starts_with('.') => return true,
        _ => {}
    }
    segs.any(|s| s.starts_with('.'))
}

fn not_modified(req: &HeaderMap, etag: &str, last_modified: Option<SystemTime>) -> bool {
    if let Some(inm) = req.get(header::IF_NONE_MATCH) {
        // When present, If-None-Match decides alone (RFC 9110 13.2.2).
        let Ok(v) = inm.to_str() else { return false };
        return v
            .split(',')
            .map(str::trim)
            .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag);
    }
    match (
        req.get(header::IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| httpdate::parse_http_date(v).ok()),
        last_modified,
    ) {
        (Some(since), Some(lm)) => lm <= since,
        _ => false,
    }
}

/// `If-Range`: the range applies only if the validator still matches
/// (a strong ETag or the exact date).
fn if_range_holds(req: &HeaderMap, etag: &str, last_modified: Option<SystemTime>) -> bool {
    let Some(v) = req.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    if v.starts_with('"') {
        return v == etag;
    }
    matches!(
        (httpdate::parse_http_date(v).ok(), last_modified),
        (Some(d), Some(lm)) if d == lm
    )
}

#[derive(Debug, PartialEq, Eq)]
enum RangeSpec {
    /// Not a single byte range we serve: the whole file (200).
    Ignored,
    Unsatisfiable,
    /// Inclusive bounds.
    Bytes(u64, u64),
}

fn parse_range(v: &str, len: u64) -> RangeSpec {
    let Some(spec) = v.trim().strip_prefix("bytes=") else {
        return RangeSpec::Ignored;
    };
    if spec.contains(',') {
        // Several ranges: a full response is allowed and simpler.
        return RangeSpec::Ignored;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return RangeSpec::Ignored;
    };
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    match (a.trim(), b.trim()) {
        ("", suffix) => match num(suffix) {
            Some(0) => RangeSpec::Unsatisfiable,
            Some(n) if len > 0 => RangeSpec::Bytes(len.saturating_sub(n), len - 1),
            Some(_) => RangeSpec::Unsatisfiable,
            None => RangeSpec::Ignored,
        },
        (start, end) => {
            let Some(s) = num(start) else {
                return RangeSpec::Ignored;
            };
            if s >= len {
                return RangeSpec::Unsatisfiable;
            }
            match end {
                "" => RangeSpec::Bytes(s, len - 1),
                e => match num(e) {
                    Some(e) if e >= s => RangeSpec::Bytes(s, e.min(len - 1)),
                    _ => RangeSpec::Ignored,
                },
            }
        }
    }
}

fn media_type(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("xml") => "application/xml",
        Some("txt") => "text/plain; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("bmp") => "image/bmp",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("wasm") => "application/wasm",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("ogg") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("m4a") => "audio/mp4",
        Some("flac") => "audio/flac",
        _ => "application/octet-stream",
    }
}

const CHUNK: usize = 64 * 1024;
/// Files up to this size are read whole during the lookup.
const INLINE: usize = 64 * 1024;

/// A file region as a response body, read in 64 KiB pieces.
struct FileBody {
    file: tokio::fs::File,
    remaining: u64,
    scratch: Box<[u8]>,
}

impl http_body::Body for FileBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.remaining).map_or(CHUNK, |r| r.min(CHUNK));
        let mut rb = ReadBuf::new(&mut this.scratch[..want]);
        match Pin::new(&mut this.file).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    // The file shrank under us: end the response short
                    // rather than pad it.
                    this.remaining = 0;
                    return Poll::Ready(Some(Err("file truncated while serving".into())));
                }
                this.remaining -= n as u64;
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(rb.filled())))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        use RangeSpec::*;
        assert_eq!(parse_range("bytes=0-9", 100), Bytes(0, 9));
        assert_eq!(parse_range("bytes=90-", 100), Bytes(90, 99));
        assert_eq!(parse_range("bytes=-10", 100), Bytes(90, 99));
        assert_eq!(parse_range("bytes=-500", 100), Bytes(0, 99));
        assert_eq!(parse_range("bytes=50-500", 100), Bytes(50, 99));
        assert_eq!(parse_range("bytes=100-", 100), Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 100), Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), Unsatisfiable);
        assert_eq!(parse_range("bytes=9-0", 100), Ignored);
        assert_eq!(parse_range("bytes=0-1,5-6", 100), Ignored);
        assert_eq!(parse_range("items=0-1", 100), Ignored);
        assert_eq!(parse_range("bytes=+1-2", 100), Ignored);
        assert_eq!(parse_range("bytes=18446744073709551616-", 100), Ignored);
    }

    #[test]
    fn decoding_and_hidden_files() {
        assert_eq!(decode("/a%20b/c.txt").as_deref(), Some("/a b/c.txt"));
        assert_eq!(decode("/%C3%A9").as_deref(), Some("/é"));
        assert_eq!(decode("/%ff"), None, "not UTF-8");
        assert_eq!(decode("/%2"), None);
        assert_eq!(decode("/a/%2e%2e/b"), None);
        assert_eq!(decode("/a%5cb"), None);
        assert_eq!(decode("//a//b%2F%2Fc/").as_deref(), Some("/a/b/c/"));
        assert!(hidden("/.env"));
        assert!(hidden("/app/.git/config"));
        assert!(hidden("/.well-known/.secret"));
        assert!(!hidden("/.well-known/security.txt"));
        assert!(!hidden("/a.b/c"));
    }

    #[test]
    fn php_rules() {
        let r = PhpRules {
            front: None,
            no_php_under: vec!["/wp-content/uploads".into(), "/files/".into()].into(),
        };
        assert!(r.runs("index.php"));
        assert!(r.runs("wp-content/uploadsx/a.php"));
        assert!(!r.runs("wp-content/uploads/2024/a.php"));
        assert!(!r.runs("files/a.php"));
        assert!(is_script("a/B.PHP"));
        assert!(!is_script("a.php.bak"));
        for n in [
            "a.php.bak",
            "x.phtml",
            "y.phar",
            "db.inc",
            "wp-config.php~",
            "dir/.user.ini",
        ] {
            assert!(php_source(n), "{n}");
        }
        assert!(!php_source("style.css"));
    }

    #[test]
    fn sensitive_names() {
        for n in [
            "server.KEY",
            "certs/site.pem",
            "a/b/keystore.jks",
            "app.sqlite3",
            "Thumbs.db",
            "backup.sql",
            "dump.SQL.GZ",
            "index.html.bak",
            "index.html~",
            "#index.html#",
            ".index.html.swp",
            "error.log",
            "production.env",
            "WEB.CONFIG",
            "secrets.yaml",
            "id_rsa",
            "id_ed25519.old",
            "trailing.bak. ",
        ] {
            assert!(sensitive(n), "{n}");
        }
        for n in [
            "index.html",
            "ca.crt",
            "id_rsa.pub",
            "keyboard.js",
            "dbg.js",
            "styles.css",
            "readme.md",
            "logo.svg",
            "keys.html",
            "sql-tutorial.html",
        ] {
            assert!(!sensitive(n), "{n}");
        }
        for n in [
            "x.php3", "x.PHP5", "x.php7", "x.php8", "x.phps", "x.pht", "x.php.", "a.php .",
        ] {
            assert!(php_source(n), "{n}");
        }
    }

    #[test]
    fn media_types() {
        assert_eq!(media_type("a.HTML"), "text/html; charset=utf-8");
        assert_eq!(media_type("x.woff2"), "font/woff2");
        assert_eq!(media_type("noext"), "application/octet-stream");
    }
}
