//! Static files (the hosting engine's first half).
//!
//! Every lookup resolves the request path beneath the handle of the site's
//! root ([`crate::document_root`]) with `cap-std`: `..`, absolute paths and symbolic
//! links that lead outside the root fail like a missing file. Hidden files
//! (a path segment starting with `.`) are never served, `/.well-known/`
//! excepted. A file that is asked for again and again is not looked for each
//! time ([`crate::kept_files`]).
//!
//! The worker that serves a request looks for its file itself, on this
//! machine's own storage. A folder that is elsewhere, or has another file
//! system mounted in it, is left to threads that may wait for an answer
//! ([`crate::storage`]).

use crate::client::{Body, empty, full};
use crate::document_root::{Folder, NoFolder, Root};
use crate::file_body::{FileBody, Opened};
use crate::kept_files::{Entry, Id, Kept, KeptFiles, Thing};
use crate::proxy::status;
use crate::storage::{self, Share};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use ployrix_gateway_config::StaticSite;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// A static site, compiled from its configuration.
#[derive(Debug)]
pub struct Site {
    /// The folder with the files.
    root: Arc<Root>,
    /// Where it was when the configuration was applied, links followed.
    /// `None`: it did not answer.
    real: Option<PathBuf>,
    /// Files that are asked for again and again.
    kept: Arc<KeptFiles>,
    index: Arc<[Box<str>]>,
    /// As a request names it (`/index.html`).
    fallback: Option<Box<str>>,
    cache_control: Option<HeaderValue>,
    /// Mark 304s as the gateway's own (the route has a browser cache
    /// policy, which treats them like the 200 they stand for).
    mark_not_modified: bool,
}

/// What of a request decides about the answer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asked<'a> {
    method: &'a Method,
    uri: &'a Uri,
    headers: &'a HeaderMap,
}

impl<'a, B> From<&'a Request<B>> for Asked<'a> {
    fn from(req: &'a Request<B>) -> Self {
        Self {
            method: req.method(),
            uri: req.uri(),
            headers: req.headers(),
        }
    }
}

/// What a lookup found.
enum Lookup {
    File {
        file: Opened,
        /// The whole content, for small files: read in the same blocking
        /// call as the lookup, so serving needs no second one.
        data: Option<Bytes>,
        len: u64,
        modified: Option<SystemTime>,
        id: Id,
        /// Path relative to the root (`docs/index.html`).
        rel: String,
        /// The path led through a link.
        linked: bool,
    },
    /// A directory asked for without its trailing slash.
    AddSlash,
    Missing,
    /// A link to a name that is never sent: 404, and no fallback.
    Refused,
    /// The storage does not answer.
    Silent,
}

impl Lookup {
    /// The file, if its content is here already or is never sent.
    fn done(&mut self) -> Option<std::fs::File> {
        match self {
            Self::File {
                file, data, rel, ..
            } if data.is_some() || is_never_sent(rel) => file.done(),
            _ => None,
        }
    }
}

/// What a lookup may ask.
#[derive(Debug, Clone, Copy)]
enum Reach<'a> {
    /// The root's own file system, which is on this machine. A path that
    /// leads to another one, mounted below, ends with [`elsewhere`].
    Here,
    /// Also those: this is a thread that may wait. The storage is the one
    /// they count as.
    Below(&'a Share),
    /// The root's own file system, which is this storage. Paths that lead to
    /// another one end as with [`Self::Here`].
    Far(&'a Share),
}

/// What this answer may be compressed with.
#[cfg(feature = "compression")]
pub(crate) type Wants = crate::compress::Accepted;
#[cfg(not(feature = "compression"))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Wants;

/// On an answer that is a kept file as it is: its compressed form may be
/// there already.
#[cfg(feature = "compression")]
#[derive(Debug, Clone)]
pub(crate) struct KeptForm(pub(crate) Arc<Kept>);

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
    /// Whether files of one are also files of the other, as far as is known.
    pub fn shares_files(&self, other: &Self) -> bool {
        match (&self.real, &other.real) {
            (Some(a), Some(b)) => a.starts_with(b) || b.starts_with(a),
            // A folder that did not answer may be anywhere.
            _ => true,
        }
    }

    /// A site whose root has been looked at ([`crate::document_root::of_sites`]).
    pub fn new(s: &StaticSite) -> Self {
        let root = Root::of(&s.root);
        Self {
            real: root.real(),
            root,
            kept: Arc::default(),
            index: s.index.iter().map(|i| i.as_str().into()).collect(),
            fallback: s
                .fallback
                .as_deref()
                .map(|f| format!("/{}", f.trim_start_matches('/')).into()),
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

    pub(crate) async fn serve(&self, req: Asked<'_>, wants: Wants) -> Response<Body> {
        match self.route(req, None, wants).await {
            Outcome::Done(r) => r,
            // Without PHP rules nothing is a script.
            Outcome::Script { .. } => status(StatusCode::NOT_FOUND),
        }
    }

    /// Resolves a request: a response, or (for PHP sites) the script to
    /// run, relative to the root.
    pub(crate) async fn route(
        &self,
        req: Asked<'_>,
        php: Option<&PhpRules>,
        wants: Wants,
    ) -> Outcome {
        Outcome::Done(match self.route_inner(req, php, wants).await {
            Ok(o) => return o,
            Err(r) => r,
        })
    }

    /// The answer with what is kept, while that holds without a look.
    fn kept_answer(&self, req: Asked<'_>, kept: &Arc<Kept>, wants: Wants) -> Option<Answer> {
        match &kept.thing {
            Thing::Script(script) => Some(Ok(Outcome::Script {
                script: script.clone(),
            })),
            Thing::File(entry) if matches!(*req.method, Method::GET | Method::HEAD) => {
                Some(Err(self.answer(req, entry, None, Some(kept), wants)))
            }
            // (Refused below.)
            Thing::File(_) => None,
        }
    }

    async fn route_inner(&self, req: Asked<'_>, php: Option<&PhpRules>, wants: Wants) -> Answer {
        let head = req.method == Method::HEAD;
        let raw = req.uri.path();
        let mut before = self.kept.get(raw);
        if let Some((kept, true)) = &before
            && let Some(answer) = self.kept_answer(req, kept, wants)
        {
            return answer;
        }
        let Some(rel) = decode(raw) else {
            return Err(status(StatusCode::BAD_REQUEST));
        };
        if hidden(&rel) {
            return Err(status(StatusCode::NOT_FOUND));
        }
        let folder = match self.root.now() {
            Some(known) => known,
            // (Boxed: rare, and every request carries the room for it.)
            None => Box::pin(self.root.folder()).await,
        };
        let folder = match folder {
            Err(NoFolder::Silent) => return Err(status(StatusCode::SERVICE_UNAVAILABLE)),
            folder => folder.ok(),
        };
        let folder = folder.as_ref();
        // What may be kept, and under which name: only one that is spelled
        // as the file system has it.
        let mut name = (rel == raw).then_some(raw);
        let known = before.as_ref().map(|b| &b.0);
        let (mut found, mut until) = self.lookup(folder, &rel, raw.ends_with('/'), known).await;
        if before.is_some() && !matches!(found, Lookup::File { .. } | Lookup::Silent) {
            self.kept.forget(raw);
        }
        if matches!(found, Lookup::Missing)
            && let Some(fb) = &self.fallback
        {
            // The fallback is kept under its own name, not under every
            // name that is asked for in vain.
            name = decode(fb).is_some_and(|f| *f == **fb).then_some(fb);
            before = name.and_then(|n| self.kept.get(n));
            if let Some((kept, true)) = &before
                && let Some(answer) = self.kept_answer(req, kept, wants)
            {
                return answer;
            }
            let known = before.as_ref().map(|b| &b.0);
            (found, until) = self.lookup(folder, fb, false, known).await;
            if matches!(found, Lookup::AddSlash) {
                found = Lookup::Missing;
            }
        }
        if matches!(found, Lookup::Silent) {
            return Err(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        let before = before.as_ref().map(|b| &b.0);
        // Whatever the configuration (index, fallback, uploads): sources,
        // keys, databases, backups and secret files are never sent, and on
        // a site that does not run PHP no PHP source is either.
        if let Lookup::File { rel, .. } = &found
            && (sensitive(rel) || (php.is_none() && php_source(rel)))
        {
            return Err(status(StatusCode::NOT_FOUND));
        }
        let found = match (found, php) {
            (Lookup::File { rel, linked, .. }, Some(rules)) if is_script(&rel) => {
                if !rules.runs(&rel) {
                    return Err(status(StatusCode::NOT_FOUND));
                }
                let script: Arc<str> = format!("/{rel}").into();
                if let Some(name) = name
                    && !linked
                {
                    let script = Thing::Script(script.clone());
                    let _ = self.kept.found(name, script, before, until);
                }
                return Ok(Outcome::Script { script });
            }
            // PHP sources under other names (`.phtml`, `wp-config.php.bak`,
            // `.inc`) are never sent as files.
            (Lookup::File { rel, .. }, Some(_)) if php_source(&rel) => {
                return Err(status(StatusCode::NOT_FOUND));
            }
            (Lookup::Missing, Some(PhpRules { front: Some(f), .. })) => {
                return Ok(Outcome::Script { script: f.clone() });
            }
            (f, _) => f,
        };
        if !matches!(found, Lookup::AddSlash) && req.method != Method::GET && !head {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Err(r);
        }
        Err(match found {
            Lookup::Missing | Lookup::Refused | Lookup::Silent => status(StatusCode::NOT_FOUND),
            Lookup::AddSlash => {
                // Leading slashes collapsed: never a protocol-relative URL.
                let mut to = format!("/{}/", raw.trim_start_matches('/'));
                if let Some(q) = req.uri.query() {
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
                id,
                rel,
                linked,
            } => {
                let entry = Thing::File(self.entry(file, data, len, modified, id, &rel));
                let kept = match name {
                    Some(name) if !linked => self.kept.found(name, entry, before, until),
                    _ => Err(entry),
                };
                match kept {
                    Ok(kept) => {
                        return self
                            .kept_answer(req, &kept, wants)
                            .unwrap_or_else(|| Err(status(StatusCode::NOT_FOUND)));
                    }
                    Err(Thing::File(mut entry)) => {
                        let headers = std::mem::take(&mut entry.headers);
                        self.answer(req, &entry, Some(headers), None, wants)
                    }
                    Err(Thing::Script(_)) => status(StatusCode::NOT_FOUND),
                }
            }
        })
    }

    /// Resolves a path, on this machine on the calling worker, like Nginx's
    /// event loop: a lookup is a few metadata calls and at most one 64 KiB
    /// read, which cost less there than handing them to another thread (and
    /// far less under a CPU quota). Larger files are sent as [`FileBody`]
    /// says.
    ///
    /// `known` is what is kept under this name: its content is not read
    /// again if the file is still the same. With the finding comes until
    /// when it may be kept.
    async fn lookup(
        &self,
        folder: Option<&Folder>,
        rel: &str,
        slash: bool,
        known: Option<&Arc<Kept>>,
    ) -> (Lookup, u64) {
        let Some(folder) = folder else {
            return (Lookup::Missing, 0);
        };
        if folder.far.is_none() {
            let known = known.map(|k| &**k);
            let found = open(&folder.dir, rel, slash, &self.index, known, Reach::Here);
            if !found.as_ref().is_err_and(elsewhere) {
                return (self.judged(found), folder.until);
            }
        }
        // (Boxed: rare, and every request carries the room for it.)
        Box::pin(self.look_elsewhere(folder, rel, slash, known)).await
    }

    /// The same by threads that may wait for storage that is not on this
    /// machine, as far as is known: the root's own if it is on such, and
    /// then what is mounted below.
    async fn look_elsewhere(
        &self,
        folder: &Folder,
        rel: &str,
        slash: bool,
        known: Option<&Arc<Kept>>,
    ) -> (Lookup, u64) {
        let own = folder.far.clone().map(|far| (false, self.root.share(far)));
        for (below, on) in own.into_iter().chain([(true, self.root.below())]) {
            let share = on.clone();
            let (dir, index) = (folder.dir.clone(), self.index.clone());
            let (rel, known) = (rel.to_owned(), known.cloned());
            let found = share.look(move || {
                let reach = if below {
                    Reach::Below(&on)
                } else {
                    Reach::Far(&on)
                };
                let mut found = open(&dir, &rel, slash, &index, known.as_deref(), reach);
                // (Closed by this thread, once it has answered.)
                let done = found.as_mut().ok().and_then(Lookup::done);
                (found, done)
            });
            match found.await {
                Some(found) if !below && found.as_ref().is_err_and(elsewhere) => {}
                Some(found) => return (self.judged(found), folder.until),
                None => {
                    // (That a root is on such storage, its next look tells.)
                    if below && share.may_tell() {
                        tracing::warn!(
                            root = %self.root.path().display(),
                            "what is mounted below a document root does not answer: \
                             visitors who ask for files there get 503 until it does"
                        );
                    }
                    break;
                }
            }
        }
        (Lookup::Silent, 0)
    }

    /// What a lookup found, or what it means that it did not end well.
    fn judged(&self, found: std::io::Result<Lookup>) -> Lookup {
        match found {
            Ok(l) => l,
            Err(e) if e.get_ref().is_some_and(|i| i.is::<RefusedLink>()) => Lookup::Refused,
            // It may be there.
            Err(e) if says_nothing(&e) => Lookup::Silent,
            Err(e) => {
                use std::io::ErrorKind::*;
                // Clients can cause these (a name too long, a symlink
                // loop): debug only, so requests cannot flood the log.
                if !matches!(e.kind(), NotFound | PermissionDenied | NotADirectory) {
                    let root = self.root.path().display();
                    tracing::debug!(%root, error = %e, "static file lookup failed");
                }
                Lookup::Missing
            }
        }
    }

    /// What the answers of a file have in common.
    fn entry(
        &self,
        file: Opened,
        data: Option<Bytes>,
        len: u64,
        modified: Option<SystemTime>,
        id: Id,
        rel: &str,
    ) -> Entry {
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
        let name = rel.rsplit('/').next().unwrap_or(rel);
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(media_type(name)),
        );
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        Entry {
            id,
            len,
            etag: etag.into(),
            last_modified,
            headers: h,
            file: Arc::new(file),
            data,
        }
    }

    /// The answer to a `GET` or `HEAD` with a file. `headers` are its own,
    /// where nobody else needs them.
    fn answer(
        &self,
        req: Asked<'_>,
        entry: &Entry,
        headers: Option<HeaderMap>,
        kept: Option<&Arc<Kept>>,
        wants: Wants,
    ) -> Response<Body> {
        let head = req.method == Method::HEAD;
        let req = req.headers;
        let len = entry.len;
        let mut h = headers.unwrap_or_else(|| entry.headers.clone());
        if not_modified(req, &entry.etag, entry.last_modified) {
            for name in [
                header::CONTENT_TYPE,
                header::ACCEPT_RANGES,
                header::X_CONTENT_TYPE_OPTIONS,
                header::CONTENT_LENGTH,
            ] {
                h.remove(name);
            }
            let mut r = Response::new(empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            *r.headers_mut() = h;
            if self.mark_not_modified {
                r.extensions_mut().insert(crate::browser_cache::GatewayMade);
            }
            return r;
        }
        let range = if if_range_holds(req, &entry.etag, entry.last_modified) {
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
                h.insert(header::CONTENT_LENGTH, HeaderValue::from(b - a + 1));
                (StatusCode::PARTIAL_CONTENT, a, b - a + 1)
            }
        };
        let body = if head || count == 0 {
            empty()
        } else if let Some(data) = &entry.data {
            // (All of it is here, and the range is within its length.)
            let at = |n: u64| usize::try_from(n).map_or(data.len(), |n| n.min(data.len()));
            full(data.slice(at(start)..at(start + count)))
        } else {
            let file = FileBody::new(entry.file.clone(), start, count);
            Body::File(Box::new(file))
        };
        let mut r = Response::new(body);
        *r.status_mut() = code;
        *r.headers_mut() = h;
        #[cfg(feature = "compression")]
        if let (Some(kept), Some(_), StatusCode::OK, false) = (kept, wants.kept, code, head) {
            r.extensions_mut().insert(KeptForm(kept.clone()));
        }
        #[cfg(not(feature = "compression"))]
        let _ = (kept, wants);
        r
    }
}

/// Whether a lookup ended where another file system is mounted, which this
/// thread must not ask ([`Reach::Here`]), or may be.
fn elsewhere(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EXDEV | libc::EAGAIN))
}

/// Whether an error says nothing about the file that was asked for.
fn says_nothing(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::EAGAIN) || storage::is_out_of_files(e)
}

/// The same, or that the path ends elsewhere.
fn is_open_question(e: &std::io::Error) -> bool {
    elsewhere(e) || says_nothing(e)
}

/// How often a path is tried that changes while it is walked.
#[cfg(target_os = "linux")]
const TRIES: usize = 4;

/// Opens `path` below `dir` where no link is on the way; the last part may
/// be one that is only looked at (`O_PATH`).
#[cfg(target_os = "linux")]
fn open_plain(
    dir: &cap_std::fs::Dir,
    path: &str,
    flags: rustix::fs::OFlags,
    reach: Reach<'_>,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let mut resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
    if !matches!(reach, Reach::Below(_)) {
        resolve |= ResolveFlags::NO_XDEV;
    }
    let flags = flags | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let open = || rustix::fs::openat2(dir, path, flags, Mode::empty(), resolve);
    // (Not found out: something was renamed meanwhile, or somebody has a
    // lease on the file.)
    let is_open = |r: &rustix::io::Result<_>| !matches!(r, Err(rustix::io::Errno::AGAIN));
    (1..TRIES)
        .map(|_| open())
        .find(is_open)
        .unwrap_or_else(open)
}

/// Opens without blocking: a FIFO a site's own code made under the root
/// would otherwise hold a worker forever. Regular files and directories
/// ignore the flag.
///
/// Linux: one `openat2` that refuses a link anywhere in the path (the
/// common case, no extra call). A path with links, and every path
/// elsewhere, is resolved part by part ([`resolve`]) and named as
/// resolved (the second value), so every rule judges where it really
/// leads; links never leave the root.
fn open_file(
    dir: &cap_std::fs::Dir,
    path: &str,
    reach: Reach<'_>,
) -> std::io::Result<(cap_std::fs::File, Option<String>)> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::OFlags;
        use rustix::io::Errno;
        let plain = |path: &str| {
            open_plain(dir, path, OFlags::RDONLY | OFlags::NONBLOCK, reach)
                .map(|fd| cap_std::fs::File::from_std(std::fs::File::from(fd)))
        };
        // (Once more when a link comes in between.)
        for last in [false, true] {
            match plain(path) {
                Ok(f) => return Ok((f, None)),
                // A link somewhere in the path.
                Err(Errno::LOOP) => {}
                // The other ways to open it may lead to another file system:
                // only for a thread that may ask that.
                Err(e @ Errno::AGAIN) if !matches!(reach, Reach::Below(_)) => {
                    return Err(e.into());
                }
                // No openat2 (Linux before 5.6, or a sandbox that does not
                // know it): resolved below.
                Err(Errno::NOSYS | Errno::PERM | Errno::AGAIN) => break,
                Err(e) => return Err(e.into()),
            }
            let real = resolve(dir, path, reach)?;
            match plain(&real) {
                Ok(f) => return Ok((f, (real != path).then_some(real))),
                Err(Errno::LOOP) if !last => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    let real = resolve(dir, path, reach)?;
    let f = open_raw(dir, &real, NOFOLLOW)?;
    Ok((f, (real != path).then_some(real)))
}

/// Where the link at `path` leads, on the way to which there is none.
/// `None`: it is not a link, or not there (the open that follows decides).
fn link_at(
    dir: &cap_std::fs::Dir,
    path: &str,
    #[allow(unused_variables)] reach: Reach<'_>,
) -> std::io::Result<Option<PathBuf>> {
    #[cfg(target_os = "linux")]
    {
        use rustix::io::Errno;
        use std::os::unix::ffi::OsStringExt as _;
        match open_plain(dir, path, rustix::fs::OFlags::PATH, reach) {
            // (What is not a link has no such text.)
            Ok(there) => {
                let to = rustix::fs::readlinkat(&there, "", Vec::new()).ok();
                return Ok(to.map(|to| std::ffi::OsString::from_vec(to.into_bytes()).into()));
            }
            Err(Errno::NOSYS | Errno::PERM) => {}
            Err(Errno::AGAIN) if matches!(reach, Reach::Below(_)) => {}
            Err(e) if is_open_question(&e.into()) => return Err(e.into()),
            Err(_) => return Ok(None),
        }
    }
    match dir.symlink_metadata(path) {
        Ok(m) if m.is_symlink() => dir.read_link(path).map(Some),
        _ => Ok(None),
    }
}

#[cfg(target_os = "linux")]
const NOFOLLOW: i32 = libc::O_NOFOLLOW;
// cap-std ignores custom O_NOFOLLOW off Linux; `resolve` checked each part.
#[cfg(not(target_os = "linux"))]
const NOFOLLOW: i32 = 0;

#[cfg(test)]
thread_local! {
    /// How often this thread has opened a file in the way that may lead to
    /// another file system.
    static OPENED_RAW: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn open_raw(
    dir: &cap_std::fs::Dir,
    path: &str,
    #[allow(unused_variables)] flags: i32,
) -> std::io::Result<cap_std::fs::File> {
    #[cfg(test)]
    OPENED_RAW.with(|n| n.set(n.get() + 1));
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
fn resolve(dir: &cap_std::fs::Dir, path: &str, reach: Reach<'_>) -> std::io::Result<String> {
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
        let Some(to) = link_at(dir, &out.join("/"), reach)? else {
            continue;
        };
        links += 1;
        if links > MAX_LINKS {
            return Err(refused());
        }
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

/// Resolves `rel` beneath `dir` (blocking calls, see [`Site::lookup`]).
fn open(
    dir: &cap_std::fs::Dir,
    rel: &str,
    slash: bool,
    index: &[Box<str>],
    known: Option<&Kept>,
    reach: Reach<'_>,
) -> std::io::Result<Lookup> {
    let rel = rel.trim_start_matches('/');
    let target = if rel.is_empty() {
        "."
    } else {
        rel.trim_end_matches('/')
    };
    // One open, then the handle's own metadata: no separate stat. A path
    // through links is named as resolved from here on.
    let (f, real) = open_file(dir, target, reach)?;
    let linked = real.is_some();
    let target = real.as_deref().unwrap_or(target);
    // No rule about names knows what a short one stands for.
    if target.split('/').any(is_short_name)
        && (storage::has_short_names(&f) || storage::has_short_names(dir))
    {
        return Ok(Lookup::Refused);
    }
    let md = f.metadata()?;
    if md.is_dir() {
        if !slash && !rel.is_empty() {
            return Ok(Lookup::AddSlash);
        }
        let sub = cap_std::fs::Dir::from_std_file(f.into_std());
        for name in index {
            let found = match open_file(&sub, name, reach) {
                Ok(f) => f,
                Err(e)
                    if is_open_question(&e)
                        || e.get_ref().is_some_and(|i| i.is::<RefusedLink>()) =>
                {
                    return Err(e);
                }
                Err(_) => continue,
            };
            let linked = linked || found.1.is_some();
            let name = found.1.as_deref().unwrap_or(name);
            if name.split('/').any(is_short_name) && storage::has_short_names(&found.0) {
                return Ok(Lookup::Refused);
            }
            let rel = if target == "." {
                name.to_string()
            } else {
                format!("{target}/{name}")
            };
            if let Some(l) = file_lookup(found.0, rel, linked, known, reach)? {
                return Ok(l);
            }
        }
        return Ok(Lookup::Missing);
    }
    Ok(file_with(f, md, target.to_owned(), linked, known, reach)?.unwrap_or(Lookup::Missing))
}

/// A regular file's lookup; `None` for anything else. The metadata comes
/// from the open handle, so a path swapped after the check is not read.
fn file_lookup(
    f: cap_std::fs::File,
    rel: String,
    linked: bool,
    known: Option<&Kept>,
    reach: Reach<'_>,
) -> std::io::Result<Option<Lookup>> {
    let md = f.metadata()?;
    file_with(f, md, rel, linked, known, reach)
}

fn file_with(
    f: cap_std::fs::File,
    md: cap_std::fs::Metadata,
    rel: String,
    linked: bool,
    known: Option<&Kept>,
    reach: Reach<'_>,
) -> std::io::Result<Option<Lookup>> {
    if !md.is_file() {
        return Ok(None);
    }
    let len = md.len();
    let id = Id::of(&md);
    let mut file = f.into_std();
    let far = match reach {
        Reach::Here => None,
        Reach::Below(far) => (!storage::is_here(&file)).then(|| far.clone()),
        Reach::Far(far) => Some(far.clone()),
    };
    // Scripts and PHP sources are never sent, so never read here.
    let data = if len > INLINE as u64 || is_never_sent(&rel) {
        None
    } else if let Some(data) = known.and_then(|k| k.content_of(&id)) {
        Some(data)
    } else {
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
    };
    Ok(Some(Lookup::File {
        len,
        data,
        modified: md.modified().ok().map(cap_std::time::SystemTime::into_std),
        id,
        file: Opened::new(file, len, far),
        rel,
        linked,
    }))
}

/// [`Outcome::Done`] is an `Err` until the last moment: most of the way
/// there is one step after another that may settle it.
type Answer = Result<Outcome, Response<Body>>;

/// What a request resolved to.
pub(crate) enum Outcome {
    Done(Response<Body>),
    /// A PHP script to run, as a path below the root (`/index.php`).
    Script {
        script: Arc<str>,
    },
}

/// How a PHP site treats scripts.
#[derive(Debug)]
pub(crate) struct PhpRules {
    /// The script for paths with no file (`/index.php`).
    pub front: Option<Arc<str>>,
    /// Prefixes (`/wp-content/uploads`) under which no script runs.
    pub no_php_under: Box<[Box<str>]>,
}

impl PhpRules {
    fn runs(&self, rel: &str) -> bool {
        let path = format!("/{rel}");
        !self.no_php_under.iter().any(|p| {
            strip_folder(&path, p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || p.ends_with('/'))
        })
    }
}

/// `path` without the folder `prefix` that it begins with. Letter case makes
/// no difference: to some file systems (macOS, Windows shares) it makes none
/// either, and the script would be found.
fn strip_folder<'a>(path: &'a str, prefix: &str) -> Option<std::borrow::Cow<'a, str>> {
    if let Some((folder, rest)) = path.split_at_checked(prefix.len())
        && folder.eq_ignore_ascii_case(prefix)
    {
        return Some(rest.into());
    }
    if path.is_ascii() {
        return None;
    }
    // (The Kelvin sign is a k to them, and the long s an s.)
    let fold = |s: &str| s.to_uppercase().to_lowercase();
    let rest = fold(path).strip_prefix(&fold(prefix))?.to_owned();
    Some(rest.into())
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

/// Whether no file of this name is ever sent as it is.
fn is_never_sent(rel: &str) -> bool {
    is_script(rel) || php_source(rel) || sensitive(rel)
}

/// Whether a part of a path has the form of the short name that file systems
/// of Windows give a long one: eight characters and three after a dot, with
/// `~1` at the end of the first (`GIT~1`, `BACKUP~1.GZ`; from Samba `G2VX8Q~K`).
fn is_short_name(part: &str) -> bool {
    if !part.contains('~') {
        return false;
    }
    // (They drop these at the end.)
    let part = part.trim_end_matches(['.', ' ']);
    let (name, ending) = part.split_once('.').unwrap_or((part, ""));
    let Some((_, number)) = name.rsplit_once('~') else {
        return false;
    };
    name.chars().count() <= 8
        && ending.chars().count() <= 3
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_alphanumeric())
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

/// Files up to this size are read whole during the lookup.
const INLINE: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kept_files::FRESH_MS;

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
        // Some file systems find it under these names, too.
        assert!(!r.runs("WP-Content/uploads/a.php"));
        assert!(!r.runs("wp-content/upload\u{17f}/a.php"));
        assert!(!r.runs("FILES/ü/a.php"));
        assert!(r.runs("wp-content/üploads/a.php"));
        assert!(r.runs("wp-content/upload\u{17f}x/a.php"));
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

    struct Root(PathBuf);
    impl Root {
        fn new(tag: &str, files: &[(&str, &str)]) -> Self {
            let root = std::env::temp_dir().join(format!("pgw-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for (name, body) in files {
                let path = root.join(name);
                std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
                std::fs::write(path, body).expect("write");
            }
            Self(root)
        }
        fn site(&self, fallback: Option<&str>) -> Site {
            Site::new(&StaticSite {
                root: self.0.clone(),
                index: vec!["index.php".into(), "index.html".into()],
                fallback: fallback.map(Into::into),
                cache_control: None,
            })
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Asks for `path` as often as it takes to be kept, whatever second it
    /// is; what the last answer was.
    async fn often(site: &Site, path: &str, php: Option<&PhpRules>) -> (u16, Option<String>) {
        #[cfg(feature = "compression")]
        let wants = Wants::default();
        #[cfg(not(feature = "compression"))]
        let wants = Wants;
        let mut last = (0, None);
        for _ in 0..20 {
            let req = Request::get(path).body(()).expect("request");
            last = match site.route((&req).into(), php, wants).await {
                Outcome::Done(r) => (r.status().as_u16(), None),
                Outcome::Script { script } => (0, Some(script.to_string())),
            };
        }
        last
    }

    /// Two sites share files when one folder is in the other, by whatever
    /// path they are reached; of one that did not answer nobody can tell.
    #[cfg(unix)]
    #[tokio::test]
    async fn sites_that_share_files() {
        let files = [
            ("a/index.html", "a"),
            ("a/private/x", "x"),
            ("b/index.html", "b"),
        ];
        let root = Root::new("shares", &files);
        std::os::unix::fs::symlink("a", root.0.join("current")).expect("link");
        let site = async |path: &str| {
            let path = root.0.join(path);
            let found = crate::document_root::Root::of(&path);
            let _ = found.folder().await;
            Site::new(&StaticSite {
                root: path,
                index: Vec::new(),
                fallback: None,
                cache_control: None,
            })
        };
        let (a, b) = (site("a").await, site("b").await);
        let (inner, by_link) = (site("a/private").await, site("current").await);
        assert!(!a.shares_files(&b) && !b.shares_files(&by_link) && !b.shares_files(&inner));
        assert!(a.shares_files(&inner) && inner.shares_files(&by_link) && by_link.shares_files(&a));
        let unknown = root.site(None);
        assert_eq!(unknown.real, None);
        assert!(b.shares_files(&unknown) && unknown.shares_files(&b));
    }

    /// The status of the answer to a request for `path`, and its content.
    async fn get(site: &Site, path: &str) -> (u16, Option<Vec<u8>>) {
        use http_body_util::BodyExt as _;
        #[cfg(feature = "compression")]
        let wants = Wants::default();
        #[cfg(not(feature = "compression"))]
        let wants = Wants;
        let req = Request::get(path).body(()).expect("request");
        let answer = site.serve((&req).into(), wants).await;
        let code = answer.status().as_u16();
        let body = answer.into_body().collect().await;
        (code, body.ok().map(|b| b.to_bytes().to_vec()))
    }

    /// A site's folder is open, and then the storage it is on stops
    /// answering: its visitors hear of it, and nobody else notices. (All of
    /// them are on one thread here: a look on it would end the test.)
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_share_that_stops_holds_nobody_else() {
        let big = "x".repeat(INLINE + 1);
        let files = [
            ("index.html", "home"),
            ("app.js", "app"),
            ("other.txt", "other"),
            ("big.bin", big.as_str()),
        ];
        let (share, here) = (Root::new("share", &files), Root::new("no-share", &files));
        let far = crate::document_root::tests::put_far(&share.0);
        let (site, well) = (Arc::new(share.site(None)), here.site(None));
        for site in [&*site, &well] {
            assert_eq!(get(site, "/").await, (200, Some(b"home".to_vec())));
            assert_eq!(get(site, "/no").await.0, 404);
            let whole = get(site, "/big.bin").await;
            assert!(whole == (200, Some(big.clone().into_bytes())));
        }
        // What is kept is not asked about: on this machine it is.
        for (site, root, after) in [(&*site, &share, "app"), (&well, &here, "new")] {
            assert_eq!(often(site, "/app.js", None).await.0, 200);
            assert_eq!(site.kept.len(), 1);
            std::fs::write(root.0.join("app.js"), "new").expect("write");
            let (kept, _) = site.kept.get("/app.js").expect("kept");
            assert!(matches!(&kept.thing, Thing::File(e) if e.file.is_far() == (after == "app")));
            let answer = get(site, "/app.js").await;
            // (A second may have passed since.)
            assert!(
                answer
                    .1
                    .is_some_and(|a| a == after.as_bytes() || a == b"new")
            );
        }
        let began = std::time::Instant::now();
        let stopped = far.stopped.write().expect("lock");
        let first = tokio::spawn({
            let site = site.clone();
            async move { get(&site, "/other.txt").await }
        });
        tokio::task::yield_now().await;
        for _ in 0..20 {
            assert_eq!(get(&well, "/other.txt").await.0, 200);
        }
        assert!(began.elapsed() < storage::PATIENCE);
        assert_eq!(first.await.expect("task").0, 503);
        let began = std::time::Instant::now();
        for path in ["/", "/other.txt", "/no", "/big.bin"].repeat(5) {
            assert_eq!(get(&site, path).await.0, 503, "{path}");
        }
        assert!(began.elapsed() < storage::PATIENCE);
        drop(stopped);
        let mut answer = get(&site, "/other.txt").await;
        while answer.0 == 503 {
            assert!(began.elapsed() < storage::PATIENCE * 4);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            answer = get(&site, "/other.txt").await;
        }
        assert_eq!(answer, (200, Some(b"other".to_vec())));
    }

    /// A download from such storage waits for it, but not for ever, and
    /// nothing of it is read or closed by the worker.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_download_waits_for_its_share() {
        use http_body_util::BodyExt as _;
        let big = "x".repeat(INLINE * 3);
        let share = Root::new("download", &[("big.bin", big.as_str())]);
        let far = crate::document_root::tests::put_far(&share.0);
        let site = share.site(None);
        let start = async || {
            let req = Request::get("/big.bin").body(()).expect("request");
            #[cfg(feature = "compression")]
            let wants = Wants::default();
            #[cfg(not(feature = "compression"))]
            let wants = Wants;
            let answer = site.serve((&req).into(), wants).await;
            assert_eq!(answer.status(), StatusCode::OK);
            let mut body = answer.into_body();
            let first = body.frame().await.expect("a part").expect("read");
            (body, first.into_data().expect("data").len())
        };
        let (mut goes_on, first) = start().await;
        let (mut ends, _) = start().await;
        let stopped = far.stopped.write().expect("lock");
        let began = std::time::Instant::now();
        assert!(ends.frame().await.expect("an end").is_err());
        assert!(
            began.elapsed() < storage::PATIENCE * 3,
            "{:?}",
            began.elapsed()
        );
        drop(ends);
        let next = tokio::time::timeout(std::time::Duration::from_millis(50), goes_on.frame());
        assert!(next.await.is_err(), "it waits");
        assert!(
            began.elapsed() < storage::PATIENCE * 3,
            "{:?}",
            began.elapsed()
        );
        drop(stopped);
        let rest = goes_on.collect().await.expect("the rest").to_bytes();
        assert_eq!(first + rest.len(), big.len());
    }

    /// What is mounted below a root is not asked by the worker, by whatever
    /// way a path leads there. (`/proc` is always one, below `/`.)
    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_mounted_below_a_root_is_left_to_others() {
        let top = cap_std::fs::Dir::open_ambient_dir("/", cap_std::ambient_authority());
        let top = top.expect("folder");
        let links = Root::new("mounted", &[("x", "x")]);
        // As many steps up as there are folders, and from there to `/proc`.
        let below = links.0.strip_prefix("/").expect("absolute");
        let up = "../".repeat(below.components().count());
        std::os::unix::fs::symlink(format!("{up}proc"), links.0.join("link")).expect("link");
        let by_link = format!("{}/link/version", below.display());
        let far = crate::document_root::Root::of(&links.0).below();
        for path in ["proc/version", by_link.as_str()] {
            let here = open(&top, path, false, &[], None, Reach::Here);
            assert!(here.is_err_and(|e| elsewhere(&e)), "{path}");
            // Nor by a thread for the storage that the root itself is on.
            let own = open(&top, path, false, &[], None, Reach::Far(&far));
            assert!(own.is_err_and(|e| elsewhere(&e)), "{path}");
            match open(&top, path, false, &[], None, Reach::Below(&far)).expect("found") {
                Lookup::File {
                    file, rel, linked, ..
                } => {
                    assert!(file.is_far(), "{path}");
                    assert_eq!(
                        (rel.as_str(), linked),
                        ("proc/version", path != "proc/version")
                    );
                }
                _ => panic!("{path}: no file"),
            }
        }
        // Its index is one, too, and what is mounted may be on this machine.
        let sub = open(&top, "", true, &["proc/version".into()], None, Reach::Here);
        assert!(sub.is_err_and(|e| elsewhere(&e)));
        std::fs::write("/dev/shm/pgw-below", "x").expect("write");
        let found = open(
            &top,
            "dev/shm/pgw-below",
            false,
            &[],
            None,
            Reach::Below(&far),
        );
        std::fs::remove_file("/dev/shm/pgw-below").expect("remove");
        assert!(matches!(found, Ok(Lookup::File { file, .. }) if !file.is_far()));
    }

    /// A new configuration does not bring a root new threads to wait with.
    #[test]
    fn a_new_configuration_brings_no_new_places() {
        let root = Root::new("places", &[("x", "x")]);
        let (one, two) = (root.site(None), root.site(None));
        assert!(Arc::ptr_eq(&one.root.places(), &two.root.places()));
        assert!(one.root.below().is_same(&two.root.below()));
    }

    /// A thread that has read a small file, or found one that is never sent,
    /// has it to close; the file of a download goes with the answer.
    #[test]
    fn a_small_file_is_left_to_who_has_read_it() {
        let big = "x".repeat(INLINE + 1);
        let files = [
            ("a.txt", "a"),
            ("x.php", big.as_str()),
            ("big.bin", big.as_str()),
        ];
        let root = Root::new("done", &files);
        let dir = cap_std::fs::Dir::open_ambient_dir(&root.0, cap_std::ambient_authority());
        let dir = dir.expect("folder");
        let share = crate::document_root::Root::of(&root.0).below();
        for (reach, far) in [(Reach::Far(&share), true), (Reach::Here, false)] {
            for (name, small) in [("a.txt", true), ("x.php", true), ("big.bin", false)] {
                let mut found = open(&dir, name, false, &[], None, reach).expect("found");
                assert_eq!(found.done().is_some(), small && far, "{name}");
                let Lookup::File { file, .. } = found else {
                    panic!("{name}: no file");
                };
                assert_eq!(file.file().is_ok(), !(small && far), "{name}");
            }
        }
    }

    /// Who has a lease on a file (a right of its owner) does not bring a
    /// worker to look for it in another way, which could lead elsewhere.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_with_a_lease_is_left_to_others() {
        use std::io::{BufRead as _, BufReader};
        use std::process::{Command, Stdio};
        const HOLD: &str = "import fcntl, os, signal, sys\n\
            signal.signal(signal.SIGIO, signal.SIG_IGN)\n\
            f = os.open(sys.argv[1], os.O_RDWR)\n\
            fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_WRLCK)\n\
            print('held', flush=True)\n\
            sys.stdin.read()\n";
        let root = Root::new("lease", &[("a.txt", "a"), ("b.txt", "b")]);
        let holder = Command::new("python3")
            .args(["-c", HOLD])
            .arg(root.0.join("a.txt"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let Ok(mut holder) = holder else {
            eprintln!("no python3 to hold a lease: nothing tested");
            return;
        };
        let mut said = String::new();
        let out = holder.stdout.take().expect("piped");
        BufReader::new(out).read_line(&mut said).expect("read");
        assert_eq!(said, "held\n", "a lease");
        let dir = cap_std::fs::Dir::open_ambient_dir(&root.0, cap_std::ambient_authority());
        let dir = dir.expect("folder");
        let below = crate::document_root::Root::of(&root.0).below();
        let ask = |name, reach| open(&dir, name, false, &[], None, reach);
        for reach in [Reach::Here, Reach::Far(&below)] {
            assert!(ask("a.txt", reach).is_err_and(|e| elsewhere(&e)));
            assert_eq!(OPENED_RAW.get(), 0, "in no other way");
        }
        assert!(ask("a.txt", Reach::Below(&below)).is_err_and(|e| says_nothing(&e)));
        assert_eq!(OPENED_RAW.get(), 1);
        assert!(ask("b.txt", Reach::Here).is_ok());
        drop(holder.stdin.take());
        holder.wait().expect("ends");
        assert!(ask("a.txt", Reach::Here).is_ok());
    }

    /// That no more files can be opened does not make one missing.
    #[tokio::test]
    async fn too_many_open_files_are_no_missing_file() {
        let root = Root::new("limit", &[("x", "x")]);
        let site = root.site(None);
        for code in [libc::EMFILE, libc::ENFILE, libc::EAGAIN] {
            let e = std::io::Error::from_raw_os_error(code);
            assert!(is_open_question(&e));
            assert!(matches!(site.judged(Err(e)), Lookup::Silent));
        }
        let e = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert!(matches!(site.judged(Err(e)), Lookup::Missing));
    }

    #[test]
    fn short_names_are_known_by_their_form() {
        for name in [
            "GIT~1",
            "HTPASS~1",
            "BACKUP~1.GZ",
            "env~12",
            "USER-U~1",
            "~1",
            "GIT~1.",
            "G2VX8Q~K.PHP",
        ] {
            assert!(is_short_name(name), "{name}");
        }
        for name in [
            "index.html",
            "a~",
            "~",
            "notes~1.html",
            "long-name~1",
            "a~b-c",
            ".git",
            "x.y~1",
        ] {
            assert!(!is_short_name(name), "{name}");
        }
    }

    /// Where long names have short ones too, a short one is not served:
    /// rules about names would not know what it stands for.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_short_name_gets_around_no_rule() {
        use std::os::unix::fs::MetadataExt as _;
        let files = [
            ("index.html", "home"),
            ("GIT~1/config", "SECRET"),
            ("HTPASS~1", "SECRET"),
            ("BACKUP~1.GZ", "SECRET"),
            ("ok.txt", "ok"),
        ];
        let (fat, other) = (Root::new("fat", &files), Root::new("no-fat", &files));
        std::os::unix::fs::symlink("GIT~1", fat.0.join("link")).expect("link");
        storage::tests_short::put(std::fs::metadata(&fat.0).expect("folder").ino());
        let (site, same) = (fat.site(Some("index.html")), other.site(None));
        let secret = [
            "/GIT~1/config",
            "/HTPASS~1",
            "/BACKUP~1.GZ",
            "/GIT~1",
            "/link/config",
        ];
        for path in secret {
            assert_eq!(get(&site, path).await.0, 404, "{path}");
        }
        for path in &secret[..3] {
            assert_eq!(get(&same, path).await.0, 200, "{path}");
        }
        assert_eq!(get(&site, "/ok.txt").await.0, 200);
    }

    /// Only a file that is sent, under its own name, is kept: what clients
    /// ask for cannot fill the memory with names.
    #[tokio::test]
    async fn files_are_kept_under_their_own_names() {
        let files = [
            ("index.html", "home"),
            ("app.js", "app"),
            ("a b.txt", "spaced"),
            (".env", "SECRET"),
            ("site.key", "SECRET"),
            ("x.php", "SECRET"),
            ("docs/index.html", "docs"),
        ];
        let root = Root::new("kept-names", &files);
        #[cfg(unix)]
        for (to, link) in [("app.js", "link.js"), ("docs", "current")] {
            std::os::unix::fs::symlink(to, root.0.join(link)).expect("link");
        }
        let site = root.site(Some("index.html"));
        for path in [
            "/.env",
            "/site.key",
            "/x.php",
            "/docs",
            "/%61pp.js",
            "/%2e%2e/x",
        ] {
            often(&site, path, None).await;
            assert_eq!(site.kept.len(), 0, "{path}");
        }
        #[cfg(unix)]
        for path in ["/link.js", "/current/", "/current/index.html"] {
            assert_eq!(often(&site, path, None).await.0, 200, "{path}");
            assert_eq!(site.kept.len(), 0, "{path}");
        }
        // The fallback: once, for all that is asked for in vain.
        for i in 0..100 {
            assert_eq!(often(&site, &format!("/no/{i}"), None).await.0, 200);
        }
        assert_eq!(site.kept.len(), 1);
        for (i, path) in ["/app.js", "/docs/", "/", "/docs/index.html"]
            .iter()
            .enumerate()
        {
            assert_eq!(often(&site, path, None).await.0, 200, "{path}");
            assert_eq!(site.kept.len(), i + 2, "{path}");
        }
        // Gone from the disk, gone from here.
        std::fs::remove_file(root.0.join("app.js")).expect("remove");
        let site = root.site(None);
        assert_eq!(often(&site, "/app.js", None).await.0, 404);
        assert_eq!(site.kept.len(), 0);
    }

    /// Scripts are kept by name only, and those that may not run not at all.
    #[tokio::test]
    async fn scripts_are_kept_by_name() {
        let files = [
            ("index.php", "<?php"),
            ("shop/index.php", "<?php"),
            ("up/x.php", "SECRET"),
            ("x.phtml", "SECRET"),
            ("style.css", "css"),
        ];
        let root = Root::new("kept-php", &files);
        let site = root.site(None);
        let rules = PhpRules {
            front: Some("/index.php".into()),
            no_php_under: vec!["/up".into()].into(),
        };
        for (path, script) in [("/", "/index.php"), ("/shop/", "/shop/index.php")] {
            let before = site.kept.len();
            assert_eq!(
                often(&site, path, Some(&rules)).await.1.as_deref(),
                Some(script)
            );
            assert_eq!(site.kept.len(), before + 1);
            let (kept, _) = site.kept.get(path).expect("kept");
            assert!(matches!(&kept.thing, Thing::Script(rel) if **rel == *script));
        }
        let before = site.kept.len();
        for path in ["/up/x.php", "/x.phtml"] {
            assert_eq!(
                often(&site, path, Some(&rules)).await,
                (404, None),
                "{path}"
            );
        }
        // The front controller answers for all that is not there.
        for i in 0..50 {
            let found = often(&site, &format!("/post-{i}/"), Some(&rules)).await;
            assert_eq!(found.1.as_deref(), Some("/index.php"));
        }
        assert_eq!(site.kept.len(), before);
        assert_eq!(often(&site, "/style.css", Some(&rules)).await.0, 200);
        assert_eq!(site.kept.len(), before + 1);
        // A script that goes is not run for longer than a second.
        std::fs::remove_file(root.0.join("shop/index.php")).expect("remove");
        std::thread::sleep(std::time::Duration::from_millis(FRESH_MS + 50));
        assert_eq!(
            often(&site, "/shop/", Some(&rules)).await.1.as_deref(),
            Some("/index.php")
        );
    }

    /// A folder that a link leads to may be another at any time (that is how
    /// many sites are deployed): what is found through one is not kept.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_script_behind_a_link_is_looked_for_each_time() {
        use std::os::unix::fs::symlink;
        let files = [("1/index.php", "<?php"), ("2/index.html", "two")];
        let root = Root::new("kept-link", &files);
        let site = root.site(None);
        let rules = PhpRules {
            front: None,
            no_php_under: Vec::new().into(),
        };
        let link = root.0.join("now");
        let script = (0, Some("/1/index.php"));
        for (to, folder, by_name) in [("1", script, script), ("2", (200, None), (404, None))] {
            let _ = std::fs::remove_file(&link);
            symlink(to, &link).expect("link");
            for (path, answer) in [("/now/", folder), ("/now/index.php", by_name)] {
                let got = often(&site, path, Some(&rules)).await;
                assert_eq!((got.0, got.1.as_deref()), answer, "{path} in {to}");
            }
        }
        assert_eq!(site.kept.len(), 0);
    }

    /// A site keeps so many files and no more, and lets go of what is no
    /// longer asked for.
    #[tokio::test]
    async fn a_site_keeps_so_many_files_and_not_forever() {
        let names: Vec<String> = (0..700).map(|i| format!("{i}.css")).collect();
        let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "css")).collect();
        let root = Root::new("kept-many", &files);
        let site = root.site(None);
        for name in &names {
            assert_eq!(
                often(&site, &format!("/{name}"), None).await.0,
                200,
                "{name}"
            );
        }
        let kept = site.kept.len();
        assert!((1..=512).contains(&kept), "{kept}");
        for _ in 0..100 {
            if site.kept.len() == 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("{} are still kept", site.kept.len());
    }

    #[test]
    fn media_types() {
        assert_eq!(media_type("a.HTML"), "text/html; charset=utf-8");
        assert_eq!(media_type("x.woff2"), "font/woff2");
        assert_eq!(media_type("noext"), "application/octet-stream");
    }
}
