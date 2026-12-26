//! PHP sites: scripts run in PHP-FPM over FastCGI, never in the gateway.
//!
//! A request resolves like Nginx's `try_files $uri $uri/ /index.php`:
//! an existing `.php` file beneath the root runs; another existing file
//! is served as a static file (PHP sources under other names never are);
//! a directory tries its index files; anything else goes to the front
//! controller. Only files that exist beneath the root (no `..`, no
//! symbolic link out) ever become `SCRIPT_FILENAME`, so the classic
//! `/upload.jpg/x.php` path-info trick has nothing to run.
//!
//! With `max_connections` set, connections to PHP-FPM are kept open
//! (FastCGI keep-conn) and reused, never more than that many at once:
//! each open connection holds one FPM worker, so the limit must not
//! exceed the pool's `pm.max_children`, or idle kept connections could
//! starve new ones. Requests with a streamed body use a connection of
//! their own.

use crate::client::{Body, BoxError, InBody, empty, full};
use crate::fastcgi::{self, REQUEST_ID, Record};
use crate::limits::{BodyEnd, BodyLimits, BodyState, GuardedBody};
use crate::middleware::CompiledMiddlewares;
use crate::proxy::{ConnInfo, Origin, status, upstream_headers};
use crate::seldom::Seldom;
use crate::static_files::{Outcome, PhpRules, Site};
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::{Body as _, Frame};
use http_body_util::BodyExt;
use ployrix_gateway_config::{PhpSite as PhpConfig, StaticSite};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bytes read from PHP-FPM at a time, where a record does not ask for more.
const READ_STEP: usize = 8 * 1024;
/// What a browser's request takes, as variables for PHP.
const PARAMS_ROOM: usize = 2 * 1024;
/// Request bodies up to this size are buffered to go over a kept
/// connection.
const KEPT_BODY: u64 = 64 * 1024;
/// Largest CGI header block PHP may send.
const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
/// A body without `Content-Length` is buffered (CGI needs the length) up
/// to this size.
const MAX_BUFFERED_BODY: u64 = 16 * 1024 * 1024;
/// PHP's error output logged per request.
const MAX_STDERR_LOG: usize = 4 * 1024;

#[derive(Debug)]
enum Fpm {
    Unix(std::path::PathBuf),
    Tcp(String),
}

impl Fpm {
    /// Why no connection was made, for the log. A packaged PHP-FPM opens its
    /// socket for the web server of its distribution only (`www-data` on
    /// Debian and Ubuntu): PHP runs and the path is right, so the refusal
    /// alone would send its reader looking in the wrong place.
    fn unreachable(&self, e: &std::io::Error) -> String {
        let Self::Unix(path) = self else {
            return e.to_string();
        };
        let shown = path.display();
        if e.kind() != std::io::ErrorKind::PermissionDenied {
            return format!("{shown}: {e}");
        }
        #[cfg(unix)]
        let group = std::fs::metadata(path).ok().map(|m| {
            use std::os::unix::fs::MetadataExt as _;
            m.gid()
        });
        #[cfg(not(unix))]
        let group = None;
        format!(
            "{shown}: {e}; the gateway's account may not open this socket: {}",
            who_lets_it_in(group)
        )
    }
}

/// How the gateway's account comes to a socket of this `group` (`None`: it
/// cannot be seen). A pool that names accounts leaves its socket to root, as
/// on Fedora and Red Hat. With that group, the process that faces the
/// internet could read whatever is open to it.
fn who_lets_it_in(group: Option<u32>) -> &'static str {
    match group {
        Some(0) => {
            "add `ployrix-gateway` to `listen.acl_users` in PHP-FPM's pool \
             (/etc/php-fpm.d/www.conf on Fedora and Red Hat) and restart PHP-FPM; the socket \
             belongs to the group root, and the service must never have that"
        }
        Some(_) => {
            "give the service the group it belongs to (`systemctl edit ployrix-gateway`: \
             [Service] SupplementaryGroups=www-data on Debian and Ubuntu) and restart the \
             service, or, if that is not the web server's group, add `ployrix-gateway` to \
             `listen.acl_users` in PHP-FPM's pool and restart PHP-FPM"
        }
        None => {
            "give the service the web server's group if the socket belongs to that (`systemctl \
             edit ployrix-gateway`: [Service] SupplementaryGroups=www-data on Debian and \
             Ubuntu) and restart the service, or add `ployrix-gateway` to `listen.acl_users` in \
             PHP-FPM's pool and restart PHP-FPM; the service must never have the group root"
        }
    }
}

#[derive(Debug)]
pub struct PhpSite {
    files: Site,
    rules: PhpRules,
    fpm: Fpm,
    /// Document root as PHP-FPM sees it, without a trailing slash.
    fpm_root: String,
    timeout: Duration,
    pool: Option<Arc<Pool>>,
    told: Arc<Told>,
}

/// What the log hears of a site's PHP.
#[derive(Debug)]
struct Told {
    /// That PHP-FPM failed.
    failures: Seldom,
    /// What the scripts write to their error output.
    output: Seldom,
}

impl PhpSite {
    /// What lies in the document root, here.
    pub fn files(&self) -> &Site {
        &self.files
    }
}

/// Kept-open connections to PHP-FPM, and the limit on all of them.
#[derive(Debug)]
pub struct Pool {
    /// One permit per open connection, idle ones included: an idle kept
    /// connection still holds an FPM worker.
    slots: Arc<Semaphore>,
    idle: Mutex<Idle>,
}

type Handoff = tokio::sync::oneshot::Sender<(Conn, OwnedSemaphorePermit)>;

#[derive(Debug, Default)]
struct Idle {
    conns: Vec<(Conn, Instant, OwnedSemaphorePermit)>,
    /// Requests waiting: a connection coming back goes to the oldest.
    waiters: std::collections::VecDeque<Handoff>,
}

/// A kept connection unused for this long is closed rather than reused.
const POOL_IDLE: Duration = Duration::from_secs(30);

impl Pool {
    fn new(limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit)),
            idle: Mutex::new(Idle::default()),
        }
    }

    /// A permit for one connection, with a kept connection that still
    /// looks open if there is one (most recently used first). Expired
    /// idle connections are closed on the way.
    async fn slot(&self, wait: Duration) -> Option<(Option<Conn>, OwnedSemaphorePermit)> {
        let mut rx = {
            let mut idle = self.idle.lock().ok()?;
            idle.conns.retain(|(_, at, _)| at.elapsed() < POOL_IDLE);
            while let Some((c, _, permit)) = idle.conns.pop() {
                if c.looks_open() {
                    return Some((Some(c), permit));
                }
            }
            if let Ok(permit) = self.slots.clone().try_acquire_owned() {
                return Some((None, permit));
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            idle.waiters.push_back(tx);
            rx
        };
        // A connection handed over, or a permit freed by one that closed.
        let got = tokio::time::timeout(wait, async {
            tokio::select! {
                h = &mut rx => h.ok().map(|(c, p)| (Some(c), p)),
                p = self.slots.clone().acquire_owned() => p.ok().map(|p| (None, p)),
            }
        })
        .await;
        // One handed over as the other branch won goes back.
        rx.close();
        if let Ok((c, p)) = rx.try_recv() {
            self.put(c, p);
        }
        got.ok().flatten()
    }

    /// A connection whose request ended: to the oldest waiting request,
    /// else kept idle.
    fn put(&self, c: Conn, permit: OwnedSemaphorePermit) {
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let mut back = (c, permit);
        while let Some(w) = idle.waiters.pop_front() {
            match w.send(back) {
                Ok(()) => return,
                // That waiter gave up (timed out or took a permit).
                Err(b) => back = b,
            }
        }
        idle.conns.push((back.0, Instant::now(), back.1));
    }
}

/// A connection to PHP-FPM.
#[derive(Debug)]
struct Conn {
    stream: Stream,
    /// The number of the last request on it ([`fastcgi::number`]).
    last: u16,
}

#[derive(Debug)]
enum Stream {
    Tcp(tokio::net::TcpStream),
    Unix(tokio::net::UnixStream),
}

impl Conn {
    /// A new one.
    const fn new(stream: Stream) -> Self {
        Self { stream, last: 0 }
    }

    /// `false` when the peer has closed it (or sent something unasked).
    /// Asked of the kernel (see [`crate::client::socket_quiet`]): tokio's
    /// `try_read` answers from its readiness and may miss what arrived.
    fn looks_open(&self) -> bool {
        match &self.stream {
            Stream::Tcp(s) => crate::client::socket_quiet(s),
            Stream::Unix(s) => crate::client::socket_quiet(s),
        }
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().stream {
            Stream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Tcp(s) => Pin::new(s).poll_flush(cx),
            Stream::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// What the proxy knows about the request besides the request itself.
pub(crate) struct Ctx<'a> {
    pub conn: &'a ConnInfo,
    pub origin: Origin,
    pub host: &'a str,
    pub limits: BodyLimits,
    pub mw: Option<&'a CompiledMiddlewares>,
    /// See [`crate::static_files::Wants`].
    pub wants: crate::static_files::Wants,
}

/// Connection pools by PHP-FPM address, shared by the routes of one
/// configuration (validation makes them agree on the limit).
#[derive(Debug, Default)]
pub struct Pools(std::collections::HashMap<String, Arc<Pool>>);

impl PhpSite {
    /// Marks the 304s of the files it serves itself (see
    /// [`Site::mark_not_modified`]).
    pub fn mark_not_modified(&mut self) {
        self.files.mark_not_modified();
    }

    pub fn new(c: &PhpConfig, pools: &mut Pools) -> Self {
        let fpm_root = c.fpm_root.as_ref().unwrap_or(&c.root);
        Self {
            files: Site::new(&StaticSite {
                root: c.root.clone(),
                index: c.index.clone(),
                fallback: None,
                cache_control: c.cache_control.clone(),
            }),
            rules: PhpRules {
                front: c
                    .front_controller
                    .as_deref()
                    .map(|f| format!("/{}", f.trim_start_matches('/')).into()),
                no_php_under: c.no_php_under.iter().map(|p| p.as_str().into()).collect(),
            },
            fpm: match c.fpm.strip_prefix("unix:") {
                Some(p) => Fpm::Unix(p.into()),
                None => Fpm::Tcp(c.fpm.clone()),
            },
            fpm_root: fpm_root.to_string_lossy().trim_end_matches('/').to_owned(),
            timeout: Duration::from_millis(c.timeout_ms),
            pool: c.max_connections.map(|n| {
                pools
                    .0
                    .entry(c.fpm.clone())
                    .or_insert_with(|| Arc::new(Pool::new(n as usize)))
                    .clone()
            }),
            told: Arc::new(Told {
                failures: Seldom::default(),
                output: Seldom::new(100),
            }),
        }
    }

    /// The log hears what PHP-FPM did wrong with a request for `script`.
    fn tell(&self, script: &str, what: &str, error: Option<&dyn std::fmt::Display>) {
        let error = error.map(tracing::field::display);
        self.told
            .failures
            .say(|not_logged| tracing::warn!(%script, error, not_logged, "{what}"));
    }

    async fn connect(&self) -> Result<Conn, String> {
        let r = match &self.fpm {
            Fpm::Unix(p) => {
                tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(p))
                    .await
                    .map(|r| r.map(Stream::Unix))
            }
            Fpm::Tcp(a) => tokio::time::timeout(CONNECT_TIMEOUT, crate::resolve::connect(a))
                .await
                .map(|r| {
                    r.map(|s| {
                        crate::client::tune(&s);
                        Stream::Tcp(s)
                    })
                }),
        };
        match r {
            Ok(Ok(s)) => Ok(Conn::new(s)),
            Ok(Err(e)) => Err(self.fpm.unreachable(&e)),
            Err(_) => Err("connect timed out".to_owned()),
        }
    }

    pub(crate) async fn serve(&self, req: Request<InBody>, ctx: Ctx<'_>) -> Response<Body> {
        let asked = (&req).into();
        let script = match self.files.route(asked, Some(&self.rules), ctx.wants).await {
            Outcome::Done(r) => return r,
            Outcome::Script { script } => script,
        };
        let (parts, body) = req.into_parts();
        let head_only = parts.method == Method::HEAD;
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let state = Arc::new(BodyState::new());
        let mut guarded = GuardedBody::new(body, ctx.limits, state.clone());
        // CGI needs the length up front: a body without one is buffered.
        // So is a small one when connections are kept (a kept connection
        // only carries whole requests).
        let small = self.pool.is_some() && declared.is_some_and(|n| n <= KEPT_BODY);
        let (length, buffered) = match declared {
            Some(n) if !small => (n, None),
            _ if guarded.is_end_stream() => (0, Some(Bytes::new())),
            _ => {
                let cap = ctx.limits.max_bytes.min(MAX_BUFFERED_BODY);
                let mut buf = BytesMut::new();
                loop {
                    match guarded.frame().await {
                        None => break,
                        Some(Ok(f)) => {
                            if let Ok(d) = f.into_data() {
                                if (buf.len() + d.len()) as u64 > cap {
                                    return status(StatusCode::PAYLOAD_TOO_LARGE);
                                }
                                buf.extend_from_slice(&d);
                            }
                        }
                        Some(Err(_)) => return body_failure(&state),
                    }
                }
                (buf.len() as u64, Some(buf.freeze()))
            }
        };
        let (mut idle_conn, permit) = match &self.pool {
            Some(p) => match p.slot(self.timeout).await {
                Some((c, permit)) => (c, Some(permit)),
                None => {
                    self.tell(&script, "no free PHP-FPM connection in time", None);
                    return status(StatusCode::SERVICE_UNAVAILABLE);
                }
            },
            None => (None, None),
        };
        // Kept connections carry buffered bodies only: a streamed one
        // could leave a connection mid-request.
        let keep = permit.is_some() && buffered.is_some();
        let mut params = self.params(&parts, &ctx, &script, length, keep);
        if keep && let (Some(body), Some(pool)) = (buffered.as_ref(), self.pool.clone()) {
            // The whole request goes out in one piece.
            if !body.is_empty() {
                fastcgi::stdin(&mut params, body);
            }
            fastcgi::stdin(&mut params, &[]);
            // A reused connection that turns out closed is retried on a
            // new one only for methods that may run twice: the request may
            // have reached PHP before the connection broke.
            let retry = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
            let mut outcome = Kept::Stale;
            if let Some(c) = idle_conn.take() {
                outcome = self.exchange_kept(c, &mut params, &script, retry).await;
            }
            // A kept connection that had been closed: once more on a new one.
            if matches!(outcome, Kept::Stale) {
                outcome = match self.connect().await {
                    Ok(c) => self.exchange_kept(c, &mut params, &script, false).await,
                    Err(e) => {
                        self.tell(&script, "cannot reach PHP-FPM", Some(&e));
                        return status(StatusCode::BAD_GATEWAY);
                    }
                };
            }
            return match outcome {
                Kept::Head(h, reader, conn) => self.respond(
                    h,
                    reader,
                    Source::Kept {
                        conn: Some(conn),
                        pool: Some(pool),
                        permit,
                    },
                    head_only,
                ),
                Kept::Done(r) => r,
                Kept::Stale => status(StatusCode::BAD_GATEWAY),
            };
        }
        let input = match buffered {
            Some(b) => Input::Buffered(b),
            None => Input::Stream(guarded),
        };
        // A streamed request needs a connection of its own: the kept one
        // it was handed is closed, freeing its FPM worker.
        drop(idle_conn);
        match self.connect().await {
            Ok(c) => {
                self.exchange(
                    c,
                    params,
                    input,
                    &state,
                    ctx.limits.idle,
                    script.clone(),
                    permit,
                    head_only,
                )
                .await
            }
            Err(e) => {
                self.tell(&script, "cannot reach PHP-FPM", Some(&e));
                status(StatusCode::BAD_GATEWAY)
            }
        }
    }

    /// One request (`whole`, with its body) on a connection that may be kept:
    /// it is written, then the answer read. `Stale` (only when `reused`, which
    /// the caller passes for a reused connection and a method safe to
    /// repeat) when the connection turned out closed before any answer.
    async fn exchange_kept(
        &self,
        mut c: Conn,
        whole: &mut [u8],
        script: &Arc<str>,
        reused: bool,
    ) -> Kept {
        c.last = c.last.checked_add(1).unwrap_or(REQUEST_ID);
        fastcgi::number(whole, c.last);
        let sent = tokio::time::timeout(self.timeout, async {
            c.write_all(whole).await?;
            c.flush().await
        })
        .await;
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(_)) if reused => return Kept::Stale,
            Ok(Err(e)) => {
                self.tell(script, "cannot write to PHP-FPM", Some(&e));
                return Kept::Done(status(StatusCode::BAD_GATEWAY));
            }
            Err(_) => {
                self.tell(script, "PHP-FPM did not take the request in time", None);
                return Kept::Done(status(StatusCode::GATEWAY_TIMEOUT));
            }
        }
        let mut reader = Reader {
            buf: BytesMut::with_capacity(READ_STEP),
            request: c.last,
            stderr_logged: 0,
            script: script.clone(),
            told: self.told.clone(),
        };
        let head = match tokio::time::timeout(self.timeout, reader.head(&mut c)).await {
            Ok(h) => h,
            Err(_) => {
                self.tell(script, "PHP-FPM did not answer in time", None);
                return Kept::Done(status(StatusCode::GATEWAY_TIMEOUT));
            }
        };
        match head {
            Ok(h) => Kept::Head(h, reader, c),
            Err(HeadError::Closed) if reused => Kept::Stale,
            Err(e) => {
                self.tell(script, "PHP-FPM answer refused", Some(&e));
                Kept::Done(status(match e {
                    HeadError::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::BAD_GATEWAY,
                }))
            }
        }
    }

    /// The response for PHP's header block; the rest of its output follows
    /// as the body.
    ///
    /// What fits the buffer PHP writes from comes with the header block, up
    /// to the end of the request: an answer that is here whole goes out in
    /// one piece of known length, and its connection is free at once.
    fn respond(
        &self,
        head: Head,
        mut reader: Reader,
        mut source: Source,
        head_only: bool,
    ) -> Response<Body> {
        let (code, headers, rest, ended) = head;
        let (body, ended) = if ended {
            (rest, true)
        } else {
            match reader.here(rest) {
                Ok(here) => here,
                Err(e) => {
                    self.tell(&reader.script, "PHP-FPM answer refused", Some(&e));
                    return status(StatusCode::BAD_GATEWAY);
                }
            }
        };
        let mut resp = Response::new(if ended {
            if reader.buf.is_empty() {
                source.finished();
            }
            if head_only || body.is_empty() {
                empty()
            } else {
                full(body)
            }
        } else {
            Body::wrap(FcgiBody {
                rd: source,
                reader,
                first: (!body.is_empty()).then_some(body),
                done: false,
                idle: self.timeout,
                sleep: Box::pin(tokio::time::sleep(self.timeout)),
            })
        });
        *resp.status_mut() = code;
        *resp.headers_mut() = headers;
        resp
    }

    fn params(
        &self,
        parts: &http::request::Parts,
        ctx: &Ctx<'_>,
        script: &str,
        length: u64,
        keep: bool,
    ) -> BytesMut {
        let mut headers = upstream_headers(
            &parts.headers,
            parts.uri.authority(),
            ctx.conn,
            ctx.origin,
            None,
        );
        if let Some(mw) = ctx.mw {
            mw.apply_request_headers(&mut headers);
        }
        let https = ctx.conn.tls
            || headers
                .get("x-forwarded-proto")
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
        let port = if https { "443" } else { "80" };
        let (name, port) = match ctx.host.rsplit_once(':') {
            Some((h, p))
                if (!h.ends_with(']') || h.starts_with('['))
                    && !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (h, p)
            }
            _ => (ctx.host, port),
        };
        let protocol: &[u8] = match parts.version {
            Version::HTTP_10 => b"HTTP/1.0",
            Version::HTTP_2 => b"HTTP/2.0",
            Version::HTTP_3 => b"HTTP/3.0",
            _ => b"HTTP/1.1",
        };
        let uri = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let mut out = BytesMut::with_capacity(PARAMS_ROOM);
        fastcgi::begin_request(&mut out, keep);
        let mut p = fastcgi::Params::new(&mut out);
        p.put(b"GATEWAY_INTERFACE", b"CGI/1.1");
        p.put(b"SERVER_SOFTWARE", b"ployrix-gateway");
        p.put(b"SERVER_PROTOCOL", protocol);
        p.put(b"REQUEST_METHOD", parts.method.as_str().as_bytes());
        p.put(b"REQUEST_URI", uri.as_bytes());
        p.put(b"DOCUMENT_URI", parts.uri.path().as_bytes());
        let query = parts.uri.query().unwrap_or("");
        p.put(b"QUERY_STRING", query.as_bytes());
        p.put(b"SCRIPT_NAME", script.as_bytes());
        p.put_parts(
            b"SCRIPT_FILENAME",
            &[self.fpm_root.as_bytes(), script.as_bytes()],
        );
        p.put(b"DOCUMENT_ROOT", self.fpm_root.as_bytes());
        p.put(b"REMOTE_ADDR", Text::of(ctx.origin.ip).as_bytes());
        p.put(b"REMOTE_PORT", Text::of(ctx.conn.peer.port()).as_bytes());
        p.put(b"SERVER_NAME", name.as_bytes());
        p.put(b"SERVER_PORT", port.as_bytes());
        p.put(b"REDIRECT_STATUS", b"200");
        p.put(b"CONTENT_LENGTH", Text::of(length).as_bytes());
        if https {
            p.put(b"HTTPS", b"on");
            p.put(b"REQUEST_SCHEME", b"https");
        } else {
            p.put(b"REQUEST_SCHEME", b"http");
        }
        if let Some(ct) = headers.get(header::CONTENT_TYPE) {
            p.put(b"CONTENT_TYPE", ct.as_bytes());
        }
        // HTTP/2 and 3 carry the host as `:authority`, not `Host`; PHP
        // applications read HTTP_HOST.
        if !headers.contains_key(header::HOST)
            && let Some(a) = parts.uri.authority()
        {
            p.put(b"HTTP_HOST", a.as_str().as_bytes());
        }
        for name in headers.keys() {
            let n = name.as_str();
            // `Proxy` would become HTTP_PROXY (httpoxy). A name with `_`, or
            // with `.` and the like, which PHP itself turns into `_`, could
            // pose as another header.
            let plain = n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if n == "proxy" || !plain || n == "content-type" || n == "content-length" {
                continue;
            }
            let between: &[u8] = if name == header::COOKIE { b"; " } else { b", " };
            let values = || headers.get_all(name).iter().map(HeaderValue::as_bytes);
            p.put_header(n, values, between);
        }
        p.end();
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange(
        &self,
        stream: Conn,
        params: BytesMut,
        input: Input,
        state: &Arc<BodyState>,
        idle: Duration,
        script: Arc<str>,
        permit: Option<OwnedSemaphorePermit>,
        head_only: bool,
    ) -> Response<Body> {
        let (mut rd, mut wr) = tokio::io::split(stream);
        // Stopped when this request is done with, however it ends: a writer
        // left blocked would keep the connection (and an FPM worker) past
        // the permit.
        let mut writer = AbortOnDrop(tokio::spawn(async move {
            wr.write_all(&params).await?;
            let mut out = BytesMut::new();
            match input {
                Input::Buffered(b) if b.is_empty() => {}
                Input::Buffered(b) => {
                    fastcgi::stdin(&mut out, &b);
                    wr.write_all(&out).await?;
                    out.clear();
                }
                Input::Stream(mut body) => {
                    while let Some(frame) = body.frame().await {
                        let frame = frame.map_err(std::io::Error::other)?;
                        if let Ok(d) = frame.into_data() {
                            fastcgi::stdin(&mut out, &d);
                            wr.write_all(&out).await?;
                            out.clear();
                        }
                    }
                }
            }
            fastcgi::stdin(&mut out, &[]);
            wr.write_all(&out).await?;
            wr.flush().await?;
            // The write half stays open until PHP answers: closing it
            // would end the connection for some FastCGI servers.
            Ok::<_, std::io::Error>(wr)
        }));
        let mut reader = Reader {
            buf: BytesMut::with_capacity(READ_STEP),
            request: REQUEST_ID,
            stderr_logged: 0,
            script: script.clone(),
            told: self.told.clone(),
        };
        let (head, held_writer) = {
            let head = reader.head(&mut rd);
            tokio::pin!(head);
            let mut held: Option<Box<dyn std::any::Any + Send + Sync>> = None;
            let h = tokio::select! {
                h = &mut head => h,
                () = stalled(state, idle) => {
                    self.tell(&script, "PHP-FPM stopped reading the request body", None);
                    return status(StatusCode::GATEWAY_TIMEOUT);
                }
                w = &mut writer.0 => {
                    match w {
                        Ok(Ok(wr)) => held = Some(Box::new(wr)),
                        _ => {
                            if matches!(
                                state.get(),
                                BodyEnd::TooLarge | BodyEnd::TooSlow | BodyEnd::ClientError
                            ) {
                                return body_failure(state);
                            }
                            // PHP may have answered without reading the body.
                        }
                    }
                    match tokio::time::timeout(self.timeout, &mut head).await {
                        Ok(h) => h,
                        Err(_) => {
                            self.tell(&script, "PHP-FPM did not answer in time", None);
                            return status(StatusCode::GATEWAY_TIMEOUT);
                        }
                    }
                }
            };
            (h, held)
        };
        // PHP answered while the body was still being written: the writer
        // lives (and is stopped) with the response.
        let held_writer =
            held_writer.or_else(|| Some(Box::new(writer) as Box<dyn std::any::Any + Send + Sync>));
        let head = match head {
            Ok(h) => h,
            Err(e) => {
                self.tell(&script, "PHP-FPM answer refused", Some(&e));
                return status(match e {
                    HeadError::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::BAD_GATEWAY,
                });
            }
        };
        self.respond(
            head,
            reader,
            Source::Split {
                rd: Box::new(rd),
                _writer: held_writer,
                _permit: permit,
            },
            head_only,
        )
    }
}

/// Aborts a spawned task when dropped.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// PHP's status, headers, the body bytes already read, and whether the
/// request has ended.
type Head = (StatusCode, HeaderMap, Bytes, bool);

/// How a request on a keepable connection went.
enum Kept {
    Head(Head, Reader, Conn),
    Done(Response<Body>),
    /// A reused connection was closed before PHP saw the request.
    Stale,
}

/// Where the rest of PHP's answer is read from.
enum Source {
    /// A connection of its own; the write half is held so the connection
    /// stays fully open until PHP is done.
    Split {
        rd: Box<dyn AsyncRead + Send + Sync + Unpin>,
        _writer: Option<Box<dyn std::any::Any + Send + Sync>>,
        _permit: Option<OwnedSemaphorePermit>,
    },
    /// A connection that goes back to the pool once PHP ended the request.
    Kept {
        conn: Option<Conn>,
        pool: Option<Arc<Pool>>,
        permit: Option<OwnedSemaphorePermit>,
    },
}

impl Source {
    /// PHP ended the request and nothing else is pending on the
    /// connection: a kept one is reused.
    fn finished(&mut self) {
        if let Self::Kept { conn, pool, permit } = self
            && let (Some(c), Some(p), Some(permit)) = (conn.take(), pool.as_ref(), permit.take())
        {
            p.put(c, permit);
        }
    }
}

impl AsyncRead for Source {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Split { rd, .. } => Pin::new(rd).poll_read(cx, buf),
            Self::Kept { conn: Some(c), .. } => Pin::new(c).poll_read(cx, buf),
            Self::Kept { conn: None, .. } => Poll::Ready(Ok(())),
        }
    }
}

/// Resolves once the request body has stopped moving for longer than
/// the body guard allows without the guard firing: nobody is reading it.
async fn stalled(state: &BodyState, idle: Duration) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if state.get() == BodyEnd::Sending && state.since_progress() > idle + Duration::from_secs(1)
        {
            return;
        }
    }
}

/// A number or an address as text, without an allocation.
struct Text {
    text: [u8; 48],
    len: usize,
}

impl Text {
    fn of(value: impl std::fmt::Display) -> Self {
        use std::fmt::Write as _;
        let mut text = Self {
            text: [0; 48],
            len: 0,
        };
        // (The longest IPv6 address has 45 characters.)
        let written = write!(text, "{value}");
        debug_assert!(written.is_ok());
        text
    }

    fn as_bytes(&self) -> &[u8] {
        &self.text[..self.len]
    }
}

impl std::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let to = self.len + s.len();
        let room = self.text.get_mut(self.len..to).ok_or(std::fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len = to;
        Ok(())
    }
}

/// The answer for a request body that broke its limits.
fn body_failure(state: &BodyState) -> Response<Body> {
    status(match state.get() {
        BodyEnd::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        BodyEnd::TooSlow => StatusCode::REQUEST_TIMEOUT,
        _ => StatusCode::BAD_REQUEST,
    })
}

enum Input {
    Buffered(Bytes),
    Stream(GuardedBody),
}

#[derive(Debug)]
enum HeadError {
    Io(std::io::Error),
    Protocol(fastcgi::ParseError),
    /// PHP-FPM ended the request without a response.
    NoResponse,
    /// The connection closed before anything arrived.
    Closed,
    Overloaded,
    TooLarge,
    Invalid,
}

impl std::fmt::Display for HeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::NoResponse => f.write_str("request ended without a response"),
            Self::Closed => f.write_str("PHP-FPM closed the connection"),
            Self::Overloaded => f.write_str("PHP-FPM is overloaded"),
            Self::TooLarge => f.write_str("response headers larger than 64 KiB"),
            Self::Invalid => f.write_str("invalid response headers"),
        }
    }
}

struct Reader {
    buf: BytesMut,
    /// The number of the request whose answer this is.
    request: u16,
    stderr_logged: usize,
    script: Arc<str>,
    told: Arc<Told>,
}

impl Reader {
    fn log_stderr(&mut self, b: &[u8]) {
        if self.stderr_logged >= MAX_STDERR_LOG {
            return;
        }
        let n = b.len().min(MAX_STDERR_LOG - self.stderr_logged);
        self.stderr_logged += n;
        let text = String::from_utf8_lossy(&b[..n]);
        self.told.output.say(|not_logged| {
            tracing::warn!(script = %self.script, not_logged, "PHP: {}", text.trim_end());
        });
    }

    /// Room for the next read: for what the record at the front still lacks,
    /// or a small step. (A large reservation per request would be a fresh
    /// mapping, and page faults, with some allocators.)
    fn make_room(&mut self) {
        self.buf.reserve(fastcgi::lacks(&self.buf).max(READ_STEP));
    }

    /// Reads until the CGI header block is complete. Returns the status,
    /// headers, body bytes already read, and whether the request ended.
    async fn head<R: AsyncRead + Unpin>(&mut self, rd: &mut R) -> Result<Head, HeadError> {
        // A header block that comes in several records.
        let mut early = BytesMut::new();
        let mut got = !self.buf.is_empty();
        loop {
            match fastcgi::parse(&mut self.buf, self.request).map_err(HeadError::Protocol)? {
                Some(Record::Stdout(d)) => {
                    // Mostly all of it is in the first record. Of a later
                    // one only what is new is looked through.
                    let (text, end) = if early.is_empty() {
                        let end = head_end(&d, 0);
                        (d, end)
                    } else {
                        let seen = early.len();
                        early.extend_from_slice(&d);
                        match head_end(&early, seen) {
                            None => (Bytes::new(), None),
                            end => (early.split().freeze(), end),
                        }
                    };
                    if let Some((end, skip)) = end {
                        let (code, h) = cgi_head(&text[..end])?;
                        return Ok((code, h, text.slice(end + skip..), false));
                    }
                    early.extend_from_slice(&text);
                    if early.len() > MAX_HEAD {
                        return Err(HeadError::TooLarge);
                    }
                }
                Some(Record::Stderr(d)) => self.log_stderr(&d),
                Some(Record::End { protocol, .. }) => {
                    if protocol == 2 {
                        return Err(HeadError::Overloaded);
                    }
                    if early.is_empty() {
                        return Err(HeadError::NoResponse);
                    }
                    // Headers without the blank line: PHP printed nothing
                    // after them.
                    let (code, h) = cgi_head(&early)?;
                    return Ok((code, h, Bytes::new(), true));
                }
                Some(Record::Other) => {}
                None => {
                    self.make_room();
                    match rd.read_buf(&mut self.buf).await {
                        Ok(0) if !got => return Err(HeadError::Closed),
                        Ok(0) => return Err(HeadError::NoResponse),
                        Ok(_) => got = true,
                        // A reset before any answer: as good as closed.
                        Err(_) if !got => return Err(HeadError::Closed),
                        Err(e) => return Err(HeadError::Io(e)),
                    }
                }
            }
        }
    }

    /// What has been read of the output behind `first`, and whether that is
    /// all of it.
    fn here(&mut self, first: Bytes) -> Result<(Bytes, bool), fastcgi::ParseError> {
        let mut one = first;
        let mut joined = BytesMut::new();
        let ended = loop {
            match fastcgi::parse(&mut self.buf, self.request)? {
                Some(Record::Stdout(d)) if d.is_empty() => {}
                Some(Record::Stdout(d)) if one.is_empty() && joined.is_empty() => one = d,
                Some(Record::Stdout(d)) => {
                    joined.extend_from_slice(&std::mem::take(&mut one));
                    joined.extend_from_slice(&d);
                }
                Some(Record::Stderr(d)) => self.log_stderr(&d),
                Some(Record::End { .. }) => break true,
                Some(Record::Other) => {}
                None => break false,
            }
        };
        Ok((
            if joined.is_empty() {
                one
            } else {
                joined.freeze()
            },
            ended,
        ))
    }
}

/// Where the header block ends and how long its terminator is. It is known
/// not to end within the first `seen` bytes.
fn head_end(b: &[u8], seen: usize) -> Option<(usize, usize)> {
    // (A terminator may have begun there.)
    let from = seen.saturating_sub(3);
    let b = b.get(from..)?;
    let find = |end: &[u8]| b.windows(end.len()).position(|w| w == end);
    let crlf = find(b"\r\n\r\n").map(|i| (from + i, 4));
    let lf = find(b"\n\n").map(|i| (from + i, 2));
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

const DROPPED: [&str; 8] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "upgrade",
    "te",
    "trailer",
    "proxy-connection",
];

/// Parses a CGI header block (for fuzzing; `None` if PHP's answer would
/// be refused).
#[doc(hidden)]
pub fn parse_cgi_head(raw: &[u8]) -> Option<(StatusCode, HeaderMap)> {
    cgi_head(raw).ok()
}

fn cgi_head(raw: &[u8]) -> Result<(StatusCode, HeaderMap), HeadError> {
    let mut code = None;
    let mut h = HeaderMap::new();
    let mut count = 0;
    for line in raw.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(HeadError::TooLarge);
        }
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .ok_or(HeadError::Invalid)?;
        let name = HeaderName::from_bytes(&line[..colon]).map_err(|_| HeadError::Invalid)?;
        let value = line[colon + 1..].trim_ascii();
        if name.as_str() == "status" {
            let digits = value.get(..3).ok_or(HeadError::Invalid)?;
            code = Some(StatusCode::from_bytes(digits).map_err(|_| HeadError::Invalid)?);
            continue;
        }
        if DROPPED.contains(&name.as_str()) {
            continue;
        }
        h.append(
            name,
            HeaderValue::from_bytes(value).map_err(|_| HeadError::Invalid)?,
        );
    }
    let code = code.unwrap_or(if h.contains_key(header::LOCATION) {
        StatusCode::FOUND
    } else {
        StatusCode::OK
    });
    // Informational codes cannot end an exchange.
    if code.is_informational() {
        return Err(HeadError::Invalid);
    }
    Ok((code, h))
}

/// The rest of PHP's output as the response body.
struct FcgiBody {
    rd: Source,
    reader: Reader,
    first: Option<Bytes>,
    done: bool,
    idle: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl http_body::Body for FcgiBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(b) = this.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            match fastcgi::parse(&mut this.reader.buf, this.reader.request) {
                Err(e) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(e.to_string().into())));
                }
                Ok(Some(Record::Stdout(d))) => {
                    if !d.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(d))));
                    }
                    continue;
                }
                Ok(Some(Record::Stderr(d))) => {
                    this.reader.log_stderr(&d);
                    continue;
                }
                Ok(Some(Record::End { .. })) => {
                    this.done = true;
                    if this.reader.buf.is_empty() {
                        this.rd.finished();
                    }
                    return Poll::Ready(None);
                }
                Ok(Some(Record::Other)) => continue,
                Ok(None) => {}
            }
            this.reader.make_room();
            // (The future holds nothing: it may be made anew for each poll.)
            let read = std::pin::pin!(this.rd.read_buf(&mut this.reader.buf)).poll(cx);
            match read {
                Poll::Ready(Ok(n)) => {
                    if n == 0 {
                        this.done = true;
                        return Poll::Ready(Some(Err(
                            "PHP-FPM closed the connection mid-response".into(),
                        )));
                    }
                    let deadline = tokio::time::Instant::now() + this.idle;
                    this.sleep.as_mut().reset(deadline);
                }
                Poll::Ready(Err(e)) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(e.into())));
                }
                Poll::Pending => {
                    if this.sleep.as_mut().poll(cx).is_ready() {
                        this.done = true;
                        return Poll::Ready(Some(Err("PHP response stalled".into())));
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done && self.first.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgi_headers() {
        let (c, h) = cgi_head(b"Status: 404 Not Found\r\nContent-Type: text/html\r\nX-A: 1\r\nX-A: 2\r\nTransfer-Encoding: chunked\r\nContent-Length: 9").expect("ok");
        assert_eq!(c, StatusCode::NOT_FOUND);
        assert_eq!(h.get_all("x-a").iter().count(), 2);
        assert!(!h.contains_key("transfer-encoding") && !h.contains_key("content-length"));
        let (c, _) = cgi_head(b"Location: /x").expect("ok");
        assert_eq!(c, StatusCode::FOUND);
        let (c, _) = cgi_head(b"Location: /x\nStatus: 301").expect("ok");
        assert_eq!(c, StatusCode::MOVED_PERMANENTLY);
        assert!(cgi_head(b"no colon").is_err());
        assert!(cgi_head(b"Bad Name: x").is_err());
        assert!(cgi_head(b"X: a\x01b").is_err());
        assert!(cgi_head(b"Status: 1").is_err());
        assert!(cgi_head(b"Status: 100").is_err());
        assert!(
            cgi_head(b"Status: 999 x").is_ok(),
            "an extension code passes"
        );
        assert_eq!(head_end(b"A: b\n\nbody", 0), Some((4, 2)));
        assert_eq!(head_end(b"A: b\r\n\r\nbody\n\n", 0), Some((4, 4)));
        assert_eq!(head_end(b"A: b\r\n", 0), None);
        // Wherever it was cut before.
        for (text, end) in [("A: b\r\n\r\nbody", (4, 4)), ("A: b\n\nbody", (4, 2))] {
            for seen in 0..end.0 + end.1 {
                assert_eq!(head_end(text.as_bytes(), seen), Some(end), "{seen}");
            }
        }
    }

    /// The socket of a packaged PHP-FPM opens for the web server of its
    /// distribution only: the log says which socket it was and what to do,
    /// not just "Permission denied".
    #[tokio::test]
    async fn a_socket_the_gateway_may_not_open_is_named_with_the_way_out() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("ployrix-php-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let site = |name: &str| {
            let c: PhpConfig = serde_json::from_value(serde_json::json!({
                "root": dir, "fpm": format!("unix:{}", dir.join(name).display())
            }))
            .expect("php site");
            PhpSite::new(&c, &mut Pools::default())
        };
        let _fpm = std::os::unix::net::UnixListener::bind(dir.join("fpm.sock")).expect("bind");
        std::fs::set_permissions(dir.join("fpm.sock"), std::fs::Permissions::from_mode(0o000))
            .expect("mode");
        let group = std::fs::metadata(dir.join("fpm.sock")).expect("socket");
        let group = std::os::unix::fs::MetadataExt::gid(&group);
        let refused = site("fpm.sock").connect().await.err();
        let missing = site("none.sock").connect().await.err();
        let _ = std::fs::remove_dir_all(&dir);

        let missing = missing.expect("nothing listens there");
        assert!(missing.contains("none.sock"), "{missing}");
        assert!(!missing.contains("the gateway's account"), "{missing}");
        // Root opens every socket: nothing is refused there.
        let Some(refused) = refused else { return };
        for part in ["fpm.sock", "ermission denied", who_lets_it_in(Some(group))] {
            assert!(refused.contains(part), "{part}: {refused}");
        }
    }

    /// The process that faces the internet must not come to the group root by
    /// good advice: a pool that names accounts leaves its socket to that.
    #[test]
    fn nobody_is_told_to_give_the_gateway_the_group_root() {
        let debian = who_lets_it_in(Some(33));
        assert!(debian.contains("SupplementaryGroups=www-data"), "{debian}");
        assert!(debian.contains("listen.acl_users"), "{debian}");
        let fedora = who_lets_it_in(Some(0));
        assert!(fedora.contains("listen.acl_users"), "{fedora}");
        assert!(!fedora.contains("SupplementaryGroups"), "{fedora}");
        // Whose it is cannot be seen where the folder is closed as well.
        let unseen = who_lets_it_in(None);
        for part in ["SupplementaryGroups=www-data", "listen.acl_users"] {
            assert!(unseen.contains(part), "{part}: {unseen}");
        }
        for said in [fedora, unseen] {
            assert!(
                said.contains("the group root") && said.contains("never"),
                "{said}"
            );
        }
    }

    /// A kept PHP-FPM connection over a Unix socket: open while silent,
    /// not with a byte nobody asked for (left in place), not once closed.
    #[tokio::test]
    async fn looks_open_asks_the_kernel() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (near, mut far) = tokio::net::UnixStream::pair().expect("pair");
        let conn = Conn::new(Stream::Unix(near));
        assert!(conn.looks_open(), "silent");
        far.write_all(b"x").await.expect("write");
        assert!(!conn.looks_open(), "unasked byte");
        let Stream::Unix(mut near) = conn.stream else {
            unreachable!()
        };
        let mut b = [0u8; 1];
        near.read_exact(&mut b).await.expect("left in place");
        assert_eq!(&b, b"x");
        let conn = Conn::new(Stream::Unix(near));
        assert!(conn.looks_open(), "read: silent again");
        drop(far);
        assert!(!conn.looks_open(), "closed");
    }
}
