//! Access log file: one JSON object per request, written when the response
//! body is finished (or abandoned), with the field names of Traefik's JSON
//! access log, so readers of that format (Ployrix's request and traffic
//! views) work unchanged.
//!
//! Requests never wait for the disk: records go through a bounded queue
//! ([`QUEUE`]) to one writer thread, and a full queue drops the record and
//! counts it. The writer reopens the file when it is moved or removed
//! (logrotate's `create` mode), checked every 5 seconds. Where nobody does
//! that, it puts a full file aside itself ([`TurnOver`]).

use crate::client::{Body, BoxError};
pub use crate::log_queue::QUEUE;
use crate::log_queue::{self, Lines, LogQueue, Lost, Place, Rarely, Sink, Waiting};
use crate::process_log;
use bytes::Bytes;
use http::Version;
use http_body::{Frame, SizeHint};
#[cfg(test)]
use serde::Serialize;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

const REOPEN_CHECK: Duration = Duration::from_secs(5);
const WRITER_BUF_BYTES: usize = 256 * 1024;
const SMALL_STR_CAP: usize = 22;

/// When the gateway begins a new file by itself, and what becomes of the
/// full ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnOver {
    /// A file with this many bytes is full.
    pub max_bytes: u64,
    /// How many are kept: `access.log.1` is the newest of them.
    pub keep: u32,
}

/// How the file is written.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Paths with their query, as received but for API keys.
    pub query: bool,
    /// Without it the file grows until somebody moves it.
    pub turn_over: Option<TurnOver>,
}

/// Longest request path kept in a record (longer ones are cut).
pub const MAX_LOGGED_PATH: usize = 8 * 1024;

/// Compact inline string storing common hosts and paths (`<= 22` bytes) on the
/// stack in the exact 24-byte footprint of `String`, avoiding heap allocation,
/// `hyper` read-buffer pinning, and cross-thread allocator page abandonment.
#[derive(Clone)]
pub(crate) enum SmallStr {
    Inline { len: u8, buf: [u8; SMALL_STR_CAP] },
    Heap(Box<str>),
}

const _: [(); 24] = [(); std::mem::size_of::<SmallStr>()];

impl SmallStr {
    #[inline]
    pub(crate) fn from_str_slice(s: &str) -> Self {
        let b = s.as_bytes();
        if b.len() <= SMALL_STR_CAP {
            let mut buf = [0u8; SMALL_STR_CAP];
            buf[..b.len()].copy_from_slice(b);
            Self::Inline {
                len: b.len() as u8,
                buf,
            }
        } else {
            Self::Heap(s.into())
        }
    }

    #[inline]
    pub(crate) fn from_path_truncated(s: &str) -> Self {
        let truncated = if s.len() > MAX_LOGGED_PATH {
            let mut end = MAX_LOGGED_PATH;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            &s[..end]
        } else {
            s
        };
        Self::from_str_slice(truncated)
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Inline { len, buf } => {
                std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or("")
            }
            Self::Heap(s) => s,
        }
    }

    /// Bytes it keeps on the heap.
    #[inline]
    pub(crate) fn heap(&self) -> usize {
        match self {
            Self::Inline { .. } => 0,
            Self::Heap(s) => s.len(),
        }
    }
}

impl std::fmt::Debug for SmallStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_str().fmt(f)
    }
}

/// What is known about a request when its response starts.
#[derive(Debug)]
pub struct Record {
    pub start: SystemTime,
    pub method: http::Method,
    pub host: String,
    /// Path, and the query where the log keeps it.
    pub path: String,
    pub version: Version,
    pub status: u16,
    /// From `Content-Length`; 0 for a body without one.
    pub request_size: u64,
    pub client: SocketAddr,
    pub router: Option<Arc<str>>,
    pub service: Option<Arc<str>>,
    pub entrypoint: Arc<str>,
}

/// Allocation-free hot-path representation of [`Record`].
#[derive(Debug)]
pub(crate) struct FastRecord {
    pub(crate) start: SystemTime,
    pub(crate) method: http::Method,
    pub(crate) host: SmallStr,
    pub(crate) path: SmallStr,
    pub(crate) version: Version,
    pub(crate) status: u16,
    pub(crate) request_size: u64,
    pub(crate) client: SocketAddr,
    pub(crate) router: Option<Arc<str>>,
    pub(crate) service: Option<Arc<str>>,
    pub(crate) entrypoint: Arc<str>,
    /// The id on the error page, when the gateway answered with one.
    pub(crate) request_id: Option<SmallStr>,
}

struct Done {
    record: FastRecord,
    duration: Duration,
    size: u64,
}

impl std::fmt::Debug for Done {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Done")
    }
}

/// Bytes `method` keeps on the heap: a client may make up a long one.
#[inline]
pub(crate) fn method_heap(method: &http::Method) -> usize {
    // (`http` has room for 15 in place.)
    let len = method.as_str().len();
    if len > 15 { len } else { 0 }
}

impl Waiting for Done {
    #[inline]
    fn heap(&self) -> usize {
        let r = &self.record;
        method_heap(&r.method) + r.host.heap() + r.path.heap()
    }
}

/// Byte-counting access-log hook attached inline to `InFlightBody` (or
/// `LoggedFastBody`) so proxied responses avoid an extra `BoxBody` wrapper.
#[derive(Debug)]
pub(crate) struct AccessLogGuard {
    log: Arc<AccessLog>,
    started: Instant,
    size: u64,
    pending: Option<FastRecord>,
}

impl AccessLogGuard {
    #[inline]
    pub(crate) fn new(log: Arc<AccessLog>, record: FastRecord, started: Instant) -> Self {
        Self {
            log,
            started,
            size: 0,
            pending: Some(record),
        }
    }

    #[inline]
    pub(crate) fn add_bytes(&mut self, n: usize) {
        self.size = self.size.saturating_add(n as u64);
    }
}

impl Drop for AccessLogGuard {
    fn drop(&mut self) {
        if let Some(record) = self.pending.take() {
            self.log.submit(Done {
                record,
                duration: self.started.elapsed(),
                size: self.size,
            });
        }
    }
}

/// Lock-free wall-clock anchor synced once per second against
/// `SystemTime::now()` so hot-path access logging derives nanosecond-accurate
/// `StartUTC` from the already-captured monotonic request `Instant` with zero
/// `CLOCK_REALTIME` syscalls per request.
struct WallAnchor {
    base_inst: Instant,
    base_unix_ns: AtomicU64,
    last_sync_sec: AtomicU64,
}

static WALL_ANCHOR: std::sync::OnceLock<WallAnchor> = std::sync::OnceLock::new();

#[inline]
pub(crate) fn wall_time_for(now: Instant) -> SystemTime {
    let anchor = WALL_ANCHOR.get_or_init(|| {
        let inst = Instant::now();
        let unix_ns = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        WallAnchor {
            base_inst: inst,
            base_unix_ns: AtomicU64::new(unix_ns),
            last_sync_sec: AtomicU64::new(0),
        }
    });
    let delta = now.saturating_duration_since(anchor.base_inst);
    let sec = delta.as_secs();
    if sec != anchor.last_sync_sec.load(Ordering::Relaxed)
        && anchor.last_sync_sec.swap(sec, Ordering::Relaxed) != sec
    {
        let cur_ns = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(0);
        anchor
            .base_unix_ns
            .store(cur_ns.saturating_sub(delta_ns), Ordering::Relaxed);
    }
    let base_ns = anchor.base_unix_ns.load(Ordering::Relaxed);
    let total_ns = u128::from(base_ns).saturating_add(delta.as_nanos());
    std::time::UNIX_EPOCH
        + Duration::from_secs((total_ns / 1_000_000_000) as u64)
        + Duration::from_nanos((total_ns % 1_000_000_000) as u64)
}

/// The shared writer handle.
#[derive(Debug)]
pub struct AccessLog {
    queue: Arc<LogQueue<Done>>,
    path: PathBuf,
    query: bool,
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        self.queue.close();
    }
}

impl AccessLog {
    /// Opens (creating, mode 0640) `path` for appending and starts the
    /// writer thread. Query strings are left out: links that reset a
    /// password or sign someone in carry their secret there.
    pub fn open(path: &Path) -> std::io::Result<Arc<Self>> {
        Self::open_with(path, Options::default())
    }

    /// Like [`Self::open`], with options.
    pub fn open_with(path: &Path, options: Options) -> std::io::Result<Arc<Self>> {
        let queue = LogQueue::new();
        let mut writer = Writer::open(path, options.turn_over, queue.lost().clone())?;
        let writer_queue = queue.clone();
        std::thread::Builder::new()
            .name("access-log".into())
            .spawn(move || log_queue::run(&writer_queue, &mut writer))?;
        Ok(Arc::new(Self {
            queue,
            path: path.to_path_buf(),
            query: options.query,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn keeps_query(&self) -> bool {
        self.query
    }

    /// Records that did not reach the file: the writer fell behind, or the
    /// disk took nothing.
    pub fn dropped(&self) -> u64 {
        self.lost().total()
    }

    pub(crate) fn lost(&self) -> &Arc<Lost> {
        self.queue.lost()
    }

    /// Waits until all records submitted so far are written, for `limit` at
    /// most; whether they are.
    pub fn wait_written(&self, limit: Duration) -> bool {
        self.queue.wait_written(limit)
    }

    /// The same for the end of the process, which would take the writer with
    /// it: it also says how many are missing, and no more are taken.
    pub fn finish(&self, limit: Duration) -> bool {
        self.queue.finish(limit)
    }

    fn submit(&self, done: Done) {
        self.queue.push(done);
    }

    /// Records a request that nobody could read. All that is known is who sent
    /// it to which listener, and the answer: its status, the `size` of its
    /// page and the id on it.
    pub(crate) fn unread(
        &self,
        client: SocketAddr,
        listener: Arc<str>,
        status: u16,
        size: u64,
        id: &str,
    ) {
        self.submit(Done {
            record: FastRecord {
                start: SystemTime::now(),
                method: http::Method::from_bytes(b"-").unwrap_or_default(),
                host: SmallStr::from_str_slice(""),
                path: SmallStr::from_str_slice(""),
                version: Version::HTTP_11,
                status,
                request_size: 0,
                client,
                router: None,
                service: None,
                entrypoint: listener,
                request_id: Some(SmallStr::from_str_slice(id)),
            },
            duration: Duration::ZERO,
            size,
        });
    }

    /// Wraps a response body so the record is written once the body ends.
    pub fn wrap(self: &Arc<Self>, body: Body, record: Record, started: Instant) -> Body {
        let fast = FastRecord {
            start: record.start,
            method: record.method,
            host: SmallStr::from_str_slice(&record.host),
            path: SmallStr::from_path_truncated(&record.path),
            version: record.version,
            status: record.status,
            request_size: record.request_size,
            client: record.client,
            router: record.router,
            service: record.service,
            entrypoint: record.entrypoint,
            request_id: None,
        };
        self.wrap_fast(body, fast, started)
    }

    /// Fast hot-path body hook: folds byte counting directly into
    /// [`crate::proxy::InFlightBody`] (and short-circuits empty bodies) to
    /// avoid boxing a dynamic `LoggedBody` on every proxied request.
    pub(crate) fn wrap_fast(
        self: &Arc<Self>,
        body: Body,
        record: FastRecord,
        started: Instant,
    ) -> Body {
        match body {
            Body::Empty => {
                self.submit(Done {
                    record,
                    duration: started.elapsed(),
                    size: 0,
                });
                Body::Empty
            }
            Body::InFlight(mut inf) => {
                inf.set_access_log(AccessLogGuard::new(self.clone(), record, started));
                Body::InFlight(inf)
            }
            #[cfg(feature = "hosting")]
            Body::File(mut file) => {
                file.set_access_log(AccessLogGuard::new(self.clone(), record, started));
                Body::File(file)
            }
            other => Body::wrap(LoggedFastBody {
                inner: other,
                guard: AccessLogGuard::new(self.clone(), record, started),
            }),
        }
    }
}

fn options() -> std::fs::OpenOptions {
    let mut o = std::fs::OpenOptions::new();
    o.append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
    o
}

/// Opens (creating) `path` for appending. `by_name`: files are put aside by
/// their names, so the name must be the file's own; a link is refused, not
/// followed.
fn open_append(path: &Path, by_name: bool) -> std::io::Result<std::fs::File> {
    let mut o = options();
    o.create(true);
    #[cfg(unix)]
    if by_name {
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW);
    }
    o.open(path).map_err(|e| match e.raw_os_error() {
        #[cfg(unix)]
        Some(libc::ELOOP) if by_name => std::io::Error::other(
            "it is a link; a file that is put aside when it is full needs its own name here",
        ),
        _ => e,
    })
}

/// `file`, open at `path`, for the lines to come.
fn opened(path: &Path, file: std::fs::File) -> Place {
    // (Taken for whole when it cannot be read.)
    let cut = ends_within_a_line(path, &file).unwrap_or(false);
    Place::File { file, cut }
}

/// Whether a full disk took only a part of the last line, or the computer
/// stopped while it was written.
fn ends_within_a_line(path: &Path, file: &std::fs::File) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 {
        return Ok(false);
    }
    // `file` can only be written, so it is opened once more. Its place may
    // have been taken by something else, which nobody waits for.
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NONBLOCK);
    let mut same = o.open(path)?;
    if identity(&same.metadata()?) != identity(&meta) {
        return Ok(false);
    }
    let mut last = [0];
    same.seek(SeekFrom::End(-1))?;
    same.read_exact(&mut last)?;
    Ok(last != *b"\n")
}

/// Lets in to `next` whom `last`, the file before it, let in. The group comes
/// first: the group's part of the mode is for that one, and would let in
/// somebody else in its place. What cannot be handed on leaves `next` as it
/// was made.
#[cfg(unix)]
fn hand_on_access(last: &std::fs::File, next: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
    if has_acl(last) || has_acl(next) {
        return Ok(());
    }
    let (was, made) = (last.metadata()?, next.metadata()?);
    if was.gid() != made.gid() {
        // (Neither group reads it while it changes hands.)
        next.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        if fchown(next, None, Some(was.gid())).is_err() {
            return next.set_permissions(made.permissions());
        }
    }
    next.set_permissions(was.permissions())
}

/// Whether `file` has an ACL. The group's part of its mode is then the most
/// that anybody named there may do, and not what the group may.
#[cfg(all(target_os = "linux", feature = "hosting"))]
fn has_acl(file: &std::fs::File) -> bool {
    use rustix::io::Errno;
    let acl = rustix::fs::fgetxattr_query(file, "system.posix_acl_access");
    !matches!(acl, Err(Errno::NODATA | Errno::NOTSUP))
}

/// Other systems keep an ACL and the mode apart. (A build for Linux without
/// `hosting` has nothing to ask with, and takes it that there is one.)
#[cfg(all(unix, not(all(target_os = "linux", feature = "hosting"))))]
fn has_acl(_: &std::fs::File) -> bool {
    cfg!(target_os = "linux")
}

/// `path` with `.<n>` at its end: a full file's name.
fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    name.into()
}

#[cfg(unix)]
fn identity(m: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

#[cfg(not(unix))]
fn identity(_: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[derive(Debug, Default)]
pub(crate) struct UtcSecondCache {
    sec: u64,
    valid: bool,
    /// `"YYYY-MM-DDTHH:MM:SS."` (20 ASCII bytes) when the year fits in 4 digits,
    /// else empty so the fallback formats extended years cleanly.
    prefix: [u8; 20],
}

fn fill_civil_prefix(secs: u64, out: &mut [u8; 20]) -> bool {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    if !(0..=9999).contains(&year) {
        return false;
    }
    let y = year as u32;
    let mo = month as u32;
    let d = day as u32;
    let hh = (rem / 3_600) as u32;
    let mm = (rem % 3_600 / 60) as u32;
    let ss = (rem % 60) as u32;
    out[0] = b'0' + ((y / 1000) % 10) as u8;
    out[1] = b'0' + ((y / 100) % 10) as u8;
    out[2] = b'0' + ((y / 10) % 10) as u8;
    out[3] = b'0' + (y % 10) as u8;
    out[4] = b'-';
    out[5] = b'0' + ((mo / 10) % 10) as u8;
    out[6] = b'0' + (mo % 10) as u8;
    out[7] = b'-';
    out[8] = b'0' + ((d / 10) % 10) as u8;
    out[9] = b'0' + (d % 10) as u8;
    out[10] = b'T';
    out[11] = b'0' + ((hh / 10) % 10) as u8;
    out[12] = b'0' + (hh % 10) as u8;
    out[13] = b':';
    out[14] = b'0' + ((mm / 10) % 10) as u8;
    out[15] = b'0' + (mm % 10) as u8;
    out[16] = b':';
    out[17] = b'0' + ((ss / 10) % 10) as u8;
    out[18] = b'0' + (ss % 10) as u8;
    out[19] = b'.';
    true
}

#[inline]
pub(crate) fn write_rfc3339_cached(out: &mut Vec<u8>, t: SystemTime, cache: &mut UtcSecondCache) {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    if !cache.valid || cache.sec != secs {
        if fill_civil_prefix(secs, &mut cache.prefix) {
            cache.sec = secs;
            cache.valid = true;
        } else {
            let s = rfc3339(t);
            out.extend_from_slice(s.as_bytes());
            return;
        }
    }
    out.extend_from_slice(&cache.prefix);
    let mut ns = d.subsec_nanos();
    let mut digits = [b'0'; 10];
    digits[9] = b'Z';
    for i in (0..9).rev() {
        digits[i] = b'0' + (ns % 10) as u8;
        ns /= 10;
    }
    out.extend_from_slice(&digits);
}

#[inline]
pub(crate) fn write_u64(out: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.extend_from_slice(&buf[pos..]);
}

/// `s` as a JSON string. Beyond what JSON asks for, DEL and the control
/// characters above ASCII (U+0080 to U+009F) are written as `\u00..` too: a
/// path may hold some, and a terminal that shows the file would obey them.
#[inline]
pub(crate) fn write_json_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        // In UTF-8 those above ASCII are 0xC2 and the character's number.
        let above_ascii = (0x80..0xa0).contains(&b) && i > 0 && bytes[i - 1] == 0xc2;
        if b < 0x20 || b == b'"' || b == b'\\' || b == 0x7f || above_ascii {
            let end = if above_ascii { i - 1 } else { i };
            if start < end {
                out.extend_from_slice(&bytes[start..end]);
            }
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                ctrl => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    out.extend_from_slice(&[
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[usize::from(ctrl >> 4)],
                        HEX[usize::from(ctrl & 0x0f)],
                    ]);
                }
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
}

#[inline]
fn write_ipv4(out: &mut Vec<u8>, v4: std::net::Ipv4Addr) {
    let [a, b, c, d] = v4.octets();
    write_u64(out, u64::from(a));
    out.push(b'.');
    write_u64(out, u64::from(b));
    out.push(b'.');
    write_u64(out, u64::from(c));
    out.push(b'.');
    write_u64(out, u64::from(d));
}

#[inline]
pub(crate) fn write_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => write_ipv4(out, v4),
        IpAddr::V6(v6) => {
            let _ = write!(out, "{v6}");
        }
    }
}

#[inline]
pub(crate) fn write_socket_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr {
        SocketAddr::V4(v4) => {
            write_ipv4(out, *v4.ip());
            out.push(b':');
            write_u64(out, u64::from(v4.port()));
        }
        SocketAddr::V6(_) => {
            let _ = write!(out, "{addr}");
        }
    }
}

fn format_done_json(out: &mut Vec<u8>, d: &Done, ts_cache: &mut UtcSecondCache) {
    let r = &d.record;
    let protocol = match r.version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    let duration = u64::try_from(d.duration.as_nanos()).unwrap_or(u64::MAX);

    out.extend_from_slice(b"{\"StartUTC\":\"");
    write_rfc3339_cached(out, r.start, ts_cache);
    out.extend_from_slice(b"\",\"RequestMethod\":");
    write_json_str(out, r.method.as_str());
    out.extend_from_slice(b",\"RequestHost\":");
    write_json_str(out, r.host.as_str());
    out.extend_from_slice(b",\"RequestPath\":");
    write_json_str(out, r.path.as_str());
    out.extend_from_slice(b",\"RequestProtocol\":\"");
    out.extend_from_slice(protocol.as_bytes());
    out.extend_from_slice(b"\",\"DownstreamStatus\":");
    write_u64(out, u64::from(r.status));
    out.extend_from_slice(b",\"Duration\":");
    write_u64(out, duration);
    out.extend_from_slice(b",\"DownstreamContentSize\":");
    write_u64(out, d.size);
    out.extend_from_slice(b",\"RequestContentSize\":");
    write_u64(out, r.request_size);
    out.extend_from_slice(b",\"ClientAddr\":\"");
    write_socket_addr(out, r.client);
    out.extend_from_slice(b"\",\"ClientHost\":\"");
    write_ip(out, r.client.ip().to_canonical());
    out.extend_from_slice(b"\",\"ClientPort\":\"");
    write_u64(out, u64::from(r.client.port()));
    out.push(b'"');
    if let Some(router) = r.router.as_deref() {
        out.extend_from_slice(b",\"RouterName\":");
        write_json_str(out, router);
    }
    if let Some(service) = r.service.as_deref() {
        out.extend_from_slice(b",\"ServiceName\":");
        write_json_str(out, service);
    }
    out.extend_from_slice(b",\"entryPointName\":");
    write_json_str(out, &r.entrypoint);
    if let Some(id) = &r.request_id {
        out.extend_from_slice(b",\"request_id\":");
        write_json_str(out, id.as_str());
    }
    out.push(b'}');
}

/// The writer's side: the open file and what the writer knows about it.
#[derive(Debug)]
struct Writer {
    path: PathBuf,
    lines: Lines,
    /// Which file is open, to see that the path leads to another one.
    current: Option<(u64, u64)>,
    last_check: Instant,
    cannot_open: Rarely,
    turn_over: Option<TurnOver>,
    /// Tried again a minute after it failed.
    try_turn: Rarely,
    line: Vec<u8>,
    times: UtcSecondCache,
}

impl Writer {
    fn open(path: &Path, turn_over: Option<TurnOver>, lost: Arc<Lost>) -> std::io::Result<Self> {
        let file = open_append(path, turn_over.is_some());
        Self::start(path, turn_over, lost, file)
    }

    /// `file` is what came of opening it. A disk that takes no file is no
    /// mistake in the path: requests are served, and their log begins when
    /// there is room ([`Self::follow`]).
    fn start(
        path: &Path,
        turn_over: Option<TurnOver>,
        lost: Arc<Lost>,
        file: std::io::Result<std::fs::File>,
    ) -> std::io::Result<Self> {
        use std::io::ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
        let now = Instant::now();
        let mut cannot_open = Rarely::default();
        let (current, place) = match file {
            Ok(file) => {
                let current = file.metadata().map(|m| identity(&m)).ok();
                (current, opened(path, file))
            }
            Err(e) if matches!(e.kind(), StorageFull | QuotaExceeded | ReadOnlyFilesystem) => {
                if cannot_open.is_time(now) {
                    tracing::warn!(error = %e, path = %path.display(), "access log cannot be opened yet; requests are served without it");
                }
                (None, Place::NoFile(e.kind()))
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: path.to_path_buf(),
            current,
            lines: Lines::new(place, WRITER_BUF_BYTES, lost),
            last_check: now,
            cannot_open,
            turn_over,
            try_turn: Rarely::default(),
            line: Vec::with_capacity(512),
            times: UtcSecondCache::default(),
        })
    }

    /// The next records go to `file`.
    fn go_on_in(&mut self, file: std::fs::File) {
        self.current = file.metadata().map(|m| identity(&m)).ok();
        self.lines.change(opened(&self.path, file));
    }

    /// Goes on in a new file when the open one was moved or removed.
    fn follow(&mut self) {
        let by_name = self.turn_over.is_some();
        let there = if by_name {
            std::fs::symlink_metadata(&self.path)
        } else {
            std::fs::metadata(&self.path)
        };
        let there = there.map(|m| identity(&m)).ok();
        if there.is_some() && there == self.current {
            return;
        }
        match open_append(&self.path, by_name) {
            Ok(file) => self.go_on_in(file),
            Err(e) if self.cannot_open.is_time(Instant::now()) => {
                tracing::warn!(error = %e, path = %self.path.display(), "access log cannot be reopened");
            }
            Err(_) => {}
        }
    }

    /// Puts the full file aside as the newest of `keep` and goes on in a new
    /// one. Only names are changed: a link in the way is replaced, and
    /// nothing is written through it.
    fn begin_new(&mut self, keep: u32) -> std::io::Result<()> {
        let full = std::fs::symlink_metadata(&self.path).ok();
        if full.is_none_or(|m| Some(identity(&m)) != self.current) {
            // Moved, or something else has its name: `follow` sees to that.
            return Ok(());
        }
        if keep == 0 {
            std::fs::remove_file(&self.path)?;
        } else {
            let name = |n| numbered(&self.path, n);
            // Up to the first free number, so that the oldest one goes only
            // when all are there. (One that could not be renamed the last
            // time would otherwise cost another file each time.)
            let free = |n: &u32| std::fs::symlink_metadata(name(*n)).is_err();
            let last = (1..keep).find(free).unwrap_or(keep);
            for n in (1..last).rev() {
                std::fs::rename(name(n), name(n + 1))?;
            }
            std::fs::rename(&self.path, name(1))?;
        }
        let file = options().create_new(true).open(&self.path)?;
        #[cfg(unix)]
        if let Some(full) = self.lines.file() {
            let _ = hand_on_access(full, &file);
        }
        self.go_on_in(file);
        Ok(())
    }

    /// Says how many requests are missing from the file, or wait for it
    /// because the disk takes nothing: they may be nowhere else.
    fn tell(&mut self, now: Instant) {
        let waiting = self.lines.waiting();
        let Some(news) = self.lines.untold(waiting, now) else {
            return;
        };
        let (error, path) = (&news.why, self.path.display());
        let told = process_log::taken(|| match news.lines {
            0 => {
                tracing::warn!(lines = waiting, %error, %path, "the access log cannot be written; its lines wait");
            }
            lines => {
                tracing::warn!(lines, waiting, %error, %path, "requests are missing from the access log");
            }
        });
        if told {
            self.lines.told(&news);
        }
    }
}

impl Sink<Done> for Writer {
    fn write(&mut self, batch: &[Done]) {
        for done in batch {
            self.line.clear();
            format_done_json(&mut self.line, done, &mut self.times);
            self.line.push(b'\n');
            self.lines.put(&self.line);
        }
    }

    fn rest(&mut self) {
        let written = self.lines.flush();
        let now = Instant::now();
        if now.saturating_duration_since(self.last_check) >= REOPEN_CHECK {
            self.last_check = now;
            self.follow();
        }
        // (With all lines written: what a full disk did not take still
        // belongs in this file.)
        if let Some(turn) = self.turn_over
            && written
            && self.lines.size() >= turn.max_bytes
            && self.try_turn.is_time(now)
        {
            match self.begin_new(turn.keep) {
                Ok(()) => self.try_turn = Rarely::default(),
                Err(e) => {
                    tracing::warn!(error = %e, path = %self.path.display(), "the full access log cannot be put aside; it grows on");
                }
            }
        }
        self.tell(now);
    }

    fn end(&mut self) {
        if !self.lines.flush() {
            // Where there was no room for a file there may be by now.
            self.follow();
        }
        self.lines.give_up();
        self.tell(Instant::now());
    }
}

/// `2026-12-09T17:59:47.123456789Z`.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60,
        d.subsec_nanos()
    )
}

struct LoggedFastBody {
    inner: Body,
    guard: AccessLogGuard,
}

impl http_body::Body for LoggedFastBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            self.guard.add_bytes(data.len());
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(Serialize)]
    struct ReferenceLine<'a> {
        #[serde(rename = "StartUTC")]
        start: String,
        #[serde(rename = "RequestMethod")]
        method: &'a str,
        #[serde(rename = "RequestHost")]
        host: &'a str,
        #[serde(rename = "RequestPath")]
        path: &'a str,
        #[serde(rename = "RequestProtocol")]
        protocol: &'static str,
        #[serde(rename = "DownstreamStatus")]
        status: u16,
        #[serde(rename = "Duration")]
        duration: u64,
        #[serde(rename = "DownstreamContentSize")]
        size: u64,
        #[serde(rename = "RequestContentSize")]
        request_size: u64,
        #[serde(rename = "ClientAddr")]
        client_addr: String,
        #[serde(rename = "ClientHost")]
        client_host: String,
        #[serde(rename = "ClientPort")]
        client_port: String,
        #[serde(rename = "RouterName", skip_serializing_if = "Option::is_none")]
        router: Option<&'a str>,
        #[serde(rename = "ServiceName", skip_serializing_if = "Option::is_none")]
        service: Option<&'a str>,
        #[serde(rename = "entryPointName")]
        entrypoint: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        request_id: Option<&'a str>,
    }

    fn done(path: &str) -> Done {
        Done {
            record: FastRecord {
                start: SystemTime::UNIX_EPOCH,
                method: http::Method::GET,
                host: SmallStr::from_str_slice("bench.test"),
                path: SmallStr::from_str_slice(path),
                version: Version::HTTP_11,
                status: 200,
                request_size: 0,
                client: SocketAddr::from(([127, 0, 0, 1], 8080)),
                router: None,
                service: None,
                entrypoint: Arc::from("web"),
                request_id: None,
            },
            duration: Duration::from_micros(42),
            size: 13,
        }
    }

    /// `json` with the control characters it holds as they are (JSON allows
    /// that from DEL on) written as `\u00..`.
    pub(crate) fn without_controls(json: &str) -> String {
        let mut out = String::with_capacity(json.len());
        for c in json.chars() {
            if c.is_control() {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn control_characters_are_escaped_and_mean_the_same() {
        let all: String = (0..=0x2ff).filter_map(char::from_u32).collect();
        let mut json = Vec::new();
        write_json_str(&mut json, &all);
        let json = String::from_utf8(json).expect("still UTF-8");
        assert!(!json.contains(char::is_control), "{json:?}");
        assert_eq!(serde_json::from_str::<String>(&json).expect("JSON"), all);
        let plain = serde_json::to_string(&all).expect("serde_json");
        assert_eq!(json, without_controls(&plain));
    }

    #[test]
    fn times_are_rfc3339_utc() {
        let t = |s: u64, n: u32| SystemTime::UNIX_EPOCH + Duration::new(s, n);
        assert_eq!(rfc3339(t(0, 0)), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(rfc3339(t(951_782_400, 5)), "2000-02-29T00:00:00.000000005Z");
        assert_eq!(
            rfc3339(t(1_796_839_187, 123_000_000)),
            "2026-12-09T17:59:47.123000000Z"
        );
        assert_eq!(
            rfc3339(t(4_102_444_799, 0)),
            "2099-12-31T23:59:59.000000000Z"
        );
    }

    /// A disk that takes nothing is told to the operator, but not once for
    /// every request: nothing else could be found in the process log then.
    #[test]
    fn a_full_disk_is_not_told_once_per_request() {
        #[derive(Clone, Default)]
        struct Told(Arc<AtomicU64>);
        impl Write for Told {
            fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(line.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let batch: Vec<Done> = (0..10_000).map(|_| done("/")).collect();
        let lost: Arc<Lost> = Arc::default();
        let path = Path::new("/dev/null");
        let mut writer = Writer::open(path, None, lost.clone()).expect("open");
        // Opened to be read: every write fails.
        writer
            .lines
            .change(std::fs::File::open(path).expect("open").into());
        let told = Told::default();
        let into = told.clone();
        let log = tracing_subscriber::fmt()
            .with_writer(move || into.clone())
            .finish();
        tracing::subscriber::with_default(log, || {
            for _ in 0..5 {
                writer.write(&batch);
                writer.rest();
            }
        });
        let n = told.0.load(Ordering::Relaxed);
        assert_eq!(n, 1, "messages about one full disk");
        // All but the last 256 KiB, which are tried again.
        let metrics = crate::metrics::Metrics::new();
        metrics.watch_log("access", &lost);
        let lost = lost.total();
        assert!((48_000..50_000).contains(&lost), "{lost}");
        let counted = format!(
            "gateway_log_lines_lost_total{{log=\"access\",reason=\"write_failed\"}} {lost}\n"
        );
        assert!(metrics.encode().contains(&counted));
    }

    /// With a few requests nothing is lost for a long time, but nothing is
    /// written either. The operator hears of it at once and then once a
    /// minute, and at the end of what it has cost.
    #[test]
    fn requests_that_wait_for_a_full_disk_are_told() {
        #[derive(Clone, Default)]
        struct Told(Arc<std::sync::Mutex<String>>);
        impl Write for Told {
            fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
                let line = std::str::from_utf8(line).expect("UTF-8");
                self.0.lock().expect("lock").push_str(line);
                Ok(line.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lost: Arc<Lost> = Arc::default();
        let path = Path::new("/dev/null");
        let mut writer = Writer::open(path, None, lost.clone()).expect("open");
        // Opened to be read: every write fails.
        writer
            .lines
            .change(std::fs::File::open(path).expect("open").into());
        let told = Told::default();
        let into = told.clone();
        let log = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || into.clone())
            .finish();
        let heard = || std::mem::take(&mut *told.0.lock().expect("lock"));
        tracing::subscriber::with_default(log, || {
            super::tests::log(&mut writer, 0..20);
            let one = heard();
            assert_eq!(one.lines().count(), 1, "{one}");
            let what = "the access log cannot be written; its lines wait lines=1 error=";
            assert!(one.contains(what), "{one}");
            assert!(one.contains(" path=/dev/null"), "{one}");
            assert_eq!(lost.total(), 0);
            writer.end();
            let end = heard();
            assert_eq!(end.lines().count(), 1, "{end}");
            let what = "requests are missing from the access log lines=20 waiting=0 error=";
            assert!(end.contains(what), "{end}");
            assert_eq!(lost.total(), 20);
        });
    }

    /// A folder of its own for each test, removed at its end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "ployrix-gateway-access-log-{test}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("folder");
            Self(dir)
        }

        fn at(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn text(&self, name: &str) -> String {
            std::fs::read_to_string(self.at(name)).unwrap_or_default()
        }

        /// The names in it, sorted.
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .expect("folder")
                .map(|e| {
                    let name = e.expect("entry").file_name();
                    name.into_string().expect("UTF-8")
                })
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A writer that begins a new file at a kibibyte (four of these records).
    fn turning(dir: &Folder, keep: u32) -> Writer {
        let turn = TurnOver {
            max_bytes: 1024,
            keep,
        };
        Writer::open(&dir.at("access.log"), Some(turn), Arc::default()).expect("open")
    }

    /// Writes the records `/<from>` to `/<until>`, one batch each.
    fn log(writer: &mut Writer, numbers: std::ops::Range<usize>) {
        for n in numbers {
            writer.write(&[done(&format!("/{n}/"))]);
            writer.rest();
        }
    }

    fn numbers(text: &str) -> Vec<usize> {
        text.lines()
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).expect("a whole line");
                let path = v["RequestPath"].as_str().expect("path");
                path.trim_matches('/').parse().expect("number")
            })
            .collect()
    }

    #[test]
    fn a_full_file_is_put_aside_and_no_line_is_lost() {
        let dir = Folder::new("turn");
        let mut writer = turning(&dir, 50);
        log(&mut writer, 0..60);
        let names = dir.names();
        assert!(names.len() > 10, "{names:?}");
        // `access.log.1` is the newest of the older ones.
        let mut all = Vec::new();
        for n in (1..names.len()).rev() {
            let text = dir.text(&format!("access.log.{n}"));
            assert!((1024..1400).contains(&text.len()), "{n}: {}", text.len());
            all.extend(numbers(&text));
        }
        all.extend(numbers(&dir.text("access.log")));
        assert_eq!(all, (0..60).collect::<Vec<_>>());
    }

    #[test]
    fn only_so_many_older_files_are_kept() {
        for (keep, names) in [
            (0, vec!["access.log"]),
            (1, vec!["access.log", "access.log.1"]),
            (2, vec!["access.log", "access.log.1", "access.log.2"]),
        ] {
            let dir = Folder::new("keep");
            let mut writer = turning(&dir, keep);
            log(&mut writer, 0..41);
            assert_eq!(dir.names(), names);
            // What is kept is the end of it.
            let mut all = Vec::new();
            for name in names.iter().rev() {
                all.extend(numbers(&dir.text(name)));
            }
            assert_eq!(all, (41 - all.len()..41).collect::<Vec<_>>());
        }
    }

    /// The gateway may have ended when a full disk had taken a part of a
    /// line, and so may the whole computer. What comes next is not spoiled.
    #[test]
    fn a_cut_line_does_not_spoil_the_first_one_after_a_restart() {
        use std::io::ErrorKind::ReadOnlyFilesystem;
        let dir = Folder::new("cut");
        let path = dir.at("access.log");
        let turn = TurnOver {
            max_bytes: 1024 * 1024,
            keep: 1,
        };
        let whole = "{\"RequestPath\":\"/7/\"}\n";
        let cut = format!("{whole}{{\"StartUTC\":\"2026-12-25T21:07:56.374408939Z\",\"Reques");
        // (A disk may have taken all of a line but its end.)
        for (before, between) in [
            ("", ""),
            (whole, ""),
            (whole.trim_end(), "\n"),
            (&cut, "\n"),
        ] {
            let added = |text: String| {
                let added = text.strip_prefix(before).expect("nothing is taken away");
                let added = added.strip_prefix(between).expect("on a line of its own");
                numbers(added)
            };
            for turn_over in [None, Some(turn)] {
                std::fs::write(&path, before).expect("write");
                let mut writer = Writer::open(&path, turn_over, Arc::default()).expect("open");
                log(&mut writer, 0..2);
                assert_eq!(added(dir.text("access.log")), [0, 1], "{before:?}");
                // The same when it finds such a file in the place of its own.
                std::fs::remove_file(&path).expect("remove");
                std::fs::write(&path, before).expect("write");
                writer.follow();
                log(&mut writer, 2..4);
                assert_eq!(added(dir.text("access.log")), [2, 3], "{before:?}");
            }
            // And with lines that waited for the file.
            let later = Err(ReadOnlyFilesystem.into());
            let mut writer = Writer::start(&path, None, Arc::default(), later).expect("it starts");
            log(&mut writer, 0..2);
            std::fs::write(&path, before).expect("write");
            writer.follow();
            log(&mut writer, 2..3);
            assert_eq!(added(dir.text("access.log")), [0, 1, 2], "{before:?}");
        }
    }

    /// Without the option nothing changes for whoever uses logrotate.
    #[test]
    fn a_file_grows_unless_it_is_to_be_turned_over() {
        let dir = Folder::new("grow");
        let mut writer = Writer::open(&dir.at("access.log"), None, Arc::default()).expect("open");
        log(&mut writer, 0..60);
        assert_eq!(dir.names(), ["access.log"]);
    }

    /// Who can write into the folder plants a link where the next name goes:
    /// what it leads to is neither written nor replaced.
    #[test]
    fn a_planted_link_is_neither_followed_nor_written_through() {
        let dir = Folder::new("links");
        let other = Folder::new("links-other");
        let victim = other.at("victim");
        std::fs::write(&victim, "mine").expect("write");
        let mut writer = turning(&dir, 1);
        std::os::unix::fs::symlink(&victim, dir.at("access.log.1")).expect("link");
        log(&mut writer, 0..5);
        let aside = std::fs::symlink_metadata(dir.at("access.log.1")).expect("put aside");
        assert!(aside.is_file(), "the link is replaced");
        assert_eq!(numbers(&dir.text("access.log.1")), [0, 1, 2, 3]);

        // The same for the log's own name: it is not turned over, and not
        // written to when the writer looks where its file has gone.
        std::fs::remove_file(dir.at("access.log")).expect("remove");
        std::os::unix::fs::symlink(&victim, dir.at("access.log")).expect("link");
        log(&mut writer, 5..20);
        writer.follow();
        log(&mut writer, 20..30);
        let link = std::fs::symlink_metadata(dir.at("access.log")).expect("link");
        assert!(link.is_symlink(), "left as it is");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "mine");
        // It goes on where the name leads to a file again.
        std::fs::remove_file(dir.at("access.log")).expect("remove");
        writer.follow();
        log(&mut writer, 30..32);
        assert_eq!(numbers(&dir.text("access.log")), [30, 31]);
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "mine");
    }

    /// A file that cannot be put aside does not stop the log, and trying it
    /// again and again costs none of the older ones.
    #[test]
    fn the_log_goes_on_when_a_file_cannot_be_put_aside() {
        let dir = Folder::new("refused");
        let mut writer = turning(&dir, 2);
        log(&mut writer, 0..8);
        let newest = dir.text("access.log.1");
        assert_eq!(numbers(&newest), [4, 5, 6, 7]);
        // No file takes the place of a folder.
        std::fs::remove_file(dir.at("access.log.2")).expect("remove");
        std::fs::create_dir_all(dir.at("access.log.2/in-it")).expect("folder");
        for minute in 1..4 {
            log(&mut writer, minute * 8..minute * 8 + 8);
            writer.try_turn = Rarely::default();
        }
        assert_eq!(
            numbers(&dir.text("access.log")),
            (8..32).collect::<Vec<_>>()
        );
        assert_eq!(dir.text("access.log.1"), newest);
        std::fs::remove_dir_all(dir.at("access.log.2")).expect("remove");
        log(&mut writer, 32..33);
        assert_eq!(dir.text("access.log"), "");
        assert_eq!(
            numbers(&dir.text("access.log.1")),
            (8..33).collect::<Vec<_>>()
        );
        assert_eq!(dir.text("access.log.2"), newest);
    }

    /// Without `hosting` a build for Linux hands nothing on (`has_acl`).
    const HANDS_ON: bool = cfg!(any(feature = "hosting", not(target_os = "linux")));

    /// Somebody let another program read the log: it can read the next file
    /// too.
    #[test]
    fn the_next_file_has_the_permissions_of_the_last() {
        use std::os::unix::fs::PermissionsExt;
        if !HANDS_ON {
            return;
        }
        let mode = |path: PathBuf| {
            let meta = std::fs::metadata(path).expect("file");
            meta.permissions().mode() & 0o777
        };
        let dir = Folder::new("mode");
        let mut writer = turning(&dir, 1);
        assert_eq!(mode(dir.at("access.log")) & 0o027, 0, "not for everybody");
        let given = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(dir.at("access.log"), given).expect("chmod");
        log(&mut writer, 0..5);
        assert_eq!(numbers(&dir.text("access.log")), [4]);
        assert_eq!(mode(dir.at("access.log")), 0o644);
    }

    /// A group of the user besides `own`; root may take any.
    fn another_group(own: u32) -> Option<u32> {
        let id = |what| {
            let id = std::process::Command::new("id").arg(what).output();
            String::from_utf8(id.expect("id").stdout).expect("UTF-8")
        };
        if id("-u").trim() == "0" {
            return Some(2000);
        }
        let groups = id("-G");
        let mut groups = groups.split_whitespace().filter_map(|g| g.parse().ok());
        groups.find(|g| *g != own)
    }

    /// Somebody let a group read the log, and not the one a new file has: it
    /// can read the next file too, and nobody else can in its place.
    #[test]
    fn the_next_file_has_the_group_of_the_last() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = Folder::new("group");
        let path = dir.at("access.log");
        let mut writer = turning(&dir, 1);
        let own = std::fs::metadata(&path).expect("file").gid();
        let Some(group) = another_group(own).filter(|_| HANDS_ON) else {
            return; // (Or the user has one group only.)
        };
        std::os::unix::fs::chown(&path, None, Some(group)).expect("chown");
        let given = std::fs::Permissions::from_mode(0o640);
        std::fs::set_permissions(&path, given).expect("chmod");
        log(&mut writer, 0..5);
        assert_eq!(numbers(&dir.text("access.log")), [4]);
        let next = std::fs::metadata(&path).expect("file");
        assert_eq!((next.gid(), next.mode() & 0o777), (group, 0o640));
    }

    /// Where the next file cannot have the group of the last, no other group
    /// gets what that one was given.
    #[test]
    fn a_group_that_cannot_be_kept_lets_in_no_other() {
        use std::os::unix::fs::MetadataExt;
        // Root's, and everybody may read it.
        let last = std::fs::File::open("/etc/hosts").expect("open");
        let group = last.metadata().expect("file").gid();
        let dir = Folder::new("group-refused");
        let next = options().create_new(true).open(dir.at("next"));
        let next = next.expect("next");
        let access = || {
            let now = next.metadata().expect("file");
            (now.gid(), now.mode() & 0o777)
        };
        let made = access();
        assert_eq!(made.1 & 0o007, 0, "nobody else reads a new one");
        if std::os::unix::fs::chown(dir.at("next"), None, Some(group)).is_ok() {
            return; // (Root, or somebody in its group: it can be kept.)
        }
        hand_on_access(&last, &next).expect("left as it was made");
        assert_eq!(access(), made);
    }

    /// With an ACL the group's part of the mode says what the accounts named
    /// there may do: the group of the next file does not get that. An ACL that
    /// the folder gives to its files stays as it is.
    #[cfg(all(target_os = "linux", feature = "hosting"))]
    #[test]
    fn an_acl_lets_in_nobody_it_does_not_name() {
        use rustix::fs::{XattrFlags, setxattr};
        use std::os::unix::fs::PermissionsExt;
        // The owner and the user 2000 read and write, nobody else does.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (whose, may, id) in [
            (0x01u16, 6u16, u32::MAX),
            (0x02, 6, 2000),
            (0x04, 0, u32::MAX),
            (0x10, 6, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            acl.extend(whose.to_le_bytes());
            acl.extend(may.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let access = |path: &Path| {
            let file = std::fs::File::open(path).expect("open");
            let mode = file.metadata().expect("file").permissions().mode();
            (mode & 0o777, has_acl(&file))
        };
        let dir = Folder::new("acl");
        let path = dir.at("access.log");
        let mut writer = turning(&dir, 1);
        let made = access(&path);
        assert!(!made.1);
        let name = "system.posix_acl_access";
        if setxattr(&path, name, &acl, XattrFlags::empty()).is_err() {
            return; // (A file system without ACLs.)
        }
        assert_eq!(access(&path), (0o660, true));
        log(&mut writer, 0..5);
        assert_eq!(numbers(&dir.text("access.log")), [4]);
        assert_eq!(access(&path), made);

        let name = "system.posix_acl_default";
        setxattr(&dir.0, name, &acl, XattrFlags::empty()).expect("ACL");
        let alone = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&path, alone).expect("chmod");
        log(&mut writer, 5..9);
        assert_eq!(numbers(&dir.text("access.log")), [8]);
        assert_eq!(access(&path), (0o640, true), "the user 2000 reads it");
    }

    /// Sites are served without their log while the disk takes no file; it
    /// begins when there is room again. A mistake in the path ends the start.
    #[test]
    fn a_full_disk_at_the_start_does_not_end_it() {
        use std::io::ErrorKind;
        let dir = Folder::new("start-full");
        let path = dir.at("access.log");
        for full in [
            ErrorKind::StorageFull,
            ErrorKind::QuotaExceeded,
            ErrorKind::ReadOnlyFilesystem,
        ] {
            let lost: Arc<Lost> = Arc::default();
            let mut writer =
                Writer::start(&path, None, lost.clone(), Err(full.into())).expect("it starts");
            log(&mut writer, 0..3);
            assert_eq!(dir.names(), [""; 0]);
            // There is room again.
            writer.follow();
            log(&mut writer, 3..5);
            assert_eq!(numbers(&dir.text("access.log")), [0, 1, 2, 3, 4]);
            assert_eq!(lost.total(), 0);
            std::fs::remove_file(&path).expect("remove");
            // Or when the gateway ends, a moment before it would have looked.
            let mut writer =
                Writer::start(&path, None, lost.clone(), Err(full.into())).expect("it starts");
            log(&mut writer, 0..3);
            assert_eq!(dir.names(), [""; 0]);
            writer.end();
            assert_eq!(numbers(&dir.text("access.log")), [0, 1, 2]);
            assert_eq!(lost.total(), 0);
            std::fs::remove_file(&path).expect("remove");
        }
        for mistake in [ErrorKind::NotFound, ErrorKind::PermissionDenied] {
            assert!(Writer::start(&path, None, Arc::default(), Err(mistake.into())).is_err());
        }
    }

    /// All that a client can make long: it may make up a method too.
    #[test]
    fn a_long_method_host_or_path_counts_as_waiting() {
        let long = "M".repeat(60_000);
        assert_eq!(done("/").heap(), 0);
        let mut d = done(&long);
        assert_eq!(d.heap(), long.len());
        d.record.host = SmallStr::from_str_slice(&long);
        assert_eq!(d.heap(), 2 * long.len());
        d.record.method = http::Method::from_bytes(long.as_bytes()).expect("method");
        assert_eq!(d.heap(), 3 * long.len());
    }

    /// A link would be put aside in the place of the file it leads to.
    #[test]
    fn a_link_is_refused_at_the_start_when_the_file_is_to_be_turned_over() {
        let dir = Folder::new("start-link");
        std::fs::write(dir.at("elsewhere"), "").expect("write");
        std::os::unix::fs::symlink(dir.at("elsewhere"), dir.at("access.log")).expect("link");
        let turn = TurnOver {
            max_bytes: 1024,
            keep: 1,
        };
        let refused = Writer::open(&dir.at("access.log"), Some(turn), Arc::default());
        let why = refused.expect_err("a link").to_string();
        assert!(why.contains("link"), "{why}");
        // As ever without the option: `/dev/stdout` is one.
        assert!(Writer::open(&dir.at("access.log"), None, Arc::default()).is_ok());
    }

    proptest! {
        #[test]
        fn fast_json_formatter_matches_serde_json_byte_for_byte(
            secs in 0u64..4_102_444_799u64,
            nanos in 0u32..1_000_000_000u32,
            host in ".*",
            path in ".*",
            status in 100u16..599u16,
            dur_ns in 0u64..100_000_000_000u64,
            size in 0u64..10_000_000u64,
            req_size in 0u64..10_000_000u64,
            port in 0u16..65535u16,
            ipv6 in proptest::bool::ANY,
            router in proptest::option::of("[a-z0-9_-]{1,40}"),
            service in proptest::option::of("[a-z0-9_-]{1,24}"),
            entrypoint in "[a-z0-9\"\\\\]{1,16}",
            request_id in proptest::option::of("[0-9a-f]{12}"),
        ) {
            let client: SocketAddr = if ipv6 {
                SocketAddr::new("::ffff:192.0.2.7".parse().expect("ip6"), port)
            } else {
                SocketAddr::new("192.0.2.7".parse().expect("ip4"), port)
            };
            let start = SystemTime::UNIX_EPOCH + Duration::new(secs, nanos);
            let done = Done {
                record: FastRecord {
                    start,
                    method: http::Method::POST,
                    host: SmallStr::from_str_slice(&host),
                    path: SmallStr::from_path_truncated(&path),
                    version: Version::HTTP_11,
                    status,
                    request_size: req_size,
                    client,
                    router: router.as_deref().map(Arc::from),
                    service: service.as_deref().map(Arc::from),
                    entrypoint: Arc::from(entrypoint.as_str()),
                    request_id: request_id.as_deref().map(SmallStr::from_str_slice),
                },
                duration: Duration::from_nanos(dur_ns),
                size,
            };

            let ref_line = ReferenceLine {
                start: rfc3339(start),
                method: done.record.method.as_str(),
                host: done.record.host.as_str(),
                path: done.record.path.as_str(),
                protocol: "HTTP/1.1",
                status,
                duration: dur_ns,
                size,
                request_size: req_size,
                client_addr: client.to_string(),
                client_host: client.ip().to_canonical().to_string(),
                client_port: client.port().to_string(),
                router: router.as_deref(),
                service: service.as_deref(),
                entrypoint: &entrypoint,
                request_id: request_id.as_deref(),
            };
            let expected = serde_json::to_string(&ref_line).expect("serde_json");
            let mut cache = UtcSecondCache::default();
            let mut actual = Vec::new();
            format_done_json(&mut actual, &done, &mut cache);
            prop_assert_eq!(
                String::from_utf8_lossy(&actual),
                without_controls(&expected)
            );
        }
    }
}
