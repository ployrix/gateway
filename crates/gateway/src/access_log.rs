//! Access log file: one JSON object per request, written when the response
//! body is finished (or abandoned), with the field names of Traefik's JSON
//! access log, so readers of that format (Ployrix's request and traffic
//! views) work unchanged.
//!
//! Requests never wait for the disk: records go through a bounded queue
//! ([`QUEUE`]) to one writer thread, and a full queue drops the record and
//! counts it. The writer flushes whenever the queue is empty and reopens
//! the file when it is moved or removed (logrotate's `create` mode),
//! checked every 5 seconds.

use crate::client::{Body, BoxError};
use bytes::Bytes;
use http::Version;
use http_body::{Frame, SizeHint};
#[cfg(test)]
use serde::Serialize;
use std::io::{BufWriter, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

/// Records waiting for the writer.
pub const QUEUE: usize = 65_536;
/// Initial buffer capacity (`~45 KiB` per buffer instead of `sync_channel`'s
/// eager `16.25 MiB` array preallocation), growing on demand up to [`QUEUE`].
const INITIAL_QUEUE_CAP: usize = 256;
/// Steady-state capacity retained after transient disk-stall bursts clear.
const STEADY_QUEUE_CAP: usize = 2_048;
/// Capacity threshold above which a drained batch shrinks back to [`STEADY_QUEUE_CAP`].
const SHRINK_THRESHOLD_CAP: usize = 4_096;
/// Wake-up interval of an idle writer (for the rotation check).
const FLUSH_EVERY: Duration = Duration::from_secs(1);
/// Brief coalescing window while traffic is active so the writer drains batches
/// in 256 KiB sequential writes without parking in `recv_timeout` (avoiding
/// per-request `futex_wake` syscalls and 3-thread CFS preemption on 2-vCPU hosts).
const COALESCE_WINDOW: Duration = Duration::from_millis(8);
const REOPEN_CHECK: Duration = Duration::from_secs(5);
const WRITER_BUF_BYTES: usize = 256 * 1024;
const SMALL_STR_CAP: usize = 22;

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

struct QueueState {
    buf: Vec<Done>,
    sleeping: bool,
    closed: bool,
}

/// On-demand bounded double-buffered queue. Starts at [`INITIAL_QUEUE_CAP`]
/// (`~90 KiB` total across producer/consumer buffers instead of `16.25 MiB`
/// preallocated by `mpsc::sync_channel(65_536)`), enforces [`QUEUE`] as a hard
/// cap, drains entire batches in one `O(1)` `std::mem::swap`, and shrinks
/// excess capacity once transient bursts subside.
struct LogQueue {
    state: Mutex<QueueState>,
    cvar: Condvar,
}

impl std::fmt::Debug for LogQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LogQueue")
    }
}

enum RecvOutcome {
    Batch,
    Timeout,
    Disconnected,
}

impl LogQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                buf: Vec::with_capacity(INITIAL_QUEUE_CAP),
                sleeping: false,
                closed: false,
            }),
            cvar: Condvar::new(),
        })
    }

    #[inline]
    fn try_push(&self, done: Done) -> bool {
        let mut q = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.closed || q.buf.len() >= QUEUE {
            return false;
        }
        q.buf.push(done);
        let wake = q.sleeping;
        q.sleeping = false;
        drop(q);
        if wake {
            self.cvar.notify_one();
        }
        true
    }

    fn close(&self) {
        let mut q = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.closed = true;
        q.sleeping = false;
        drop(q);
        self.cvar.notify_all();
    }

    /// Swaps any ready items into `out` (`out` must be empty). Returns
    /// `(has_items, closed)`.
    #[inline]
    fn try_swap(&self, out: &mut Vec<Done>) -> (bool, bool) {
        debug_assert!(out.is_empty());
        let mut q = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.buf.is_empty() {
            return (false, q.closed);
        }
        std::mem::swap(&mut q.buf, out);
        (true, q.closed)
    }

    /// Waits up to `timeout` for at least one record and swaps the ready batch
    /// into `out` (`out` must be empty).
    fn recv_batch_timeout(&self, out: &mut Vec<Done>, timeout: Duration) -> RecvOutcome {
        debug_assert!(out.is_empty());
        let mut q = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.buf.is_empty() && !q.closed {
            q.sleeping = true;
            let (guard, _) = self
                .cvar
                .wait_timeout_while(q, timeout, |s| s.buf.is_empty() && !s.closed)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q = guard;
            q.sleeping = false;
        }
        if !q.buf.is_empty() {
            std::mem::swap(&mut q.buf, out);
            RecvOutcome::Batch
        } else if q.closed {
            RecvOutcome::Disconnected
        } else {
            RecvOutcome::Timeout
        }
    }
}

#[inline]
fn clear_and_trim(batch: &mut Vec<Done>) {
    batch.clear();
    if batch.capacity() > SHRINK_THRESHOLD_CAP {
        batch.shrink_to(STEADY_QUEUE_CAP);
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
    queue: Arc<LogQueue>,
    dropped: AtomicU64,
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
        Self::open_with(path, false)
    }

    /// Like [`Self::open`]; `query`: paths are written with their query, as
    /// received but for API keys.
    pub fn open_with(path: &Path, query: bool) -> std::io::Result<Arc<Self>> {
        let file = open_append(path)?;
        let queue = LogQueue::new();
        let writer_queue = queue.clone();
        let owned = path.to_path_buf();
        std::thread::Builder::new()
            .name("access-log".into())
            .spawn(move || writer(&owned, file, &writer_queue))?;
        Ok(Arc::new(Self {
            queue,
            dropped: AtomicU64::new(0),
            path: path.to_path_buf(),
            query,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn keeps_query(&self) -> bool {
        self.query
    }

    /// Records dropped because the writer fell behind.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn submit(&self, done: Done) {
        if !self.queue.try_push(done) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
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
            other => Body::wrap(LoggedFastBody {
                inner: other,
                guard: AccessLogGuard::new(self.clone(), record, started),
            }),
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
    o.open(path)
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

#[derive(Default)]
struct UtcSecondCache {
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
fn write_rfc3339_cached(out: &mut Vec<u8>, t: SystemTime, cache: &mut UtcSecondCache) {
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
fn write_u64(out: &mut Vec<u8>, mut n: u64) {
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

#[inline]
fn write_json_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if start < i {
                out.extend_from_slice(&bytes[start..i]);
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
fn write_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => write_ipv4(out, v4),
        IpAddr::V6(v6) => {
            let _ = write!(out, "{v6}");
        }
    }
}

#[inline]
fn write_socket_addr(out: &mut Vec<u8>, addr: SocketAddr) {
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
    out.push(b'}');
}

fn write_batch(
    batch: &mut Vec<Done>,
    line: &mut Vec<u8>,
    ts_cache: &mut UtcSecondCache,
    out: &mut BufWriter<std::fs::File>,
) {
    for done in batch.iter() {
        line.clear();
        format_done_json(line, done, ts_cache);
        line.push(b'\n');
        if let Err(e) = out.write_all(line) {
            tracing::warn!(error = %e, "access log write failed");
        }
    }
    clear_and_trim(batch);
}

fn writer(path: &Path, file: std::fs::File, queue: &LogQueue) {
    let mut current = file.metadata().map(|m| identity(&m)).ok();
    let mut out = BufWriter::with_capacity(WRITER_BUF_BYTES, file);
    let mut last_check = Instant::now();
    let mut line = Vec::with_capacity(512);
    let mut batch = Vec::with_capacity(INITIAL_QUEUE_CAP);
    let mut ts_cache = UtcSecondCache::default();
    loop {
        match queue.recv_batch_timeout(&mut batch, FLUSH_EVERY) {
            RecvOutcome::Batch => {
                loop {
                    write_batch(&mut batch, &mut line, &mut ts_cache, &mut out);
                    let (more, closed) = queue.try_swap(&mut batch);
                    if more {
                        continue;
                    }
                    if closed {
                        let _ = out.flush();
                        return;
                    }
                    // Yield briefly before parking on `cvar`: if more records
                    // arrive within 8 ms, swap and drain them in one O(1) move
                    // into the same 256 KiB buffer without per-request
                    // `futex_wake` syscalls or per-line `write(2)` calls.
                    std::thread::sleep(COALESCE_WINDOW);
                    let (more, closed) = queue.try_swap(&mut batch);
                    if more {
                        if last_check.elapsed() >= REOPEN_CHECK {
                            write_batch(&mut batch, &mut line, &mut ts_cache, &mut out);
                            break;
                        }
                        continue;
                    }
                    if closed {
                        let _ = out.flush();
                        return;
                    }
                    break;
                }
                let _ = out.flush();
            }
            RecvOutcome::Timeout => {
                let _ = out.flush();
            }
            RecvOutcome::Disconnected => {
                let _ = out.flush();
                return;
            }
        }
        if last_check.elapsed() >= REOPEN_CHECK {
            last_check = Instant::now();
            let now = std::fs::metadata(path).map(|m| identity(&m)).ok();
            if now.is_none() || now != current {
                let _ = out.flush();
                match open_append(path) {
                    Ok(f) => {
                        current = f.metadata().map(|m| identity(&m)).ok();
                        out = BufWriter::with_capacity(WRITER_BUF_BYTES, f);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, path = %path.display(), "access log cannot be reopened")
                    }
                }
            }
        }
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
mod tests {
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

    #[test]
    fn queue_starts_compact_enforces_cap_and_shrinks_after_burst() {
        let q = LogQueue::new();
        {
            let guard = q.state.lock().expect("lock");
            assert_eq!(guard.buf.capacity(), INITIAL_QUEUE_CAP);
        }
        let sample = || Done {
            record: FastRecord {
                start: SystemTime::UNIX_EPOCH,
                method: http::Method::GET,
                host: SmallStr::from_str_slice("bench.test"),
                path: SmallStr::from_str_slice("/"),
                version: Version::HTTP_11,
                status: 200,
                request_size: 0,
                client: SocketAddr::from(([127, 0, 0, 1], 8080)),
                router: None,
                service: None,
                entrypoint: Arc::from("web"),
            },
            duration: Duration::from_micros(42),
            size: 13,
        };
        for _ in 0..QUEUE {
            assert!(q.try_push(sample()));
        }
        assert!(!q.try_push(sample()), "QUEUE hard cap must reject overflow");
        let mut batch = Vec::with_capacity(INITIAL_QUEUE_CAP);
        let (got, closed) = q.try_swap(&mut batch);
        assert!(got && !closed);
        assert_eq!(batch.len(), QUEUE);
        clear_and_trim(&mut batch);
        assert!(batch.capacity() <= SHRINK_THRESHOLD_CAP);
        q.close();
        assert!(!q.try_push(sample()));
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
            };
            let expected = serde_json::to_vec(&ref_line).expect("serde_json");
            let mut cache = UtcSecondCache::default();
            let mut actual = Vec::new();
            format_done_json(&mut actual, &done, &mut cache);
            prop_assert_eq!(
                String::from_utf8_lossy(&actual),
                String::from_utf8_lossy(&expected)
            );
        }
    }
}
