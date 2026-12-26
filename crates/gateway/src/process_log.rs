//! The process log on standard output: what the gateway has to say, and a
//! line for each request, unless they go to a file of their own
//! ([`crate::access_log`]) or `RUST_LOG` leaves them out.
//!
//! Standard output may be a pipe that nobody reads, so nobody who logs
//! writes to it: the lines go through a bounded queue to one writer
//! ([`crate::log_queue`]). It also formats the lines of the requests, as
//! `tracing-subscriber` formats its events. (Formatted and written one by one
//! by the threads that serve, they cost a fifth of the requests per second.)

use crate::access_log::{
    SmallStr, UtcSecondCache, method_heap, write_ip, write_json_str, write_rfc3339_cached,
    write_socket_addr, write_u64,
};
use crate::endpoint::EndpointAddr;
use crate::log_queue::{self, Lines, LogQueue, Lost, Sink, Waiting};
use ployrix_gateway_config::log_line::OneLine;
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tracing::Metadata;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// What a pipe holds: a larger write would be cut into such pieces.
const WRITER_BUF_BYTES: usize = 64 * 1024;

/// How the lines look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text { colours: bool },
    Json,
}

type Queue = LogQueue<Entry>;

/// The process's log, once [`init`] has started its writer.
static LOG: OnceLock<Arc<Queue>> = OnceLock::new();
/// The same when the requests' lines belong in it.
static REQUESTS: OnceLock<Arc<Queue>> = OnceLock::new();

/// Logs what `filter` lets through to standard output. Once per process,
/// before anything is logged.
pub fn init(format: Format, filter: EnvFilter) {
    let started = start(format);
    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(format == Format::Text { colours: true })
        .with_writer(ToLog(started.as_ref().ok().cloned()))
        .with_target(true);
    match format {
        Format::Json => log.json().flatten_event(true).init(),
        Format::Text { .. } => log.init(),
    }
    match started {
        // The filter stays as it is while the process runs: asked once.
        Ok(queue) if requests_are_wanted() => {
            let _ = REQUESTS.set(queue);
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "the log has no writer of its own; requests wait while a line is written");
        }
    }
}

/// Starts the writer's thread.
fn start(format: Format) -> io::Result<Arc<Queue>> {
    let out = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let queue = Queue::new();
    let mut writer = Writer::new(format, out, queue.lost().clone());
    let waiting = queue.clone();
    std::thread::Builder::new()
        .name("process-log".into())
        .spawn(move || log_queue::run(&waiting, &mut writer))?;
    Ok(LOG.get_or_init(|| queue).clone())
}

/// Waits until all that was logged so far is written, for `limit` at most (a
/// reader may have stopped reading); whether it is.
pub fn wait_written(limit: Duration) -> bool {
    LOG.get().is_none_or(|log| log.wait_written(limit))
}

/// The same for the end of the process, which would take the writer with it:
/// it also says what is missing, and nothing can be logged any more.
pub fn finish(limit: Duration) -> bool {
    LOG.get().is_none_or(|log| log.finish(limit))
}

/// Counts the lines this log loses in `metrics`.
pub fn count_lost(metrics: &crate::metrics::Metrics) {
    if let Some(log) = LOG.get() {
        metrics.watch_log("process", log.lost());
    }
}

/// Where the requests' lines go, unless [`Line::event`] is to log them.
#[inline]
pub(crate) fn requests() -> Option<&'static Queue> {
    REQUESTS.get().map(|log| &**log)
}

/// Takes the subscriber's events for the writer, or for standard output when
/// there is none.
#[derive(Debug)]
struct ToLog(Option<Arc<Queue>>);

impl<'a> MakeWriter<'a> for ToLog {
    type Writer = OneLine<Hand<'a>>;

    fn make_writer(&'a self) -> Self::Writer {
        OneLine(Hand {
            log: self.0.as_deref(),
            own: true,
        })
    }

    /// Some lines for a request are events too: that nobody could read it, or
    /// what an AI call has used. As many come as somebody sends, so they
    /// find no more room than those of the other requests.
    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        OneLine(Hand {
            log: self.0.as_deref(),
            own: !matches!(meta.target(), "access" | "ai"),
        })
    }
}

/// Hands over an event, formatted and whole.
#[derive(Debug)]
struct Hand<'a> {
    log: Option<&'a Queue>,
    own: bool,
}

impl Write for Hand<'_> {
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let kept = KEPT.with_borrow_mut(|lines| match lines {
            Some(lines) => {
                lines.extend_from_slice(event);
                true
            }
            None => false,
        });
        if kept {
            return Ok(event.len());
        }
        match self.log {
            Some(log) => log.push(Entry::Event {
                line: event.into(),
                own: self.own,
            }),
            None => io::stdout().write_all(event)?,
        }
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

thread_local! {
    /// What this thread logs while it wants it for itself ([`lines_of`]).
    static KEPT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// The lines that `log` logs, for this thread to hand over.
fn lines_of(log: impl FnOnce()) -> Vec<u8> {
    KEPT.set(Some(Vec::new()));
    log();
    KEPT.take().unwrap_or_default()
}

/// Logs with `log`; whether there was a place for it. For what is to be said
/// again when it was not heard.
pub(crate) fn taken(log: impl FnOnce()) -> bool {
    let Some(queue) = LOG.get() else {
        log();
        return true;
    };
    let line = lines_of(log);
    // (Empty where the filter leaves it out: nobody wants to hear it.)
    line.is_empty()
        || queue.try_push(Entry::Event {
            line: line.into(),
            own: true,
        })
}

/// What waits for the writer.
#[derive(Debug)]
pub(crate) enum Entry {
    /// Formatted by the subscriber: a message of the gateway (`own`), or a
    /// line for a request that is logged as an event.
    Event {
        line: Box<[u8]>,
        own: bool,
    },
    Request(Answered),
}

impl Waiting for Entry {
    #[inline]
    fn heap(&self) -> usize {
        match self {
            Self::Event { line, .. } => line.len(),
            Self::Request(r) => method_heap(&r.method) + r.path.heap(),
        }
    }

    #[inline]
    fn own(&self) -> bool {
        matches!(self, Self::Event { own: true, .. })
    }
}

/// A request when the head of its answer was ready.
#[derive(Debug)]
pub(crate) struct Answered {
    pub(crate) at: Instant,
    pub(crate) listener: Arc<str>,
    pub(crate) peer: IpAddr,
    pub(crate) method: http::Method,
    pub(crate) path: SmallStr,
    pub(crate) status: u16,
    pub(crate) route: Option<Arc<str>>,
    pub(crate) upstream: Option<Arc<str>>,
    pub(crate) target: Option<EndpointAddr>,
    pub(crate) request_id: Option<String>,
    pub(crate) elapsed: Duration,
}

impl Answered {
    fn line(&self) -> Line<'_> {
        Line {
            listener: &self.listener,
            peer: self.peer,
            method: &self.method,
            path: self.path.as_str(),
            status: self.status,
            route: self.route.as_deref(),
            upstream: self.upstream.as_deref(),
            target: self.target.as_ref(),
            request_id: self.request_id.as_deref(),
            elapsed: self.elapsed,
        }
    }
}

/// What the line of a request says.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Line<'a> {
    pub(crate) listener: &'a str,
    pub(crate) peer: IpAddr,
    pub(crate) method: &'a http::Method,
    /// Without the query, which may hold a secret.
    pub(crate) path: &'a str,
    pub(crate) status: u16,
    pub(crate) route: Option<&'a str>,
    pub(crate) upstream: Option<&'a str>,
    pub(crate) target: Option<&'a EndpointAddr>,
    pub(crate) request_id: Option<&'a str>,
    pub(crate) elapsed: Duration,
}

/// Whether the filter lets [`Line::event`] through.
fn requests_are_wanted() -> bool {
    tracing::event_enabled!(
        target: "access",
        tracing::Level::INFO,
        listener, peer, method, path, status, route, upstream, target_addr, request_id, duration_us
    )
}

impl Line<'_> {
    /// Logs it as an event, for whatever subscriber the process has.
    #[inline]
    pub(crate) fn event(&self) {
        tracing::info!(
            target: "access",
            listener = %self.listener,
            peer = %self.peer,
            method = %self.method,
            path = %self.path,
            status = self.status,
            route = self.route.unwrap_or("-"),
            upstream = self.upstream.unwrap_or("-"),
            target_addr = %OptTarget(self.target),
            request_id = self.request_id.unwrap_or("-"),
            duration_us = self.duration_us(),
        );
    }

    fn duration_us(&self) -> u64 {
        u64::try_from(self.elapsed.as_micros()).unwrap_or(u64::MAX)
    }

    /// Writes the line that event has in `format`.
    fn write(&self, out: &mut Vec<u8>, at: SystemTime, format: Format, times: &mut UtcSecondCache) {
        let (before, after): (&[u8], &[u8]) = match format {
            Format::Json => (b"{\"timestamp\":\"", b"Z\",\"level\":\"INFO\""),
            Format::Text { colours: false } => (b"", b"Z  INFO access:"),
            Format::Text { colours: true } => (
                b"\x1b[2m",
                b"Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2maccess\x1b[0m\x1b[2m:\x1b[0m",
            ),
        };
        out.extend_from_slice(before);
        write_rfc3339_cached(out, at, times);
        // To the microsecond: without the last three digits and the `Z`.
        out.truncate(out.len() - 4);
        out.extend_from_slice(after);
        let mut fields = Fields { out, format };
        fields.shown("listener", self.listener);
        fields.plain("peer", |out| write_ip(out, self.peer));
        fields.shown("method", self.method.as_str());
        fields.shown("path", self.path);
        fields.number("status", u64::from(self.status));
        fields.quoted("route", self.route.unwrap_or("-"));
        fields.quoted("upstream", self.upstream.unwrap_or("-"));
        match self.target {
            Some(EndpointAddr::Tcp(addr)) => {
                fields.plain("target_addr", |out| write_socket_addr(out, *addr));
            }
            Some(other) => fields.shown("target_addr", &other.to_string()),
            None => fields.shown("target_addr", "-"),
        }
        fields.quoted("request_id", self.request_id.unwrap_or("-"));
        fields.number("duration_us", self.duration_us());
        if format == Format::Json {
            out.extend_from_slice(b",\"target\":\"access\"}");
        }
        out.push(b'\n');
    }
}

struct OptTarget<'a>(Option<&'a EndpointAddr>);

impl std::fmt::Display for OptTarget<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(t) => t.fmt(f),
            None => f.write_str("-"),
        }
    }
}

/// The fields of a line, written the way the subscriber does.
struct Fields<'a> {
    out: &'a mut Vec<u8>,
    format: Format,
}

impl Fields<'_> {
    fn name(&mut self, name: &str) {
        let (before, after): (&[u8], &[u8]) = match self.format {
            Format::Json => (b",\"", b"\":"),
            Format::Text { colours: false } => (b" ", b"="),
            Format::Text { colours: true } => (b" \x1b[3m", b"\x1b[0m\x1b[2m=\x1b[0m"),
        };
        self.out.extend_from_slice(before);
        self.out.extend_from_slice(name.as_bytes());
        self.out.extend_from_slice(after);
    }

    fn number(&mut self, name: &str, value: u64) {
        self.name(name);
        write_u64(self.out, value);
    }

    /// What needs no escaping, written in place.
    fn plain(&mut self, name: &str, write: impl FnOnce(&mut Vec<u8>)) {
        self.name(name);
        let quote: &[u8] = if self.format == Format::Json {
            b"\""
        } else {
            b""
        };
        self.out.extend_from_slice(quote);
        write(self.out);
        self.out.extend_from_slice(quote);
    }

    /// Text as it is (`%value`).
    fn shown(&mut self, name: &str, value: &str) {
        self.name(name);
        match self.format {
            Format::Json => write_json_str(self.out, value),
            Format::Text { .. } => write_shown(self.out, value),
        }
    }

    /// Text that the text format puts in quotes too (a `&str`).
    fn quoted(&mut self, name: &str, value: &str) {
        self.name(name);
        match self.format {
            Format::Json => write_json_str(self.out, value),
            Format::Text { .. } => {
                let _ = write!(self.out, "{value:?}");
            }
        }
    }
}

/// `text` as it is but for control characters, which a path may hold: they
/// neither begin a line of their own nor reach a terminal.
fn write_shown(out: &mut Vec<u8>, text: &str) {
    if text.bytes().all(|b| matches!(b, b' '..=b'~')) {
        out.extend_from_slice(text.as_bytes());
        return;
    }
    for c in text.chars() {
        // (Written as the subscriber writes those of a message.)
        let _ = match c {
            '\n' => out.write_all(b"\\n"),
            '\r' => out.write_all(b"\\r"),
            c if c.is_ascii_control() => write!(out, "\\x{:02x}", u32::from(c)),
            c if c.is_control() => write!(out, "\\u{{{:x}}}", u32::from(c)),
            c => write!(out, "{c}"),
        };
    }
}

/// The writer's side.
#[derive(Debug)]
struct Writer {
    format: Format,
    lines: Lines,
    line: Vec<u8>,
    times: UtcSecondCache,
}

impl Writer {
    fn new(format: Format, out: File, lost: Arc<Lost>) -> Self {
        Self {
            format,
            lines: Lines::new(out.into(), WRITER_BUF_BYTES, lost),
            line: Vec::with_capacity(512),
            times: UtcSecondCache::default(),
        }
    }

    /// Says how many lines are missing. The message goes past the queue,
    /// which may be as full as it was when they were lost.
    fn tell(&mut self) {
        // (Not how many wait: they will be here.)
        let Some(news) = self.lines.untold(0, Instant::now()) else {
            return;
        };
        let line = lines_of(|| {
            tracing::warn!(lines = news.lines, error = %news.why, "lines are missing from this log");
        });
        if self.lines.put(&line) {
            self.lines.told(&news);
        }
        self.lines.flush();
    }
}

impl Sink<Entry> for Writer {
    fn write(&mut self, batch: &[Entry]) {
        // The requests carry the clock they were measured with; both clocks
        // are read once for all of them.
        let (now, now_utc) = (Instant::now(), SystemTime::now());
        for entry in batch {
            match entry {
                Entry::Event { line, .. } => {
                    self.lines.put(line);
                }
                Entry::Request(r) => {
                    let ago = now.saturating_duration_since(r.at);
                    let at = now_utc.checked_sub(ago).unwrap_or(now_utc);
                    self.line.clear();
                    r.line()
                        .write(&mut self.line, at, self.format, &mut self.times);
                    self.lines.put(&self.line);
                }
            }
        }
    }

    fn rest(&mut self) {
        self.lines.flush();
        self.tell();
    }

    fn end(&mut self) {
        self.lines.give_up();
        self.tell();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_log::rfc3339;
    use proptest::prelude::*;
    use std::sync::Mutex;
    use tracing_subscriber::fmt::time::FormatTime;

    const FORMATS: [Format; 3] = [
        Format::Text { colours: false },
        Format::Text { colours: true },
        Format::Json,
    ];

    fn answered(path: &str) -> Answered {
        Answered {
            at: Instant::now(),
            listener: "web".into(),
            peer: "192.0.2.7".parse().expect("ip"),
            method: http::Method::GET,
            path: SmallStr::from_str_slice(path),
            status: 200,
            route: Some("shop".into()),
            upstream: None,
            target: None,
            request_id: None,
            elapsed: Duration::from_micros(42),
        }
    }

    /// All that a client can make long: it may make up a method too.
    #[test]
    fn a_long_method_or_path_counts_as_waiting() {
        let long = "M".repeat(60_000);
        assert_eq!(Entry::Request(answered("/")).heap(), 0);
        let mut r = answered(&long);
        r.method = http::Method::from_bytes(long.as_bytes()).expect("method");
        assert_eq!(Entry::Request(r).heap(), 2 * long.len());
    }

    fn written(line: &Line<'_>, at: SystemTime, format: Format) -> String {
        let mut out = Vec::new();
        line.write(&mut out, at, format, &mut UtcSecondCache::default());
        String::from_utf8(out).expect("UTF-8")
    }

    /// The subscriber's clock, stopped at a time.
    struct Stopped(SystemTime);

    impl FormatTime for Stopped {
        fn format_time(
            &self,
            w: &mut tracing_subscriber::fmt::format::Writer<'_>,
        ) -> std::fmt::Result {
            // `2026-12-09T17:59:47.123456Z`.
            write!(w, "{}Z", &rfc3339(self.0)[..26])
        }
    }

    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, event: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(event);
            Ok(event.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What the subscriber makes of the line's event.
    fn by_the_subscriber(line: &Line<'_>, at: SystemTime, format: Format) -> String {
        let kept = Kept::default();
        let to = kept.clone();
        let log = tracing_subscriber::fmt()
            .with_ansi(format == Format::Text { colours: true })
            .with_writer(move || OneLine(to.clone()))
            .with_target(true)
            .with_timer(Stopped(at));
        match format {
            Format::Json => {
                tracing::subscriber::with_default(log.json().flatten_event(true).finish(), || {
                    line.event()
                })
            }
            Format::Text { .. } => {
                tracing::subscriber::with_default(log.finish(), || line.event());
            }
        }
        let text = kept.0.lock().expect("lock").clone();
        String::from_utf8(text).expect("UTF-8")
    }

    fn target(kind: u8, port: u16) -> Option<EndpointAddr> {
        let at = |to: &str| Some(to.parse::<std::net::SocketAddr>().expect("address"));
        match kind {
            0 => None,
            1 => at(&format!("10.0.0.7:{port}")).map(EndpointAddr::Tcp),
            2 => at(&format!("[2001:db8::7]:{port}")).map(EndpointAddr::Tcp),
            _ => EndpointAddr::unix(std::path::Path::new("/run/app \"1\".sock")),
        }
    }

    proptest! {
        #[test]
        fn a_requests_line_is_the_subscribers_byte_for_byte(
            secs in 0u64..4_102_444_799u64,
            nanos in 0u32..1_000_000_000u32,
            listener in "[a-z0-9-]{1,12}",
            peer in any::<IpAddr>(),
            method in prop::sample::select(vec!["GET", "POST", "M-SEARCH", "PURGE-ALL-OF-THESE-NOW"]),
            path in ".*",
            status in 100u16..1000u16,
            route in prop::option::of("\\PC{0,20}"),
            upstream in prop::option::of("[a-z0-9_\"\\\\-]{1,30}"),
            to in 0u8..4,
            port in any::<u16>(),
            request_id in prop::option::of("[0-9a-f]{12}"),
            elapsed in 0u64..100_000_000_000u64,
        ) {
            let at = SystemTime::UNIX_EPOCH + Duration::new(secs, nanos);
            let method = http::Method::from_bytes(method.as_bytes()).expect("method");
            let target = target(to, port);
            // Control characters are the difference; the next test has them.
            let path = path.replace(char::is_control, "~");
            let line = Line {
                listener: &listener,
                peer,
                method: &method,
                path: &path,
                status,
                route: route.as_deref(),
                upstream: upstream.as_deref(),
                target: target.as_ref(),
                request_id: request_id.as_deref(),
                elapsed: Duration::from_nanos(elapsed),
            };
            for format in FORMATS {
                prop_assert_eq!(
                    written(&line, at, format),
                    by_the_subscriber(&line, at, format)
                );
            }
        }
    }

    /// A path may hold DEL and the control characters above ASCII. They are
    /// shown, not obeyed, and the rest of the line stays as it is.
    #[test]
    fn control_characters_of_a_path_are_shown() {
        let at = SystemTime::UNIX_EPOCH;
        let all: String = (0..=0x2ff).filter_map(char::from_u32).collect();
        for path in ["/a\u{7f}b\u{9b}2Jc", "/\n\r\x1b[2J", all.as_str()] {
            let asked = answered(path);
            let line = asked.line();
            let same = answered("/~");
            for format in FORMATS {
                let got = written(&line, at, format);
                let shown = got.strip_suffix('\n').expect("a whole line");
                // (The colours are the formatter's own.)
                let plain = shown.replace("\u{1b}[", "");
                assert!(!plain.contains(char::is_control), "{plain:?}");
                let (before, after) = match format {
                    Format::Json => ("\"path\":\"", "\",\"status\""),
                    Format::Text { colours: false } => ("path=", " status="),
                    Format::Text { colours: true } => {
                        ("path\u{1b}[0m\u{1b}[2m=\u{1b}[0m", " \u{1b}[3mstatus")
                    }
                };
                let parts = |line: &str| {
                    let (head, rest) = line.split_once(before).expect("a path");
                    let (path, tail) = rest.split_once(after).expect("a status");
                    (head.to_owned(), path.to_owned(), tail.to_owned())
                };
                let (head, shown, tail) = parts(&got);
                let (same_head, _, same_tail) = parts(&written(&same.line(), at, format));
                assert_eq!((head, tail), (same_head, same_tail), "{format:?}");
                if format == Format::Json {
                    let read: String = serde_json::from_str(&format!("\"{shown}\"")).expect("JSON");
                    assert_eq!(read, path);
                } else if path.len() < 20 {
                    let want = ["/a\\x7fb\\u{9b}2Jc", "/\\n\\r\\x1b[2J"];
                    assert!(want.contains(&shown.as_str()), "{shown}");
                }
            }
        }
    }

    /// A log as the process has it, with `to` for its writer.
    fn subscriber(to: Option<Arc<Queue>>) -> impl tracing::Subscriber + Send + Sync {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(ToLog(to))
            .finish()
    }

    /// Whatever visitors send, in any number: a warning of the gateway still
    /// finds a place. What nobody can read is logged as an event too, with
    /// the same words for each.
    #[test]
    fn requests_of_no_kind_push_out_a_warning() {
        #[derive(Default)]
        struct Events(Vec<String>);
        impl Sink<Entry> for Events {
            fn write(&mut self, batch: &[Entry]) {
                for entry in batch {
                    if let Entry::Event { line, .. } = entry {
                        self.0.push(String::from_utf8_lossy(line).into_owned());
                    }
                }
            }
            fn rest(&mut self) {}
            fn end(&mut self) {}
        }
        let queue = Queue::new();
        for _ in 0..log_queue::QUEUE {
            queue.push(Entry::Request(answered("/")));
        }
        assert_eq!(queue.lost().total(), 0);
        tracing::subscriber::with_default(subscriber(Some(queue.clone())), || {
            for _ in 0..10_000 {
                tracing::info!(target: "access", "unparseable request");
                tracing::info!(target: "ai", "AI call");
            }
            tracing::warn!("reload skipped");
        });
        assert_eq!(queue.lost().total(), 20_000);
        queue.close();
        let mut events = Events::default();
        log_queue::run(&queue, &mut events);
        assert_eq!(events.0.len(), 1, "{:?}", events.0);
        assert!(events.0[0].contains("reload skipped"), "{:?}", events.0);
    }

    /// What is missing from the log is said in it, also while its queue is
    /// so full that not even a message of the gateway finds a place, and at
    /// the end what has not been said yet.
    #[test]
    fn lost_lines_are_told_past_a_full_queue() {
        let queue = Queue::new();
        let more = 100;
        loop {
            queue.push(Entry::Event {
                line: b"a warning\n".as_slice().into(),
                own: true,
            });
            if queue.lost().total() == more {
                break;
            }
        }
        let (mut reader, writer) = io::pipe().expect("pipe");
        let to = File::from(std::os::fd::OwnedFd::from(writer));
        let mut to = Writer::new(Format::Json, to, queue.lost().clone());
        tracing::subscriber::with_default(subscriber(Some(queue.clone())), || {
            to.rest();
            queue.push(Entry::Event {
                line: b"one more\n".as_slice().into(),
                own: true,
            });
            to.rest();
            to.end();
        });
        drop(to);
        let mut text = String::new();
        io::Read::read_to_string(&mut reader, &mut text).expect("read");
        let said: Vec<&str> = text.lines().collect();
        assert_eq!(said.len(), 2, "{text}");
        assert!(said[0].contains("lines are missing from this log lines=100 "));
        assert!(said[1].contains("lines are missing from this log lines=1 "));
        assert_eq!(queue.lost().total(), more + 1);
    }

    /// The time of a line is the request's, however long it waited.
    #[test]
    fn a_line_that_waited_has_the_time_of_its_request() {
        let (mut reader, writer) = io::pipe().expect("pipe");
        let mut to = Writer::new(
            Format::Json,
            File::from(std::os::fd::OwnedFd::from(writer)),
            Arc::default(),
        );
        let mut first = answered("/first");
        let an_hour = Duration::from_secs(3600);
        let Some(earlier) = first.at.checked_sub(an_hour) else {
            return; // (A machine that started less than an hour ago.)
        };
        first.at = earlier;
        let before = SystemTime::now() - an_hour;
        to.write(&[
            Entry::Request(first),
            Entry::Event {
                line: b"a warning\n".as_slice().into(),
                own: true,
            },
            Entry::Request(answered("/second")),
        ]);
        to.rest();
        drop(to);
        let mut text = String::new();
        io::Read::read_to_string(&mut reader, &mut text).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], "a warning");
        let time = |line: &str| {
            let v: serde_json::Value = serde_json::from_str(line).expect("JSON");
            v["timestamp"].as_str().expect("time").to_owned()
        };
        let close = |time: String, to: SystemTime| {
            let (from, until) = (
                rfc3339(to - Duration::from_secs(1)),
                rfc3339(to + Duration::from_secs(60)),
            );
            assert!(from < time && time < until, "{time}: not {from} to {until}");
        };
        close(time(lines[0]), before);
        close(time(lines[2]), before + an_hour);
    }
}
