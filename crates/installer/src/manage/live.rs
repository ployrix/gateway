//! Live traffic for the Traffic screen: the panel's Server-Sent Events
//! stream (`GET /api/v1/traffic/stream`), read on a thread of its own while
//! the Traffic screen is in front, and nowhere else.
//!
//! The stream carries aggregated per-route counters (one event every two
//! seconds for all viewers); nothing per request. Between the reader and
//! the draw loop sits a [`Mailbox`] of at most [`MAILBOX`] messages: when it
//! is full the oldest traffic reading is dropped (only the newest matters),
//! so a draw loop that falls behind never makes it grow.
//!
//! Like the panel: a failed connection is retried after 1, 2 and 4 s; after
//! [`MAX_FAILURES`] failures in a row (or `event: end`) the reader reports
//! [`Msg::Fallback`] and the screen polls `GET /traffic/routes` every 5 s,
//! while the stream is tried again every [`Timing::retry_live`].

use bytes::Bytes;
use serde_json::Value;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::watch;

/// The stream's path on the management API.
pub const PATH: &str = "/api/v1/traffic/stream";
/// Messages held for the draw loop at most.
pub const MAILBOX: usize = 4;
/// Connection failures in a row before falling back to polling.
pub const MAX_FAILURES: u32 = 3;
/// Longest line of the stream; a longer one ends the connection.
const MAX_LINE: usize = 256 * 1024;
/// Largest event (its `data:` lines together).
const MAX_DATA: usize = 1024 * 1024;

/// Delays of the reader; the tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// First reconnect delay; doubled per failure, at most `max_backoff`.
    pub backoff: Duration,
    pub max_backoff: Duration,
    /// While polling, how often the stream is tried again.
    pub retry_live: Duration,
    /// A stream silent for this long is dead (the panel sends a comment
    /// every 15 s).
    pub silence: Duration,
    /// Connecting and receiving the answer's head.
    pub connect: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(10),
            retry_live: Duration::from_secs(60),
            silence: Duration::from_secs(40),
            connect: Duration::from_secs(10),
        }
    }
}

impl Timing {
    /// Delay before reconnect attempt `n` (1-based): 1, 2, 4 … s.
    pub fn delay(&self, n: u32) -> Duration {
        let factor = 1u32 << n.saturating_sub(1).min(16);
        self.backoff.saturating_mul(factor).min(self.max_backoff)
    }
}

/// What the reader tells the draw loop.
#[derive(Debug, Clone, PartialEq)]
pub enum Msg {
    /// Connecting (attempt `n` of this run, 1-based).
    Connecting(u32),
    /// An `event: traffic` payload, parsed.
    Traffic(Value),
    /// The panel's own `event: error`: the stream works, the gateway could
    /// not be read. The last reading stays on screen.
    Gateway(String),
    /// A connection failed or ended; `n` failures in a row.
    Failed(u32, String),
    /// Too many failures, or `event: end`: poll instead.
    Fallback(String),
}

/// A small bounded queue between the reader and the draw loop. Pushing to a
/// full mailbox drops the oldest traffic reading (or, when there is none,
/// the oldest message): readings are replaced by newer ones, never queued.
#[derive(Debug, Default)]
pub struct Mailbox {
    q: Mutex<VecDeque<Msg>>,
}

impl Mailbox {
    pub fn push(&self, m: Msg) {
        let mut q = self.q.lock().unwrap_or_else(PoisonError::into_inner);
        if q.len() >= MAILBOX {
            let at = q
                .iter()
                .position(|x| matches!(x, Msg::Traffic(_)))
                .unwrap_or(0);
            q.remove(at);
        }
        q.push_back(m);
    }

    /// Everything waiting, oldest first.
    pub fn drain(&self) -> Vec<Msg> {
        self.q
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.q.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// One event of the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub kind: String,
    pub data: String,
}

/// A Server-Sent Events parser: `event:` and `data:` fields, comments and
/// `id:`/`retry:` ignored, events ended by an empty line; `\n`, `\r\n` and
/// `\r` line ends. Lines and events are bounded.
#[derive(Debug, Default)]
pub struct Parser {
    line: Vec<u8>,
    /// The previous chunk ended with `\r`: a `\n` starting the next one
    /// belongs to it.
    after_cr: bool,
    kind: String,
    data: String,
    has_data: bool,
}

impl Parser {
    /// Feeds bytes; answers the events they completed, or an error when a
    /// line or an event is too long (the connection is then dropped).
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Event>, String> {
        let mut out = Vec::new();
        for &b in bytes {
            if self.after_cr {
                self.after_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            match b {
                b'\n' | b'\r' => {
                    self.after_cr = b == b'\r';
                    let line = std::mem::take(&mut self.line);
                    if let Some(e) = self.line_done(&line)? {
                        out.push(e);
                    }
                }
                _ => {
                    if self.line.len() >= MAX_LINE {
                        return Err("the stream sent a line that is too long".into());
                    }
                    self.line.push(b);
                }
            }
        }
        Ok(out)
    }

    fn line_done(&mut self, line: &[u8]) -> Result<Option<Event>, String> {
        if line.is_empty() {
            if !self.has_data {
                self.kind.clear();
                return Ok(None);
            }
            let kind = match std::mem::take(&mut self.kind) {
                k if k.is_empty() => "message".to_owned(),
                k => k,
            };
            self.has_data = false;
            return Ok(Some(Event {
                kind,
                data: std::mem::take(&mut self.data),
            }));
        }
        if line[0] == b':' {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(line);
        let (field, value) = match text.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (text.as_ref(), ""),
        };
        match field {
            "event" => {
                self.kind.clear();
                self.kind.push_str(value);
            }
            "data" => {
                if self.data.len() + value.len() + 1 > MAX_DATA {
                    return Err("the stream sent an event that is too large".into());
                }
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            _ => {}
        }
        Ok(None)
    }
}

/// The body of an open stream, chunk by chunk (the real client, or a fake
/// in the tests).
pub trait Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = Result<Option<Bytes>, String>> + Send;
}

impl Chunks for ployrix_gateway_admin::client::EventStream {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, String> {
        self.chunk().await.map_err(|e| e.to_string())
    }
}

/// How one connection ended.
enum Ended {
    /// Failed or closed: counts as a failure.
    Failed(String),
    /// `event: end`: the session or token may no longer read.
    End(String),
    /// The Traffic screen is no longer in front.
    Stopped,
    /// The draw loop is gone (its sender was dropped).
    Closed,
}

/// The reader: while `active` is true, keeps one stream open and posts what
/// it reads to `mail`; closes it as soon as `active` turns false and waits
/// for it to turn true again. Returns when the sender of `active` is gone.
pub async fn run<C, F, S>(
    mut connect: C,
    mut active: watch::Receiver<bool>,
    mail: Arc<Mailbox>,
    timing: Timing,
) where
    C: FnMut() -> F,
    F: Future<Output = Result<S, String>>,
    S: Chunks,
{
    loop {
        if active.wait_for(|a| *a).await.is_err() {
            return;
        }
        let mut failures: u32 = 0;
        loop {
            if !*active.borrow() {
                break;
            }
            mail.push(Msg::Connecting(failures + 1));
            let ended = tokio::select! {
                e = session(&mut connect, &mail, &mut failures, timing) => e,
                r = active.wait_for(|a| !*a) => {
                    if r.is_err() { Ended::Closed } else { Ended::Stopped }
                }
            };
            let wait = match ended {
                Ended::Closed => return,
                Ended::Stopped => break,
                Ended::End(why) => {
                    failures = MAX_FAILURES;
                    mail.push(Msg::Fallback(why));
                    timing.retry_live
                }
                Ended::Failed(why) => {
                    failures = failures.saturating_add(1);
                    mail.push(Msg::Failed(failures, why.clone()));
                    // Reported once, when the count reaches the limit; a
                    // reading resets it, so a later run of failures falls
                    // back again.
                    if failures == MAX_FAILURES {
                        mail.push(Msg::Fallback(why));
                    }
                    if failures >= MAX_FAILURES {
                        timing.retry_live
                    } else {
                        timing.delay(failures)
                    }
                }
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                r = active.wait_for(|a| !*a) => {
                    if r.is_err() {
                        return;
                    }
                    break;
                }
            }
        }
        // `false` now (or the sender is gone, caught at the top).
    }
}

/// One connection: opens it, reads events until it ends. A traffic event
/// resets the failure count.
async fn session<C, F, S>(
    connect: &mut C,
    mail: &Mailbox,
    failures: &mut u32,
    timing: Timing,
) -> Ended
where
    C: FnMut() -> F,
    F: Future<Output = Result<S, String>>,
    S: Chunks,
{
    let mut stream = match tokio::time::timeout(timing.connect, connect()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Ended::Failed(e),
        Err(_) => return Ended::Failed("no answer from the panel in time".into()),
    };
    let mut parser = Parser::default();
    loop {
        let chunk = match tokio::time::timeout(timing.silence, stream.next_chunk()).await {
            Ok(Ok(Some(c))) => c,
            Ok(Ok(None)) => return Ended::Failed("the panel closed the stream".into()),
            Ok(Err(e)) => return Ended::Failed(e),
            Err(_) => return Ended::Failed("the stream went silent".into()),
        };
        let events = match parser.feed(&chunk) {
            Ok(e) => e,
            Err(e) => return Ended::Failed(e),
        };
        for e in events {
            match e.kind.as_str() {
                "traffic" => match serde_json::from_str::<Value>(&e.data) {
                    Ok(v) if v["at_ms"].is_u64() && v["routes"].is_array() => {
                        *failures = 0;
                        mail.push(Msg::Traffic(v));
                    }
                    // A malformed reading is dropped whole, never shown in
                    // part.
                    _ => {}
                },
                "error" => {
                    let why = serde_json::from_str::<Value>(&e.data)
                        .ok()
                        .and_then(|v| v["error"].as_str().map(str::to_owned))
                        .unwrap_or_else(|| "the gateway could not be read".into());
                    mail.push(Msg::Gateway(why));
                }
                "end" => {
                    return Ended::End(
                        "the panel ended the stream (signed out or permission removed)".into(),
                    );
                }
                _ => {}
            }
        }
    }
}

/// Starts the reader thread for `client`; the stream is open only while the
/// returned sender holds `true`. The thread ends when the sender is
/// dropped.
pub fn spawn(
    client: ployrix_gateway_admin::client::Client,
    mail: Arc<Mailbox>,
) -> Result<watch::Sender<bool>, String> {
    let (tx, rx) = watch::channel(false);
    std::thread::Builder::new()
        .name("manage-live".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                mail.push(Msg::Fallback(
                    "the live stream could not start; polling".into(),
                ));
                return;
            };
            let timing = Timing::default();
            rt.block_on(run(
                || {
                    let c = client.clone();
                    async move { c.stream(PATH, timing.connect).await.map_err(super::message) }
                },
                rx,
                mail,
                timing,
            ));
        })
        .map_err(|e| e.to_string())?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn events_are_parsed_across_chunks_and_line_ends() {
        let mut p = Parser::default();
        assert!(p.feed(b"id: 1\nevent: traf").unwrap().is_empty());
        let e = p.feed(b"fic\ndata: {\"a\":1}\n\n").unwrap();
        assert_eq!(
            e,
            vec![Event {
                kind: "traffic".into(),
                data: "{\"a\":1}".into()
            }]
        );
        // Comments, CRLF split between chunks, several data lines.
        let mut e = p.feed(b": keep-alive\r").unwrap();
        e.extend(p.feed(b"\n\r\ndata: x\r\ndata:y\r").unwrap());
        e.extend(p.feed(b"\n\r\n").unwrap());
        assert_eq!(
            e,
            vec![Event {
                kind: "message".into(),
                data: "x\ny".into()
            }]
        );
        // An event name without data is no event.
        assert!(p.feed(b"event: end\n\n").unwrap().is_empty());
    }

    #[test]
    fn an_endless_line_is_refused_instead_of_kept() {
        let mut p = Parser::default();
        let chunk = vec![b'a'; 64 * 1024];
        let mut r = Ok(Vec::new());
        for _ in 0..5 {
            r = p.feed(&chunk);
            if r.is_err() {
                break;
            }
        }
        assert!(r.is_err());
        assert!(p.line.len() <= MAX_LINE);
    }

    #[test]
    fn the_mailbox_keeps_the_newest_readings_and_never_grows() {
        let m = Mailbox::default();
        m.push(Msg::Connecting(1));
        for i in 0..100u64 {
            m.push(Msg::Traffic(serde_json::json!({"at_ms": i})));
            assert!(m.len() <= MAILBOX);
        }
        let all = m.drain();
        assert_eq!(all.len(), MAILBOX);
        assert_eq!(all[0], Msg::Connecting(1), "a state change is kept");
        assert_eq!(
            all.last(),
            Some(&Msg::Traffic(serde_json::json!({"at_ms": 99})))
        );
        assert!(m.drain().is_empty());
    }

    #[test]
    fn reconnects_back_off_up_to_a_limit() {
        let t = Timing::default();
        assert_eq!(t.delay(1), Duration::from_secs(1));
        assert_eq!(t.delay(2), Duration::from_secs(2));
        assert_eq!(t.delay(3), Duration::from_secs(4));
        assert_eq!(t.delay(30), Duration::from_secs(10));
    }

    /// A fake stream: chunks, then the end (or silence).
    struct Fake(VecDeque<&'static [u8]>, bool);

    impl Chunks for Fake {
        async fn next_chunk(&mut self) -> Result<Option<Bytes>, String> {
            match self.0.pop_front() {
                Some(c) => Ok(Some(Bytes::from_static(c))),
                None if self.1 => std::future::pending().await,
                None => Ok(None),
            }
        }
    }

    fn fast() -> Timing {
        Timing {
            backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            retry_live: Duration::from_millis(50),
            silence: Duration::from_millis(200),
            connect: Duration::from_millis(200),
        }
    }

    async fn wait_until(m: &Mailbox, seen: &mut Vec<Msg>, f: impl Fn(&[Msg]) -> bool) {
        for _ in 0..400 {
            seen.extend(m.drain());
            if f(seen) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("not seen: {seen:?}");
    }

    #[tokio::test]
    async fn three_failures_fall_back_to_polling_and_the_stream_is_tried_again() {
        let mail = Arc::new(Mailbox::default());
        let (tx, rx) = watch::channel(true);
        let tries = Arc::new(AtomicU32::new(0));
        let t2 = tries.clone();
        let task = tokio::spawn(run(
            move || {
                let n = t2.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 4 {
                        Err::<Fake, _>("refused".to_owned())
                    } else {
                        Ok(Fake(
                            VecDeque::from([
                                &b"event: traffic\ndata: {\"at_ms\":1,\"routes\":[]}\n\n"[..],
                            ]),
                            true,
                        ))
                    }
                }
            },
            rx,
            mail.clone(),
            fast(),
        ));
        let mut seen = Vec::new();
        wait_until(&mail, &mut seen, |s| {
            s.iter().any(|m| matches!(m, Msg::Traffic(_)))
        })
        .await;
        let failed: Vec<u32> = seen
            .iter()
            .filter_map(|m| match m {
                Msg::Failed(n, _) => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(failed, [1, 2, 3, 4]);
        let fallback = seen
            .iter()
            .position(|m| matches!(m, Msg::Fallback(_)))
            .expect("fallback");
        let third = seen
            .iter()
            .position(|m| matches!(m, Msg::Failed(3, _)))
            .expect("third failure");
        assert_eq!(fallback, third + 1, "polling right after the third failure");
        assert_eq!(
            seen.iter()
                .filter(|m| matches!(m, Msg::Fallback(_)))
                .count(),
            1,
            "reported once"
        );
        drop(tx);
        task.await.expect("reader ends with its sender");
    }

    #[tokio::test]
    async fn a_reading_resets_failures_and_end_falls_back_at_once() {
        let mail = Arc::new(Mailbox::default());
        let (tx, rx) = watch::channel(true);
        let task = tokio::spawn(run(
            || async {
                Ok::<_, String>(Fake(
                    VecDeque::from([
                        &b"event: traffic\ndata: {\"at_ms\":5,\"routes\":[{\"route\":\"a\"}]}\n\n"
                            [..],
                        b"event: error\ndata: {\"error\":\"gateway down\"}\n\n",
                        b"event: traffic\ndata: not json\n\n",
                        b"event: end\ndata: {}\n\n",
                    ]),
                    false,
                ))
            },
            rx,
            mail.clone(),
            fast(),
        ));
        let mut seen = Vec::new();
        wait_until(&mail, &mut seen, |s| {
            s.iter().any(|m| matches!(m, Msg::Fallback(_)))
        })
        .await;
        assert!(matches!(&seen[1], Msg::Traffic(v) if v["at_ms"] == 5));
        assert_eq!(seen[2], Msg::Gateway("gateway down".into()));
        assert!(
            matches!(seen[3], Msg::Fallback(_)),
            "malformed reading dropped; end falls back: {seen:?}"
        );
        tx.send(false).expect("reader alive");
        drop(tx);
        task.await.expect("ends");
    }

    #[tokio::test]
    async fn the_stream_is_open_only_while_active() {
        let mail = Arc::new(Mailbox::default());
        let (tx, rx) = watch::channel(false);
        let open = Arc::new(AtomicU32::new(0));
        let o2 = open.clone();
        let task = tokio::spawn(run(
            move || {
                o2.fetch_add(1, Ordering::SeqCst);
                async { Ok::<_, String>(Fake(VecDeque::new(), true)) }
            },
            rx,
            mail.clone(),
            fast(),
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(open.load(Ordering::SeqCst), 0, "not in front: no stream");
        tx.send(true).expect("alive");
        let mut seen = Vec::new();
        wait_until(&mail, &mut seen, |s| {
            s.iter().any(|m| matches!(m, Msg::Connecting(_)))
        })
        .await;
        tx.send(false).expect("alive");
        tokio::time::sleep(Duration::from_millis(30)).await;
        let n = open.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(open.load(Ordering::SeqCst), n, "closed and not reopened");
        assert_eq!(n, 1);
        drop(tx);
        task.await.expect("ends");
    }

    #[tokio::test]
    async fn a_silent_stream_is_dropped_and_reconnected() {
        let mail = Arc::new(Mailbox::default());
        let (tx, rx) = watch::channel(true);
        let mut t = fast();
        t.silence = Duration::from_millis(20);
        let task = tokio::spawn(run(
            || async { Ok::<_, String>(Fake(VecDeque::new(), true)) },
            rx,
            mail.clone(),
            t,
        ));
        let mut seen = Vec::new();
        wait_until(&mail, &mut seen, |s| {
            s.iter()
                .any(|m| matches!(m, Msg::Failed(2, w) if w.contains("silent")))
        })
        .await;
        drop(tx);
        task.await.expect("ends");
    }
}
