//! Parking idle HTTP/1.1 client connections.
//!
//! hyper keeps two 8 KiB buffers and the boxed request future for as long
//! as a connection object lives, whether or not a request is in flight. A
//! kept-alive connection between two requests needs none of that: the
//! gateway takes the socket back from hyper, waits for it to become
//! readable holding only the socket and the task, and builds a new hyper
//! connection for the next request.
//!
//! A connection is parked only at a point where both directions sit on a
//! message boundary, which the gateway establishes itself instead of
//! inferring it from hyper:
//!
//! - no request is in flight on it and the last one's request body was read
//!   to its end (a body dropped early leaves bytes of it on the socket:
//!   such a connection is never parked);
//! - the last response body was written to its end, and the last thing hyper
//!   did to the socket was a completed flush (hyper flushes only once its
//!   own buffer is empty);
//! - neither side asked for the connection to be closed (an HTTP/1.1
//!   request and no `Connection: close` either way).
//!
//! and the connection has then sat idle for [`PARK_TICK`] to twice that:
//! taking a connection apart and building it again after every request
//! costs about 9 % of the throughput of a busy connection (measured), so
//! only connections that are really idle are parked. A sweeper per gateway
//! ([`Parker`]) nudges those; busy connections pay one counter store per
//! request and no timer.
//!
//! Then hyper is told to stop (`graceful_shutdown`) and polled once. Done at
//! once, it hands back the socket, with any bytes it had already read past
//! the boundary (replayed to the next connection object). Not done, it was
//! not idle after all: the connection is left to hyper and closes after its
//! current exchange.

use bytes::Bytes;
use hyper::body::Incoming;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpStream;

use crate::tls_socket::TlsSocket;

/// Connections parked so far, counted in debug builds only (tests assert
/// that parking happens; release builds keep the hot path free of a shared
/// counter).
#[cfg(debug_assertions)]
static PARKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Records one parked connection (debug builds).
#[inline]
pub(crate) fn parked() {
    #[cfg(debug_assertions)]
    PARKS.fetch_add(1, Ordering::Relaxed);
}

/// Connections parked so far in this process; always 0 in release builds.
#[doc(hidden)]
pub fn debug_parks() -> u64 {
    #[cfg(debug_assertions)]
    {
        PARKS.load(Ordering::Relaxed)
    }
    #[cfg(not(debug_assertions))]
    {
        0
    }
}

/// How often idle connections are looked for. A connection is parked once
/// it has been idle for one to two of these.
pub(crate) const PARK_TICK: Duration = Duration::from_millis(200);

/// The idle-connection sweeper of one gateway.
#[derive(Debug, Default)]
pub struct Parker {
    /// Advances by one per tick; exchanges record it when they end.
    epoch: AtomicU32,
    /// Connections that have completed a clean exchange.
    conns: Mutex<Vec<Weak<ParkState>>>,
    /// Whether the sweeper task runs (it stops when no connection is left).
    sweeping: AtomicBool,
}

impl Parker {
    fn conns(&self) -> std::sync::MutexGuard<'_, Vec<Weak<ParkState>>> {
        self.conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn register(self: &Arc<Self>, state: &Arc<ParkState>) {
        self.conns().push(Arc::downgrade(state));
        // A response body can be dropped outside the runtime; the next
        // registration inside it starts the sweeper.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.sweeping.swap(true, Ordering::AcqRel) {
            let parker = Arc::downgrade(self);
            runtime.spawn(async move {
                let mut tick = tokio::time::interval(PARK_TICK);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    let Some(parker) = parker.upgrade() else {
                        return;
                    };
                    if !parker.sweep() {
                        return;
                    }
                }
            });
        }
    }

    /// One tick: nudges the connections idle since before the last tick and
    /// forgets the closed ones. False when none is left (the sweeper stops).
    fn sweep(&self) -> bool {
        let epoch = self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        // Looked at without the lock: new connections register meanwhile.
        let mut conns = std::mem::take(&mut *self.conns());
        conns.retain(|weak| {
            let Some(state) = weak.upgrade() else {
                return false;
            };
            if state.resting() && epoch.wrapping_sub(state.idle_epoch.load(Ordering::Acquire)) >= 2
            {
                state.nudge.notify_one();
            }
            true
        });
        let mut all = self.conns();
        if all.is_empty() && conns.is_empty() {
            self.sweeping.store(false, Ordering::Release);
            return false;
        }
        if all.is_empty() {
            *all = conns;
        } else {
            all.append(&mut conns);
        }
        true
    }
}

/// What the gateway knows about one HTTP/1.1 connection's exchanges.
#[derive(Debug)]
pub(crate) struct ParkState {
    parker: Arc<Parker>,
    /// The sweeper's epoch when the last exchange ended.
    idle_epoch: AtomicU32,
    /// Known to the sweeper.
    registered: AtomicBool,
    /// The sweeper's "idle long enough" signal.
    nudge: tokio::sync::Notify,
    /// Request bodies and responses not finished yet (two per exchange).
    open: AtomicU32,
    /// The last exchange ended on a message boundary in both directions
    /// and allows another one.
    clean: AtomicBool,
    /// The last socket operation was a completed flush.
    flushed: AtomicBool,
    /// Never park (again): hyper was not idle when it was stopped.
    spoiled: AtomicBool,
    /// hyper is being stopped for parking: its shutdown of the socket is
    /// swallowed.
    parking: AtomicBool,
    /// Request heads handed to the gateway.
    heads: AtomicU32,
    /// Writes to the socket.
    writes: AtomicU32,
    /// Bytes of a next head came in while hyper held the connection.
    begun: AtomicBool,
    /// A request body was let go of before its end, and what hyper reads
    /// may be the rest of it: [`DROPPED`] until hyper runs next,
    /// [`DRAINING`] while it does. (hyper drains what is there in that one
    /// turn, or ends the connection.)
    undrained: AtomicU8,
    /// The last request's body was let go of before its end: its client may
    /// still be sending.
    unread: AtomicBool,
    /// The gateway has no time for the last request's client.
    curt: AtomicBool,
    /// Bytes of empty lines read since the last head.
    blank: AtomicU32,
    /// Bytes the socket took.
    taken: AtomicU64,
}

/// Bytes of empty lines passed over before a request; more begin its head.
const MAX_BLANK: u32 = 8;

const DROPPED: u8 = 1;
const DRAINING: u8 = 2;

impl ParkState {
    pub(crate) fn new(parker: Arc<Parker>) -> Arc<Self> {
        Arc::new(Self {
            parker,
            idle_epoch: AtomicU32::new(0),
            registered: AtomicBool::new(false),
            nudge: tokio::sync::Notify::new(),
            open: AtomicU32::new(0),
            clean: AtomicBool::new(false),
            flushed: AtomicBool::new(false),
            spoiled: AtomicBool::new(false),
            heads: AtomicU32::new(0),
            writes: AtomicU32::new(0),
            begun: AtomicBool::new(false),
            undrained: AtomicU8::new(0),
            unread: AtomicBool::new(false),
            curt: AtomicBool::new(false),
            blank: AtomicU32::new(0),
            taken: AtomicU64::new(0),
            parking: AtomicBool::new(false),
        })
    }

    /// Resolves when the sweeper found the connection idle long enough.
    /// The gateway's own loop (`crate::http1_server`) starts waiting for a request:
    /// the connection counts as idle from now and the sweeper nudges it
    /// once it has stayed so.
    pub(crate) fn rests(self: &Arc<Self>) {
        self.idle_epoch
            .store(self.parker.epoch.load(Ordering::Acquire), Ordering::Release);
        if !self.registered.swap(true, Ordering::AcqRel) {
            self.parker.register(self);
        }
        self.flushed.store(true, Ordering::Release);
        self.clean.store(true, Ordering::Release);
    }

    /// The own loop has a request again.
    #[inline]
    pub(crate) fn works(&self) {
        self.clean.store(false, Ordering::Release);
    }

    pub(crate) fn nudged(&self) -> tokio::sync::futures::Notified<'_> {
        self.nudge.notified()
    }

    /// Whether the connection may be taken from hyper now. Meant to be
    /// asked right after hyper's connection future returned `Pending`.
    #[inline]
    pub(crate) fn ready(&self) -> bool {
        self.resting() && self.undrained.load(Ordering::Acquire) == 0
    }

    /// As [`Self::ready`], as far as another task can tell: whether hyper
    /// still has the rest of an unread body to drain is only known after
    /// its next turn, which the sweeper's nudge brings about.
    fn resting(&self) -> bool {
        self.clean.load(Ordering::Acquire)
            && self.flushed.load(Ordering::Acquire)
            && self.open.load(Ordering::Acquire) == 0
            && !self.spoiled.load(Ordering::Acquire)
    }

    /// Whether the connection has also sat idle across a whole sweep: a
    /// nudge can be older than the exchange that followed it.
    pub(crate) fn idle_long(&self) -> bool {
        let epoch = self.parker.epoch.load(Ordering::Acquire);
        epoch.wrapping_sub(self.idle_epoch.load(Ordering::Acquire)) >= 2
    }

    /// What hyper has done on this connection that a client can see:
    /// request heads taken and writes made. Equal marks mean nothing.
    pub(crate) fn mark(&self) -> (u32, u32) {
        (
            self.heads.load(Ordering::Acquire),
            self.writes.load(Ordering::Acquire),
        )
    }

    /// Halves of exchanges still open (for diagnostics).
    pub(crate) fn open(&self) -> u32 {
        self.open.load(Ordering::Acquire)
    }

    pub(crate) fn spoil(&self) {
        self.spoiled.store(true, Ordering::Release);
    }

    pub(crate) fn set_parking(&self, on: bool) {
        self.parking.store(on, Ordering::Release);
    }

    #[inline]
    pub(crate) fn is_parking(&self) -> bool {
        self.parking.load(Ordering::Acquire)
    }

    /// A new hyper connection starts: nothing served on it yet.
    pub(crate) fn resumed(&self) {
        self.clean.store(false, Ordering::Release);
        self.begun.store(false, Ordering::Relaxed);
        self.undrained.store(0, Ordering::Relaxed);
        self.unread.store(false, Ordering::Relaxed);
    }

    /// Whether the client may still be sending the last request's body.
    pub(crate) fn left_unread(&self) -> bool {
        self.unread.load(Ordering::Acquire)
    }

    /// Whether the gateway's last answer was that the request took too long,
    /// or that it is overloaded: its client is not waited for.
    pub(crate) fn curt(&self) -> bool {
        self.curt.load(Ordering::Acquire)
    }

    /// hyper runs for one turn, `turn`.
    #[inline]
    pub(crate) fn hyper_turn<T>(&self, turn: impl FnOnce() -> T) -> T {
        // (A body can be dropped on another thread at any point of this.)
        let step = |from, to| {
            if self.undrained.load(Ordering::Acquire) == from {
                let _ =
                    self.undrained
                        .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire);
            }
        };
        step(DROPPED, DRAINING);
        let done = turn();
        step(DRAINING, 0);
        done
    }

    /// hyper read `bytes`. With no exchange open they begin the next head;
    /// a few empty lines before a request begin nothing. (A part of a head
    /// that came in one read with the request before it goes unnoticed
    /// here. Parking the connection brings it to light: what hyper read
    /// and did not use comes back with the socket.)
    #[inline]
    pub(crate) fn read(&self, bytes: &[u8]) {
        if self.open.load(Ordering::Acquire) == 0
            && self.heads.load(Ordering::Relaxed) > 0
            && self.undrained.load(Ordering::Acquire) == 0
            && !bytes.is_empty()
        {
            let head = bytes.iter().any(|b| !matches!(b, b'\r' | b'\n')) || {
                let more = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                let had = self
                    .blank
                    .fetch_add(more.min(MAX_BLANK + 1), Ordering::Relaxed);
                had.saturating_add(more) > MAX_BLANK
            };
            if head {
                self.begun.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Whether a head has begun to arrive after the last exchange; said
    /// once per head, and not before the answer to that exchange is sent:
    /// until then hyper does not look at the head, and the time would be
    /// the slow reader's, not the slow sender's.
    #[inline]
    pub(crate) fn take_begun(&self) -> bool {
        self.begun.load(Ordering::Relaxed)
            && self.flushed.load(Ordering::Acquire)
            && self.begun.swap(false, Ordering::Relaxed)
    }

    /// Whether the end of an answer, all of it handed to hyper, still waits
    /// for the client to take it.
    #[inline]
    pub(crate) fn sending_the_end(&self) -> bool {
        !self.flushed.load(Ordering::Acquire)
            && self.open.load(Ordering::Acquire) == 0
            && self.heads.load(Ordering::Relaxed) > 0
    }

    /// How many bytes the socket took so far.
    pub(crate) fn taken(&self) -> u64 {
        self.taken.load(Ordering::Relaxed)
    }

    /// `n` bytes went on to the client that the stream above the socket had
    /// taken before.
    pub(crate) fn went_on(&self, n: u64) {
        self.taken.fetch_add(n, Ordering::Relaxed);
    }

    /// The outcome of a write to the socket.
    #[inline]
    pub(crate) fn wrote_some(&self, r: &Poll<std::io::Result<usize>>) {
        if let Poll::Ready(Ok(n)) = r {
            self.taken.fetch_add(*n as u64, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn wrote(&self) {
        self.flushed.store(false, Ordering::Release);
    }

    /// Bytes were handed to the socket.
    #[inline]
    pub(crate) fn sent(&self) {
        self.writes.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn flushed(&self) {
        self.flushed.store(true, Ordering::Release);
    }

    /// A request arrived: the guards of its two halves.
    pub(crate) fn exchange<B>(self: &Arc<Self>, req: &http::Request<B>) -> (InGuard, OutGuard) {
        self.open.fetch_add(2, Ordering::AcqRel);
        self.heads.fetch_add(1, Ordering::AcqRel);
        self.clean.store(false, Ordering::Release);
        self.begun.store(false, Ordering::Relaxed);
        self.unread.store(false, Ordering::Relaxed);
        self.curt.store(false, Ordering::Relaxed);
        self.blank.store(0, Ordering::Relaxed);
        let keep = req.version() == http::Version::HTTP_11 && !asks_close(req.headers());
        (
            InGuard(self.clone()),
            OutGuard {
                state: self.clone(),
                keep,
            },
        )
    }
}

/// Whether a `Connection` header carries the `close` option.
fn asks_close(headers: &http::HeaderMap) -> bool {
    headers.get_all(http::header::CONNECTION).iter().any(|v| {
        v.as_bytes()
            .split(|b| *b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"))
    })
}

/// The request half of an exchange.
#[derive(Debug)]
pub(crate) struct InGuard(Arc<ParkState>);

/// The response half of an exchange.
#[derive(Debug)]
pub(crate) struct OutGuard {
    state: Arc<ParkState>,
    keep: bool,
}

impl OutGuard {
    /// The response is known: one that closes the connection, or switches
    /// protocols, rules parking out.
    pub(crate) fn response<B>(&mut self, resp: &http::Response<B>) {
        // (Its own: an application's page may take its client longer.)
        if crate::error_page::is_marked(resp)
            && matches!(
                resp.status(),
                http::StatusCode::REQUEST_TIMEOUT | http::StatusCode::SERVICE_UNAVAILABLE
            )
        {
            self.state.curt.store(true, Ordering::Release);
        }
        if resp.status().is_informational() || asks_close(resp.headers()) {
            self.keep = false;
        }
    }

    /// The response body is gone; `ended` when it was read to its end.
    pub(crate) fn finish(self, ended: bool) {
        let clean = ended && self.keep;
        let state = &self.state;
        if clean {
            state.idle_epoch.store(
                state.parker.epoch.load(Ordering::Acquire),
                Ordering::Release,
            );
            if !state.registered.swap(true, Ordering::AcqRel) {
                state.parker.register(state);
            }
        }
        state.clean.store(clean, Ordering::Release);
        // Dropping `self` takes the half off the count.
    }
}

impl Drop for OutGuard {
    fn drop(&mut self) {
        self.state.open.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A client request body that reports whether it was read to its end.
#[derive(Debug)]
pub(crate) struct TrackedIn {
    /// `None`: a request of the gateway's own loop (`crate::http1_server`).
    inner: Option<Incoming>,
    /// That loop's body, read whole before the request was handled.
    whole: Bytes,
    guard: Option<InGuard>,
    ended: bool,
}

impl TrackedIn {
    /// A body that was read whole (empty: the request has none).
    pub(crate) fn whole(whole: Bytes) -> Self {
        Self {
            inner: None,
            whole,
            guard: None,
            ended: true,
        }
    }

    pub(crate) fn new(inner: Incoming, guard: Option<InGuard>) -> Self {
        Self {
            inner: Some(inner),
            whole: Bytes::new(),
            guard,
            ended: false,
        }
    }
}

impl http_body::Body for TrackedIn {
    type Data = Bytes;
    type Error = hyper::Error;

    #[inline]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, hyper::Error>>> {
        let Some(inner) = &mut self.inner else {
            if self.whole.is_empty() {
                return Poll::Ready(None);
            }
            let whole = std::mem::take(&mut self.whole);
            return Poll::Ready(Some(Ok(http_body::Frame::data(whole))));
        };
        let polled = Pin::new(inner).poll_frame(cx);
        if matches!(polled, Poll::Ready(None)) {
            self.ended = true;
        }
        polled
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match &self.inner {
            Some(inner) => inner.is_end_stream(),
            None => self.whole.is_empty(),
        }
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.as_ref().map_or_else(
            || http_body::SizeHint::with_exact(self.whole.len() as u64),
            http_body::Body::size_hint,
        )
    }
}

impl Drop for TrackedIn {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let whole = self.ended
                || self
                    .inner
                    .as_ref()
                    .is_none_or(http_body::Body::is_end_stream);
            // (Before hyper learns of it, which may end the connection.)
            if !whole {
                guard.0.unread.store(true, Ordering::Release);
            }
            // hyper learns of it first, then this, then that the exchange
            // is over: whatever turn of hyper's falls in between, the rest
            // of the body is not taken for a head.
            drop(self.inner.take());
            if !whole {
                guard.0.undrained.store(DROPPED, Ordering::Release);
            }
            guard.0.open.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// A client socket that can be waited on without a buffer.
pub(crate) trait ParkIo {
    /// Ready when a read would make progress (data, end of stream or an
    /// error). May be ready with nothing to read. `Err`: the stream is
    /// broken and the error was taken from it, so a read may not show it
    /// again; the connection is to be closed.
    fn poll_park(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>>;

    /// Bytes the socket has taken, for a stream that keeps some of what is
    /// written to it (TLS): what of a flush that waits is under way.
    fn sent(&self) -> Option<u64> {
        None
    }

    /// The TCP socket, where all that is written here goes to it as it is:
    /// the kernel may then send files itself.
    fn plain(&self) -> Option<&TcpStream> {
        None
    }
}

impl ParkIo for TcpStream {
    fn plain(&self) -> Option<&TcpStream> {
        Some(self)
    }

    fn poll_park(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_read_ready(cx).map(|_| Ok(()))
    }
}

impl<T: ParkIo + ?Sized> ParkIo for Box<T> {
    fn poll_park(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        (**self).poll_park(cx)
    }

    fn sent(&self) -> Option<u64> {
        (**self).sent()
    }

    fn plain(&self) -> Option<&TcpStream> {
        (**self).plain()
    }
}

impl ParkIo for tokio_rustls::server::TlsStream<TlsSocket> {
    fn sent(&self) -> Option<u64> {
        Some(self.get_ref().0.sent())
    }

    fn poll_park(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        use std::io::BufRead;
        // A read that gave data and then failed keeps its error in the
        // stream for the next read: no socket event announces it, and the
        // session below knows nothing of it. A read for no bytes hands it
        // out. (It is asked for only when the stream holds such an error
        // or is ready anyway: with nothing kept it does what the lines
        // below do, so they come first and it runs only when they would
        // have to wait.)
        {
            let (tcp, session) = self.get_mut();
            // Plaintext already decrypted (or the end, or an error) is
            // progress no socket event will announce again.
            match session.reader().fill_buf() {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => return Poll::Ready(Ok(())),
            }
            if tcp.tcp().poll_read_ready(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
        }
        // Nothing to read and the socket is quiet: only a kept error can
        // make this read ready (it reads the socket again first, which
        // has nothing, and registers the same wake-up).
        let mut none = tokio::io::ReadBuf::new(&mut []);
        match tokio::io::AsyncRead::poll_read(Pin::new(self), cx, &mut none) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(v: &[&str]) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        for v in v {
            h.append(http::header::CONNECTION, v.parse().expect("value"));
        }
        h
    }

    #[test]
    fn close_is_found_among_connection_options() {
        assert!(asks_close(&headers(&["close"])));
        assert!(asks_close(&headers(&["keep-alive, Close"])));
        assert!(asks_close(&headers(&["upgrade", " close "])));
        assert!(!asks_close(&headers(&["keep-alive"])));
        assert!(!asks_close(&headers(&["closed"])));
        assert!(!asks_close(&headers(&[])));
    }

    fn request(version: http::Version, conn: Option<&str>) -> http::Request<()> {
        let mut b = http::Request::builder().version(version);
        if let Some(c) = conn {
            b = b.header(http::header::CONNECTION, c);
        }
        b.body(()).expect("request")
    }

    /// A TLS stream that gave data and then met a record that does not
    /// decrypt keeps the error for its next read. With the socket quiet,
    /// and known to be, no event will announce it: `poll_park` hands it
    /// out, so the connection closes at once.
    #[tokio::test]
    async fn a_tls_streams_kept_error_ends_the_wait_on_a_quiet_socket() {
        use std::io::Write as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key = rcgen::KeyPair::generate().expect("key pair");
        let cert = rcgen::CertificateParams::new(vec!["h.test".to_owned()])
            .expect("certificate params")
            .self_signed(&key)
            .expect("certificate");
        let provider = crate::tls::provider();
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("key"),
            )
            .expect("server configuration");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("root");
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            acceptor
                .accept(TlsSocket::new(tcp))
                .await
                .expect("handshake")
        });
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .expect("handshake");
        let mut served = accept.await.expect("accept task");
        // One write: a record with data that fills one read of the
        // session exactly (4096 bytes: 5 of header, the data, 1 of type
        // and 16 of tag), then application data no key made, which the
        // same read call meets on its second look at the socket.
        let data = vec![b'd'; 4096 - 22];
        let (mut tcp, mut session) = tls.into_inner();
        session.writer().write_all(&data).expect("plaintext");
        let mut wire = Vec::new();
        while session.wants_write() {
            session.write_tls(&mut wire).expect("record");
        }
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x20]);
        wire.extend_from_slice(&[0xa5; 32]);
        tcp.write_all(&wire).await.expect("send");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut got = vec![0u8; 8192];
        let n = served
            .read(&mut got)
            .await
            .expect("the data before the broken record");
        assert_eq!(n, data.len());
        // The socket has nothing more, and the runtime knows it.
        let mut one = [0u8; 1];
        assert!(matches!(
            served.get_ref().0.tcp().try_read(&mut one),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
        let parked = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            std::future::poll_fn(|cx| served.poll_park(cx)),
        )
        .await
        .expect("ready at once: no socket event is coming");
        assert!(parked.is_err(), "the kept error is handed out: {parked:?}");
        drop(tcp);
    }

    #[tokio::test]
    async fn ready_only_after_a_clean_flushed_exchange() {
        let s = ParkState::new(Arc::default());
        assert!(!s.ready(), "nothing served yet");
        let (i, mut o) = s.exchange(&request(http::Version::HTTP_11, None));
        s.flushed();
        assert!(!s.ready(), "in flight");
        drop(TrackedInProbe(i, true, s.clone()));
        o.response(&http::Response::new(()));
        o.finish(true);
        assert!(s.ready());
        s.wrote();
        assert!(!s.ready(), "bytes not flushed");
        s.flushed();
        assert!(s.ready());
        s.resumed();
        assert!(!s.ready(), "a new connection object has served nothing");
    }

    /// Stands in for `TrackedIn`'s drop (an `Incoming` cannot be built here).
    struct TrackedInProbe(InGuard, bool, Arc<ParkState>);
    impl Drop for TrackedInProbe {
        fn drop(&mut self) {
            if !self.1 {
                self.2.spoil();
            }
            self.0.0.open.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn served(
        s: &Arc<ParkState>,
        req: http::Request<()>,
        resp: http::Response<()>,
        body_ended: bool,
        in_ended: bool,
    ) {
        let (i, mut o) = s.exchange(&req);
        drop(TrackedInProbe(i, in_ended, s.clone()));
        o.response(&resp);
        o.finish(body_ended);
        s.flushed();
    }

    #[tokio::test]
    async fn exchanges_that_end_the_connection_are_not_parked() {
        let ok = || http::Response::new(());
        let s = ParkState::new(Arc::default());
        served(&s, request(http::Version::HTTP_10, None), ok(), true, true);
        assert!(!s.ready(), "HTTP/1.0");
        served(
            &s,
            request(http::Version::HTTP_11, Some("close")),
            ok(),
            true,
            true,
        );
        assert!(!s.ready(), "client asked to close");
        let mut closing = ok();
        closing
            .headers_mut()
            .insert(http::header::CONNECTION, "close".parse().expect("value"));
        served(
            &s,
            request(http::Version::HTTP_11, None),
            closing,
            true,
            true,
        );
        assert!(!s.ready(), "response closes");
        let mut switching = ok();
        *switching.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
        served(
            &s,
            request(http::Version::HTTP_11, None),
            switching,
            true,
            true,
        );
        assert!(!s.ready(), "protocol switch");
        served(&s, request(http::Version::HTTP_11, None), ok(), false, true);
        assert!(!s.ready(), "response body cut short");
        served(&s, request(http::Version::HTTP_11, None), ok(), true, true);
        assert!(s.ready(), "a later clean exchange parks");
        served(&s, request(http::Version::HTTP_11, None), ok(), true, false);
        assert!(!s.ready(), "request body abandoned");
        served(&s, request(http::Version::HTTP_11, None), ok(), true, true);
        assert!(!s.ready(), "and never again on this connection");
    }
}

#[cfg(test)]
mod sweeper_tests {
    use super::*;

    fn exchange(s: &Arc<ParkState>) {
        let req = http::Request::new(());
        let (i, mut o) = s.exchange(&req);
        // What `TrackedIn` does when a body read to its end is dropped.
        i.0.open.fetch_sub(1, Ordering::AcqRel);
        drop(i);
        o.response(&http::Response::new(()));
        o.finish(true);
        s.flushed();
    }

    #[tokio::test(start_paused = true)]
    async fn only_connections_idle_for_a_whole_tick_are_nudged() {
        let parker = Arc::<Parker>::default();
        let idle = ParkState::new(parker.clone());
        let busy = ParkState::new(parker.clone());
        exchange(&idle);
        exchange(&busy);
        let nudged = |s: &Arc<ParkState>| {
            let s = s.clone();
            async move {
                tokio::time::timeout(Duration::from_millis(1), s.nudged())
                    .await
                    .is_ok()
            }
        };
        for _ in 0..6 {
            tokio::time::sleep(PARK_TICK / 2).await;
            // Kept busy: an exchange ends every half tick.
            exchange(&busy);
        }
        assert!(nudged(&idle).await, "idle for three ticks");
        assert!(!nudged(&busy).await, "never idle for a whole tick");
        // The sweeper stops once every connection is gone, and starts again.
        drop((idle, busy));
        tokio::time::sleep(PARK_TICK * 3).await;
        assert!(!parker.sweeping.load(Ordering::Acquire));
        let again = ParkState::new(parker.clone());
        exchange(&again);
        assert!(parker.sweeping.load(Ordering::Acquire));
        tokio::time::sleep(PARK_TICK * 3).await;
        assert!(nudged(&again).await);
    }
}
