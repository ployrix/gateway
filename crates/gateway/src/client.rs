//! Upstream HTTP client and the body types shared by the proxy.

use crate::endpoint::EndpointAddr;
use crate::h2_room::{Overheard, Room};
use crate::upstream_tls::{Purpose, UpstreamTls};
use bytes::{Bytes, BytesMut};
use http::{Request, Response};
use http_body::Body as _;
#[cfg(test)]
use http_body_util::BodyExt;
use http_body_util::Full;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::TokioIo;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::client::TlsStream;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Body of requests sent upstream and of responses sent to clients.
///
/// Kept at 16 bytes (matching `BoxBody`) so `Response<Body>` and async request
/// futures stay compact, while eliminating trait-object boxing on empty
/// request/response bodies and collapsing stacked upstream response wrappers
/// into one concrete `InFlightBody` without dynamic dispatch.
#[derive(Debug, Default)]
pub enum Body {
    #[default]
    Empty,
    Full(Box<Full<Bytes>>),
    Incoming(Box<Incoming>),
    Returning(Box<Returning>),
    InFlight(Box<crate::proxy::InFlightBody>),
    #[cfg(feature = "hosting")]
    File(Box<crate::file_body::FileBody>),
    Boxed(Box<BoxBody<Bytes, BoxError>>),
}

const _: [(); 16] = [(); std::mem::size_of::<Body>()];

/// Unboxed upstream response payload handed directly from [`ProxyClient`] to
/// [`crate::proxy::InFlightBody`] without an intermediate heap allocation.
#[derive(Debug)]
pub enum UpstreamBody {
    Empty,
    Incoming(Incoming),
    Returning(Returning),
    /// Read by the gateway's own exchange (`crate::http1_upstream`).
    Fast(FastBody),
    /// From an HTTP/2 target. Boxed: larger than the others' common size.
    Http2(Box<H2Body>),
}

impl http_body::Body for UpstreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Incoming(i) => Pin::new(i).poll_frame(cx).map_err(BoxError::from),
            Self::Returning(r) => Pin::new(r).poll_frame(cx),
            Self::Fast(f) => Pin::new(f).poll_frame(cx),
            Self::Http2(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Incoming(i) => i.is_end_stream(),
            Self::Returning(r) => r.is_end_stream(),
            Self::Http2(b) => b.is_end_stream(),
            Self::Fast(f) => f.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Empty => http_body::SizeHint::with_exact(0),
            Self::Incoming(i) => i.size_hint(),
            Self::Returning(r) => r.size_hint(),
            Self::Fast(f) => f.size_hint(),
            Self::Http2(b) => b.size_hint(),
        }
    }
}

impl From<UpstreamBody> for Body {
    fn from(u: UpstreamBody) -> Self {
        match u {
            UpstreamBody::Empty => Self::Empty,
            UpstreamBody::Incoming(i) => Self::Incoming(Box::new(i)),
            UpstreamBody::Returning(r) => Self::Returning(Box::new(r)),
            UpstreamBody::Fast(f) => Self::wrap(f),
            UpstreamBody::Http2(b) => Self::wrap(*b),
        }
    }
}

impl Body {
    pub fn from_boxed(b: BoxBody<Bytes, BoxError>) -> Self {
        Self::Boxed(Box::new(b))
    }

    pub fn wrap<B>(b: B) -> Self
    where
        B: http_body::Body<Data = Bytes, Error = BoxError> + Send + Sync + 'static,
    {
        Self::Boxed(Box::new(BoxBody::new(b)))
    }
}

impl From<BoxBody<Bytes, BoxError>> for Body {
    fn from(b: BoxBody<Bytes, BoxError>) -> Self {
        Self::Boxed(Box::new(b))
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(f) => Pin::new(&mut **f)
                .poll_frame(cx)
                .map_err(|never: std::convert::Infallible| match never {}),
            Self::Incoming(i) => Pin::new(&mut **i).poll_frame(cx).map_err(BoxError::from),
            Self::Returning(r) => Pin::new(&mut **r).poll_frame(cx),
            Self::InFlight(f) => Pin::new(&mut **f).poll_frame(cx),
            #[cfg(feature = "hosting")]
            Self::File(f) => Pin::new(&mut **f).poll_frame(cx),
            Self::Boxed(b) => Pin::new(&mut **b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(f) => f.is_end_stream(),
            Self::Incoming(i) => i.is_end_stream(),
            Self::Returning(r) => r.is_end_stream(),
            Self::InFlight(f) => f.is_end_stream(),
            #[cfg(feature = "hosting")]
            Self::File(f) => f.is_end_stream(),
            Self::Boxed(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Empty => http_body::SizeHint::with_exact(0),
            Self::Full(f) => f.size_hint(),
            Self::Incoming(i) => i.size_hint(),
            Self::Returning(r) => r.size_hint(),
            Self::InFlight(f) => f.size_hint(),
            #[cfg(feature = "hosting")]
            Self::File(f) => f.size_hint(),
            Self::Boxed(b) => b.size_hint(),
        }
    }
}

/// A request body as the proxy handles it: the client's, or an empty one
/// for requests the gateway makes itself (cache revalidation).
pub type InBody = Body;

/// An empty request body.
pub fn no_body() -> InBody {
    Body::Empty
}
/// How the proxy reaches upstream targets: pooled HTTP/1.1 connections, or
/// pooled HTTP/2 ones (prior knowledge without TLS, agreed on in the
/// handshake with it). Cheap to clone; shared by upstreams with the same
/// settings and across reloads.
#[derive(Debug, Clone)]
pub enum ProxyClient {
    Http1(Arc<H1Pool>),
    Http2(Arc<H2Pool>),
}

/// A connection to an upstream endpoint: TCP, TCP with TLS, or Unix.
#[derive(Debug)]
pub enum UpstreamIo {
    Tcp(TokioIo<TcpStream>),
    Unix(TokioIo<UnixStream>),
    /// Boxed: it holds the session, many times the size of a socket.
    Tls(Box<TokioIo<TlsStream<TcpStream>>>),
    #[cfg(test)]
    Duplex(TokioIo<tokio::io::DuplexStream>),
}

/// An upstream connection as hyper has it for HTTP/1.1.
///
/// An application may answer before it has read all of an upload, and hang
/// up. Its answer is then still there to be read, but hyper gives up at the
/// first write that fails, without looking. So such a write is not told:
/// reading finds the end of the connection as well, after the answer.
#[derive(Debug)]
struct Heard {
    io: UpstreamIo,
    /// A write met a reset. The kernel tells of one only once, so the read
    /// that finds the end has to: an answer without a length would pass for
    /// a whole one.
    reset: bool,
    /// The end has been read: a write that fails from here on is told.
    ended: bool,
    /// Something was read since the last request began: a part of its
    /// answer. (Of an interim one hyper says nothing when the connection
    /// ends after it.)
    answered: bool,
    /// The last write took a part of what there was: the next one goes on
    /// with the same request.
    midway: bool,
    /// The connection has become a tunnel, which has no answer to wait for:
    /// a write that fails is told. The end may never be read there, when the
    /// client takes nothing of what the application had sent.
    tunnel: Option<Arc<AtomicBool>>,
}

impl Heard {
    fn new(io: UpstreamIo) -> TokioIo<Self> {
        TokioIo::new(Self {
            io,
            reset: false,
            ended: false,
            answered: false,
            midway: false,
            tunnel: None,
        })
    }

    /// For a request that may switch protocols, and what to set when it did.
    fn until_tunnel(io: UpstreamIo) -> (TokioIo<Self>, Arc<AtomicBool>) {
        let tunnel = Arc::new(AtomicBool::new(false));
        let mut heard = Self::new(io);
        heard.inner_mut().tunnel = Some(tunnel.clone());
        (heard, tunnel)
    }

    /// Whether a write that fails is news: there is no answer left to read.
    fn tells(&self) -> bool {
        self.ended
            || self
                .tunnel
                .as_ref()
                .is_some_and(|t| t.load(Ordering::Acquire))
    }

    /// What hyper is told of a write: `all` of it went when the application
    /// no longer listens.
    fn told<T>(&mut self, r: Poll<std::io::Result<T>>, all: T) -> Poll<std::io::Result<T>> {
        use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
        match r {
            Poll::Ready(Err(e))
                if !self.tells() && matches!(e.kind(), BrokenPipe | ConnectionReset) =>
            {
                self.reset |= e.kind() == ConnectionReset;
                Poll::Ready(Ok(all))
            }
            r => r,
        }
    }

    /// A write of `all` bytes, by `write`.
    fn write(
        &mut self,
        all: usize,
        write: impl FnOnce(Pin<&mut UpstreamIo>) -> Poll<std::io::Result<usize>>,
    ) -> Poll<std::io::Result<usize>> {
        if !self.midway {
            self.answered = false;
        }
        let r = write(Pin::new(&mut self.io));
        let r = self.told(r, all);
        self.midway = !matches!(r, Poll::Ready(Ok(n)) if n == all);
        r
    }
}

impl tokio::io::AsyncRead for Heard {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.io).poll_read(cx, buf);
        this.answered |= buf.filled().len() > before;
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() == before && buf.remaining() > 0 {
            this.ended = true;
            if this.reset {
                return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
            }
        }
        r
    }
}

impl tokio::io::AsyncWrite for Heard {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.get_mut().write(buf.len(), |io| io.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.io).poll_flush(cx);
        this.told(r, ())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let all = bufs.iter().map(|b| b.len()).sum();
        self.get_mut()
            .write(all, |io| io.poll_write_vectored(cx, bufs))
    }
}

/// Whether a kept connection's socket is open and has nothing to read, as
/// the kernel sees it: one `recv` with `MSG_PEEK | MSG_DONTWAIT`, which
/// takes nothing from it. Bytes, the end of the stream (0) or an error mean
/// it is not to be used again. Tokio's readiness cannot answer this: until
/// its I/O driver has handled the socket's event, a read returns `Pending`
/// without asking the kernel, even with bytes already there.
pub(crate) fn socket_quiet(socket: &impl std::os::fd::AsFd) -> bool {
    let mut byte = [std::mem::MaybeUninit::<u8>::uninit(); 1];
    matches!(
        socket2::SockRef::from(socket)
            .recv_with_flags(&mut byte, libc::MSG_PEEK | libc::MSG_DONTWAIT),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
    )
}

/// How a kept hyper connection, whose socket hyper owns, is checked
/// before reuse.
#[derive(Debug)]
enum Watch {
    /// A second descriptor of the same socket, for [`socket_quiet`].
    Socket(std::os::fd::OwnedFd),
    /// An in-memory pipe: hyper's own read sees all there is.
    #[cfg(test)]
    Memory,
}

impl Watch {
    fn quiet(&self) -> bool {
        match self {
            Self::Socket(fd) => socket_quiet(fd),
            #[cfg(test)]
            Self::Memory => true,
        }
    }
}

impl UpstreamIo {
    /// What checks this connection once hyper owns it. `None` when the
    /// socket could not be duplicated (no descriptor left): the connection
    /// then serves its request and is not kept.
    fn watch(&self) -> Option<Watch> {
        use std::os::fd::AsFd;
        match self {
            Self::Tcp(s) => s.inner().as_fd().try_clone_to_owned().ok(),
            Self::Unix(s) => s.inner().as_fd().try_clone_to_owned().ok(),
            // What the session has already taken from the socket, hyper's
            // own read finds.
            Self::Tls(s) => s.inner().get_ref().0.as_fd().try_clone_to_owned().ok(),
            #[cfg(test)]
            Self::Duplex(_) => return Some(Watch::Memory),
        }
        .map(Watch::Socket)
    }

    /// Whether this idle connection is open and silent; see [`socket_quiet`].
    fn quiet(&mut self) -> bool {
        match self {
            Self::Tcp(s) => socket_quiet(s.inner()),
            Self::Unix(s) => socket_quiet(s.inner()),
            // The session may hold what the socket no longer does: bytes
            // decrypted along with the last answer, or the peer's goodbye.
            Self::Tls(s) => {
                let (socket, session) = s.inner_mut().get_mut();
                socket_quiet(socket)
                    && session.process_new_packets().is_ok_and(|state| {
                        state.plaintext_bytes_to_read() == 0 && !state.peer_has_closed()
                    })
            }
            // An in-memory pipe has no readiness cache: a read tells.
            #[cfg(test)]
            Self::Duplex(_) => {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let mut byte = [0u8; 1];
                let mut read = tokio::io::ReadBuf::new(&mut byte);
                tokio::io::AsyncRead::poll_read(Pin::new(self), &mut cx, &mut read).is_pending()
            }
        }
    }
}

impl tokio::io::AsyncRead for UpstreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s.inner_mut()).poll_read(cx, buf),
            Self::Unix(s) => Pin::new(s.inner_mut()).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.inner_mut()).poll_read(cx, buf),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s.inner_mut()).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for UpstreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s.inner_mut()).poll_write(cx, buf),
            Self::Unix(s) => Pin::new(s.inner_mut()).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.inner_mut()).poll_write(cx, buf),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s.inner_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s.inner_mut()).poll_flush(cx),
            Self::Unix(s) => Pin::new(s.inner_mut()).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.inner_mut()).poll_flush(cx),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s.inner_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s.inner_mut()).poll_shutdown(cx),
            Self::Unix(s) => Pin::new(s.inner_mut()).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.inner_mut()).poll_shutdown(cx),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s.inner_mut()).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.inner().is_write_vectored(),
            Self::Unix(s) => s.inner().is_write_vectored(),
            Self::Tls(s) => s.inner().is_write_vectored(),
            #[cfg(test)]
            Self::Duplex(s) => s.inner().is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s.inner_mut()).poll_write_vectored(cx, bufs),
            Self::Unix(s) => Pin::new(s.inner_mut()).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(s.inner_mut()).poll_write_vectored(cx, bufs),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s.inner_mut()).poll_write_vectored(cx, bufs),
        }
    }
}

/// Options of a connection to an application. A host that vanished (no FIN:
/// power, network) is found as a vanished client is, also where no timeout
/// would do it: a tunnel with `tunnel_idle_timeout_ms` at 0.
pub(crate) fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&crate::server::keepalive());
}

/// Opens a connection to `addr`, giving up after `timeout`, the TLS
/// handshake included. `tls`: how the upstream's `https://` targets are
/// recognized; without it a connection to one fails, it is never made in
/// the clear.
pub(crate) async fn connect_endpoint(
    addr: &EndpointAddr,
    timeout: Duration,
    tls: Option<&UpstreamTls>,
    purpose: Purpose,
) -> std::io::Result<UpstreamIo> {
    let timed_out = || std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out");
    match addr {
        EndpointAddr::Tcp(a) => {
            let s = tokio::time::timeout(timeout, TcpStream::connect(a))
                .await
                .map_err(|_| timed_out())??;
            tune(&s);
            Ok(UpstreamIo::Tcp(TokioIo::new(s)))
        }
        EndpointAddr::Unix(u) => {
            let s = tokio::time::timeout(timeout, UnixStream::connect(u.path()))
                .await
                .map_err(|_| timed_out())??;
            Ok(UpstreamIo::Unix(TokioIo::new(s)))
        }
        EndpointAddr::Tls(target) => {
            let Some(tls) = tls else {
                return Err(std::io::Error::other(
                    "TLS: no settings for this upstream (see the gateway's log)",
                ));
            };
            // Boxed: a handshake's state is large, and most connections
            // have none.
            let connect = Box::pin(async {
                let s = TcpStream::connect(target.addr()).await?;
                tune(&s);
                tls.handshake(target, s, purpose).await
            });
            let s = tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| timed_out())??;
            Ok(UpstreamIo::Tls(Box::new(TokioIo::new(s))))
        }
    }
}

/// A failed upstream request.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct UpstreamFailure {
    /// No connection could be made: nothing reached the target.
    connect: bool,
    /// Unsent request returned on connect failure so a multi-target retry can
    /// reuse the already-sanitized headers without cloning upfront. (Inside
    /// [`H1Pool`] also one that was sent and is to go out again.)
    unsent: Option<Box<Request<Body>>>,
    source: BoxError,
}

impl UpstreamFailure {
    pub fn is_connect(&self) -> bool {
        self.connect
    }

    pub fn take_unsent(&mut self) -> Option<Request<Body>> {
        self.unsent.take().map(|b| *b)
    }
}

/// A request that was sent on a connection and got no answer.
#[derive(Debug)]
pub(crate) struct NoAnswer {
    /// The connection ended before a byte of an answer came. Applications
    /// close a connection that rests for some seconds, and when that
    /// crosses with the next request on it, they never look at the request.
    /// So one that was sent on a kept connection goes out once more, on a
    /// new one, if it may be repeated: it has no body and an idempotent
    /// method (RFC 9112, 9.3.1).
    pub(crate) unheard: bool,
    pub(crate) source: BoxError,
}

/// Whether `e` says that the connection has ended, in any of the ways the
/// other end has of closing it.
fn connection_ended(e: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    if let Some(e) = e.downcast_ref::<hyper::Error>() {
        return e.is_incomplete_message()
            || std::error::Error::source(e).is_some_and(connection_ended);
    }
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| matches!(e.kind(), BrokenPipe | ConnectionReset | UnexpectedEof))
}

/// Notes a request that goes out again. This is all that tells of it: the
/// target has not failed.
pub(crate) fn goes_again(target: &EndpointAddr, why: &dyn std::fmt::Display) {
    tracing::debug!(target = %target, error = %why, "a kept connection ended before an answer; sending the request again on a new one");
}

impl ProxyClient {
    /// How the upstream's `https://` targets are recognized.
    pub(crate) fn tls(&self) -> Option<&UpstreamTls> {
        match self {
            Self::Http1(pool) => pool.tls.as_deref(),
            Self::Http2(pool) => pool.tls.as_deref(),
        }
    }

    /// Sends `req` to `target`, returning the unboxed [`UpstreamBody`] so the
    /// proxy can wrap it in one `Box<InFlightBody>` allocation.
    ///
    /// It goes out on a kept connection, if there is one. One that is lost
    /// with it goes out once more, on a new one, if it may be repeated: see
    /// [`NoAnswer::unheard`].
    pub async fn request_upstream(
        &self,
        target: &EndpointAddr,
        req: Request<Body>,
    ) -> Result<Response<UpstreamBody>, UpstreamFailure> {
        self.request_upstream_at(target, req, Instant::now(), &mut false)
            .await
    }

    /// [`Self::request_upstream`] at `now`. `lost`: whether the request was
    /// lost with a kept connection ([`NoAnswer::unheard`]), here or at
    /// another target before. From then on it goes out on new ones only, and
    /// so once more at most: it may be the request that ends them.
    pub(crate) async fn request_upstream_at(
        &self,
        target: &EndpointAddr,
        req: Request<Body>,
        now: Instant,
        lost: &mut bool,
    ) -> Result<Response<UpstreamBody>, UpstreamFailure> {
        match self {
            Self::Http1(pool) => pool.request_upstream_at(target, req, now, lost).await,
            // Boxed: its state is several times that of the HTTP/1 path,
            // which would otherwise carry it in every request's future.
            Self::Http2(pool) => Box::pin(pool.request(target, req, lost)).await,
        }
    }

    /// Sends `req` to `target`. The request's URI is
    /// `http://<target><path>`; for HTTP/2 the `:authority` becomes the
    /// Host header instead (HTTP/2 has no Host header).
    pub async fn request(
        &self,
        target: &EndpointAddr,
        req: Request<Body>,
    ) -> Result<Response<Body>, UpstreamFailure> {
        self.request_upstream(target, req)
            .await
            .map(|r| r.map(Body::from))
    }
}

/// A client whose connection attempts give up after `connect_timeout`:
/// HTTP/1.1, or HTTP/2 (`h2`). `tls` belongs to its `https://` targets.
pub(crate) fn proxy_client(
    connect_timeout: Duration,
    h2: bool,
    tls: Option<Arc<UpstreamTls>>,
) -> ProxyClient {
    if h2 {
        return ProxyClient::Http2(H2Pool::new(connect_timeout, tls));
    }
    ProxyClient::Http1(H1Pool::with_tls(connect_timeout, tls))
}

/// How long an HTTP/1.1 connection is kept unused before it is closed.
const H1_IDLE: Duration = Duration::from_secs(90);
/// The sending side of one upstream HTTP/1.1 connection.
type H1Send = hyper::client::conn::http1::SendRequest<Body>;
type H1Conn = hyper::client::conn::http1::Connection<TokioIo<Heard>, Body>;

/// An HTTP/1.1 upstream connection driven inline by the active request task
/// (spawning a background task only on `101 Switching Protocols` upgrades),
/// eliminating per-request cross-task wakeup hops and cross-worker heap churn.
#[derive(Debug)]
struct DrivenConn {
    send: H1Send,
    conn: H1Conn,
    conn_done: bool,
    /// Checks the socket before reuse; `None`: not kept.
    watch: Option<Watch>,
}

impl DrivenConn {
    fn poll_conn(&mut self, cx: &mut Context<'_>) -> Poll<hyper::Result<()>> {
        if self.conn_done {
            return Poll::Ready(Ok(()));
        }
        let polled = Pin::new(&mut self.conn).poll(cx);
        if polled.is_ready() {
            self.conn_done = true;
        }
        polled
    }

    /// Non-blocking check that drives hyper's state machine one tick (catching
    /// idle EOFs from the backend or post-body state resets) and reports
    /// whether the connection remains open for reuse.
    fn poll_idle(&mut self) -> bool {
        if self.closed() {
            return false;
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        if self.poll_conn(&mut cx).is_ready() {
            return false;
        }
        !self.send.is_closed() && self.quiet()
    }

    fn closed(&self) -> bool {
        self.conn_done || self.send.is_closed() || self.watch.is_none()
    }

    /// [`NoAnswer::unheard`] for the last request, which failed with `e`.
    fn ended_unheard(self, e: &(dyn std::error::Error + 'static)) -> bool {
        connection_ended(e) && !self.conn.into_parts().io.inner().answered
    }

    /// Whether the socket is open and silent as the kernel sees it (see
    /// [`socket_quiet`]): hyper's own read, like any tokio read, may not
    /// see yet bytes that already arrived.
    fn quiet(&self) -> bool {
        self.watch.as_ref().is_some_and(Watch::quiet)
    }
}
/// Unused HTTP/1.1 connections kept per target across all shards, until
/// the pool sees that it closed connections it then had to open again.
const H1_MAX_IDLE: usize = 512;
/// The most the bound grows to under such demand.
const H1_MAX_IDLE_PEAK: usize = 16_384;
/// Worker-affine shards in [`H1Pool`], avoiding cross-worker lock contention,
/// `SipHasher13` hashing, and cross-thread allocator page abandonment.
const H1_SHARDS: usize = 16;
/// Soft per-shard threshold above which sibling shards are summed to enforce
/// the global [`H1_MAX_IDLE`] per-target bound.
const H1_SHARD_FAST_CAP: usize = H1_MAX_IDLE / H1_SHARDS;
/// How often closed and expired connections are dropped from the pool.
const H1_REAP_EVERY: Duration = Duration::from_secs(30);

static NEXT_POOL_SHARD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    static LOCAL_POOL_SHARD: usize =
        NEXT_POOL_SHARD.fetch_add(1, Ordering::Relaxed) % H1_SHARDS;
}

#[inline]
fn current_pool_shard() -> usize {
    LOCAL_POOL_SHARD.with(|s| *s)
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct PoolShard {
    slots: Mutex<Vec<(EndpointAddr, Vec<IdleConn>)>>,
}

impl PoolShard {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<(EndpointAddr, Vec<IdleConn>)>> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Kept-alive HTTP/1.1 connections per target, built on hyper's connection
/// API: a connection is checked out for one request and given back once
/// its response body has been read to the end (one that is not, or that
/// switched protocols, is closed instead). Connections are sharded by worker
/// thread so each Tokio worker reuses connections affine to its own heap and
/// scheduler queue before stealing from sibling shards.
#[derive(Debug)]
pub struct H1Pool {
    connect_timeout: Duration,
    tls: Option<Arc<UpstreamTls>>,
    shards: [PoolShard; H1_SHARDS],
    /// The current bound on unused connections per target: [`H1_MAX_IDLE`],
    /// raised while requests arrive in waves larger than it (every answer
    /// of a wave gives its connection back before the next wave asks for
    /// one: with a fixed bound the excess is closed and opened again, wave
    /// after wave) and lowered again when that stops.
    idle_cap: AtomicUsize,
    /// Connections closed for the bound and not yet missed.
    closed_for_cap: AtomicUsize,
    /// The bound grew since the last reap.
    cap_grew: AtomicBool,
}

/// An upstream connection held by the gateway's own exchange
/// (`crate::http1_upstream`): the socket and what was read from it.
struct RawConn {
    io: UpstreamIo,
    buf: bytes::BytesMut,
    out: Vec<u8>,
    /// What a read for a response head asks for: sized to the heads this
    /// upstream has sent.
    want: usize,
}

// By hand: `out` holds the request head last sent (cookies, credentials)
// and `buf` response bytes; only their sizes are shown.
impl std::fmt::Debug for RawConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawConn")
            .field("buf_len", &self.buf.len())
            .field("out_len", &self.out.len())
            .field("want", &self.want)
            .finish_non_exhaustive()
    }
}

impl RawConn {
    fn new(io: UpstreamIo) -> Box<Self> {
        Box::new(Self {
            io,
            buf: bytes::BytesMut::new(),
            out: Vec::new(),
            want: 1024,
        })
    }

    /// Whether an idle connection is still open and silent: a closed one,
    /// or one that sent bytes nobody asked for, is not used again.
    fn idle_ok(&mut self) -> bool {
        self.buf.is_empty() && self.io.quiet()
    }

    /// Sends the request head in `out` and reads the response's head.
    async fn round_trip(
        &mut self,
        head_request: bool,
    ) -> Result<crate::http1_upstream::Head, NoAnswer> {
        let sent = {
            let Self { io, out, .. } = self;
            match tokio::io::AsyncWriteExt::write_all(io, out).await {
                // TLS may still hold the end of it; a socket has nothing to do.
                Ok(()) => tokio::io::AsyncWriteExt::flush(io).await,
                failed => failed,
            }
        };
        // Whether a read found the connection's end.
        let end = |read: &std::io::Result<usize>| match read {
            Ok(n) => *n == 0,
            Err(e) => connection_ended(e),
        };
        if let Err(e) = sent {
            // It may have been answered all the same: only a read tells.
            let unheard = connection_ended(&e) && end(&self.fill().await);
            let source = e.into();
            return Err(NoAnswer { unheard, source });
        }
        let mut heard = false;
        loop {
            let had = self.buf.len();
            // (Nothing of this is held while more is awaited.)
            match crate::http1_upstream::parse_response(&mut self.buf, head_request) {
                Ok(Some(head)) => {
                    self.want = crate::http1_server::read_size_after(had - self.buf.len());
                    return Ok(head);
                }
                Ok(None) => {}
                Err(e) => {
                    let source = e.into();
                    return Err(NoAnswer {
                        unheard: false,
                        source,
                    });
                }
            }
            let read = self.fill().await;
            if matches!(read, Ok(n) if n > 0) {
                heard = true;
                continue;
            }
            let unheard = !heard && end(&read);
            let source = match read {
                Ok(_) => crate::http1_upstream::Invalid::Incomplete.into(),
                Err(e) => e.into(),
            };
            return Err(NoAnswer { unheard, source });
        }
    }

    /// Reads as much more as a response head is expected to need; 0 at the
    /// end of the stream.
    fn fill(&mut self) -> impl Future<Output = std::io::Result<usize>> {
        let want = self.want;
        std::future::poll_fn(move |cx| self.poll_fill(cx, want))
    }

    /// The request sent last, made anew from its head in `out`.
    fn request_again(self) -> Option<Request<Body>> {
        crate::http1_upstream::decode_request(self.out).map(|r| r.map(|()| empty()))
    }

    /// Reads more into `buf`; 0 at the end of the stream.
    fn poll_fill(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<std::io::Result<usize>> {
        self.buf.reserve(want);
        let read = std::pin::pin!(tokio::io::AsyncReadExt::read_buf(
            &mut self.io,
            &mut self.buf
        ));
        read.poll(cx)
    }
}

/// A kept upstream connection: hyper's, or the gateway's own.
#[derive(Debug)]
enum Pooled {
    Hyper(Box<DrivenConn>),
    Raw(Box<RawConn>),
}

impl Pooled {
    fn closed(&self) -> bool {
        match self {
            Self::Hyper(d) => d.closed(),
            Self::Raw(_) => false,
        }
    }

    fn poll_idle(&mut self) -> bool {
        match self {
            Self::Hyper(d) => d.poll_idle(),
            Self::Raw(r) => r.idle_ok(),
        }
    }
}

#[derive(Debug)]
struct IdleConn {
    driven: Pooled,
    since: Instant,
}

impl IdleConn {
    #[inline]
    fn usable_fast(&self, now: Instant) -> bool {
        !self.driven.closed() && now.saturating_duration_since(self.since) < H1_IDLE
    }

    fn usable_reap(&mut self, now: Instant) -> bool {
        if !(self.usable_fast(now) && self.driven.poll_idle()) {
            return false;
        }
        // Nothing but the socket is kept for a connection that rests.
        if let Pooled::Raw(r) = &mut self.driven {
            r.buf = bytes::BytesMut::new();
            r.out = Vec::new();
        }
        true
    }
}

impl H1Pool {
    #[cfg(test)]
    fn new(connect_timeout: Duration) -> Arc<Self> {
        Self::with_tls(connect_timeout, None)
    }

    fn with_tls(connect_timeout: Duration, tls: Option<Arc<UpstreamTls>>) -> Arc<Self> {
        let pool = Arc::new(Self {
            connect_timeout,
            tls,
            shards: std::array::from_fn(|_| PoolShard::default()),
            idle_cap: AtomicUsize::new(H1_MAX_IDLE),
            closed_for_cap: AtomicUsize::new(0),
            cap_grew: AtomicBool::new(false),
        });
        // Closes connections nobody asks for again (a target that left the
        // configuration, say); checkout skips expired ones meanwhile.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&pool);
            rt.spawn(async move {
                let mut tick = tokio::time::interval(H1_REAP_EVERY);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(pool) = weak.upgrade() else { return };
                    pool.reap();
                }
            });
        }
        pool
    }

    /// A connection was closed only because of the bound.
    fn closed_for_cap(&self) {
        // Bounded: only "some were closed lately" matters.
        if self.closed_for_cap.load(Ordering::Relaxed) < H1_MAX_IDLE_PEAK {
            self.closed_for_cap.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// No unused connection was there. If one was closed for the bound
    /// before, the bound was too low for this load: it grows by one.
    fn missed(&self) {
        let took = self
            .closed_for_cap
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok();
        if took {
            let _ = self
                .idle_cap
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    (c < H1_MAX_IDLE_PEAK).then_some(c + 1)
                });
            self.cap_grew.store(true, Ordering::Relaxed);
        }
    }

    fn reap(&self) {
        // A bound that did not have to grow since the last reap gives half
        // of its excess back; the idle timeout closes the connections.
        if !self.cap_grew.swap(false, Ordering::Relaxed) {
            self.closed_for_cap.store(0, Ordering::Relaxed);
            let _ = self
                .idle_cap
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    (c > H1_MAX_IDLE).then(|| H1_MAX_IDLE + (c - H1_MAX_IDLE) / 2)
                });
        }
        let now = Instant::now();
        for shard in &self.shards {
            shard.lock().retain_mut(|(_, list)| {
                list.retain_mut(|c| c.usable_reap(now));
                !list.is_empty()
            });
        }
    }

    fn pop_from_slots(
        slots: &mut [(EndpointAddr, Vec<IdleConn>)],
        target: &EndpointAddr,
        now: Instant,
    ) -> Option<Pooled> {
        let (_, list) = slots.iter_mut().find(|(k, _)| k == target)?;
        while let Some(c) = list.pop() {
            if c.usable_fast(now) {
                return Some(c.driven);
            }
        }
        None
    }

    #[cfg(test)]
    fn checkout(&self, target: &EndpointAddr) -> Option<Pooled> {
        self.checkout_at(target, Instant::now())
    }

    /// The most recently used open connection to `target`, preferring the
    /// current worker thread's shard before stealing from sibling shards.
    fn checkout_at(&self, target: &EndpointAddr, now: Instant) -> Option<Pooled> {
        let found = self.pop_idle(target, now);
        if found.is_none() {
            self.missed();
        }
        found
    }

    /// [`Self::checkout_at`] without noting a miss.
    fn pop_idle(&self, target: &EndpointAddr, now: Instant) -> Option<Pooled> {
        let home = current_pool_shard();
        if let Some(driven) = Self::pop_from_slots(&mut self.shards[home].lock(), target, now) {
            return Some(driven);
        }
        for offset in 1..H1_SHARDS {
            let s = &self.shards[(home + offset) % H1_SHARDS];
            if let Ok(mut slots) = s.slots.try_lock()
                && let Some(driven) = Self::pop_from_slots(&mut slots, target, now)
            {
                return Some(driven);
            }
        }
        None
    }

    /// A kept connection of the gateway's own exchange to `target`, for a
    /// caller that runs the exchange itself. `None` when there is none to
    /// take without connecting: nothing was counted as a miss, and the
    /// request then goes through [`Self::request_upstream_at`] as if this
    /// had not been asked.
    fn lease(self: &Arc<Self>, target: &EndpointAddr, now: Instant) -> Option<RawLease> {
        let home = current_pool_shard();
        loop {
            // The shards in `pop_idle`'s order. The first connection it
            // would hand out decides: one of hyper's ends the search, left
            // where and as it is for the request to find.
            let mut found = Self::pop_raw_from_slots(&mut self.shards[home].lock(), target, now);
            for offset in 1..H1_SHARDS {
                if found.is_some() {
                    break;
                }
                let s = &self.shards[(home + offset) % H1_SHARDS];
                if let Ok(mut slots) = s.slots.try_lock() {
                    found = Self::pop_raw_from_slots(&mut slots, target, now);
                }
            }
            let mut raw = found??;
            // Closed meanwhile, as in `request_upstream_at`: the next.
            if raw.idle_ok() {
                return Some(RawLease(RawBack {
                    pool: self.clone(),
                    target: target.clone(),
                    raw,
                }));
            }
        }
    }

    /// [`Self::pop_from_slots`] for a connection of the gateway's own
    /// exchange only. `None`: no usable connection here. `Some(None)`: the
    /// one that would be handed out is hyper's; it was not touched (same
    /// place in the list, same idle age).
    fn pop_raw_from_slots(
        slots: &mut [(EndpointAddr, Vec<IdleConn>)],
        target: &EndpointAddr,
        now: Instant,
    ) -> Option<Option<Box<RawConn>>> {
        let (_, list) = slots.iter_mut().find(|(k, _)| k == target)?;
        loop {
            let top = list.last()?;
            if top.usable_fast(now) && matches!(top.driven, Pooled::Hyper(_)) {
                return Some(None);
            }
            // Unusable ones are dropped, as `pop_from_slots` drops them.
            if let Some(IdleConn {
                driven: Pooled::Raw(raw),
                ..
            }) = list.pop().filter(|c| c.usable_fast(now))
            {
                return Some(Some(raw));
            }
        }
    }

    fn other_shards_count(&self, skip: usize, target: &EndpointAddr) -> usize {
        let mut total = 0;
        for (idx, shard) in self.shards.iter().enumerate() {
            if idx == skip {
                continue;
            }
            let slots = shard.lock();
            if let Some((_, list)) = slots.iter().find(|(k, _)| k == target) {
                total += list.len();
            }
        }
        total
    }

    fn give_back(&self, target: &EndpointAddr, driven: Pooled) {
        if driven.closed() {
            return;
        }
        let now = Instant::now();
        let cap = self.idle_cap.load(Ordering::Relaxed);
        let home = current_pool_shard();
        let mut slots = self.shards[home].lock();
        if let Some((_, list)) = slots.iter_mut().find(|(k, _)| k == target) {
            if list.len() >= cap {
                drop(slots);
                self.closed_for_cap();
                return;
            }
            if list.len() >= H1_SHARD_FAST_CAP {
                let local_len = list.len();
                drop(slots);
                let others = self.other_shards_count(home, target);
                if local_len + others >= cap {
                    self.closed_for_cap();
                    return;
                }
                let mut slots = self.shards[home].lock();
                if let Some((_, list)) = slots.iter_mut().find(|(k, _)| k == target) {
                    if list.len() + others < cap {
                        list.push(IdleConn { driven, since: now });
                    } else {
                        drop(slots);
                        self.closed_for_cap();
                    }
                } else if others < cap {
                    slots.push((target.clone(), vec![IdleConn { driven, since: now }]));
                } else {
                    drop(slots);
                    self.closed_for_cap();
                }
                return;
            }
            list.push(IdleConn { driven, since: now });
        } else {
            if slots.len() >= 64 {
                slots.retain(|(_, l)| !l.is_empty());
            }
            let mut list = Vec::with_capacity(16);
            list.push(IdleConn { driven, since: now });
            slots.push((target.clone(), list));
        }
    }

    #[cfg(test)]
    fn idle_len(&self, target: &EndpointAddr) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.lock()
                    .iter()
                    .find(|(k, _)| k == target)
                    .map_or(0, |(_, l)| l.len())
            })
            .sum()
    }

    /// Whether a kept connection to `target` has bytes waiting in its
    /// socket, asked with std's `peek` on a second descriptor: neither
    /// tokio nor [`socket_quiet`] is involved.
    #[cfg(test)]
    fn kept_holds_bytes(&self, target: &EndpointAddr) -> bool {
        use std::os::fd::AsFd;
        self.shards.iter().any(|s| {
            s.lock()
                .iter()
                .filter(|(k, _)| k == target)
                .flat_map(|(_, list)| list)
                .any(|c| {
                    let fd = match &c.driven {
                        Pooled::Raw(r) => match &r.io {
                            UpstreamIo::Tcp(s) => s.inner().as_fd().try_clone_to_owned(),
                            _ => return false,
                        },
                        Pooled::Hyper(d) => match &d.watch {
                            Some(Watch::Socket(fd)) => fd.try_clone(),
                            _ => return false,
                        },
                    };
                    let socket = std::net::TcpStream::from(fd.expect("dup"));
                    matches!(socket.peek(&mut [0u8; 1]), Ok(n) if n > 0)
                })
        })
    }

    #[cfg(test)]
    fn is_all_empty(&self) -> bool {
        self.shards.iter().all(|s| s.lock().is_empty())
    }

    #[cfg(test)]
    fn age_first(&self, target: &EndpointAddr, since: Instant) {
        for s in &self.shards {
            let mut slots = s.lock();
            if let Some((_, list)) = slots.iter_mut().find(|(k, _)| k == target)
                && let Some(first) = list.first_mut()
            {
                first.since = since;
                return;
            }
        }
        panic!("target not kept in pool");
    }

    async fn dial(&self, target: &EndpointAddr) -> std::io::Result<UpstreamIo> {
        let tls = self.tls.as_deref();
        connect_endpoint(target, self.connect_timeout, tls, Purpose::Requests).await
    }

    async fn connect_io(&self, target: &EndpointAddr) -> Result<UpstreamIo, UpstreamFailure> {
        self.dial(target).await.map_err(|e| UpstreamFailure {
            connect: true,
            unsent: None,
            source: e.into(),
        })
    }

    /// A hyper connection on `io`.
    async fn handshake(io: UpstreamIo) -> Result<Box<DrivenConn>, UpstreamFailure> {
        let watch = io.watch();
        let (send, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(Heard::new(io))
            .await
            .map_err(|e| UpstreamFailure {
                connect: true,
                unsent: None,
                source: e.into(),
            })?;
        Ok(Box::new(DrivenConn {
            send,
            conn,
            conn_done: false,
            watch,
        }))
    }

    /// The gateway's own exchange (`crate::http1_upstream`) for a request without a
    /// body on `raw`: the head is written, the response head read. `again`:
    /// a request that is lost with the connection ([`NoAnswer::unheard`])
    /// goes out once more, and comes back in the failure for that.
    async fn exchange_raw(
        self: &Arc<Self>,
        mut raw: Box<RawConn>,
        target: &EndpointAddr,
        req: Request<Body>,
        again: bool,
    ) -> Result<Response<UpstreamBody>, UpstreamFailure> {
        let head_request = req.method() == http::Method::HEAD;
        raw.out.clear();
        crate::http1_upstream::encode_request(&mut raw.out, &req);
        // Not kept while its answer is awaited: what was written is enough
        // to make it anew.
        drop(req);
        match raw.round_trip(head_request).await {
            Ok(head) => {
                let back = RawBack {
                    pool: self.clone(),
                    target: target.clone(),
                    raw,
                };
                Ok(back.into_response(head))
            }
            Err(NoAnswer { unheard, source }) => {
                let lost = (again && unheard).then(|| raw.request_again());
                Err(UpstreamFailure {
                    connect: false,
                    unsent: lost.flatten().map(Box::new),
                    source,
                })
            }
        }
    }

    /// Sends `req` (URI `http://<target><path>`, sent in origin form) on a
    /// kept connection or a new one. A request a kept connection could not
    /// take (it closed meanwhile; nothing was sent) goes to the next one,
    /// and to a new connection at the end.
    #[cfg(test)]
    async fn request(
        self: &Arc<Self>,
        target: &EndpointAddr,
        req: Request<Body>,
    ) -> Result<Response<Body>, UpstreamFailure> {
        self.request_upstream_at(target, req, Instant::now(), &mut false)
            .await
            .map(|r| r.map(Body::from))
    }

    async fn request_upgrade(
        &self,
        target: &EndpointAddr,
        req: Request<Body>,
    ) -> Result<Response<UpstreamBody>, UpstreamFailure> {
        let io = match self.dial(target).await {
            Ok(io) => io,
            Err(e) => {
                return Err(UpstreamFailure {
                    connect: true,
                    unsent: Some(Box::new(req)),
                    source: e.into(),
                });
            }
        };
        let (io, tunnel) = Heard::until_tunnel(io);
        let (mut send, conn) = match hyper::client::conn::http1::Builder::new()
            .handshake(io)
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                return Err(UpstreamFailure {
                    connect: true,
                    unsent: Some(Box::new(req)),
                    source: e.into(),
                });
            }
        };
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let resp = send
            .try_send_request(req)
            .await
            .map_err(|e| UpstreamFailure {
                connect: false,
                unsent: None,
                source: e.into_error().into(),
            })?;
        if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            tunnel.store(true, Ordering::Release);
        }
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| send.poll_ready(cx)).await;
        });
        Ok(resp.map(UpstreamBody::Incoming))
    }

    /// See [`ProxyClient::request_upstream_at`].
    async fn request_upstream_at(
        self: &Arc<Self>,
        target: &EndpointAddr,
        mut req: Request<Body>,
        now: Instant,
        lost: &mut bool,
    ) -> Result<Response<UpstreamBody>, UpstreamFailure> {
        request_target_form(&mut req);
        // Upgrade requests (`Upgrade: websocket`, ...) may switch protocols
        // (101), which requires hyper's `with_upgrades()` driver and turns the
        // socket into a raw tunnel that is never pooled again.
        if req.headers().contains_key(http::header::UPGRADE) {
            return Box::pin(self.request_upgrade(target, req)).await;
        }
        // A request body still being sent when the response has ended
        // keeps the connection busy: it is not given back then.
        let sent = (!http_body::Body::is_end_stream(req.body())).then(|| {
            let done = Arc::new(AtomicBool::new(false));
            let body = std::mem::replace(req.body_mut(), empty());
            *req.body_mut() = Body::wrap(SendTracked {
                inner: body,
                done: done.clone(),
            });
            done
        });
        // A request without a body, of the plainest shape, goes out by the
        // gateway's own exchange when that is on.
        let own = sent.is_none()
            && crate::http1_server::client_enabled()
            && crate::http1_upstream::sends(&req);
        let repeatable = sent.is_none() && req.method().is_idempotent();
        loop {
            // Lost once, it goes out on a new one: the others that are kept
            // may be closing as well.
            let found = if *lost {
                None
            } else {
                self.checkout_at(target, now)
            };
            let (pooled, kept) = match found {
                Some(p) => (p, true),
                None => match Box::pin(self.connect_io(target)).await {
                    Ok(io) => (Pooled::Raw(RawConn::new(io)), false),
                    Err(mut e) => {
                        e.unsent = Some(Box::new(req));
                        return Err(e);
                    }
                },
            };
            // Whether it goes out again when it is lost with this one.
            let again = kept && repeatable;
            let mut reused = kept;
            let mut driven = match pooled {
                Pooled::Hyper(d) => d,
                Pooled::Raw(mut raw) => {
                    if kept && !raw.idle_ok() {
                        continue;
                    }
                    if own {
                        match Box::pin(self.exchange_raw(raw, target, req, again)).await {
                            Err(UpstreamFailure {
                                unsent: Some(once_more),
                                source,
                                ..
                            }) => {
                                goes_again(target, &source);
                                req = *once_more;
                                *lost = true;
                                continue;
                            }
                            done => return done,
                        }
                    }
                    // hyper takes the connection over, as a new one.
                    reused = false;
                    match Self::handshake(raw.io).await {
                        Ok(d) => d,
                        Err(mut e) => {
                            e.unsent = Some(Box::new(req));
                            return Err(e);
                        }
                    }
                }
            };
            if reused {
                // Bytes nobody asked for would be read as this request's
                // answer.
                if !driven.quiet() {
                    continue;
                }
                let ready = std::future::poll_fn(|cx| match driven.poll_conn(cx) {
                    Poll::Ready(_) => Poll::Ready(Err(())),
                    Poll::Pending => driven.send.poll_ready(cx).map_err(|_| ()),
                })
                .await;
                if ready.is_err() {
                    continue;
                }
            }
            // hyper keeps what it has sent.
            let spare = again.then(|| Box::new(same_again(&req)));
            let mut fut = std::pin::pin!(driven.send.try_send_request(req));
            let outcome = std::future::poll_fn(|cx| {
                if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                    return Poll::Ready(Ok(res));
                }
                match driven.poll_conn(cx) {
                    Poll::Pending => fut.as_mut().poll(cx).map(Ok),
                    Poll::Ready(Ok(())) => match fut.as_mut().poll(cx) {
                        Poll::Ready(res) => Poll::Ready(Ok(res)),
                        Poll::Pending => Poll::Ready(Err(BoxError::from(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "upstream closed before response",
                        )))),
                    },
                    Poll::Ready(Err(e)) => match fut.as_mut().poll(cx) {
                        Poll::Ready(res) => Poll::Ready(Ok(res)),
                        Poll::Pending => Poll::Ready(Err(BoxError::from(e))),
                    },
                }
            })
            .await;
            let source: BoxError = match outcome {
                Ok(Ok(resp)) => return Ok(self.attach(resp, target, driven, sent)),
                Ok(Err(mut e)) => match e.take_message() {
                    Some(unsent) if kept => {
                        req = unsent;
                        continue;
                    }
                    _ => e.into_error().into(),
                },
                Err(source) => source,
            };
            let Some(once_more) = spare.filter(|_| driven.ended_unheard(&*source)) else {
                return Err(UpstreamFailure {
                    connect: false,
                    unsent: None,
                    source,
                });
            };
            goes_again(target, &source);
            req = *once_more;
            *lost = true;
        }
    }

    fn attach(
        self: &Arc<Self>,
        resp: Response<Incoming>,
        target: &EndpointAddr,
        driven: Box<DrivenConn>,
        sent: Option<Arc<AtomicBool>>,
    ) -> Response<UpstreamBody> {
        if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            // The connection becomes the tunnel: never pooled again. Spawn
            // the upgrade driver so hyper hands over the raw IO stream.
            tokio::spawn(async move {
                let DrivenConn {
                    mut send,
                    conn,
                    mut conn_done,
                    watch,
                } = *driven;
                // The tunnel's end closes the socket: no second descriptor
                // may hold it open.
                drop(watch);
                let mut conn = conn.with_upgrades();
                let _ = std::future::poll_fn(|cx| {
                    if !conn_done && Pin::new(&mut conn).poll(cx).is_ready() {
                        conn_done = true;
                    }
                    send.poll_ready(cx)
                })
                .await;
                if !conn_done {
                    let _ = conn.await;
                }
            });
            return resp.map(UpstreamBody::Incoming);
        }
        let back = GiveBack {
            pool: self.clone(),
            target: target.clone(),
            driven,
            sent,
        };
        resp.map(|inner| {
            UpstreamBody::Returning(Returning {
                inner,
                back: Some(back),
                pending_frame: None,
                pending_err: None,
                unflushed_data: false,
                ended: false,
            })
        })
    }
}

/// A second request like `req`, which has no body.
fn same_again(req: &Request<Body>) -> Request<Body> {
    let mut again = Request::new(empty());
    *again.method_mut() = req.method().clone();
    *again.uri_mut() = req.uri().clone();
    *again.version_mut() = req.version();
    *again.headers_mut() = req.headers().clone();
    again
}

/// The request target hyper-util's client sent: authority form for
/// CONNECT, origin form (`/path?query`) otherwise.
fn request_target_form(req: &mut Request<Body>) {
    if req.method() != http::Method::CONNECT
        && req.uri().scheme().is_none()
        && req.uri().authority().is_none()
    {
        return;
    }
    let mut parts = http::uri::Parts::default();
    if req.method() == http::Method::CONNECT {
        parts.authority = req.uri().authority().cloned();
    } else {
        match req.uri().path_and_query() {
            Some(pq) if pq.as_str() != "/" => parts.path_and_query = Some(pq.clone()),
            _ => {
                *req.uri_mut() = http::Uri::default();
                return;
            }
        }
    }
    if let Ok(uri) = http::Uri::from_parts(parts) {
        *req.uri_mut() = uri;
    }
}

#[derive(Debug)]
struct GiveBack {
    pool: Arc<H1Pool>,
    target: EndpointAddr,
    driven: Box<DrivenConn>,
    /// Set once the request body has been sent; `None` for a request
    /// without one.
    sent: Option<Arc<AtomicBool>>,
}

/// A request body that records when it has been sent in full.
#[derive(Debug)]
struct SendTracked {
    inner: Body,
    done: Arc<AtomicBool>,
}

impl http_body::Body for SendTracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        // hyper stops polling a body that says it has ended, so the end
        // is seen here as well as at `None`.
        if matches!(polled, Poll::Ready(None))
            || (matches!(polled, Poll::Ready(Some(Ok(_)))) && self.inner.is_end_stream())
        {
            self.done.store(true, Ordering::Release);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Maximum coalesced chunk size when multiple small upstream frames are
/// already buffered in memory from the same socket read.
const COALESCE_CAP: usize = 32 * 1024;

/// An upstream response body that gives its connection back to the pool
/// once it has been read to the end. Dropped before that (the client went
/// away, an error), it closes the connection: the rest of the body would
/// still be on it.
#[derive(Debug)]
pub struct Returning {
    inner: Incoming,
    back: Option<GiveBack>,
    pending_frame: Option<http_body::Frame<Bytes>>,
    pending_err: Option<BoxError>,
    unflushed_data: bool,
    ended: bool,
}

/// Where a connection of the gateway's own exchange goes back to.
#[derive(Debug)]
struct RawBack {
    pool: Arc<H1Pool>,
    target: EndpointAddr,
    raw: Box<RawConn>,
}

impl RawBack {
    /// The response whose head was read from the connection: its body
    /// reads the rest and then gives the connection back.
    fn into_response(self, head: crate::http1_upstream::Head) -> Response<UpstreamBody> {
        let mut body = FastBody {
            decoder: head.body,
            keep: head.keep,
            back: Some(self),
            unflushed: false,
            pending_err: None,
        };
        let done = body.decoder.is_done();
        if done {
            body.finish();
        }
        head.response.map(|()| {
            if done {
                UpstreamBody::Empty
            } else {
                UpstreamBody::Fast(body)
            }
        })
    }
}

/// A kept connection of the gateway's own exchange, taken for one request
/// by a caller that runs the exchange itself (`crate::http1_flat`). Dropped
/// before [`Self::into_response`], it closes the connection.
pub(crate) struct RawLease(RawBack);

// By hand: the connection's buffers hold a request head; see `RawConn`.
impl std::fmt::Debug for RawLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawLease")
            .field("target", &self.0.target)
            .finish_non_exhaustive()
    }
}

impl RawLease {
    /// Writes the head of `req` into the connection's buffer.
    pub(crate) fn encode<B>(&mut self, req: &Request<B>) {
        self.0.raw.out.clear();
        crate::http1_upstream::encode_request(&mut self.0.raw.out, req);
    }

    /// Sends what [`Self::encode`] wrote and reads the response's head.
    pub(crate) async fn round_trip(
        &mut self,
        head_request: bool,
    ) -> Result<crate::http1_upstream::Head, NoAnswer> {
        self.0.raw.round_trip(head_request).await
    }

    /// What [`Self::encode`] wrote, as a request to be sent again. The
    /// connection is closed.
    pub(crate) fn request_again(self) -> Option<Request<Body>> {
        self.0.raw.request_again()
    }

    /// The response, as [`H1Pool::request_upstream_at`] returns it.
    pub(crate) fn into_response(self, head: crate::http1_upstream::Head) -> Response<UpstreamBody> {
        self.0.into_response(head)
    }
}

impl ProxyClient {
    /// A kept connection to `target` for a request of the shape the
    /// gateway's own exchange sends, when that exchange is on and such a
    /// connection is there; see [`H1Pool::lease`].
    pub(crate) fn lease(&self, target: &EndpointAddr, now: Instant) -> Option<RawLease> {
        match self {
            Self::Http1(pool) if crate::http1_server::client_enabled() => pool.lease(target, now),
            _ => None,
        }
    }
}

/// An upstream response body read by the gateway's own exchange. Read to
/// its end, it gives the connection back to the pool when the response
/// allowed that and nothing came after it; dropped before, or broken, it
/// closes the connection.
#[derive(Debug)]
pub struct FastBody {
    decoder: crate::http1_upstream::Decoder,
    keep: bool,
    back: Option<RawBack>,
    /// A piece was handed out and nothing has waited since: it may not
    /// have reached the client yet.
    unflushed: bool,
    /// A failure held back until the pieces before it were sent.
    pending_err: Option<BoxError>,
}

impl FastBody {
    /// The body is broken: the connection is not used again. Pieces
    /// already handed out are let through to the client first, as
    /// [`Returning`] does.
    fn fail(
        &mut self,
        err: BoxError,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        self.back = None;
        if self.unflushed {
            self.unflushed = false;
            self.pending_err = Some(err);
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Some(Err(err)))
        }
    }

    fn finish(&mut self) {
        if let Some(b) = self.back.take()
            && self.keep
            && b.raw.buf.is_empty()
        {
            b.pool.give_back(&b.target, Pooled::Raw(b.raw));
        }
    }
}

impl http_body::Body for FastBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        use crate::http1_upstream::Decoded;
        let this = self.get_mut();
        if let Some(err) = this.pending_err.take() {
            return this.fail(err, cx);
        }
        loop {
            let Some(back) = this.back.as_mut() else {
                return Poll::Ready(None);
            };
            match this.decoder.decode(&mut back.raw.buf) {
                Ok(Decoded::Data(data)) => {
                    if this.decoder.is_done() {
                        this.finish();
                    }
                    this.unflushed = true;
                    return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
                }
                Ok(Decoded::End) => {
                    this.finish();
                    return Poll::Ready(None);
                }
                Ok(Decoded::More) => {}
                Err(e) => return this.fail(e.into(), cx),
            }
            let want = match this.decoder.remaining() {
                Some(n) if n <= 4096 => 4096,
                _ => 16 * 1024,
            };
            let filled = match back.raw.poll_fill(cx, want) {
                Poll::Ready(r) => r,
                Poll::Pending => {
                    this.unflushed = false;
                    return Poll::Pending;
                }
            };
            match filled {
                Ok(0) => {
                    // The end of the connection: the end of a body that
                    // ran until then, a broken response otherwise.
                    return match this.decoder.end_of_stream() {
                        Ok(()) => {
                            this.back = None;
                            Poll::Ready(None)
                        }
                        Err(e) => this.fail(e.into(), cx),
                    };
                }
                Ok(_) => {}
                Err(e) => return this.fail(e.into(), cx),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.back.is_none() && self.pending_err.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self.decoder.remaining() {
            Some(n) => http_body::SizeHint::with_exact(n),
            None => http_body::SizeHint::default(),
        }
    }
}

impl Returning {
    fn give_back(&mut self) {
        if let Some(b) = self.back.take()
            && b.sent.as_ref().is_none_or(|d| d.load(Ordering::Acquire))
        {
            b.pool.give_back(&b.target, Pooled::Hyper(b.driven));
        }
    }

    fn fail(
        &mut self,
        err: BoxError,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        // A broken body leaves the connection in an unknown state.
        self.back = None;
        if self.unflushed_data {
            // Let hyper flush already-yielded status/body bytes before closing
            // the client socket on the mid-stream error.
            self.unflushed_data = false;
            self.pending_err = Some(err);
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Some(Err(err)))
        }
    }

    /// Polls one more frame ONLY if it is already buffered in `inner` or in
    /// `driven`'s read buffer without blocking.
    fn poll_next_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Ok(f))) => return Poll::Ready(Some(Ok(f))),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into()))),
                Poll::Pending => {
                    let Some(b) = self.back.as_mut() else {
                        return Poll::Pending;
                    };
                    if b.driven.conn_done {
                        return Poll::Pending;
                    }
                    match b.driven.poll_conn(cx) {
                        Poll::Pending => {
                            return Pin::new(&mut self.inner)
                                .poll_frame(cx)
                                .map_err(BoxError::from);
                        }
                        Poll::Ready(Ok(())) => continue,
                        // The body knows whether it is whole: hyper told it
                        // of the error if not. An application may answer an
                        // upload early and close, and the connection then
                        // fails after a complete answer.
                        Poll::Ready(Err(e)) => {
                            return match Pin::new(&mut self.inner).poll_frame(cx) {
                                Poll::Ready(frame) => {
                                    Poll::Ready(frame.map(|f| f.map_err(BoxError::from)))
                                }
                                Poll::Pending => Poll::Ready(Some(Err(e.into()))),
                            };
                        }
                    }
                }
            }
        }
    }

    /// Coalesces back-to-back small data frames that are already available
    /// without waiting, turning multi-chunk bursts (e.g. 8 x 1 KiB chunked
    /// responses) into a single `writev` syscall while flushing immediately as
    /// soon as the stream pauses (`Poll::Pending`).
    fn coalesce_ready(
        &mut self,
        first: http_body::Frame<Bytes>,
        cx: &mut Context<'_>,
    ) -> http_body::Frame<Bytes> {
        if self.ended
            || self.pending_err.is_some()
            || self.inner.is_end_stream()
            || first.data_ref().is_none_or(|d| d.len() >= COALESCE_CAP)
        {
            return first;
        }
        let first_bytes = match first.into_data() {
            Ok(b) => b,
            Err(other) => return other,
        };
        let mut buf: Option<BytesMut> = None;
        loop {
            let cur_len = buf.as_ref().map_or(first_bytes.len(), BytesMut::len);
            if cur_len >= COALESCE_CAP || self.pending_err.is_some() || self.inner.is_end_stream() {
                break;
            }
            match self.poll_next_ready(cx) {
                Poll::Pending => break,
                Poll::Ready(None) => {
                    self.ended = true;
                    self.give_back();
                    break;
                }
                Poll::Ready(Some(Err(e))) => {
                    self.back = None;
                    self.pending_err = Some(e);
                    break;
                }
                Poll::Ready(Some(Ok(next))) => match next.into_data() {
                    Ok(more) => {
                        let b = buf.get_or_insert_with(|| {
                            let mut m = BytesMut::with_capacity(
                                (first_bytes.len() + more.len()).max(8 * 1024),
                            );
                            m.extend_from_slice(&first_bytes);
                            m
                        });
                        b.extend_from_slice(&more);
                    }
                    Err(trailers) => {
                        self.pending_frame = Some(trailers);
                        break;
                    }
                },
            }
        }
        match buf {
            Some(b) => http_body::Frame::data(b.freeze()),
            None => http_body::Frame::data(first_bytes),
        }
    }
}

impl http_body::Body for Returning {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if let Some(frame) = this.pending_frame.take() {
            this.unflushed_data = true;
            return Poll::Ready(Some(Ok(frame)));
        }
        if let Some(err) = this.pending_err.take() {
            return this.fail(err, cx);
        }
        if this.ended {
            return Poll::Ready(None);
        }
        match this.poll_next_ready(cx) {
            Poll::Pending => {
                this.unflushed_data = false;
                Poll::Pending
            }
            Poll::Ready(None) => {
                this.ended = true;
                this.give_back();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => this.fail(e, cx),
            Poll::Ready(Some(Ok(f))) => {
                let coalesced = this.coalesce_ready(f, cx);
                this.unflushed_data = true;
                Poll::Ready(Some(Ok(coalesced)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending_frame.is_none()
            && self.pending_err.is_none()
            && (self.ended || self.inner.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Returning {
    fn drop(&mut self) {
        // hyper stops polling a body that says it has ended, so a body
        // read to its length ends here rather than in `poll_frame`.
        if self.ended || http_body::Body::is_end_stream(&self.inner) {
            self.give_back();
        }
    }
}

/// HTTP/2 connections per target. Each carries one request at a time and is
/// kept for the next one, as HTTP/1.1 connections are.
///
/// Requests on one connection would share more than a socket: the room for
/// what has arrived and was not read, the number of requests the target
/// takes on it, what either end puts up with before it hangs up, and its
/// end. One client that leaves its answers unread, or keeps enough of them
/// open, would hold up everybody else's.
#[derive(Debug)]
pub struct H2Pool {
    connect_timeout: Duration,
    tls: Option<Arc<UpstreamTls>>,
    idle: Mutex<HashMap<EndpointAddr, Vec<IdleH2>>>,
}

#[derive(Debug)]
struct IdleH2 {
    conn: H2Conn,
    since: Instant,
}

impl IdleH2 {
    fn usable(&self, now: Instant) -> bool {
        !self.conn.send.is_closed() && now.saturating_duration_since(self.since) < H2_IDLE
    }
}

/// An HTTP/2 connection of the pool.
#[derive(Debug)]
struct H2Conn {
    send: SendRequest<Body>,
    room: Room,
    /// Goes with whoever has the connection, and the connection with it
    /// ([`run_together`]).
    _held: oneshot::Sender<std::convert::Infallible>,
}

/// How long an HTTP/2 connection is kept unused before it is closed.
const H2_IDLE: Duration = Duration::from_secs(90);
/// Unused HTTP/2 connections kept per target.
const H2_MAX_IDLE: usize = 512;
/// How often closed and expired connections are dropped from the pool.
const H2_REAP_EVERY: Duration = Duration::from_secs(30);
/// What a target may send of an answer that the client has not taken yet.
/// It is held in memory; a target far away sends this much per round trip.
const H2_UNREAD: u32 = 256 * 1024;
/// What is held of a request's body that the target has not taken yet.
const H2_UNSENT: usize = 64 * 1024;
/// How long a connection that nobody has any more may take to say so.
const H2_GOODBYE: Duration = Duration::from_secs(1);

impl H2Pool {
    fn new(connect_timeout: Duration, tls: Option<Arc<UpstreamTls>>) -> Arc<Self> {
        let pool = Arc::new(Self {
            connect_timeout,
            tls,
            idle: Mutex::new(HashMap::new()),
        });
        // As in `H1Pool::with_tls`.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&pool);
            rt.spawn(async move {
                let mut tick = tokio::time::interval(H2_REAP_EVERY);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    let Some(pool) = weak.upgrade() else { return };
                    pool.reap(Instant::now());
                }
            });
        }
        pool
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<EndpointAddr, Vec<IdleH2>>> {
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reap(&self, now: Instant) {
        self.lock().retain(|_, list| {
            list.retain(|c| c.usable(now));
            !list.is_empty()
        });
    }

    /// The most recently used open connection to `target`; for a request
    /// with a body, of those with room for it. (The others are left alone:
    /// the target may still be reading what it was sent.)
    fn checkout(&self, target: &EndpointAddr, has_body: bool) -> Option<H2Conn> {
        let now = Instant::now();
        let mut idle = self.lock();
        let list = idle.get_mut(target)?;
        for i in (0..list.len()).rev() {
            if !list[i].usable(now) {
                list.remove(i);
            } else if !has_body || list[i].conn.room.is_enough() {
                return Some(list.remove(i).conn);
            }
        }
        None
    }

    fn give_back(&self, target: &EndpointAddr, conn: H2Conn) {
        if conn.send.is_closed() {
            return;
        }
        let mut idle = self.lock();
        if !idle.contains_key(target) {
            idle.insert(target.clone(), Vec::new());
        }
        if let Some(list) = idle.get_mut(target)
            && list.len() < H2_MAX_IDLE
        {
            let since = Instant::now();
            list.push(IdleH2 { conn, since });
        }
    }

    async fn connect(&self, target: &EndpointAddr) -> Result<H2Conn, UpstreamFailure> {
        let failed = |source: BoxError| UpstreamFailure {
            connect: true,
            unsent: None,
            source,
        };
        let tls = self.tls.as_deref();
        let io = connect_endpoint(target, self.connect_timeout, tls, Purpose::Requests)
            .await
            .map_err(|e| failed(e.into()))?;
        // No HTTP/2 pings: the kernel's probes find a host that vanished,
        // and gRPC servers hang up on a client that pings them while they
        // have nothing to say.
        let (parts, started) = mpsc::unbounded_channel();
        let (io, room) = Overheard::new(io);
        let (send, conn) = hyper::client::conn::http2::Builder::new(Together(parts))
            .initial_stream_window_size(H2_UNREAD)
            .max_send_buf_size(H2_UNSENT)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|e| failed(e.into()))?;
        let (held, let_go) = oneshot::channel();
        let name = target.clone();
        tokio::spawn(async move {
            if let Err(e) = run_together(conn, started, let_go).await {
                tracing::debug!(target = %name, error = %e, "HTTP/2 upstream connection ended");
            }
        });
        Ok(H2Conn {
            send,
            room,
            _held: held,
        })
    }

    /// Sends `req` on a kept connection, or on a new one.
    ///
    /// A kept connection may turn out to be closed, and a target that ends
    /// one names the last request it has looked at (RFC 9113, 8.7). A
    /// request it has not goes out again, on another connection. So does,
    /// once, any other that waits for its answer when a kept connection
    /// ends, if it has no body and may be repeated: named or not, the target
    /// may have looked at it (6.8). hyper tells of an answer when its
    /// headers are complete, so an interim one (1xx) does not count. (A
    /// target that ends the request alone has answered it.) `lost`: see
    /// [`ProxyClient::request_upstream_at`].
    async fn request(
        self: &Arc<Self>,
        target: &EndpointAddr,
        req: Request<Body>,
        lost: &mut bool,
    ) -> Result<Response<UpstreamBody>, UpstreamFailure> {
        let (head, body) = req.into_parts();
        let mut body = (!body.is_end_stream()).then(|| Loan::of(body));
        let repeatable = body.is_none() && head.method.is_idempotent();
        let whole = |body: Option<Loan>| {
            let body = body.map_or(Body::Empty, Body::wrap);
            Some(Box::new(Request::from_parts(head.clone(), body)))
        };
        let mut refused = *lost;
        loop {
            // After a refusal a new one: the request itself may be what
            // ends the connections it is sent on.
            let kept = if refused {
                None
            } else {
                self.checkout(target, body.is_some())
            };
            let reused = kept.is_some();
            let mut conn = match kept {
                Some(c) => c,
                None => match self.connect(target).await {
                    Ok(c) => c,
                    Err(mut e) => {
                        e.unsent = whole(body);
                        return Err(e);
                    }
                },
            };
            let lent = body.take().map(|b| Arc::new(Mutex::new(b)));
            let out = lent
                .as_ref()
                .map_or(Body::Empty, |l| Body::wrap(Lent(l.clone())));
            let mut out = Request::from_parts(head.clone(), out);
            name_the_authority(target, &mut out);
            let mut e = match conn.send.try_send_request(out).await {
                Ok(resp) => {
                    if let Some(l) = &lent {
                        lock(l).read = None;
                    }
                    let back = H2Back {
                        pool: self.clone(),
                        target: target.clone(),
                        conn,
                        lent,
                    };
                    return Ok(resp.map(|inner| {
                        UpstreamBody::Http2(Box::new(H2Body {
                            inner,
                            back: Some(back),
                        }))
                    }));
                }
                Err(e) => e,
            };
            let unsent = e.take_message().is_some();
            let source = e.into_error();
            let back = lent.map(|l| lock(&l).take_back());
            let unheard = !unsent && reused && repeatable && connection_ended(&source);
            if unheard {
                goes_again(target, &source);
                *lost = true;
            }
            let again = unsent || unheard || not_looked_at(&source);
            let (true, None | Some(Some(_))) = (again, &back) else {
                return Err(UpstreamFailure {
                    connect: false,
                    unsent: None,
                    source: source.into(),
                });
            };
            body = back.flatten();
            if !reused {
                return Err(UpstreamFailure {
                    connect: true,
                    unsent: whole(body),
                    source: source.into(),
                });
            }
            refused |= !unsent;
        }
    }
}

/// Something that hyper starts for a connection.
type Part = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Hands all that hyper starts for an HTTP/2 connection to the task of that
/// connection ([`run_together`]).
///
/// In tasks of their own, on the shared runtime with its several threads, the
/// end of a connection could be read just while a request is given to it. hyper
/// answers such a request with that end, as one that the target has not looked
/// at ([`not_looked_at`]), though it has been sent and the target may be at
/// work on it.
#[derive(Debug, Clone)]
struct Together(mpsc::UnboundedSender<Part>);

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Together {
    fn execute(&self, part: F) {
        // (Without the connection's task there is nothing to run it for.)
        let _ = self.0.send(Box::pin(part));
    }
}

/// Runs a connection, and with it all that it starts, until nothing of that is
/// left. (There is little at a time: a connection carries one request.)
///
/// It ends when nobody has the connection any more (`let_go`), whatever is
/// still being sent or waited for: the client has gone, or has its answer
/// already. hyper alone would go on for as long as a request's body does, and
/// so without an end where the target does not read it.
async fn run_together<E>(
    conn: impl Future<Output = Result<(), E>>,
    mut started: mpsc::UnboundedReceiver<Part>,
    mut let_go: oneshot::Receiver<std::convert::Infallible>,
) -> Result<(), E> {
    let mut conn = std::pin::pin!(Some(conn));
    let mut end = None;
    let mut parts: Vec<Part> = Vec::new();
    let all = std::future::poll_fn(|cx| {
        if let Some(c) = conn.as_mut().as_pin_mut()
            && let Poll::Ready(r) = c.poll(cx)
        {
            // Dropped now: what it started goes on for as long as it is there.
            conn.set(None);
            end = Some(r);
        }
        while let Poll::Ready(Some(part)) = started.poll_recv(cx) {
            parts.push(part);
        }
        parts.retain_mut(|part| part.as_mut().poll(cx).is_pending());
        if parts.is_empty() && end.is_some() {
            return Poll::Ready(end.take());
        }
        Pin::new(&mut let_go).poll(cx).map(|_| None)
    });
    if let Some(end) = all.await {
        return end;
    }
    // Only the connection itself goes on, which was started first: it tells
    // the target that the request is given up, and closes.
    conn.set(None);
    drop(started);
    parts.truncate(1);
    let bye = std::future::poll_fn(|cx| {
        parts.retain_mut(|part| part.as_mut().poll(cx).is_pending());
        if parts.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    let _ = tokio::time::timeout(H2_GOODBYE, bye).await;
    Ok(())
}

/// Whether the target says that it has done nothing about a request.
fn not_looked_at(e: &hyper::Error) -> bool {
    std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<h2::Error>())
        .is_some_and(|e| {
            e.is_remote() && (e.is_go_away() || e.reason() == Some(h2::Reason::REFUSED_STREAM))
        })
}

/// A request's body while the target may still say that it has not looked at
/// the request: what has been read of it is kept, up to a bound.
#[derive(Debug)]
struct Loan {
    /// What was read before and goes out again.
    again: VecDeque<Bytes>,
    /// `None` once it has been taken back.
    body: Option<Body>,
    /// What has been read; `None` once that is too much, or the answer has
    /// begun.
    read: Option<Vec<Bytes>>,
    /// How much of it hyper has taken.
    sent: u64,
    ended: bool,
}

/// The most of a request's body that is kept to be sent again.
const H2_AGAIN: usize = 64 * 1024;
/// The most pieces of it.
const H2_AGAIN_PIECES: usize = 64;

impl Loan {
    fn of(body: Body) -> Self {
        Self {
            again: VecDeque::new(),
            body: Some(body),
            read: Some(Vec::new()),
            sent: 0,
            ended: false,
        }
    }

    /// The body as it was before anything was read of it. `None` when that
    /// cannot be had. Whoever still reads this gets an error: an end would
    /// make a shorter request of it, and one that looks whole.
    fn take_back(&mut self) -> Option<Self> {
        let body = self.body.take();
        let rest = std::mem::take(&mut self.again);
        let mut again = VecDeque::from(self.read.take()?);
        again.extend(rest);
        Some(Self {
            again,
            body,
            read: Some(Vec::new()),
            sent: 0,
            ended: false,
        })
    }

    fn note(&mut self, frame: &http_body::Frame<Bytes>) {
        self.sent += frame.data_ref().map_or(0, |d| d.len() as u64);
        let Some(read) = &mut self.read else { return };
        let held: usize = read.iter().map(Bytes::len).sum();
        match frame.data_ref() {
            Some(d) if held + d.len() <= H2_AGAIN && read.len() < H2_AGAIN_PIECES => {
                read.push(d.clone());
            }
            _ => self.read = None,
        }
    }
}

impl http_body::Body for Loan {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let polled = match (this.again.pop_front(), &mut this.body) {
            (Some(d), _) => Poll::Ready(Some(Ok(http_body::Frame::data(d)))),
            (None, Some(b)) => Pin::new(b).poll_frame(cx),
            (None, None) => Poll::Ready(Some(Err("the request goes out again".into()))),
        };
        if let Poll::Ready(Some(Ok(f))) = &polled {
            this.note(f);
        }
        // hyper stops polling a body that says it has ended.
        this.ended |= matches!(polled, Poll::Ready(None))
            || (matches!(polled, Poll::Ready(Some(Ok(_)))) && this.is_end_stream());
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.again.is_empty() && self.body.as_ref().is_some_and(Body::is_end_stream)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let again: usize = self.again.iter().map(Bytes::len).sum();
        let rest = self.body.as_ref().map(Body::size_hint).unwrap_or_default();
        let mut hint = http_body::SizeHint::new();
        hint.set_lower(rest.lower() + again as u64);
        if let Some(most) = rest.upper() {
            hint.set_upper(most + again as u64);
        }
        hint
    }
}

fn lock(loan: &Mutex<Loan>) -> std::sync::MutexGuard<'_, Loan> {
    loan.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A [`Loan`] in hyper's hands, which does not say when it lets go of it.
#[derive(Debug)]
struct Lent(Arc<Mutex<Loan>>);

impl http_body::Body for Lent {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        Pin::new(&mut *lock(&self.0)).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        lock(&self.0).is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        lock(&self.0).size_hint()
    }
}

/// HTTP/2 has no Host header: the `:authority` says it instead.
fn name_the_authority(target: &EndpointAddr, req: &mut Request<Body>) {
    let authority = req
        .headers_mut()
        .remove(http::header::HOST)
        .and_then(|h| h.to_str().ok().map(str::to_owned))
        .or_else(|| req.uri().authority().map(ToString::to_string));
    if let Some(a) = authority {
        let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        let scheme = match target {
            EndpointAddr::Tls(_) => "https",
            _ => "http",
        };
        if let Ok(uri) = http::Uri::try_from(format!("{scheme}://{a}{pq}")) {
            *req.uri_mut() = uri;
        }
    }
}

/// Where the connection of an HTTP/2 answer goes back to.
#[derive(Debug)]
struct H2Back {
    pool: Arc<H2Pool>,
    target: EndpointAddr,
    conn: H2Conn,
    /// The request's body, if it has one: while it is still being sent the
    /// connection is busy.
    lent: Option<Arc<Mutex<Loan>>>,
}

/// The body of an HTTP/2 answer. It gives its connection back to the pool
/// once it has been read to the end. Dropped before that (the client went
/// away, an error), it closes the connection: targets count the requests
/// that are taken back, and hang up on a connection with too many.
#[derive(Debug)]
pub struct H2Body {
    inner: Incoming,
    back: Option<H2Back>,
}

impl H2Body {
    fn give_back(&mut self) {
        let Some(mut b) = self.back.take() else {
            return;
        };
        if let Some(l) = b.lent {
            let l = lock(&l);
            if !l.ended {
                return;
            }
            b.conn.room.took(l.sent);
        }
        b.pool.give_back(&b.target, b.conn);
    }
}

impl http_body::Body for H2Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match polled {
            Poll::Ready(None) => this.give_back(),
            Poll::Ready(Some(Err(_))) => this.back = None,
            _ => {}
        }
        polled.map_err(BoxError::from)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for H2Body {
    fn drop(&mut self) {
        // As in `Returning`.
        if self.inner.is_end_stream() {
            self.give_back();
        }
    }
}

pub fn full(bytes: impl Into<Bytes>) -> Body {
    let b = bytes.into();
    if b.is_empty() {
        Body::Empty
    } else {
        Body::Full(Box::new(Full::new(b)))
    }
}

pub fn empty() -> Body {
    Body::Empty
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body that comes in these pieces.
    #[derive(Debug)]
    struct InPieces(VecDeque<Bytes>);

    impl http_body::Body for InPieces {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
            Poll::Ready(self.0.pop_front().map(|d| Ok(http_body::Frame::data(d))))
        }
    }

    fn lent(pieces: usize, len: usize) -> (Arc<Mutex<Loan>>, Lent, Vec<u8>) {
        let pieces: VecDeque<_> = (0..pieces)
            .map(|n| Bytes::from(vec![b'a' + (n % 26) as u8; len]))
            .collect();
        let whole = pieces.iter().flatten().copied().collect();
        let loan = Arc::new(Mutex::new(Loan::of(Body::wrap(InPieces(pieces)))));
        (loan.clone(), Lent(loan), whole)
    }

    async fn read_pieces(body: &mut Lent, pieces: usize) {
        for _ in 0..pieces {
            let piece = body.frame().await.expect("a piece").expect("read");
            assert!(piece.is_data());
        }
    }

    #[tokio::test]
    async fn a_lent_body_is_whole_again_when_it_is_taken_back() {
        for already in [0, 1, 3, 5] {
            let (loan, mut out, whole) = lent(5, 1000);
            read_pieces(&mut out, already).await;
            let again = lock(&loan).take_back().expect("little enough");
            // Whoever had it does not take it for the end.
            assert!(!out.is_end_stream());
            assert!(out.frame().await.expect("not the end").is_err());
            // And a second time.
            let loan = Arc::new(Mutex::new(again));
            read_pieces(&mut Lent(loan.clone()), 2).await;
            let again = lock(&loan).take_back().expect("little enough");
            assert!(!again.ended);
            let got = again.collect().await.expect("read").to_bytes();
            assert_eq!(got, whole, "after {already} pieces");
        }
    }

    #[tokio::test]
    async fn no_more_than_a_bound_is_kept_of_a_lent_body() {
        for (pieces, len, read_first, back) in [
            (3, H2_AGAIN, 1, true),
            (3, H2_AGAIN, 2, false),
            (3, H2_AGAIN + 1, 0, true),
            (3, H2_AGAIN + 1, 1, false),
            (200, 1, H2_AGAIN_PIECES, true),
            (200, 1, H2_AGAIN_PIECES + 1, false),
        ] {
            let (loan, mut out, _) = lent(pieces, len);
            read_pieces(&mut out, read_first).await;
            assert_eq!(lock(&loan).take_back().is_some(), back, "{pieces} {len}");
        }
        // The end of it is told: the connection is free then.
        let (loan, mut out, _) = lent(2, 10);
        read_pieces(&mut out, 2).await;
        assert!(!lock(&loan).ended);
        assert!(out.frame().await.is_none());
        assert!(lock(&loan).ended);
    }

    /// An application that vanished is probed for, as a client is.
    #[tokio::test]
    async fn connections_to_applications_are_kept_alive() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = EndpointAddr::Tcp(l.local_addr().expect("addr"));
        let io = connect_endpoint(&addr, Duration::from_secs(5), None, Purpose::Requests)
            .await
            .expect("connected");
        let UpstreamIo::Tcp(io) = io else {
            panic!("not plain TCP")
        };
        let s = socket2::SockRef::from(io.inner());
        assert!(s.keepalive().expect("option"));
        assert!(s.tcp_nodelay().expect("option"));
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    /// A backend that counts its connections; `close` answers with
    /// `Connection: close`.
    async fn backend(close: bool) -> (EndpointAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let conns = Arc::new(AtomicUsize::new(0));
        let count = conns.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |_req| async move {
                        let mut r = Response::new(Full::new(Bytes::from_static(b"hello")));
                        if close {
                            r.headers_mut().insert(
                                http::header::CONNECTION,
                                http::HeaderValue::from_static("close"),
                            );
                        }
                        Ok::<_, std::convert::Infallible>(r)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (EndpointAddr::Tcp(addr), conns)
    }

    fn get(target: &EndpointAddr) -> Request<Body> {
        let uri = format!("http://{target}/x?y=1");
        Request::builder()
            .uri(uri)
            .header(http::header::HOST, "a.test")
            .body(empty())
            .expect("request")
    }

    async fn read(resp: Response<Body>) -> Bytes {
        resp.into_body().collect().await.expect("body").to_bytes()
    }

    #[tokio::test]
    async fn a_connection_is_reused_once_its_response_was_read() {
        let (target, conns) = backend(false).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        for _ in 0..3 {
            let resp = pool.request(&target, get(&target)).await.expect("response");
            assert_eq!(read(resp).await, "hello");
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_body_dropped_before_its_end_closes_its_connection() {
        let (target, conns) = backend(false).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        let unread = pool.request(&target, get(&target)).await.expect("response");
        assert!(!http_body::Body::is_end_stream(unread.body()));
        drop(unread);
        for _ in 0..2 {
            let resp = pool.request(&target, get(&target)).await.expect("response");
            assert_eq!(read(resp).await, "hello");
        }
        // The unread body's connection was closed; the next one is kept.
        assert_eq!(conns.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_connection_the_backend_closes_is_replaced() {
        let (target, conns) = backend(true).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        for _ in 0..3 {
            let resp = pool.request(&target, get(&target)).await.expect("response");
            assert_eq!(read(resp).await, "hello");
        }
        assert_eq!(conns.load(Ordering::SeqCst), 3);
    }

    /// Reads a response the way hyper's server does: frame by frame until
    /// the body says it has ended, then drops it without the final poll.
    async fn read_to_length(resp: Response<Body>) -> Bytes {
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while !http_body::Body::is_end_stream(&body) {
            match body.frame().await {
                Some(Ok(f)) => out.extend_from_slice(&f.into_data().unwrap_or_default()),
                Some(Err(e)) => panic!("body: {e}"),
                None => break,
            }
        }
        Bytes::from(out)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sequential_requests_on_many_threads_keep_one_connection() {
        let (target, conns) = backend(false).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        for _ in 0..500 {
            let resp = pool.request(&target, get(&target)).await.expect("response");
            assert_eq!(read_to_length(resp).await, "hello");
        }
        let n = conns.load(Ordering::SeqCst);
        assert!(
            n <= 2,
            "{n} upstream connections for 200 sequential requests"
        );
    }

    type Handler = Arc<
        dyn Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<Body>> + Send>>
            + Send
            + Sync,
    >;

    /// A backend answering with `handler`, counting its connections.
    async fn serve(handler: Handler) -> (EndpointAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let conns = Arc::new(AtomicUsize::new(0));
        let count = conns.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        let fut = handler(req);
                        async move { Ok::<_, std::convert::Infallible>(fut.await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        (EndpointAddr::Tcp(addr), conns)
    }

    fn handler<F, Fut>(f: F) -> Handler
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Body>> + Send + 'static,
    {
        Arc::new(move |req| Box::pin(f(req)))
    }

    #[tokio::test]
    async fn a_switched_connection_is_never_pooled() {
        let (target, conns) = serve(handler(|req: Request<Incoming>| async move {
            if req.headers().contains_key(http::header::UPGRADE) {
                Response::builder()
                    .status(http::StatusCode::SWITCHING_PROTOCOLS)
                    .header(http::header::CONNECTION, "upgrade")
                    .header(http::header::UPGRADE, "test")
                    .body(empty())
                    .expect("response")
            } else {
                Response::new(full("ok"))
            }
        }))
        .await;
        let pool = H1Pool::new(Duration::from_secs(2));
        let mut up = get(&target);
        up.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("upgrade"),
        );
        up.headers_mut().insert(
            http::header::UPGRADE,
            http::HeaderValue::from_static("test"),
        );
        let resp = pool.request(&target, up).await.expect("response");
        assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);
        drop(resp);
        let resp = pool.request(&target, get(&target)).await.expect("response");
        assert_eq!(read(resp).await, "ok");
        assert_eq!(conns.load(Ordering::SeqCst), 2);
        assert!(pool.idle_len(&target) <= 1);
    }

    #[tokio::test]
    async fn separate_targets_use_separate_connections() {
        let (a, conns_a) = backend(false).await;
        let (b, conns_b) = backend(false).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        for _ in 0..3 {
            for t in [&a, &b] {
                let resp = pool.request(t, get(t)).await.expect("response");
                assert_eq!(read(resp).await, "hello");
            }
        }
        assert_eq!(conns_a.load(Ordering::SeqCst), 1);
        assert_eq!(conns_b.load(Ordering::SeqCst), 1);
        assert_eq!(pool.idle_len(&a), 1);
        assert_eq!(pool.idle_len(&b), 1);
    }

    #[tokio::test]
    async fn an_early_response_while_the_body_streams_is_not_reused() {
        // A raw backend: it answers each request as soon as its head has
        // arrived and keeps the connection open, never reading the body.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
        let conns = Arc::new(AtomicUsize::new(0));
        let count = conns.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut seen = Vec::new();
                    loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        seen.extend_from_slice(&buf[..n]);
                        while let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            seen.drain(..end + 4);
                            let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nearly";
                            if stream.write_all(reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        let pool = H1Pool::new(Duration::from_secs(2));
        let (tx, rx) = tokio::sync::mpsc::channel::<Frames>(1);
        tx.send(Ok(http_body::Frame::data(Bytes::from_static(b"part"))))
            .await
            .expect("send");
        let streaming = Body::wrap(ChannelBody(rx));
        let req = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{target}/upload"))
            .header(http::header::HOST, "a.test")
            .body(streaming)
            .expect("request");
        let resp = pool.request(&target, req).await.expect("response");
        assert_eq!(read(resp).await, "early");
        let resp =
            tokio::time::timeout(Duration::from_secs(2), pool.request(&target, get(&target)))
                .await
                .expect("not stuck behind the unfinished upload")
                .expect("response");
        assert_eq!(read(resp).await, "early");
        assert_eq!(conns.load(Ordering::SeqCst), 2);
        drop(tx);
    }

    type Frames = Result<http_body::Frame<Bytes>, BoxError>;

    /// A body made of the frames a channel delivers.
    struct ChannelBody(tokio::sync::mpsc::Receiver<Frames>);

    impl http_body::Body for ChannelBody {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Frames>> {
            self.0.poll_recv(cx)
        }
    }

    /// All of a connection to an HTTP/2 application runs in one task
    /// ([`Together`]), and that ends when the request is given up.
    #[test]
    fn a_connection_to_an_http2_application_is_one_task() {
        // The application has a runtime of its own: its tasks do not count.
        let runtime = || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("runtime")
        };
        let (far, near) = (runtime(), runtime());
        let listener = far
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
        far.spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            // What it is sent comes back piece by piece.
            let echo = hyper::service::service_fn(async |r: Request<Incoming>| {
                Ok::<_, std::convert::Infallible>(Response::new(r.into_body()))
            });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), echo)
                .await;
        });
        near.block_on(async {
            let pool = H2Pool::new(Duration::from_secs(2), None);
            let tasks = || {
                tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks()
            };
            let before = tasks();
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let req = Request::builder()
                .method(http::Method::POST)
                .uri(format!("http://{target}/"))
                .header(http::header::HOST, "a.test")
                .body(Body::wrap(ChannelBody(rx)))
                .expect("request");
            let mut resp = pool
                .request(&target, req, &mut false)
                .await
                .expect("response");
            let piece = http_body::Frame::data(Bytes::from_static(b"part"));
            tx.send(Ok(piece)).await.expect("send");
            let back = resp.body_mut().frame().await.expect("a piece");
            assert_eq!(back.expect("a piece").into_data().expect("data"), "part");
            assert_eq!(tasks(), before + 1);
            drop(resp);
            for _ in 0..500 {
                if tasks() == before {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the connection is still there");
        });
    }

    /// A body of fixed frames, sent as fast as hyper takes them.
    async fn frames(list: Vec<Frames>) -> Body {
        let (tx, rx) = tokio::sync::mpsc::channel(list.len().max(1));
        for f in list {
            tx.send(f).await.expect("queue");
        }
        Body::wrap(ChannelBody(rx))
    }

    #[tokio::test]
    async fn a_body_that_fails_midway_is_not_reused() {
        // Announces 10 bytes, sends 5, then the stream errors.
        let (target, conns) = serve(handler(|req: Request<Incoming>| async move {
            if req.uri().path() == "/broken" {
                // The error comes after the head and the first bytes went out.
                let (tx, rx) = tokio::sync::mpsc::channel::<Frames>(2);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(http_body::Frame::data(Bytes::from_static(b"12345"))))
                        .await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = tx.send(Err("backend failed".into())).await;
                });
                let mut r = Response::new(Body::wrap(ChannelBody(rx)));
                r.headers_mut().insert(
                    http::header::CONTENT_LENGTH,
                    http::HeaderValue::from_static("10"),
                );
                r
            } else {
                Response::new(full("fine"))
            }
        }))
        .await;
        let pool = H1Pool::new(Duration::from_secs(2));
        let req = Request::builder()
            .uri(format!("http://{target}/broken"))
            .header(http::header::HOST, "a.test")
            .body(empty())
            .expect("request");
        let resp = pool.request(&target, req).await.expect("response");
        let mut body = resp.into_body();
        let first = body.frame().await.expect("frame").expect("data");
        assert_eq!(first.into_data().ok().as_deref(), Some(&b"12345"[..]));
        assert!(body.collect().await.is_err());
        let resp = pool.request(&target, get(&target)).await.expect("response");
        assert_eq!(read(resp).await, "fine");
        assert_eq!(conns.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_cancelled_request_does_not_return_its_connection() {
        let (target, conns) = serve(handler(|req: Request<Incoming>| async move {
            if req.uri().path() == "/slow" {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Response::new(full("done"))
        }))
        .await;
        let pool = H1Pool::new(Duration::from_secs(2));
        let slow = Request::builder()
            .uri(format!("http://{target}/slow"))
            .header(http::header::HOST, "a.test")
            .body(empty())
            .expect("request");
        let cut =
            tokio::time::timeout(Duration::from_millis(100), pool.request(&target, slow)).await;
        assert!(cut.is_err(), "the slow request timed out");
        assert_eq!(pool.idle_len(&target), 0);
        let resp = pool.request(&target, get(&target)).await.expect("response");
        assert_eq!(read(resp).await, "done");
        assert_eq!(conns.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn chunked_responses_with_trailers_are_read_and_reused() {
        let (target, conns) = serve(handler(|_req: Request<Incoming>| async {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-sum", http::HeaderValue::from_static("abc"));
            let mut r = Response::new(
                frames(vec![
                    Ok(http_body::Frame::data(Bytes::from_static(b"one,"))),
                    Ok(http_body::Frame::data(Bytes::from_static(b"two"))),
                    Ok(http_body::Frame::trailers(trailers)),
                ])
                .await,
            );
            r.headers_mut().insert(
                http::header::TRAILER,
                http::HeaderValue::from_static("x-sum"),
            );
            r
        }))
        .await;
        let pool = H1Pool::new(Duration::from_secs(2));
        for _ in 0..3 {
            let mut req = get(&target);
            req.headers_mut()
                .insert(http::header::TE, http::HeaderValue::from_static("trailers"));
            let resp = pool.request(&target, req).await.expect("response");
            let collected = resp.into_body().collect().await.expect("body");
            assert_eq!(
                collected.trailers().and_then(|t| t.get("x-sum")),
                Some(&http::HeaderValue::from_static("abc"))
            );
            assert_eq!(collected.to_bytes(), "one,two");
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1);
    }

    /// Senders for connections over in-memory pipes, kept open.
    async fn pipe_senders(n: usize) -> (Vec<Pooled>, Vec<tokio::io::DuplexStream>) {
        let mut sends = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..n {
            let (near, far) = tokio::io::duplex(64);
            let (send, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(Heard::new(UpstreamIo::Duplex(TokioIo::new(near))))
                .await
                .expect("handshake");
            sends.push(Pooled::Hyper(Box::new(DrivenConn {
                send,
                conn,
                conn_done: false,
                watch: Some(Watch::Memory),
            })));
            peers.push(far);
        }
        (sends, peers)
    }

    /// A lease takes a connection of the gateway's own exchange only when
    /// it is the one a request would be handed; one of hyper's on top
    /// stays where it is, as old as it was.
    #[tokio::test]
    async fn a_lease_leaves_hypers_connection_where_it_is() {
        let target = EndpointAddr::Tcp("127.0.0.1:9".parse().expect("addr"));
        let now = Instant::now();
        let mut peers = Vec::new();
        let mut raw = |since: Instant| {
            let (near, far) = tokio::io::duplex(64);
            peers.push(far);
            IdleConn {
                driven: Pooled::Raw(RawConn::new(UpstreamIo::Duplex(TokioIo::new(near)))),
                since,
            }
        };
        let earlier = now.checked_sub(Duration::from_secs(1)).expect("clock");
        let expired = now
            .checked_sub(H1_IDLE + Duration::from_secs(1))
            .expect("clock");
        let (mut hypers, _hyper_peers) = pipe_senders(1).await;
        let hyper = IdleConn {
            driven: hypers.remove(0),
            since: earlier,
        };
        // From the bottom: a raw one, hyper's, an expired raw one, a raw one.
        let list = vec![raw(now), hyper, raw(expired), raw(now)];
        let mut slots = vec![(target.clone(), list)];
        let other = EndpointAddr::Tcp("127.0.0.1:10".parse().expect("addr"));
        assert!(H1Pool::pop_raw_from_slots(&mut slots, &other, now).is_none());
        // The one on top is the gateway's own.
        assert!(matches!(
            H1Pool::pop_raw_from_slots(&mut slots, &target, now),
            Some(Some(_))
        ));
        assert_eq!(slots[0].1.len(), 3);
        // The expired one is dropped; hyper's ends the search, untouched.
        for _ in 0..2 {
            assert!(matches!(
                H1Pool::pop_raw_from_slots(&mut slots, &target, now),
                Some(None)
            ));
            assert_eq!(slots[0].1.len(), 2);
            let top = slots[0].1.last().expect("hyper's");
            assert!(matches!(top.driven, Pooled::Hyper(_)));
            assert_eq!(top.since, earlier);
        }
        // What a request finds is hyper's; below it, the raw one again.
        assert!(matches!(
            H1Pool::pop_from_slots(&mut slots, &target, now),
            Some(Pooled::Hyper(_))
        ));
        assert!(matches!(
            H1Pool::pop_raw_from_slots(&mut slots, &target, now),
            Some(Some(_))
        ));
        assert!(H1Pool::pop_raw_from_slots(&mut slots, &target, now).is_none());
    }

    #[tokio::test]
    async fn the_pool_keeps_at_most_its_cap_per_target() {
        let pool = H1Pool::new(Duration::from_secs(2));
        let target = EndpointAddr::Tcp("127.0.0.1:9".parse().expect("addr"));
        let (sends, _peers) = pipe_senders(H1_MAX_IDLE + 10).await;
        for s in sends {
            pool.give_back(&target, s);
        }
        assert_eq!(pool.idle_len(&target), H1_MAX_IDLE);
    }

    /// Waves of requests larger than the bound: the connections closed for
    /// the bound are missed by the next wave, and the bound grows until a
    /// whole wave is kept. It never grows without such a miss, and gives
    /// the excess back once the waves stop.
    #[tokio::test]
    async fn the_cap_follows_waves_larger_than_it() {
        let pool = H1Pool::new(Duration::from_secs(2));
        let target = EndpointAddr::Tcp("127.0.0.1:9".parse().expect("addr"));
        let wave = H1_MAX_IDLE + 40;
        let (mut conns, _peers) = pipe_senders(wave).await;
        for _ in 0..3 {
            for s in conns.drain(..) {
                pool.give_back(&target, s);
            }
            // The next wave: takes what is kept, misses the rest.
            for _ in 0..wave {
                match pool.checkout(&target) {
                    Some(s) => conns.push(s),
                    None => conns.extend(pipe_senders(1).await.0),
                }
            }
        }
        assert_eq!(pool.idle_cap.load(Ordering::Relaxed), wave);
        for s in conns.drain(..) {
            pool.give_back(&target, s);
        }
        assert_eq!(pool.idle_len(&target), wave, "a whole wave is kept");

        // Misses alone (a pool that is simply empty) do not raise it.
        let other = H1Pool::new(Duration::from_secs(2));
        for _ in 0..100 {
            assert!(other.checkout(&target).is_none());
        }
        assert_eq!(other.idle_cap.load(Ordering::Relaxed), H1_MAX_IDLE);

        // Quiet reaps: the first one clears the growth mark, the next ones
        // halve the excess.
        pool.reap();
        pool.reap();
        assert_eq!(pool.idle_cap.load(Ordering::Relaxed), H1_MAX_IDLE + 20);
        for _ in 0..8 {
            pool.reap();
        }
        assert_eq!(pool.idle_cap.load(Ordering::Relaxed), H1_MAX_IDLE);
    }

    #[tokio::test]
    async fn idle_connections_expire() {
        let pool = H1Pool::new(Duration::from_secs(2));
        let target = EndpointAddr::Tcp("127.0.0.1:9".parse().expect("addr"));
        let (sends, _peers) = pipe_senders(2).await;
        for s in sends {
            pool.give_back(&target, s);
        }
        let long_ago = Instant::now()
            .checked_sub(H1_IDLE + Duration::from_secs(1))
            .expect("clock");
        pool.age_first(&target, long_ago);
        // The fresh one is handed out; the expired one is skipped.
        assert!(pool.checkout(&target).is_some());
        assert!(pool.checkout(&target).is_none());
        pool.give_back(&target, pipe_senders(1).await.0.remove(0));
        pool.age_first(&target, long_ago);
        pool.reap();
        assert!(pool.is_all_empty());
    }

    /// A raw backend counting connections and request heads. On each
    /// connection it answers the first `answer` requests; then, per `then`,
    /// it closes the idle connection after a moment, or reads the next
    /// request and closes without answering.
    async fn raw_backend(
        answer: usize,
        then: Then,
    ) -> (EndpointAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
        let conns = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(AtomicUsize::new(0));
        let (c, h) = (conns.clone(), heads.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                let heads = h.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut seen = Vec::new();
                    let mut answered = 0;
                    loop {
                        if answered == answer && then == Then::CloseIdle {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            return;
                        }
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        seen.extend_from_slice(&buf[..n]);
                        while let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            seen.drain(..end + 4);
                            heads.fetch_add(1, Ordering::SeqCst);
                            if answered == answer {
                                // Then::DropAfterRequest: the request was
                                // received; no answer.
                                return;
                            }
                            answered += 1;
                            let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                            if stream.write_all(reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (target, conns, heads)
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        CloseIdle,
        DropAfterRequest,
    }

    #[tokio::test]
    async fn an_idle_connection_the_backend_closed_is_not_reused() {
        let (target, conns, heads) = raw_backend(1, Then::CloseIdle).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        let resp = pool.request(&target, get(&target)).await.expect("response");
        assert_eq!(read(resp).await, "ok");
        // The backend closes the kept connection while it is idle.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let post = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{target}/once"))
            .header(http::header::HOST, "a.test")
            .body(full("payload"))
            .expect("request");
        let resp = pool.request(&target, post).await.expect("response");
        assert_eq!(read(resp).await, "ok");
        // Sent once, on a new connection; nothing went into the closed one.
        assert_eq!(heads.load(Ordering::SeqCst), 2);
        assert_eq!(conns.load(Ordering::SeqCst), 2);
    }

    /// A backend on its own thread (it runs whether or not the test's
    /// runtime does) that sends each segment at once. It answers every
    /// request with `answer`; told to through the returned sender, it
    /// writes a second response nobody asked for on the connection it
    /// answered last, and reports back once the write returned.
    fn talkative_backend(
        answer: &'static [u8],
    ) -> (
        EndpointAddr,
        Arc<AtomicUsize>,
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<bool>,
    ) {
        use std::io::{Read as _, Write as _};
        const UNASKED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nunasked";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
        let conns = Arc::new(AtomicUsize::new(0));
        let (tell, told) = std::sync::mpsc::channel::<()>();
        let (wrote, written) = std::sync::mpsc::channel::<bool>();
        let last = Arc::new(Mutex::new(None::<std::net::TcpStream>));
        let (c, l) = (conns.clone(), last.clone());
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                c.fetch_add(1, Ordering::SeqCst);
                stream.set_nodelay(true).expect("nodelay");
                let last = l.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let mut seen = Vec::new();
                    loop {
                        match stream.read(&mut buf) {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                        while let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            // A request body, when there is one, is short
                            // and comes with its head or right after.
                            let body = seen[..end].windows(17).any(|w| w == b"content-length: 7");
                            let whole = end + 4 + if body { 7 } else { 0 };
                            while seen.len() < whole {
                                match stream.read(&mut buf) {
                                    Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                                    _ => return,
                                }
                            }
                            seen.drain(..whole);
                            // Noted before the answer goes out: once the
                            // client has it, the test may ask for the
                            // unasked write at once.
                            *last.lock().expect("lock") = stream.try_clone().ok();
                            if stream.write_all(answer).is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        std::thread::spawn(move || {
            while told.recv().is_ok() {
                let done = last
                    .lock()
                    .expect("lock")
                    .as_mut()
                    .is_some_and(|s| s.write_all(UNASKED).is_ok());
                if wrote.send(done).is_err() {
                    return;
                }
            }
        });
        (target, conns, tell, written)
    }

    fn post(target: &EndpointAddr) -> Request<Body> {
        Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{target}/once"))
            .header(http::header::HOST, "a.test")
            .body(full("payload"))
            .expect("request")
    }

    /// A second response written on a kept connection while nobody asked
    /// (after a complete 204, a 304, or a response with a length) is in the
    /// socket when the next request comes: that connection is closed, by
    /// the gateway's own exchange (taken through `lease` or through
    /// `request`) and by hyper's, and the request gets the answer to itself
    /// on another one.
    #[tokio::test]
    async fn a_kept_connection_that_holds_unasked_bytes_is_never_reused() {
        const ANSWERS: [(&[u8], u16, &str); 3] = [
            (b"HTTP/1.1 204 No Content\r\n\r\n", 204, ""),
            (b"HTTP/1.1 304 Not Modified\r\netag: \"a\"\r\n\r\n", 304, ""),
            (b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", 200, "ok"),
        ];
        #[derive(Clone, Copy, Debug)]
        enum Next {
            Lease,
            Own,
            Hyper,
        }
        for (answer, code, body) in ANSWERS {
            for next in [Next::Lease, Next::Own, Next::Hyper] {
                let (target, conns, tell, written) = talkative_backend(answer);
                let pool = H1Pool::new(Duration::from_secs(2));
                // hyper's connection is the one a request with a body leaves
                // (and every request, with the gateway's own exchange off).
                let first = match next {
                    Next::Hyper => post(&target),
                    Next::Lease | Next::Own => get(&target),
                };
                let resp = pool.request(&target, first).await.expect("response");
                assert_eq!(read(resp).await, body, "{next:?}");
                assert_eq!(pool.idle_len(&target), 1, "{next:?}: kept");
                tell.send(()).expect("backend");
                assert!(
                    written.recv().expect("backend"),
                    "{next:?}: unasked bytes written"
                );
                // The bytes are in the kept socket, as the kernel tells.
                // The thread blocks meanwhile: tokio's I/O driver gets no
                // turn, so its readiness may not show them, and the pool
                // must not depend on it.
                let deadline = Instant::now() + Duration::from_secs(10);
                while !pool.kept_holds_bytes(&target) {
                    assert!(Instant::now() < deadline, "{next:?}: the bytes never came");
                    std::thread::sleep(Duration::from_millis(1));
                }
                let resp = match next {
                    Next::Lease => {
                        assert!(
                            pool.lease(&target, Instant::now()).is_none(),
                            "a connection with unasked bytes was leased"
                        );
                        pool.request(&target, get(&target)).await
                    }
                    Next::Own => pool.request(&target, get(&target)).await,
                    Next::Hyper => pool.request(&target, post(&target)).await,
                }
                .expect("response");
                assert_eq!(
                    (resp.status().as_u16(), read(resp).await.as_ref()),
                    (code, body.as_bytes()),
                    "{next:?}: the unasked response answered a request"
                );
                assert_eq!(conns.load(Ordering::SeqCst), 2, "{next:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_request_already_sent_is_never_retried() {
        let (target, conns, heads) = raw_backend(1, Then::DropAfterRequest).await;
        let pool = H1Pool::new(Duration::from_secs(2));
        let resp = pool.request(&target, get(&target)).await.expect("response");
        assert_eq!(read(resp).await, "ok");
        // The kept connection takes the POST, then the backend drops it
        // without an answer: an error, not a second attempt elsewhere.
        let post = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{target}/once"))
            .header(http::header::HOST, "a.test")
            .body(full("payload"))
            .expect("request");
        let err = pool.request(&target, post).await.expect_err("no answer");
        assert!(!err.is_connect());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(heads.load(Ordering::SeqCst), 2);
        assert_eq!(conns.load(Ordering::SeqCst), 1);
    }

    /// What an application does with a request that comes on a connection
    /// it has kept.
    #[derive(Clone, Copy, Debug)]
    enum Peer {
        /// Reads it and closes.
        Reads,
        /// Closes before it has read all of it.
        Stops,
        /// Reads it, sends this and closes.
        Says(&'static [u8]),
        /// Sends this before it has read all of it, and closes.
        SaysEarly(&'static [u8]),
    }

    impl Peer {
        async fn acts(self, mut far: tokio::io::DuplexStream) {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut seen = Vec::new();
            let mut buf = [0u8; 16];
            let head = |seen: &[u8]| seen.windows(4).any(|w| w == b"\r\n\r\n");
            loop {
                match far.read(&mut buf).await {
                    Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                    // No request came: the test is over.
                    _ => return,
                }
                if head(&seen) || matches!(self, Self::Stops | Self::SaysEarly(_)) {
                    break;
                }
            }
            if let Self::Says(answer) | Self::SaysEarly(answer) = self {
                far.write_all(answer).await.expect("write");
            }
        }
    }

    /// Keeps a connection to `target` in `pool` that is a pipe, narrower
    /// than a request's head, and does with the next request what `peer`
    /// says. `hypers`: hyper's, or else the gateway's own exchange's.
    async fn keep_pipe(pool: &H1Pool, target: &EndpointAddr, hypers: bool, peer: Peer) {
        let (near, far) = tokio::io::duplex(64);
        let io = UpstreamIo::Duplex(TokioIo::new(near));
        let kept = if hypers {
            Pooled::Hyper(H1Pool::handshake(io).await.expect("handshake"))
        } else {
            Pooled::Raw(RawConn::new(io))
        };
        pool.give_back(target, kept);
        tokio::spawn(peer.acts(far));
    }

    /// A request whose head does not fit into such a pipe.
    fn long(target: &EndpointAddr, method: &str, body: Body) -> Request<Body> {
        let mut req = get(target);
        *req.method_mut() = method.parse().expect("method");
        for (name, value) in [("x-long", "v".repeat(200)), ("x-a", String::new())] {
            let value = http::HeaderValue::try_from(value).expect("value");
            req.headers_mut().append(name, value);
        }
        let twice = http::HeaderValue::from_static("a=b");
        req.headers_mut()
            .append(http::header::COOKIE, twice.clone());
        req.headers_mut().append(http::header::COOKIE, twice);
        *req.body_mut() = body;
        req
    }

    /// The connections a request without a body goes out on when it is
    /// lost with a kept one: the gateway's own exchange's and hyper's, by
    /// either of them.
    const LOSABLE: [(bool, &str); 6] = [
        (false, "GET"),
        (false, "HEAD"),
        (false, "OPTIONS"),
        (true, "GET"),
        (true, "PUT"),
        (true, "DELETE"),
    ];

    #[tokio::test]
    async fn a_request_lost_with_a_kept_connection_goes_out_again() {
        for peer in [Peer::Reads, Peer::Stops] {
            for (hypers, method) in LOSABLE {
                let what = format!("{peer:?}, hyper's {hypers}, {method}");
                let (target, conns) = backend(false).await;
                let pool = H1Pool::new(Duration::from_secs(2));
                // The one below it may have ended as well: it is not asked.
                keep_pipe(
                    &pool,
                    &target,
                    hypers,
                    Peer::Says(b"HTTP/1.1 500 No\r\n\r\n"),
                )
                .await;
                keep_pipe(&pool, &target, hypers, peer).await;
                let resp = pool.request(&target, long(&target, method, empty())).await;
                let resp = resp.unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(resp.status(), 200, "{what}");
                let body = if method == "HEAD" { "" } else { "hello" };
                assert_eq!(read(resp).await, body, "{what}");
                assert_eq!(conns.load(Ordering::SeqCst), 1, "{what}: a new one");
            }
        }
    }

    /// Once: a new connection that ends without an answer is the target's
    /// failure, whether the request had been lost before or not.
    #[tokio::test]
    async fn a_new_connection_that_ends_without_an_answer_is_the_end() {
        for lost_before in [true, false] {
            for (hypers, method) in LOSABLE {
                let what = format!("lost {lost_before}, hyper's {hypers}, {method}");
                let (target, conns, heads) = raw_backend(0, Then::DropAfterRequest).await;
                let pool = H1Pool::new(Duration::from_secs(2));
                if lost_before {
                    keep_pipe(&pool, &target, hypers, Peer::Reads).await;
                }
                let sent = pool.request(&target, long(&target, method, empty())).await;
                let err = sent.expect_err("no answer");
                assert!(!err.is_connect(), "{what}: {err}");
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert_eq!(heads.load(Ordering::SeqCst), 1, "{what}");
                assert_eq!(conns.load(Ordering::SeqCst), 1, "{what}");
            }
        }
    }

    /// A lost request comes back whole when there is nothing to connect to
    /// any more: another target may be asked.
    #[tokio::test]
    async fn a_lost_request_that_cannot_go_out_again_is_handed_back() {
        for peer in [Peer::Reads, Peer::Stops] {
            for (hypers, method) in LOSABLE {
                let what = format!("{peer:?}, hyper's {hypers}, {method}");
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
                drop(listener);
                let pool = H1Pool::new(Duration::from_secs(2));
                keep_pipe(&pool, &target, hypers, peer).await;
                let sent = long(&target, method, empty());
                let headers = sent.headers().clone();
                let mut err = pool.request(&target, sent).await.expect_err("gone");
                assert!(err.is_connect(), "{what}: {err}");
                let back = err.take_unsent().expect("the request");
                assert_eq!(back.headers(), &headers, "{what}");
                assert_eq!(back.method(), method, "{what}");
                assert_eq!(back.uri(), "/x?y=1", "{what}");
                assert!(back.body().is_end_stream(), "{what}");
            }
        }
    }

    /// Not again: a request that may not be repeated or has a body, and one
    /// whose answer had begun, be it by an interim one.
    #[tokio::test]
    async fn what_may_have_been_done_is_not_asked_twice() {
        const BEGUN: &[u8] = b"HTTP/1.1 200 OK\r\ncont";
        const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\n";
        let mut cases = Vec::new();
        for hypers in [false, true] {
            for peer in [Peer::Reads, Peer::Stops] {
                for (method, body) in [("POST", ""), ("PATCH", ""), ("POST", "b"), ("PUT", "b")] {
                    cases.push((hypers, method, body, peer));
                }
                cases.push((hypers, "GET", "b", peer));
            }
            for method in ["GET", "OPTIONS"] {
                for answer in [BEGUN, HINTS, b"\r\n"] {
                    cases.push((hypers, method, "", Peer::Says(answer)));
                    cases.push((hypers, method, "", Peer::SaysEarly(answer)));
                }
            }
        }
        for case in cases {
            let (hypers, method, body, peer) = case;
            let (target, conns) = backend(false).await;
            let pool = H1Pool::new(Duration::from_secs(2));
            keep_pipe(&pool, &target, hypers, peer).await;
            let sent = pool
                .request(&target, long(&target, method, full(body)))
                .await;
            let err = sent.expect_err("no answer");
            assert!(!err.is_connect(), "{case:?}: {err}");
            assert_eq!(conns.load(Ordering::SeqCst), 0, "{case:?}");
        }
    }

    #[tokio::test]
    async fn requests_go_in_origin_form() {
        let mut req = get(&EndpointAddr::Tcp("127.0.0.1:1".parse().expect("addr")));
        request_target_form(&mut req);
        assert_eq!(req.uri(), "/x?y=1");
        let mut req = Request::builder()
            .uri("http://127.0.0.1:1/")
            .body(empty())
            .expect("request");
        request_target_form(&mut req);
        assert_eq!(req.uri(), "/");
    }

    #[tokio::test]
    async fn a_refused_connection_is_a_connect_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
        drop(listener);
        let pool = H1Pool::new(Duration::from_secs(2));
        let err = pool
            .request(&target, get(&target))
            .await
            .expect_err("nothing listens");
        assert!(err.is_connect());
    }

    /// A backend that only accepts: each accepted socket is sent back, with
    /// a read timeout that bounds the wait for its end.
    fn silent_backend() -> (EndpointAddr, std::sync::mpsc::Receiver<std::net::TcpStream>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let target = EndpointAddr::Tcp(listener.local_addr().expect("addr"));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok((stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("timeout");
                if tx.send(stream).is_err() {
                    return;
                }
            }
        });
        (target, rx)
    }

    /// A kept hyper connection on a new socket to `target`, and the
    /// backend's end of that socket.
    async fn hyper_conn(
        pool: &H1Pool,
        target: &EndpointAddr,
        accepted: &std::sync::mpsc::Receiver<std::net::TcpStream>,
    ) -> (Pooled, std::net::TcpStream) {
        let io = pool.connect_io(target).await.expect("connect");
        let driven = H1Pool::handshake(io).await.expect("handshake");
        assert!(matches!(driven.watch, Some(Watch::Socket(_))), "watched");
        let peer = accepted
            .recv_timeout(Duration::from_secs(5))
            .expect("accepted");
        (Pooled::Hyper(driven), peer)
    }

    /// The end of the stream reaches the backend: no descriptor of the
    /// socket is left open. Bounded by the read timeout.
    fn assert_closed(mut peer: std::net::TcpStream, why: &str) {
        use std::io::Read as _;
        let mut b = [0u8; 1];
        assert!(
            matches!(peer.read(&mut b), Ok(0)),
            "{why}: the backend did not see the connection close"
        );
    }

    /// A hyper connection the pool does not keep (over the bound) or no
    /// longer keeps (idle too long, reaped) is closed: the second
    /// descriptor kept for [`socket_quiet`] does not hold it open.
    #[tokio::test]
    async fn a_hyper_connection_the_pool_drops_closes_its_socket() {
        let (target, accepted) = silent_backend();
        let pool = H1Pool::new(Duration::from_secs(2));
        pool.idle_cap.store(1, Ordering::Relaxed);
        let (kept, kept_peer) = hyper_conn(&pool, &target, &accepted).await;
        let (over, over_peer) = hyper_conn(&pool, &target, &accepted).await;
        pool.give_back(&target, kept);
        pool.give_back(&target, over);
        assert_eq!(pool.idle_len(&target), 1, "one kept");
        assert_closed(over_peer, "over the bound");
        let old = Instant::now()
            .checked_sub(H1_IDLE + Duration::from_secs(1))
            .expect("past");
        pool.age_first(&target, old);
        pool.reap();
        assert!(pool.is_all_empty(), "reaped");
        assert_closed(kept_peer, "reaped");
    }

    /// A hyper connection without a second descriptor (none could be made)
    /// cannot be checked before reuse: it counts as closed and is not kept.
    #[tokio::test]
    async fn a_hyper_connection_that_cannot_be_watched_is_not_kept() {
        let (mut sends, _peers) = pipe_senders(1).await;
        let Some(Pooled::Hyper(mut driven)) = sends.pop() else {
            panic!("a hyper connection");
        };
        assert!(!driven.closed(), "watched: open");
        driven.watch = None;
        assert!(driven.closed());
        assert!(!driven.quiet());
        let pooled = Pooled::Hyper(driven);
        assert!(pooled.closed());
        let pool = H1Pool::new(Duration::from_secs(2));
        let target = EndpointAddr::Tcp("127.0.0.1:9".parse().expect("addr"));
        pool.give_back(&target, pooled);
        assert!(pool.is_all_empty(), "not kept");
    }

    /// `socket_quiet` on a Unix socket: clean when empty; not clean with a
    /// byte waiting, which is still there to read; not clean at the end.
    #[tokio::test]
    async fn socket_quiet_asks_a_unix_socket_without_taking_from_it() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut near, mut far) = UnixStream::pair().expect("pair");
        assert!(socket_quiet(&near), "empty");
        // A Unix socket's write is in the peer's buffer once it returned.
        far.write_all(b"x").await.expect("write");
        assert!(!socket_quiet(&near), "a byte waits");
        assert!(!socket_quiet(&near), "still waits: peeked, not taken");
        let mut b = [0u8; 1];
        near.read_exact(&mut b).await.expect("read");
        assert_eq!(&b, b"x");
        assert!(socket_quiet(&near), "read: empty again");
        drop(far);
        assert!(!socket_quiet(&near), "closed by the peer");
    }
}
