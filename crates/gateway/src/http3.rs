//! HTTP/3 over QUIC for https listeners with `http3` (feature `http3`).
//!
//! quinn runs QUIC on the listener's UDP port with the same rustls
//! certificate resolver as TCP; hyperium's h3 does the HTTP/3 framing and
//! QPACK. Requests go through [`crate::proxy::handle`] exactly like HTTP/1.1
//! and HTTP/2 ones, so routing, middlewares, limits and logs are shared.

use crate::client::{Body, BoxError};
use crate::proxy::ConnInfo;
use crate::server::DataPlane;
use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, Response, header};
use http_body::Frame;
use http_body_util::BodyExt;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// Most header bytes accepted in a request (same as HTTP/2).
const MAX_FIELD_SECTION: u64 = 64 * 1024;
/// Concurrent requests per connection (same as HTTP/2).
const MAX_STREAMS: u32 = 100;
/// How much waiting for the client a rate is measured over.
const RATE_WINDOW: Duration = Duration::from_secs(10);
/// How much of an answer the client has to take at a time.
const PIECE: usize = 64 * 1024;
/// A client gives room for more of an answer in steps, often once it has
/// read half of what it had room for: megabytes in a browser. One that took
/// a lot may take longer for the next step, up to this many times
/// `limits.client_write_timeout_ms`.
const MOST_PATIENCE: u32 = 10;
/// What a connection holds of its answers until the client has them: room
/// for 160 Mbit/s at 100 ms. (quinn's own default is 10 MB.)
const SEND_WINDOW: u64 = 2 * 1024 * 1024;
/// How long what a connection that ended leaves behind may take to end.
const LEFT_BEHIND: Duration = Duration::from_secs(1);
/// The end of an answer is on its way for as long as something is heard of
/// it this often. Longer than a line that loses packets is silent.
const LAST_PIECES: Duration = Duration::from_secs(5);
/// How long a connection that is told to go stays without a request, once
/// its last answer has arrived; and how often that is looked at.
const GOING: Duration = Duration::from_secs(1);
/// How long a request that is answered keeps its place for the next piece its
/// client sends of it.
const UNREAD: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum Http3Error {
    #[error("TLS configuration for QUIC: {0}")]
    Tls(String),
    #[error("QUIC endpoint: {0}")]
    Io(#[from] std::io::Error),
}

/// Binds the UDP socket HTTP/3 will use (the fallible step of an apply).
pub fn bind(address: SocketAddr) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(address)
}

/// A running HTTP/3 endpoint. [`Running::stop`] refuses new connections;
/// open ones finish their requests.
#[derive(Debug)]
pub struct Running {
    endpoint: quinn::Endpoint,
    stop: watch::Sender<bool>,
    slots: Arc<crate::overload::Gate>,
}

impl Running {
    /// A new listener connection limit for the running endpoint.
    pub fn set_max_connections(&self, max: u32) {
        self.slots.set(max as usize, 0, Duration::ZERO);
    }

    pub fn stop(&self) {
        let _ = self.stop.send(true);
        self.endpoint.set_server_config(None);
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
}

fn server_config(plane: &DataPlane) -> Result<quinn::ServerConfig, Http3Error> {
    let mut tls = crate::tls::server_config(plane.snapshot.clone(), plane.tls_provider.clone())
        .map_err(|e| Http3Error::Tls(e.to_string()))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|e| Http3Error::Tls(e.to_string()))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_STREAMS.into())
        // The peer's control and QPACK streams, plus room for extensions.
        .max_concurrent_uni_streams(8u32.into())
        .send_window(SEND_WINDOW)
        .max_idle_timeout(Some(
            Duration::from_secs(30)
                .try_into()
                .map_err(|_| Http3Error::Tls("idle timeout".into()))?,
        ))
        // For answers that take their time. It keeps an idle connection
        // open as well: that one is for `idle_connection_timeout_ms`.
        .keep_alive_interval(Some(Duration::from_secs(15)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// Starts HTTP/3 on `socket` for listener `name`.
pub fn start(
    name: Arc<str>,
    socket: UdpSocket,
    plane: DataPlane,
    max_connections: u32,
) -> Result<Running, Http3Error> {
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config(&plane)?),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let (stop, stop_rx) = watch::channel(false);
    tracing::info!(listener = %name, address = %endpoint.local_addr()?, "HTTP/3 listening");
    let slots = crate::overload::Gate::new(max_connections as usize, 0, Duration::ZERO);
    tokio::spawn(accept_loop(
        endpoint.clone(),
        name,
        plane,
        slots.clone(),
        stop_rx,
    ));
    Ok(Running {
        endpoint,
        stop,
        slots,
    })
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    name: Arc<str>,
    plane: DataPlane,
    slots: Arc<crate::overload::Gate>,
    mut stop: watch::Receiver<bool>,
) {
    let mut draining = plane.draining.clone();
    loop {
        let incoming = tokio::select! {
            i = endpoint.accept() => match i { Some(i) => i, None => break },
            _ = stop.changed() => break,
            _ = draining.changed() => break,
        };
        let (n, max_connections) = (slots.count(), slots.max());
        if n >= max_connections {
            incoming.refuse();
            continue;
        }
        // Under load, make clients prove their address first (a Retry round
        // trip) so spoofed Initials cannot fill the connection table.
        if n * 2 >= max_connections && !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        // QUIC cannot leave a connection in a kernel backlog: over either
        // limit it is refused.
        let (Some(permit), Some(global)) = (slots.try_enter(), plane.connections.try_enter())
        else {
            incoming.refuse();
            continue;
        };
        let plane = plane.clone();
        let name = name.clone();
        let guard = plane.tracker.enter();
        tokio::spawn(async move {
            let gauge = plane.metrics.connections(&name);
            gauge.inc();
            connection(incoming, name, plane).await;
            gauge.dec();
            drop((permit, global));
            drop(guard);
        });
    }
    // New connections are refused; established ones finish.
    endpoint.set_server_config(None);
    tracing::info!(listener = %name, "HTTP/3 stopped accepting");
}

async fn connection(incoming: quinn::Incoming, name: Arc<str>, plane: DataPlane) {
    let limits = plane.snapshot.load().limits.clone();
    let handshake = Duration::from_millis(limits.tls_handshake_timeout_ms);
    let conn = match tokio::time::timeout(handshake, incoming).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            plane.metrics.tls_failures(&name).inc();
            tracing::debug!(listener = %name, error = %e, "QUIC handshake failed");
            return;
        }
        Err(_) => {
            plane.metrics.tls_failures(&name).inc();
            tracing::debug!(listener = %name, "QUIC handshake timed out");
            return;
        }
    };
    let peer = conn.remote_address();
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let sni = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.server_name.map(|s| s.to_ascii_lowercase()));
    let trusted = plane
        .snapshot
        .load()
        .listeners
        .get(&name)
        .and_then(|t| t.trusted.clone())
        .filter(|t| t.contains(peer.ip()));
    let limit = if trusted.is_some() {
        0
    } else {
        limits.max_connections_per_client
    };
    let Ok(slot) = plane.client_connections.acquire(peer.ip(), limit) else {
        plane.metrics.client_limited("connections");
        conn.close(0x0101u32.into(), b"");
        return;
    };
    let info = Arc::new(ConnInfo {
        on: Arc::new(crate::proxy::ConnShared {
            listener: name.clone(),
            requests: plane.client_requests.clone(),
            metrics: plane.metrics.clone(),
        }),
        peer,
        tls: true,
        sni,
        // Never asked for over QUIC; validation keeps such routes away.
        client_cert: Default::default(),
        trusted,
        slot,
        places: None,
        peer_header: std::sync::OnceLock::new(),
        timers: std::sync::Mutex::new(Vec::new()),
    });
    let quic = conn.clone();
    let header_timeout = Duration::from_millis(limits.request_header_timeout_ms);
    let setup = async {
        // Writes the gateway's settings, for which the client has to give
        // room.
        h3::server::builder()
            .max_field_section_size(MAX_FIELD_SECTION)
            .build::<_, Bytes>(h3_quinn::Connection::new(conn))
            .await
    };
    let mut h3 = match tokio::time::timeout(header_timeout, setup).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::debug!(listener = %name, peer = %peer, error = %e, "HTTP/3 setup failed");
            return;
        }
        Err(_) => {
            tracing::debug!(listener = %name, peer = %peer, "HTTP/3 setup timed out");
            quic.close(H3_NO_ERROR.into(), b"");
            return;
        }
    };
    let mut draining = plane.draining.clone();
    let mut going_away = false;
    let pace = Pace {
        patience: limits.client_write_timeout_ms,
        rate: limits.min_response_rate,
    };
    // The first request has as long as its head would; `0`: no limit.
    let mut idle_ms = limits.request_header_timeout_ms;
    let mut requests = tokio::task::JoinSet::new();
    let idle = tokio::time::sleep(Duration::from_millis(idle_ms));
    tokio::pin!(idle);
    // Since when nothing runs here, and whether all answers are there.
    let mut last_end = tokio::time::Instant::now();
    let mut arrived = true;
    let mut sent = Sent::of(&quic);
    loop {
        if !going_away && crate::server::stops(&draining) {
            going_away = true;
            // GOAWAY with the first request that is not served: those
            // before it finish, those from it on may be asked again
            // elsewhere (RFC 9114 section 5.2).
            match tokio::time::timeout(GOING, h3.shutdown(1)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break,
                // The client has no room for it. Requests that come are
                // refused; those that run go on, and so does the end of an
                // answer that is on its way.
                Err(_) if requests.is_empty() && arrived => break,
                Err(_) => {}
            }
            idle.as_mut().reset(tokio::time::Instant::now() + GOING);
        }
        let next = tokio::select! {
            n = h3.accept() => n,
            Some(_) = requests.join_next() => {
                if requests.is_empty() {
                    last_end = tokio::time::Instant::now();
                    if !arrived {
                        sent = Sent::of(&quic);
                        idle.as_mut().reset(last_end + GOING);
                    } else if !going_away {
                        idle.as_mut().reset(last_end + Duration::from_millis(idle_ms));
                    }
                }
                continue;
            }
            () = idle.as_mut(), if requests.is_empty()
                && (idle_ms > 0 || going_away || !arrived) =>
            {
                // The end of an answer may still be on its way: closing
                // would cut it off.
                if !arrived {
                    arrived = sent.all_there(&quic);
                    if !arrived {
                        idle.as_mut().reset(tokio::time::Instant::now() + GOING);
                        continue;
                    }
                }
                let end = last_end + Duration::from_millis(idle_ms);
                if !going_away && (idle_ms == 0 || end > tokio::time::Instant::now()) {
                    idle.as_mut().reset(end);
                    continue;
                }
                tracing::debug!(listener = %name, "idle HTTP/3 connection closed");
                quic.close(H3_NO_ERROR.into(), b"");
                return;
            }
            // (Acted on above.)
            _ = draining.changed(), if !going_away => continue,
        };
        match next {
            Ok(Some(resolver)) if going_away => {
                requests.spawn(async move {
                    let refused = async {
                        let Ok((_, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                        stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                    };
                    let _ = tokio::time::timeout(GOING, refused).await;
                });
            }
            Ok(Some(resolver)) => {
                let info = info.clone();
                let snapshot = plane.snapshot.clone();
                idle_ms = limits.idle_connection_timeout_ms;
                arrived = false;
                requests.spawn(async move {
                    let resolved =
                        tokio::time::timeout(header_timeout, resolver.resolve_request()).await;
                    match resolved {
                        Ok(Ok((req, stream))) => request(req, stream, info, snapshot, pace).await,
                        Ok(Err(e)) => tracing::debug!(error = %e, "HTTP/3 request refused"),
                        Err(_) => tracing::debug!("HTTP/3 request headers timed out"),
                    }
                });
            }
            Ok(None) => {
                // The client says it is done; what it asked for still
                // reaches it.
                if !arrived {
                    let mut sent = Sent::of(&quic);
                    while tokio::time::timeout(GOING, quic.closed()).await.is_err()
                        && !sent.all_there(&quic)
                    {}
                }
                break;
            }
            Err(e) => {
                if !e.is_h3_no_error() {
                    tracing::debug!(listener = %name, peer = %peer, error = %e, "HTTP/3 connection closed with an error");
                }
                break;
            }
        }
    }
    // The client is gone, or has all it asked for. What still runs for it
    // ends with this function.
    let _ = tokio::time::timeout(LEFT_BEHIND, async {
        while requests.join_next().await.is_some() {}
    })
    .await;
}

/// `H3_NO_ERROR` (RFC 9114 section 8.1).
const H3_NO_ERROR: u32 = 0x100;

/// What a connection has sent of its answers and heard of them, to see
/// whether they are still on their way.
struct Sent {
    pieces: u64,
    /// Measured anew with every packet the client confirms that carried
    /// more than confirmations: its own keep-alives do not touch it, and
    /// the gateway's are further apart than the looks.
    round_trip: Duration,
    /// When either last changed, as far as it was looked at.
    heard: tokio::time::Instant,
}

impl Sent {
    fn of(quic: &quinn::Connection) -> Self {
        let stats = quic.stats();
        Self {
            pieces: stats.frame_tx.stream,
            round_trip: stats.path.rtt,
            heard: tokio::time::Instant::now(),
        }
    }

    /// Whether nothing was heard for [`LAST_PIECES`]; to be asked more
    /// often than that.
    fn all_there(&mut self, quic: &quinn::Connection) -> bool {
        let now = Self::of(quic);
        if (now.pieces, now.round_trip) != (self.pieces, self.round_trip) {
            *self = now;
        }
        self.heard.elapsed() >= LAST_PIECES
    }
}

/// How fast a client has to take an answer.
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// `limits.client_write_timeout_ms`: for every [`PIECE`]; `0`: no limit.
    patience: u64,
    /// `limits.min_response_rate`: bytes per second, over every ten seconds
    /// of waiting for the client; `0`: no limit.
    rate: u64,
}

/// One answer on its way to the client. Everything that is written, its
/// headers and its end included, waits for the client's leave: every wait
/// goes through here.
struct Delivery {
    pace: Pace,
    /// Bytes of the body taken so far.
    taken: u64,
    /// The time spent waiting for the client in the current window of the
    /// rate check, and the bytes it took meanwhile.
    waited: Duration,
    window: u64,
}

impl Delivery {
    const fn new(pace: Pace) -> Self {
        Self {
            pace,
            taken: 0,
            waited: Duration::ZERO,
            window: 0,
        }
    }

    /// How long the client may take nothing now.
    fn patience(&self) -> Duration {
        let once = Duration::from_millis(match self.pace.patience {
            // A day: as good as none.
            0 => return Duration::from_secs(86_400),
            ms => ms,
        });
        let steps = (self.taken / PIECE as u64).saturating_add(1);
        once.saturating_mul(u32::try_from(steps).map_or(MOST_PATIENCE, |n| n.min(MOST_PATIENCE)))
    }

    /// Waits until the client took `len` bytes of the body with `write`.
    async fn write(
        &mut self,
        len: usize,
        write: impl Future<Output = Result<(), h3::error::StreamError>>,
    ) -> Result<(), Unsent> {
        let began = std::time::Instant::now();
        tokio::time::timeout(self.patience(), write)
            .await
            .map_err(|_| Unsent::Slow("slow_reader"))??;
        self.taken = self.taken.saturating_add(len as u64);
        self.window = self.window.saturating_add(len as u64);
        self.waited += began.elapsed();
        if self.pace.rate > 0 && self.waited >= RATE_WINDOW {
            let wanted = u128::from(self.pace.rate) * self.waited.as_millis();
            if u128::from(self.window) * 1_000 < wanted {
                return Err(Unsent::Slow("slow_response_rate"));
            }
            (self.waited, self.window) = (Duration::ZERO, 0);
        }
        Ok(())
    }
}

/// Why an answer did not reach its client.
enum Unsent {
    Failed(h3::error::StreamError),
    /// The client takes it too slowly; which limit it was.
    Slow(&'static str),
}

impl From<h3::error::StreamError> for Unsent {
    fn from(e: h3::error::StreamError) -> Self {
        Self::Failed(e)
    }
}

/// What an HTTP/3 connection asks (`crate::request_slots`).
struct Requests;

impl crate::request_slots::Serve for Requests {
    type Request = (
        Request<RequestBody>,
        Arc<ConnInfo>,
        Arc<arc_swap::ArcSwap<crate::snapshot::Snapshot>>,
    );
    type Answer = http::Response<crate::client::Body>;

    async fn serve((req, info, snapshot): Self::Request) -> Self::Answer {
        let Ok(resp) = crate::proxy::handle(req, info, snapshot).await;
        resp
    }
}

type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn request(
    req: Request<()>,
    stream: Stream,
    info: Arc<ConnInfo>,
    snapshot: Arc<arc_swap::ArcSwap<crate::snapshot::Snapshot>>,
    pace: Pace,
) {
    let (mut send, mut recv) = stream.split();
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    // Most requests without a body arrive with their stream already
    // finished: find out before routing, so they count as bodyless (no
    // chunked upstream request, safe to retry on another target).
    let (tx, rx) = mpsc::channel(4);
    let mut ended = false;
    let mut reading = false;
    if declared == Some(0) || declared.is_none() {
        match tokio::time::timeout(Duration::from_millis(50), recv.recv_data()).await {
            Ok(Ok(None)) => ended = true,
            Ok(Ok(Some(mut b))) => {
                let first = b.copy_to_bytes(b.remaining());
                if declared == Some(0) && !first.is_empty() {
                    // DATA after `content-length: 0`: malformed (RFC 9114
                    // section 4.1.2), not a request without a body.
                    tracing::debug!("HTTP/3 request has DATA past its content-length");
                    let refusal = crate::proxy::status(http::StatusCode::BAD_REQUEST);
                    let _ = respond(&mut send, refusal, pace).await;
                    recv.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                    return;
                }
                let _ = tx.try_send(Ok(Frame::data(first)));
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "HTTP/3 request body failed");
                return;
            }
            // The read goes on, `read_body` takes it over.
            Err(_) => reading = true,
        }
    }
    if !ended {
        tokio::spawn(read_body(recv, tx, declared, reading));
    }
    let body = RequestBody {
        rx,
        ended,
        remaining: declared,
    };
    let on = info.on.clone();
    let asked = (req.map(|()| body), info, snapshot);
    let resp = crate::request_slots::serve::<Requests>(asked).await;
    match respond(&mut send, resp, pace).await {
        Ok(()) => return,
        Err(Unsent::Slow(kind)) => {
            on.metrics.client_limited(kind);
            tracing::debug!(
                limit = kind,
                "client takes its HTTP/3 answer too slowly, stream reset"
            );
        }
        Err(Unsent::Failed(e)) => {
            if !e.is_h3_no_error() {
                tracing::debug!(error = %e, "HTTP/3 response failed");
            }
        }
    }
    send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
}

/// `left`: what of a declared length has not arrived. `reading`: a read is
/// under way already.
async fn read_body(
    mut recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    tx: mpsc::Sender<Result<Frame<Bytes>, BoxError>>,
    mut left: Option<u64>,
    mut reading: bool,
) {
    loop {
        // With no read under way it is told to stop at once.
        if !std::mem::take(&mut reading) && tx.is_closed() && left != Some(0) {
            recv.stop_sending(h3::error::Code::H3_NO_ERROR);
            return;
        }
        let next = tokio::select! {
            next = recv.recv_data() => next,
            // Nobody reads the rest: the answer is given, or this was all.
            // Then only the end of the stream is missing, and a client
            // that is told to stop there may take its upload for failed.
            () = tx.closed() => {
                // A read is under way and has the stream. Dropped with it,
                // the stream would be stopped with code 0, which is none of
                // HTTP/3: a client may take the request for failed and throw
                // the answer away. So the read comes back first. After the
                // stop there must be none: it would find the end of the
                // stream in the middle of a frame, for which the library
                // closes the whole connection.
                if let Ok(Ok(Some(_))) = tokio::time::timeout(UNREAD, recv.recv_data()).await {
                    recv.stop_sending(h3::error::Code::H3_NO_ERROR);
                }
                return;
            }
        };
        match next {
            Ok(Some(mut b)) => {
                let chunk = b.copy_to_bytes(b.remaining());
                left = left.map(|l| l.saturating_sub(chunk.len() as u64));
                if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                    recv.stop_sending(h3::error::Code::H3_NO_ERROR);
                    return;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = tx.send(Err(Box::new(e))).await;
                return;
            }
        }
    }
    match recv.recv_trailers().await {
        Ok(Some(t)) => {
            let _ = tx.send(Ok(Frame::trailers(t))).await;
        }
        Ok(None) => {}
        Err(e) => {
            let _ = tx.send(Err(Box::new(e))).await;
        }
    }
}

/// Headers HTTP/3 does not carry (RFC 9114 section 4.2).
fn strip_connection_headers(h: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::HeaderName::from_static("keep-alive"),
        header::HeaderName::from_static("proxy-connection"),
    ] {
        h.remove(name);
    }
}

async fn respond(
    send: &mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    resp: Response<Body>,
    pace: Pace,
) -> Result<(), Unsent> {
    let mut delivery = Delivery::new(pace);
    let (mut parts, mut body) = resp.into_parts();
    strip_connection_headers(&mut parts.headers);
    let head = Response::from_parts(parts, ());
    delivery.write(0, send.send_response(head)).await?;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            // The upstream broke off: reset the stream rather than end it
            // cleanly, so the client knows the body is incomplete.
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return Ok(());
        };
        match frame.into_data() {
            Ok(mut data) => {
                while !data.is_empty() {
                    let piece = data.split_to(data.len().min(PIECE));
                    delivery.write(piece.len(), send.send_data(piece)).await?;
                }
            }
            Err(frame) => {
                if let Ok(mut t) = frame.into_trailers() {
                    strip_connection_headers(&mut t);
                    return delivery.write(0, send.send_trailers(t)).await;
                }
            }
        }
    }
    delivery.write(0, send.finish()).await
}

/// The request body handed to the proxy, fed by [`read_body`].
struct RequestBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>,
    ended: bool,
    /// Declared length not yet received.
    remaining: Option<u64>,
}

impl http_body::Body for RequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let r = self.rx.poll_recv(cx);
        // The DATA received must add up to the declared length (RFC 9114
        // section 4.1.2): more or less is a malformed request, an error to
        // whoever is reading the body, never a shortened or padded one.
        match &r {
            Poll::Ready(None) => {
                self.ended = true;
                if self.remaining.is_some_and(|n| n > 0) {
                    return Poll::Ready(Some(Err(
                        "request body shorter than content-length".into()
                    )));
                }
            }
            Poll::Ready(Some(Ok(f))) => {
                if let (Some(d), Some(n)) = (f.data_ref(), self.remaining.as_mut()) {
                    let Some(left) = n.checked_sub(d.len() as u64) else {
                        self.ended = true;
                        return Poll::Ready(Some(Err(
                            "request body longer than content-length".into()
                        )));
                    };
                    *n = left;
                }
            }
            _ => {}
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.ended
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match (self.ended, self.remaining) {
            (true, _) => http_body::SizeHint::with_exact(0),
            (false, Some(n)) => http_body::SizeHint::with_exact(n),
            (false, None) => http_body::SizeHint::default(),
        }
    }
}
