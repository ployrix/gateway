//! Listeners and client connections.

use crate::metrics::Metrics;
use crate::proxy::ConnInfo;
use crate::snapshot::Snapshot;
use crate::tls;
use arc_swap::ArcSwap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ployrix_gateway_config::{Listener, ListenerProtocol};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsAcceptor;

/// Counts open connections so shutdown can wait for them.
#[derive(Debug, Default)]
pub struct ConnTracker {
    open: AtomicUsize,
    idle: Notify,
}

impl ConnTracker {
    pub(crate) fn enter(self: &Arc<Self>) -> ConnGuard {
        self.open.fetch_add(1, Ordering::AcqRel);
        ConnGuard(self.clone())
    }

    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    /// Resolves once no connection is open.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.open() == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub(crate) struct ConnGuard(Arc<ConnTracker>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.0.open.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Everything a connection task needs; cheap to clone.
#[derive(Debug, Clone)]
pub struct DataPlane {
    pub snapshot: Arc<ArcSwap<Snapshot>>,
    pub metrics: Arc<Metrics>,
    pub tracker: Arc<ConnTracker>,
    /// Flips to true when the process starts draining.
    pub draining: watch::Receiver<bool>,
    pub tls_provider: Arc<rustls::crypto::CryptoProvider>,
    /// Which handshakes ask for a client certificate (set just before the
    /// snapshot whose routes want one; a connection made in between is
    /// refused by those routes, never let in).
    pub client_certs: Arc<arc_swap::ArcSwapOption<crate::client_cert::Asking>>,
    /// Open connections per client, across listeners.
    pub client_connections: Arc<crate::limits::ClientCounter>,
    /// Requests in flight per client.
    pub client_requests: Arc<crate::limits::ClientCounter>,
    /// Open connections across every listener (`limits.max_connections`;
    /// counted even while that limit is off, so turning it on is exact).
    pub connections: Arc<crate::overload::Gate>,
    /// Finds idle HTTP/1.1 connections to park.
    pub parker: Arc<crate::park::Parker>,
    /// Where client connections are served.
    pub workers: Arc<crate::connection_workers::Workers>,
    /// Whether plain HTTP/1.1 requests are served by the gateway's own
    /// loop (`crate::http1_server`).
    pub http1_fast: Arc<std::sync::atomic::AtomicBool>,
    /// Whether that loop serves plain forwards by the flat path
    /// (`crate::http1_flat`).
    pub http1_flat: Arc<std::sync::atomic::AtomicBool>,
    /// Requests whose upstream the flat path asked itself.
    pub http1_flat_served: Arc<crate::metrics::ShardedCounter>,
}

/// A bound socket that is not accepting yet. Binding is the fallible step
/// of applying a configuration; it happens before the snapshot swap.
#[derive(Debug)]
pub struct BoundListener {
    pub spec: Listener,
    socket: TcpListener,
    /// HTTP/3's UDP socket, on the same port.
    #[cfg(feature = "http3")]
    udp: Option<std::net::UdpSocket>,
}

/// Listen queue depth matching Linux `net.core.somaxconn` (4096) so high-rate
/// connection bursts (`c >= 512`) do not hit `std::net::TcpListener`'s 128-slot
/// backlog and trigger 1-second TCP SYN retransmission stalls.
const TCP_LISTEN_BACKLOG: u32 = 4096;

impl BoundListener {
    pub async fn bind(spec: &Listener) -> std::io::Result<Self> {
        let sock = match spec.address {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        sock.set_reuseaddr(true)?;
        sock.bind(spec.address)?;
        let socket = sock.listen(TCP_LISTEN_BACKLOG)?;
        #[cfg(feature = "http3")]
        let udp = match spec.http3 {
            Some(_) => Some(crate::http3::bind(socket.local_addr()?)?),
            None => None,
        };
        Ok(Self {
            spec: spec.clone(),
            socket,
            #[cfg(feature = "http3")]
            udp,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// A listener that is accepting. Dropping the handle's sender stops the
/// accept loop; open connections continue until they finish or the process
/// drains.
#[derive(Debug)]
pub struct RunningListener {
    pub spec: Listener,
    pub local_addr: SocketAddr,
    stop: watch::Sender<bool>,
    /// The listener's connection limit; changed in place on a reload.
    slots: Arc<crate::overload::Gate>,
    /// The UDP port HTTP/3 is served on; 0 when it is not.
    h3_port: Arc<AtomicU16>,
    #[cfg(feature = "http3")]
    h3: Option<crate::http3::Running>,
}

impl RunningListener {
    pub fn stop(&mut self) {
        let _ = self.stop.send(true);
        self.stop_h3();
    }

    /// Applies a new `limits.max_connections_per_listener` to the running
    /// listener (TCP and HTTP/3): a raised limit accepts at once, a lowered
    /// one accepts nobody new until enough connections have closed.
    pub fn set_max_connections(&self, max: u32) {
        self.slots.set(max as usize, 0, Duration::ZERO);
        #[cfg(feature = "http3")]
        if let Some(r) = &self.h3 {
            r.set_max_connections(max);
        }
    }

    /// Whether HTTP/3 is being served.
    pub fn serves_h3(&self) -> bool {
        self.h3_port.load(Ordering::Acquire) != 0
    }

    /// The address HTTP/3 is served on.
    pub fn h3_addr(&self) -> Option<SocketAddr> {
        #[cfg(feature = "http3")]
        if let Some(r) = &self.h3 {
            return r.local_addr().ok();
        }
        None
    }

    /// Starts HTTP/3 on an already bound UDP socket. A failure is logged:
    /// TCP keeps working and `Alt-Svc` is not sent.
    #[cfg(feature = "http3")]
    pub fn start_h3(&mut self, udp: std::net::UdpSocket, plane: DataPlane, max_connections: u32) {
        let name: Arc<str> = self.spec.name.as_str().into();
        match crate::http3::start(name.clone(), udp, plane, max_connections) {
            Ok(r) => {
                let port = r.local_addr().map_or(0, |a| a.port());
                self.h3_port.store(port, Ordering::Release);
                self.h3 = Some(r);
            }
            Err(e) => tracing::error!(listener = %name, error = %e, "HTTP/3 did not start"),
        }
    }

    pub fn stop_h3(&mut self) {
        self.h3_port.store(0, Ordering::Release);
        #[cfg(feature = "http3")]
        if let Some(r) = self.h3.take() {
            r.stop();
        }
    }
}

pub fn start(
    bound: BoundListener,
    plane: DataPlane,
    max_connections: u32,
) -> Result<RunningListener, rustls::Error> {
    let local_addr = bound.socket.local_addr().unwrap_or(bound.spec.address);
    let acceptor = match bound.spec.protocol {
        ListenerProtocol::Http | ListenerProtocol::Tcp => None,
        ListenerProtocol::Https => Some(TlsAcceptor::from(Arc::new(tls::server_config(
            plane.snapshot.clone(),
            plane.tls_provider.clone(),
        )?))),
    };
    let (stop, stop_rx) = watch::channel(false);
    let name: Arc<str> = bound.spec.name.as_str().into();
    tracing::info!(listener = %name, address = %local_addr, protocol = ?bound.spec.protocol, "listening");
    let h3_port = Arc::new(AtomicU16::new(0));
    let slots = crate::overload::Gate::new(max_connections as usize, 0, Duration::ZERO);
    tokio::spawn(accept_loop(
        bound.socket,
        name,
        acceptor,
        plane.clone(),
        slots.clone(),
        stop_rx,
        h3_port.clone(),
    ));
    #[allow(unused_mut)]
    let mut running = RunningListener {
        spec: bound.spec,
        local_addr,
        stop,
        slots,
        h3_port,
        #[cfg(feature = "http3")]
        h3: None,
    };
    #[cfg(feature = "http3")]
    if let Some(udp) = bound.udp {
        running.start_h3(udp, plane, max_connections);
    }
    #[cfg(not(feature = "http3"))]
    drop(plane);
    Ok(running)
}

async fn accept_loop(
    socket: TcpListener,
    name: Arc<str>,
    acceptor: Option<TlsAcceptor>,
    plane: DataPlane,
    slots: Arc<crate::overload::Gate>,
    mut stop: watch::Receiver<bool>,
    h3_port: Arc<AtomicU16>,
) {
    let mut draining = plane.draining.clone();
    let gauge = plane.metrics.connections(&name);
    loop {
        let (stream, peer) = tokio::select! {
            r = socket.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    // EMFILE and friends: back off instead of spinning.
                    tracing::warn!(listener = %name, error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = stop.changed() => break,
            _ = draining.changed() => break,
        };
        // Backpressure: at the listener's or the gateway's connection limit
        // this connection waits and the loop stops accepting, so the kernel
        // backlog holds the next ones. The places are taken once a
        // connection is there: taken before, they would hold a place
        // another listener's waiting client needs, and a lowered limit
        // would still let one more in on a place taken under the old one.
        let permit = tokio::select! {
            p = slots.wait() => p,
            _ = stop.changed() => break,
            _ = draining.changed() => break,
        };
        let global = tokio::select! {
            p = plane.connections.wait() => p,
            _ = stop.changed() => break,
            _ = draining.changed() => break,
        };
        let _ = stream.set_nodelay(true);
        let plane = plane.clone();
        let name = name.clone();
        let acceptor = acceptor.clone();
        let gauge = gauge.clone();
        let guard = plane.tracker.enter();
        let h3_port = h3_port.load(Ordering::Acquire);
        let workers = plane.workers.clone();
        match acceptor {
            None => {
                workers.serve(stream, move |stream| async move {
                    gauge.inc();
                    // The places go with the connection: an upgraded tunnel
                    // (WebSocket) outlives `serve_plain` and keeps them while it is open.
                    serve_plain(stream, peer, name, plane, (permit, global)).await;
                    gauge.dec();
                    drop(guard);
                });
            }
            Some(acc) => {
                workers.serve(stream, move |stream| async move {
                    gauge.inc();
                    serve_tls(stream, peer, name, acc, plane, h3_port, (permit, global)).await;
                    gauge.dec();
                    drop(guard);
                });
            }
        }
    }
    tracing::info!(listener = %name, "stopped accepting");
}

async fn resolve_peer(
    stream: &mut TcpStream,
    mut peer: SocketAddr,
    name: &Arc<str>,
    plane: &DataPlane,
    limits: &ployrix_gateway_config::Limits,
    trusted: Option<Arc<crate::net::Networks>>,
    proxy_protocol: bool,
) -> Option<(
    SocketAddr,
    Option<Arc<crate::net::Networks>>,
    Option<crate::limits::Slot>,
)> {
    // A trusted balancer may name the client in a PROXY header before the
    // first byte of HTTP or TLS.
    let mut named = false;
    if proxy_protocol && trusted.as_ref().is_some_and(|t| t.contains(peer.ip())) {
        match Box::pin(crate::proxy_protocol::read(
            stream,
            Duration::from_millis(limits.request_header_timeout_ms),
        ))
        .await
        {
            Ok(Some(source)) => {
                peer = source;
                named = true;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::debug!(listener = %name, peer = %peer, error = %e, "PROXY header refused");
                return None;
            }
        }
    }
    // A client the balancer named is a client, never a trusted proxy, even
    // when its address falls in a trusted range (clients behind the
    // balancer may come from the same private network): it is counted,
    // and its forwarding headers are not believed.
    let trusted = trusted.filter(|t| !named && t.contains(peer.ip()));
    // A trusted proxy speaks for many clients: it is not counted itself.
    let limit = if trusted.is_some() {
        0
    } else {
        limits.max_connections_per_client
    };
    let Ok(slot) = plane.client_connections.acquire(peer.ip(), limit) else {
        plane.metrics.client_limited("connections");
        tracing::debug!(listener = %name, peer = %peer, "per-client connection limit");
        return None;
    };
    Some((peer, trusted, slot))
}

async fn serve_plain(
    mut stream: TcpStream,
    peer: SocketAddr,
    name: Arc<str>,
    plane: DataPlane,
    places: crate::proxy::ConnPlaces,
) {
    let (limits, trusted, proxy_protocol, tcp) = {
        let snap = plane.snapshot.load();
        let (trusted, proxy_protocol, tcp) =
            snap.listeners.get(&name).map_or((None, false, false), |t| {
                (
                    t.trusted.clone(),
                    t.proxy_protocol,
                    t.protocol == ListenerProtocol::Tcp,
                )
            });
        (snap.limits.clone(), trusted, proxy_protocol, tcp)
    };
    let Some((peer, trusted, slot)) = resolve_peer(
        &mut stream,
        peer,
        &name,
        &plane,
        &limits,
        trusted,
        proxy_protocol,
    )
    .await
    else {
        return;
    };
    if tcp {
        let _held = (slot, places);
        Box::pin(crate::tcp::serve(stream, peer, name, plane)).await;
        return;
    }
    let info = ConnInfo {
        listener: name,
        peer,
        tls: false,
        sni: None,
        client_cert: Default::default(),
        trusted,
        slot,
        places: Some(places),
        requests: plane.client_requests.clone(),
        metrics: plane.metrics.clone(),
        peer_header: std::sync::OnceLock::new(),
        timers: std::sync::Mutex::new(Vec::new()),
    };
    // Peek up to 4 bytes without consuming them from the socket buffer so
    // HTTP/1.1 connections bypass `auto::Builder`'s `Rewind` + `Http2` enum
    // overhead while fragmented or full `PRI ` (h2c prior knowledge) prefaces
    // fall back seamlessly to `serve_http_auto`.
    let mut magic = [0u8; 4];
    let mut draining = plane.draining.clone();
    let peek_timeout = Duration::from_millis(limits.request_header_timeout_ms);
    let peeked = tokio::select! {
        r = tokio::time::timeout(peek_timeout, stream.peek(&mut magic)) => r,
        _ = draining.changed() => return,
    };
    match peeked {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
        Ok(Ok(n)) if magic[..n] != b"PRI "[..n] => {
            serve_http_h1(stream, info, plane, &limits, None).await;
        }
        Ok(Ok(_)) => {
            Box::pin(serve_http_auto(stream, info, plane, &limits, None)).await;
        }
    }
}

async fn serve_tls(
    mut stream: TcpStream,
    peer: SocketAddr,
    name: Arc<str>,
    acc: TlsAcceptor,
    plane: DataPlane,
    h3_port: u16,
    places: crate::proxy::ConnPlaces,
) {
    let (limits, trusted, proxy_protocol, alt_svc) = {
        let snap = plane.snapshot.load();
        let (trusted, proxy_protocol, advertise) =
            snap.listeners.get(&name).map_or((None, false, None), |t| {
                (t.trusted.clone(), t.proxy_protocol, t.h3_advertise_port)
            });
        // HTTP/3 on the same port (or the advertised one), valid for a day.
        let alt_svc = (h3_port != 0).then(|| {
            let port = advertise.unwrap_or(h3_port);
            http::HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
                .expect("ASCII header value")
        });
        (snap.limits.clone(), trusted, proxy_protocol, alt_svc)
    };
    let Some((peer, trusted, slot)) = resolve_peer(
        &mut stream,
        peer,
        &name,
        &plane,
        &limits,
        trusted,
        proxy_protocol,
    )
    .await
    else {
        return;
    };
    let handshake = tokio::time::timeout(
        Duration::from_millis(limits.tls_handshake_timeout_ms),
        async {
            let asking = plane.client_certs.load_full().filter(|a| a.on(&name));
            let Some(asking) = asking else {
                return acc.accept(stream).await.map(|tls| (tls, false));
            };
            let start = tokio_rustls::LazyConfigAcceptor::new(Default::default(), stream).await?;
            let ask = asking.config(&name, start.client_hello().server_name());
            let asked = ask.is_some();
            let config = ask.unwrap_or_else(|| acc.config().clone());
            start.into_stream(config).await.map(|tls| (tls, asked))
        },
    )
    .await;
    match handshake {
        Ok(Ok((tls, asked))) => {
            let (_, session) = tls.get_ref();
            let client_cert = if asked {
                crate::client_cert::presented(session)
            } else {
                Default::default()
            };
            let alpn = match session.alpn_protocol() {
                Some(b"http/1.1") => AlpnProto::H1,
                Some(b"h2") => AlpnProto::H2,
                _ => AlpnProto::Auto,
            };
            let sni = session.server_name().map(str::to_ascii_lowercase);
            let info = ConnInfo {
                listener: name,
                peer,
                tls: true,
                sni,
                client_cert,
                trusted,
                slot,
                places: Some(places),
                requests: plane.client_requests.clone(),
                metrics: plane.metrics.clone(),
                peer_header: std::sync::OnceLock::new(),
                timers: std::sync::Mutex::new(Vec::new()),
            };
            match alpn {
                AlpnProto::H1 => serve_http_h1(tls, info, plane, &limits, alt_svc).await,
                AlpnProto::H2 => Box::pin(serve_http_h2(tls, info, plane, &limits, alt_svc)).await,
                AlpnProto::Auto => {
                    Box::pin(serve_http_auto(tls, info, plane, &limits, alt_svc)).await
                }
            }
        }
        Ok(Err(e)) => {
            plane.metrics.tls_failures(&name).inc();
            tracing::debug!(listener = %name, peer = %peer, error = %e, "TLS handshake failed");
        }
        Err(_) => {
            plane.metrics.tls_failures(&name).inc();
            tracing::debug!(listener = %name, peer = %peer, "TLS handshake timed out");
        }
    }
}

struct HttpConnState {
    info: Arc<ConnInfo>,
    snapshot: Arc<ArcSwap<Snapshot>>,
    seen: crate::malformed::Lookalikes,
    tracked: Option<Arc<crate::conn_watch::ConnWatch>>,
    alt_svc: Option<http::HeaderValue>,
    /// Set on HTTP/1.1 connections, which are parked between requests.
    park: Option<Arc<crate::park::ParkState>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AlpnProto {
    Auto,
    H1,
    H2,
}

macro_rules! drive_conn {
    ($conn:expr, $draining:expr, $watch:expr, $plane:expr, $listener:expr, $peer:expr) => {{
        let conn = $conn;
        tokio::pin!(conn);
        if *$draining.borrow() {
            conn.as_mut().graceful_shutdown();
        }
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(e) = res {
                    tracing::debug!(error = %e, "connection closed with error");
                }
            }
            _ = $draining.changed() => {
                // Finish in-flight requests, refuse new ones on this connection.
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            }
            expiry = expired($watch.as_deref()) => match expiry {
                crate::conn_watch::Expiry::Idle => {
                    // HTTP/1.1: closed at once; HTTP/2: GOAWAY, then closed. A
                    // request that raced the decision still finishes, within
                    // the slow-reader timeout when that is on.
                    tracing::debug!(listener = %$listener, "idle connection closed");
                    conn.as_mut().graceful_shutdown();
                    match $watch.as_deref().and_then(crate::conn_watch::ConnWatch::grace) {
                        Some(grace) => {
                            let _ = tokio::time::timeout(grace, conn).await;
                        }
                        None => {
                            let _ = conn.await;
                        }
                    }
                }
                crate::conn_watch::Expiry::SlowReader => {
                    // Dropping the connection drops its requests' bodies, and
                    // with them the upstream connections they were reading.
                    $plane.metrics.client_limited("slow_reader");
                    tracing::debug!(listener = %$listener, peer = %$peer, "client stopped reading, connection dropped");
                }
                crate::conn_watch::Expiry::SlowRate => {
                    $plane.metrics.client_limited("slow_response_rate");
                    tracing::debug!(listener = %$listener, peer = %$peer, "client read under the minimum response rate, connection dropped");
                }
            },
        }
    }};
}

struct PreparedHttpConn<IO> {
    listener: Arc<str>,
    peer: SocketAddr,
    watch: Option<Arc<crate::conn_watch::ConnWatch>>,
    io: TokioIo<crate::malformed::Malformed<IO>>,
    state: Arc<HttpConnState>,
}

fn prepare_http_conn<IO>(
    io: IO,
    info: ConnInfo,
    plane: &DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
    park: Option<Arc<crate::park::ParkState>>,
) -> PreparedHttpConn<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let listener = info.listener.clone();
    let peer = info.peer;
    let ctx = crate::malformed::ReplyContext {
        listener: info.listener.clone(),
        peer: info.peer,
        snapshot: plane.snapshot.clone(),
        metrics: info.metrics.clone(),
    };
    let lookalikes = crate::malformed::Lookalikes::default();
    let watch = crate::conn_watch::ConnWatch::new(
        Duration::from_millis(limits.idle_connection_timeout_ms),
        Duration::from_millis(limits.client_write_timeout_ms),
        limits.min_response_rate,
    );
    let state = Arc::new(HttpConnState {
        info: Arc::new(info),
        snapshot: plane.snapshot.clone(),
        seen: lookalikes.clone(),
        tracked: watch.clone(),
        alt_svc,
        park: park.clone(),
    });
    let mut wrapped = crate::malformed::Malformed::new(io, lookalikes, ctx);
    if let Some(park) = park {
        wrapped = wrapped.parkable(park);
    }
    let wrapped_io = TokioIo::new(wrapped);
    PreparedHttpConn {
        listener,
        peer,
        watch,
        io: wrapped_io,
        state,
    }
}

async fn handle_http_request(
    req: hyper::Request<hyper::body::Incoming>,
    state: Arc<HttpConnState>,
) -> Result<hyper::Response<crate::conn_watch::ConnBody>, std::convert::Infallible> {
    let busy = state
        .tracked
        .as_ref()
        .map(crate::conn_watch::ConnWatch::request);
    let (in_guard, mut out_guard) = state.park.as_ref().map(|p| p.exchange(&req)).unzip();
    let req = req.map(|body| crate::park::TrackedIn::new(body, in_guard));
    let resp = crate::proxy::handle_ref(req, &state.info, &state.snapshot).await?;
    if let Some(guard) = &mut out_guard {
        guard.response(&resp);
    }
    let mut resp = resp.map(|inner| crate::conn_watch::ConnBody::new(inner, busy, out_guard));
    // An answer that would look like hyper's own for an
    // unparseable request is the service's, not to be replaced.
    if crate::malformed::is_lookalike(&resp) {
        state.seen.fetch_add(1, Ordering::Release);
    }
    if let Some(v) = state.alt_svc.clone() {
        resp.headers_mut().entry(http::header::ALT_SVC).or_insert(v);
    }
    Ok(resp)
}

/// What `handle_http_request` does, for a request served by the gateway's
/// own loop (`crate::http1_server`): without a body, or with one read whole.
async fn handle_plain_request(
    req: http::Request<bytes::Bytes>,
    state: Arc<HttpConnState>,
) -> hyper::Response<crate::conn_watch::ConnBody> {
    let busy = state
        .tracked
        .as_ref()
        .map(crate::conn_watch::ConnWatch::request);
    let req = req.map(crate::park::TrackedIn::whole);
    let resp = match crate::proxy::handle_ref(req, &state.info, &state.snapshot).await {
        Ok(resp) => resp,
        Err(never) => match never {},
    };
    plain_answer(resp, busy, state.alt_svc.as_ref())
}

/// An answer as the gateway's own loop sends it: its body watched for the
/// connection's deadlines, HTTP/3 advertised where it is served.
fn plain_answer(
    resp: hyper::Response<crate::client::Body>,
    busy: Option<crate::conn_watch::Busy>,
    alt_svc: Option<&http::HeaderValue>,
) -> hyper::Response<crate::conn_watch::ConnBody> {
    let mut resp = resp.map(|inner| crate::conn_watch::ConnBody::new(inner, busy, None));
    if let Some(v) = alt_svc {
        resp.headers_mut()
            .entry(http::header::ALT_SVC)
            .or_insert_with(|| v.clone());
    }
    resp
}

/// The gateway's own loop on a connection hyper does not hold: `None` when
/// the connection is over, else the bytes hyper is to start from and when
/// their head is due.
#[allow(clippy::too_many_arguments)]
async fn serve_plain_requests<IO, E>(
    io: &mut crate::malformed::Malformed<IO>,
    buf: bytes::BytesMut,
    first_due: Option<tokio::time::Instant>,
    limits: &ployrix_gateway_config::Limits,
    state: &Arc<HttpConnState>,
    park: &Arc<crate::park::ParkState>,
    draining: &mut watch::Receiver<bool>,
    expiry: Pin<&mut E>,
    plane: &DataPlane,
    listener: &Arc<str>,
    peer: SocketAddr,
) -> Option<(bytes::Bytes, tokio::time::Instant)>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
    E: Future<Output = crate::conn_watch::Expiry>,
{
    let outcome = crate::http1_server::serve(
        io.inner_mut(),
        buf,
        first_due,
        Duration::from_millis(limits.request_header_timeout_ms),
        // What bounds a finished response's last write under hyper: the
        // write timeout, or the idle timeout where that is off.
        [
            limits.client_write_timeout_ms,
            limits.idle_connection_timeout_ms,
        ]
        .into_iter()
        .find(|ms| *ms > 0)
        .map(Duration::from_millis),
        limits.max_request_headers as usize,
        |req| handle_plain_request(req, state.clone()),
        plane
            .http1_flat
            .load(Ordering::Relaxed)
            .then_some(crate::http1_flat::Ctx {
                info: &state.info,
                snapshot: &state.snapshot,
                watch: state.tracked.as_ref(),
                alt_svc: state.alt_svc.as_ref(),
                served: &plane.http1_flat_served,
                answer: plain_answer,
            }),
        park,
        draining,
        expiry,
    )
    .await;
    match outcome {
        crate::http1_server::Outcome::Handoff { buf, due } => Some((buf.freeze(), due)),
        crate::http1_server::Outcome::Closed => None,
        crate::http1_server::Outcome::Expired(e) => {
            match e {
                crate::conn_watch::Expiry::Idle => {
                    tracing::debug!(listener = %listener, "idle connection closed");
                }
                crate::conn_watch::Expiry::SlowReader => {
                    plane.metrics.client_limited("slow_reader");
                    tracing::debug!(listener = %listener, peer = %peer, "client stopped reading, connection dropped");
                }
                crate::conn_watch::Expiry::SlowRate => {
                    plane.metrics.client_limited("slow_response_rate");
                    tracing::debug!(listener = %listener, peer = %peer, "client read under the minimum response rate, connection dropped");
                }
            }
            None
        }
    }
}

async fn serve_http_h1<IO>(
    io: IO,
    info: ConnInfo,
    plane: DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
{
    let park = crate::park::ParkState::new(plane.parker.clone());
    let PreparedHttpConn {
        listener,
        peer,
        watch,
        io: wrapped_io,
        state,
    } = prepare_http_conn(io, info, &plane, limits, alt_svc, Some(park.clone()));
    let own = plane
        .http1_fast
        .load(Ordering::Relaxed)
        .then(|| state.clone());
    let svc = service_fn(move |req| handle_http_request(req, state.clone()));
    let mut draining = plane.draining.clone();
    let mut h1 = hyper::server::conn::http1::Builder::new();
    h1.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_millis(limits.request_header_timeout_ms))
        .max_headers(limits.max_request_headers as usize)
        .keep_alive(true);
    if let Some(b) = limits.max_request_head_bytes {
        h1.max_buf_size(b as usize);
    }
    // A connection is parked after one to two sweeps of idling: the rest of
    // the header timeout is waited for while parked.
    let head_wait = Duration::from_millis(limits.request_header_timeout_ms)
        .saturating_sub(crate::park::PARK_TICK);
    // One deadline future for the connection's whole life, serving or parked.
    let expiry = expired(watch.as_deref());
    tokio::pin!(expiry);
    let nudged = park.nudged();
    tokio::pin!(nudged);
    // After a resume: when the head awaited since the park is due, and the
    // count of heads at the resume.
    let mut head_due: Option<(tokio::time::Instant, u32)> = None;
    let mut conn = if let Some(state) = &own {
        // The gateway's own loop first; hyper from the first request that
        // is not of its shape.
        let mut io = wrapped_io.into_inner();
        let Some((rest, due)) = serve_plain_requests(
            &mut io,
            bytes::BytesMut::new(),
            None,
            limits,
            state,
            &park,
            &mut draining,
            expiry.as_mut(),
            &plane,
            &listener,
            peer,
        )
        .await
        else {
            return;
        };
        io.replay(rest);
        park.resumed();
        head_due = Some((due, park.mark().0));
        h1.serve_connection(TokioIo::new(io), svc).with_upgrades()
    } else {
        h1.serve_connection(wrapped_io, svc).with_upgrades()
    };
    if *draining.borrow() {
        Pin::new(&mut conn).graceful_shutdown();
    }
    loop {
        // Serve until the connection ends or has sat idle between two
        // requests for long enough (the sweeper's nudge).
        let idle = tokio::select! {
            // In this order: hyper first, so a request that waited in the
            // socket while this task waited for its turn is taken up before
            // the nudge is looked at. Looked at first, the nudge would find
            // the connection idle and close it after that request.
            biased;
            res = Pin::new(&mut conn) => {
                if let Err(e) = res {
                    tracing::debug!(error = %e, "connection closed with error");
                }
                false
            }
            () = async {
                if let Some((due, _)) = head_due {
                    tokio::time::sleep_until(due).await;
                }
            }, if head_due.is_some() => {
                let Some((_, heads)) = head_due.take() else {
                    continue;
                };
                if park.mark().0 == heads {
                    tracing::debug!(listener = %listener, "no request head in time after an idle wait, connection closed");
                    return;
                }
                continue;
            }
            () = nudged.as_mut() => {
                nudged.set(park.nudged());
                // A request may have arrived since: then the nudge is void.
                if !(park.ready() && park.idle_long()) {
                    continue;
                }
                true
            }
            _ = draining.changed() => {
                // Finish in-flight requests, refuse new ones on this connection.
                Pin::new(&mut conn).graceful_shutdown();
                let _ = Pin::new(&mut conn).await;
                return;
            }
            expiry = expiry.as_mut() => {
                match expiry {
                    crate::conn_watch::Expiry::Idle => {
                        // Closed at once. A request that raced the decision
                        // still finishes, within the slow-reader timeout
                        // when that is on.
                        tracing::debug!(listener = %listener, "idle connection closed");
                        Pin::new(&mut conn).graceful_shutdown();
                        match watch.as_deref().and_then(crate::conn_watch::ConnWatch::grace) {
                            Some(grace) => {
                                let _ = tokio::time::timeout(grace, Pin::new(&mut conn)).await;
                            }
                            None => {
                                let _ = Pin::new(&mut conn).await;
                            }
                        }
                    }
                    crate::conn_watch::Expiry::SlowReader => {
                        // Dropping the connection drops its requests' bodies, and
                        // with them the upstream connections they were reading.
                        plane.metrics.client_limited("slow_reader");
                        tracing::debug!(listener = %listener, peer = %peer, "client stopped reading, connection dropped");
                    }
                    crate::conn_watch::Expiry::SlowRate => {
                        plane.metrics.client_limited("slow_response_rate");
                        tracing::debug!(listener = %listener, peer = %peer, "client read under the minimum response rate, connection dropped");
                    }
                }
                return;
            }
        };
        if !idle {
            return;
        }
        // Between two requests: take the socket back from hyper (see
        // `crate::park`). hyper decides whether it really is idle.
        let before = park.mark();
        park.set_parking(true);
        Pin::new(&mut conn).graceful_shutdown();
        let stopped = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll(cx))).await;
        park.set_parking(false);
        match stopped {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                tracing::debug!(error = %e, "connection closed with error");
                return;
            }
            Poll::Pending => {
                // Not idle after all: hyper finishes the exchange and closes.
                tracing::debug!(listener = %listener, open = park.open(), mark = ?park.mark(), before = ?before, "connection was not idle when parked, it closes after this exchange");
                park.spoil();
                continue;
            }
        }
        let Some(parts) = conn.into_parts() else {
            return;
        };
        let mut io = parts.io.into_inner();
        if park.mark() != before {
            tracing::debug!(listener = %listener, "connection served a request while being parked, closed");
            // hyper was not idle: it took a request or wrote during the
            // stop, and what it wrote may have announced the close. The
            // connection ends here, as hyper meant it to.
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                tokio::io::AsyncWriteExt::shutdown(&mut io),
            )
            .await;
            return;
        }
        crate::park::parked();
        let waiting_since = tokio::time::Instant::now();
        // (Bytes hyper was given back and has not read stay hyper's.)
        if let Some(state) = own.as_ref().filter(|_| !io.has_replay()) {
            // Idle again: back to the gateway's own loop.
            let Some((rest, due)) = serve_plain_requests(
                &mut io,
                bytes::BytesMut::from(parts.read_buf),
                Some(waiting_since + head_wait),
                limits,
                state,
                &park,
                &mut draining,
                expiry.as_mut(),
                &plane,
                &listener,
                peer,
            )
            .await
            else {
                return;
            };
            io.replay(rest);
            park.resumed();
            head_due = Some((due, park.mark().0));
            conn = h1
                .serve_connection(TokioIo::new(io), parts.service)
                .with_upgrades();
            continue;
        }
        io.replay(parts.read_buf);
        if !io.has_replay() {
            let wake = tokio::select! {
                r = std::future::poll_fn(|cx| crate::park::ParkIo::poll_park(io.inner_mut(), cx)) => r.is_ok(),
                _ = draining.changed() => false,
                _ = expiry.as_mut() => {
                    tracing::debug!(listener = %listener, "parked connection closed by a connection limit");
                    false
                }
                // What hyper's header-read timer does to a connection it
                // holds: it starts when the wait for the next head starts.
                () = tokio::time::sleep(head_wait) => false,
            };
            if !wake {
                // An orderly close (TLS close_notify, FIN), bounded.
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::io::AsyncWriteExt::shutdown(&mut io),
                )
                .await;
                return;
            }
        }
        park.resumed();
        // The wait for this head began when the connection was parked: a
        // byte that ends the parked wait does not buy a second timeout.
        head_due = Some((waiting_since + head_wait, park.mark().0));
        conn = h1
            .serve_connection(TokioIo::new(io), parts.service)
            .with_upgrades();
    }
}

async fn serve_http_h2<IO>(
    io: IO,
    info: ConnInfo,
    plane: DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let PreparedHttpConn {
        listener,
        peer,
        watch,
        io: wrapped_io,
        state,
    } = prepare_http_conn(io, info, &plane, limits, alt_svc, None);
    let svc = service_fn(move |req| handle_http_request(req, state.clone()));
    let mut draining = plane.draining.clone();
    let mut h2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    h2.timer(TokioTimer::new())
        .max_concurrent_streams(H2_MAX_STREAMS)
        .max_header_list_size(h2_header_list_limit(limits))
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    drive_conn!(
        h2.serve_connection(wrapped_io, svc),
        draining,
        watch,
        plane,
        listener,
        peer
    );
}

async fn serve_http_auto<IO>(
    io: IO,
    info: ConnInfo,
    plane: DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let PreparedHttpConn {
        listener,
        peer,
        watch,
        io: wrapped_io,
        state,
    } = prepare_http_conn(io, info, &plane, limits, alt_svc, None);
    let svc = service_fn(move |req| handle_http_request(req, state.clone()));
    let mut draining = plane.draining.clone();
    let mut auto_builder = auto::Builder::new(TokioExecutor::new());
    auto_builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_millis(limits.request_header_timeout_ms))
        .max_headers(limits.max_request_headers as usize)
        .keep_alive(true);
    if let Some(b) = limits.max_request_head_bytes {
        auto_builder.http1().max_buf_size(b as usize);
    }
    auto_builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(H2_MAX_STREAMS)
        .max_header_list_size(h2_header_list_limit(limits))
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    drive_conn!(
        auto_builder.serve_connection_with_upgrades(wrapped_io, svc),
        draining,
        watch,
        plane,
        listener,
        peer
    );
}

/// Concurrent streams per HTTP/2 connection: nginx's default, and what
/// browsers expect (RFC 9113 recommends no fewer than 100). Lower than
/// hyper's default so one connection holds fewer requests in the shared
/// gates and fewer header lists in memory.
const H2_MAX_STREAMS: u32 = 100;

/// Most header list bytes per HTTP/2 stream, whatever the HTTP/1 head
/// limit: with `H2_MAX_STREAMS` streams that bounds a connection's headers
/// at 25 MiB rather than 100 MiB at the largest head limit.
const H2_MAX_HEADER_LIST: u32 = 256 * 1024;

/// The HTTP/2 header list limit: `max_request_head_bytes` (64 KiB when
/// unset), at most [`H2_MAX_HEADER_LIST`].
fn h2_header_list_limit(limits: &ployrix_gateway_config::Limits) -> u32 {
    limits
        .max_request_head_bytes
        .unwrap_or(64 * 1024)
        .min(H2_MAX_HEADER_LIST)
}

/// The connection's watch firing; never when it has none.
async fn expired(watch: Option<&crate::conn_watch::ConnWatch>) -> crate::conn_watch::Expiry {
    match watch {
        Some(w) => w.expired().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_http2_header_list_limit_is_clamped() {
        let mut l = ployrix_gateway_config::Limits::default();
        assert_eq!(h2_header_list_limit(&l), 64 * 1024);
        l.max_request_head_bytes = Some(16 * 1024);
        assert_eq!(h2_header_list_limit(&l), 16 * 1024);
        l.max_request_head_bytes = Some(ployrix_gateway_config::MAX_REQUEST_HEAD_BYTES);
        assert_eq!(h2_header_list_limit(&l), 256 * 1024);
    }
}
