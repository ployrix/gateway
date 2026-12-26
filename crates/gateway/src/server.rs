//! Listeners and client connections.

use crate::metrics::Metrics;
use crate::proxy::ConnInfo;
use crate::snapshot::Snapshot;
use crate::tls;
use arc_swap::ArcSwap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ployrix_gateway_config::{Listener, ListenerProtocol};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, Interest};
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

    fn leave(&self) {
        if self.open.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle.notify_waiters();
        }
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

#[derive(Debug)]
pub(crate) struct ConnGuard(Arc<ConnTracker>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.leave();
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
    /// TLS that ends here on TCP routes.
    pub relayed_tls: Arc<tls::RelayedTls>,
    /// What UDP listeners share.
    pub(crate) udp: Arc<crate::udp::Shared>,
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
    address: SocketAddr,
    /// Where connections are accepted; none for `udp`. There are several on
    /// the same address, so that every connection worker has one of its own
    /// (Linux).
    sockets: Vec<TcpListener>,
    /// The same for the datagrams of a `udp` listener.
    datagrams: Vec<std::net::UdpSocket>,
    /// HTTP/3's UDP socket, on the same port.
    #[cfg(feature = "http3")]
    udp: Option<std::net::UdpSocket>,
}

/// Listen queue depth matching Linux `net.core.somaxconn` (4096) so high-rate
/// connection bursts (`c >= 512`) do not hit `std::net::TcpListener`'s 128-slot
/// backlog and trigger 1-second TCP SYN retransmission stalls.
const TCP_LISTEN_BACKLOG: u32 = 4096;

/// Most sockets one listener has. (Workers beyond that are given
/// connections by the others.)
const MAX_SOCKETS: usize = 64;

/// How often one socket repeats that it cannot accept.
const ACCEPT_FAILED_AGAIN: Duration = Duration::from_secs(5);

const QUIET_BEFORE_PROBES: Duration = Duration::from_secs(60);

/// A quiet connection is probed after a minute, then every 15 seconds; the
/// system gives up after its own number of unanswered probes (Linux: 9, so a
/// peer that vanished is gone after about three minutes).
pub(crate) fn keepalive() -> socket2::TcpKeepalive {
    socket2::TcpKeepalive::new()
        .with_time(QUIET_BEFORE_PROBES)
        .with_interval(Duration::from_secs(15))
}

impl BoundListener {
    /// `workers`: how many connection workers will accept from it.
    pub async fn bind(spec: &Listener, workers: usize) -> std::io::Result<Self> {
        // With port 0 the system picks a free TCP port; HTTP/3 needs the
        // same one for UDP, which another program may have.
        let mut tries = if spec.address.port() == 0 { 8 } else { 1 };
        loop {
            tries -= 1;
            match Self::bind_once(spec, workers) {
                Err(e) if tries > 0 && e.kind() == std::io::ErrorKind::AddrInUse => {}
                done => return done,
            }
        }
    }

    fn bind_once(spec: &Listener, workers: usize) -> std::io::Result<Self> {
        if spec.protocol == ListenerProtocol::Udp {
            let datagrams = crate::udp::bind(spec.address, workers.min(MAX_SOCKETS))?;
            return Ok(Self {
                spec: spec.clone(),
                address: datagrams[0].local_addr()?,
                sockets: Vec::new(),
                datagrams,
                #[cfg(feature = "http3")]
                udp: None,
            });
        }
        let sock = Self::new_socket(spec.address)?;
        // Alone at first: an address another program listens on, or another
        // gateway, is an error and not shared with it.
        sock.bind(spec.address)?;
        let further = if cfg!(target_os = "linux") {
            workers.clamp(1, MAX_SOCKETS) - 1
        } else {
            0
        };
        // Set after that and before listening, it lets the gateway's own
        // user add sockets to the address.
        if further > 0 {
            sock.set_reuseport(true)?;
        }
        let socket = Self::listen(sock)?;
        let address = socket.local_addr()?;
        let mut sockets = Vec::with_capacity(further + 1);
        sockets.push(socket);
        for _ in 0..further {
            let one_more = Self::new_socket(address).and_then(|s| {
                s.set_reuseport(true)?;
                s.bind(address)?;
                Self::listen(s)
            });
            match one_more {
                Ok(s) => sockets.push(s),
                Err(e) => {
                    // Fewer sockets than workers: those without one are
                    // given connections by the others.
                    tracing::debug!(listener = %spec.name, error = %e, "no further listening socket");
                    break;
                }
            }
        }
        #[cfg(feature = "http3")]
        let udp = match spec.http3 {
            Some(_) => Some(crate::http3::bind(address)?),
            None => None,
        };
        Ok(Self {
            spec: spec.clone(),
            address,
            sockets,
            datagrams: Vec::new(),
            #[cfg(feature = "http3")]
            udp,
        })
    }

    fn new_socket(address: SocketAddr) -> std::io::Result<TcpSocket> {
        let sock = match address {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        sock.set_reuseaddr(true)?;
        Ok(sock)
    }

    fn listen(sock: TcpSocket) -> std::io::Result<TcpListener> {
        // A client that vanished (no FIN: power, NAT, network) is found and
        // its places are freed, also where no idle timeout would do it: a
        // tunnel, or `idle_connection_timeout_ms` at 0. Accepted sockets
        // inherit it, so it costs nothing per connection.
        socket2::SockRef::from(&sock).set_tcp_keepalive(&keepalive())?;
        // Linux hands this on to accepted sockets too.
        sock.set_nodelay(true)?;
        sock.listen(TCP_LISTEN_BACKLOG)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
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
    let local_addr = bound.address;
    let acceptor = match bound.spec.protocol {
        ListenerProtocol::Http | ListenerProtocol::Tcp | ListenerProtocol::Udp => None,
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
    let not_waited_on = |e: std::io::Error| {
        rustls::Error::General(format!("the listening socket cannot be waited on: {e}"))
    };
    crate::udp::start(&name, bound.datagrams, &plane, &slots, &stop_rx).map_err(not_waited_on)?;
    let own_socket = cfg!(target_os = "linux");
    for (i, socket) in bound.sockets.into_iter().enumerate() {
        // Where it is waited on: its worker's event loop, if it has one.
        let runtime = plane.workers.runtime(i).filter(|_| own_socket).cloned();
        let here = runtime.is_some().then_some(i);
        let runtime = runtime.unwrap_or_else(tokio::runtime::Handle::current);
        let socket = {
            let _on = runtime.enter();
            Accepting::new(socket)
        }
        .map_err(not_waited_on)?;
        let listening = Arc::new(Listening {
            on: Arc::new(crate::proxy::ConnShared {
                listener: name.clone(),
                requests: plane.client_requests.clone(),
                metrics: plane.metrics.clone(),
            }),
            plane: plane.clone(),
            acceptor: acceptor.clone(),
            gauge: plane.metrics.connections(&name),
            h3_port: h3_port.clone(),
        });
        runtime.spawn(accept_loop(
            socket,
            here,
            listening,
            slots.clone(),
            stop_rx.clone(),
        ));
    }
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

/// A listening socket whose connections are not tied to the event loop
/// that accepts them. `TcpListener` registers each one with its own loop,
/// which the worker that is to serve it has to undo first: with a new
/// connection for every request that was a seventh of all the work.
///
/// A `TcpStream` in name only: tokio is asked when the socket is ready, and
/// nothing is read from it or written to it.
struct Accepting(TcpStream);

impl Accepting {
    fn new(socket: TcpListener) -> std::io::Result<Self> {
        let socket = std::os::fd::OwnedFd::from(socket.into_std()?);
        TcpStream::from_std(socket.into()).map(Self)
    }

    /// The next connection. Its socket does not block.
    async fn accept(&self) -> std::io::Result<(std::net::TcpStream, SocketAddr)> {
        let (stream, peer) = self
            .0
            .async_io(Interest::READABLE, || {
                let socket = socket2::SockRef::from(&self.0);
                #[cfg(target_os = "linux")]
                return socket.accept4(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC);
                #[cfg(not(target_os = "linux"))]
                socket.accept().and_then(|new| {
                    new.0.set_nonblocking(true)?;
                    Ok(new)
                })
            })
            .await?;
        let peer = peer
            .as_socket()
            .ok_or_else(|| std::io::Error::other("a connection without an address"))?;
        Ok((stream.into(), peer))
    }
}

/// What the connections of one accept loop share. A connection holds it as
/// one thing, counted in memory that is this loop's own: a [`DataPlane`] is
/// two dozen things that all loops count in, and doing so for every
/// connection was a thirtieth of the work of one with a single request.
struct Listening {
    on: Arc<crate::proxy::ConnShared>,
    plane: DataPlane,
    acceptor: Option<TlsAcceptor>,
    gauge: prometheus_client::metrics::gauge::Gauge,
    /// HTTP/3's port on this listener; `0`: none.
    h3_port: Arc<AtomicU16>,
}

/// An open connection, counted for as long as it is.
struct Open(Arc<Listening>);

impl Open {
    fn new(on: &Arc<Listening>) -> Self {
        on.plane.tracker.open.fetch_add(1, Ordering::AcqRel);
        on.gauge.inc();
        Self(on.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.gauge.dec();
        self.0.plane.tracker.leave();
    }
}

/// Accepts from `socket`; `here`: on this connection worker.
async fn accept_loop(
    socket: Accepting,
    here: Option<usize>,
    listening: Arc<Listening>,
    slots: Arc<crate::overload::Gate>,
    mut stop: watch::Receiver<bool>,
) {
    let plane = &listening.plane;
    let name = &listening.on.listener;
    let mut draining = plane.draining.clone();
    let mut told: Option<tokio::time::Instant> = None;
    loop {
        let (stream, peer) = tokio::select! {
            r = socket.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    // EMFILE and friends: back off instead of spinning, and
                    // say so once in a while, not at every try of every
                    // socket.
                    if told.is_none_or(|t| t.elapsed() > ACCEPT_FAILED_AGAIN) {
                        told = Some(tokio::time::Instant::now());
                        tracing::warn!(listener = %name, error = %e, "accept failed");
                    }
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
        // (A free place before a stop: this connection's request may be
        // here already.)
        let permit = tokio::select! {
            biased;
            p = slots.wait() => p,
            _ = stop.changed() => break,
            _ = draining.changed() => break,
        };
        let global = tokio::select! {
            biased;
            p = plane.connections.wait() => p,
            _ = stop.changed() => break,
            _ = draining.changed() => break,
        };
        #[cfg(not(target_os = "linux"))]
        let _ = stream.set_nodelay(true);
        // The places go with the connection: an upgraded tunnel (WebSocket)
        // outlives what serves it here, and keeps them while it is open.
        let places = (permit, global);
        let open = Open::new(&listening);
        if listening.acceptor.is_some() {
            plane.workers.serve(stream, here, move |stream| async move {
                serve_tls(stream, peer, &open.0, places).await;
            });
        } else {
            plane.workers.serve(stream, here, move |stream| async move {
                serve_plain(stream, peer, &open.0, places).await;
            });
        }
    }
    if here.unwrap_or(0) == 0 {
        tracing::info!(listener = %name, "stopped accepting");
    }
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
    listening: &Arc<Listening>,
    places: crate::proxy::ConnPlaces,
) {
    let plane = &listening.plane;
    let name = &listening.on.listener;
    let (limits, trusted, proxy_protocol, tcp) = {
        let snap = plane.snapshot.load();
        let (trusted, proxy_protocol, tcp) =
            snap.listeners.get(name).map_or((None, false, false), |t| {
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
        name,
        plane,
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
        Box::pin(crate::tcp::serve(stream, peer, name.clone(), plane.clone())).await;
        return;
    }
    let info = ConnInfo {
        on: listening.on.clone(),
        peer,
        tls: false,
        sni: None,
        client_cert: Default::default(),
        trusted,
        slot,
        places: Some(places),
        peer_header: std::sync::OnceLock::new(),
        timers: std::sync::Mutex::new(Vec::new()),
    };
    // What the first bytes cannot be the HTTP/2 preface of (h2c with prior
    // knowledge) is HTTP/1.1. One deadline from here to the end of the first
    // head, whatever comes in between.
    let mut draining = plane.draining.clone();
    let head_due =
        tokio::time::Instant::now() + Duration::from_millis(limits.request_header_timeout_ms);
    let mut first = bytes::BytesMut::new();
    let read = tokio::select! {
        // What has already arrived is served, also while draining.
        biased;
        r = tokio::time::timeout_at(head_due, crate::http1_server::read_first(&mut stream, &mut first)) => r,
        () = stopped(&mut draining) => return,
    };
    match read {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
        Ok(Ok(_)) if !PREFACE.starts_with(&first[..first.len().min(4)]) => {
            serve_http_h1(
                stream, info, plane, &limits, None, first, head_due, draining,
            )
            .await;
        }
        Ok(Ok(_)) => {
            Box::pin(serve_by_first_bytes(
                stream,
                info,
                plane,
                &limits,
                None,
                first,
                head_due,
                AlpnProto::Auto,
                draining,
            ))
            .await;
        }
    }
}

/// What an HTTP/2 connection starts with.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A connection whose protocol its first bytes tell: cleartext that may
/// start with the HTTP/2 preface, TLS without ALPN (what many load
/// balancers and health checks send), and `h2`, whose preface is waited for
/// here so that it, too, is due by `head_due`. They are read, not guessed
/// at, so HTTP/1.1 is served the same way however it is recognized. `first`
/// holds those already read.
#[allow(clippy::too_many_arguments)]
async fn serve_by_first_bytes<IO>(
    mut io: IO,
    info: ConnInfo,
    plane: &DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
    mut first: bytes::BytesMut,
    head_due: tokio::time::Instant,
    alpn: AlpnProto,
    mut draining: watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
{
    first.reserve(4096);
    let http2 = loop {
        let n = first.len().min(PREFACE.len());
        if first[..n] != PREFACE[..n] {
            break false;
        }
        if n == PREFACE.len() {
            break true;
        }
        let read = tokio::select! {
            // What has already arrived is served, also while draining.
            biased;
            r = tokio::time::timeout_at(
                head_due,
                tokio::io::AsyncReadExt::read_buf(&mut io, &mut first),
            ) => matches!(r, Ok(Ok(n)) if n > 0),
            () = stopped(&mut draining) => false,
        };
        if !read {
            // An orderly close (TLS close_notify, FIN), bounded.
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                tokio::io::AsyncWriteExt::shutdown(&mut io),
            )
            .await;
            return;
        }
    };
    // (Anything else on a connection that agreed on `h2` is hyper's to
    // refuse.)
    if http2 || alpn == AlpnProto::H2 {
        serve_http_h2(io, info, plane, limits, alt_svc, first.freeze(), draining).await;
    } else {
        serve_http_h1(io, info, plane, limits, alt_svc, first, head_due, draining).await;
    }
}

async fn serve_tls(
    mut stream: TcpStream,
    peer: SocketAddr,
    listening: &Arc<Listening>,
    places: crate::proxy::ConnPlaces,
) {
    let plane = &listening.plane;
    let name = &listening.on.listener;
    let Some(acc) = &listening.acceptor else {
        return;
    };
    let h3_port = listening.h3_port.load(Ordering::Acquire);
    let (limits, trusted, proxy_protocol, alt_svc) = {
        let snap = plane.snapshot.load();
        let (trusted, proxy_protocol, advertise) =
            snap.listeners.get(name).map_or((None, false, None), |t| {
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
        name,
        plane,
        &limits,
        trusted,
        proxy_protocol,
    )
    .await
    else {
        return;
    };
    let stream = crate::tls_socket::TlsSocket::new(stream);
    let handshake = tokio::time::timeout(
        Duration::from_millis(limits.tls_handshake_timeout_ms),
        async {
            let asking = plane.client_certs.load_full().filter(|a| a.on(name));
            let Some(asking) = asking else {
                return acc.accept(stream).await.map(|tls| (tls, false));
            };
            let start = tokio_rustls::LazyConfigAcceptor::new(Default::default(), stream).await?;
            let hello = start.client_hello();
            #[cfg(feature = "acme")]
            let validates = crate::tls_alpn::validates(&hello);
            #[cfg(not(feature = "acme"))]
            let validates = false;
            let ask = if validates {
                None
            } else {
                asking.config(name, hello.server_name())
            };
            let asked = ask.is_some();
            let config = ask.unwrap_or_else(|| acc.config().clone());
            start.into_stream(config).await.map(|tls| (tls, asked))
        },
    )
    .await
    // Boxed: a session is a kilobyte, handed on some twenty times.
    .map(|done| done.map(|(tls, asked)| (Box::new(tls), asked)));
    match handshake {
        #[cfg(feature = "acme")]
        Ok(Ok((mut tls, _)))
            if tls.get_ref().1.alpn_protocol() == Some(crate::tls_alpn::PROTOCOL) =>
        {
            // The handshake was the answer; nothing is served here.
            tracing::debug!(listener = %name, peer = %peer, host = ?tls.get_ref().1.server_name(), "TLS-ALPN-01 validation answered");
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                tokio::io::AsyncWriteExt::shutdown(&mut tls),
            )
            .await;
        }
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
                on: listening.on.clone(),
                peer,
                tls: true,
                sni,
                client_cert,
                trusted,
                slot,
                places: Some(places),
                peer_header: std::sync::OnceLock::new(),
                timers: std::sync::Mutex::new(Vec::new()),
            };
            // From the end of the handshake, which has a timeout of its own.
            let head_due = tokio::time::Instant::now()
                + Duration::from_millis(limits.request_header_timeout_ms);
            let first = bytes::BytesMut::new();
            let draining = plane.draining.clone();
            match alpn {
                AlpnProto::H1 => {
                    serve_http_h1(
                        tls, info, plane, &limits, alt_svc, first, head_due, draining,
                    )
                    .await;
                }
                AlpnProto::H2 | AlpnProto::Auto => {
                    Box::pin(serve_by_first_bytes(
                        tls, info, plane, &limits, alt_svc, first, head_due, alpn, draining,
                    ))
                    .await;
                }
            }
        }
        Ok(Err(e)) => {
            plane.metrics.tls_failures(name).inc();
            tracing::debug!(listener = %name, peer = %peer, error = %e, "TLS handshake failed");
        }
        Err(_) => {
            plane.metrics.tls_failures(name).inc();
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

/// Counts and logs why a connection is dropped for its client's reading.
fn note_slow(plane: &DataPlane, info: &ConnInfo, expiry: crate::conn_watch::Expiry) {
    let (listener, peer) = (&info.on.listener, info.peer);
    match expiry {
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
}

/// How long a gateway that stops looks at a connection between two requests
/// for one that is on its way, before it closes it.
pub(crate) const LAST_LOOK: Duration = Duration::from_millis(50);

/// Resolves once the gateway stops, or is gone, and what was on its way
/// then has had its moment to arrive.
async fn stopped(draining: &mut watch::Receiver<bool>) {
    let _ = draining.wait_for(|stop| *stop).await;
    tokio::time::sleep(LAST_LOOK).await;
}

/// Whether the gateway stops, or is gone.
pub(crate) fn stops(draining: &watch::Receiver<bool>) -> bool {
    *draining.borrow() || draining.has_changed().is_err()
}

struct PreparedHttpConn<IO> {
    watch: Option<Arc<crate::conn_watch::ConnWatch>>,
    io: crate::malformed::Malformed<IO>,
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
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
{
    let info = Arc::new(info);
    let ctx = crate::malformed::ReplyContext {
        conn: info.clone(),
        snapshot: plane.snapshot.clone(),
    };
    let lookalikes = crate::malformed::Lookalikes::default();
    let watch = crate::conn_watch::ConnWatch::new(
        Duration::from_millis(limits.idle_connection_timeout_ms),
        Duration::from_millis(limits.client_write_timeout_ms),
        limits.min_response_rate,
    );
    let state = Arc::new(HttpConnState {
        info,
        snapshot: plane.snapshot.clone(),
        seen: lookalikes.clone(),
        tracked: watch.clone(),
        alt_svc,
        park: park.clone(),
    });
    if let Some(watch) = watch.as_ref().filter(|_| park.is_some()) {
        watch.counts_from(&io);
    }
    let mut wrapped = crate::malformed::Malformed::new(io, lookalikes, ctx).watched(watch.clone());
    if let Some(park) = park {
        wrapped = wrapped.parkable(park);
    }
    PreparedHttpConn {
        watch,
        io: wrapped,
        state,
    }
}

/// What a connection asks: hyper's, or a request of the gateway's own loop,
/// without a body or with one read whole.
enum Asked {
    Hyper(hyper::Request<hyper::body::Incoming>),
    Whole(http::Request<bytes::Bytes>),
}

/// The requests of TCP and TLS connections (`crate::request_slots`).
struct Requests;

impl crate::request_slots::Serve for Requests {
    type Request = (Asked, Arc<HttpConnState>);
    type Answer = hyper::Response<crate::conn_watch::ConnBody>;

    async fn serve((asked, state): Self::Request) -> Self::Answer {
        match asked {
            Asked::Hyper(req) => handle_http_request(req, state).await,
            Asked::Whole(req) => handle_plain_request(req, state).await,
        }
    }
}

async fn handle_http_request(
    req: hyper::Request<hyper::body::Incoming>,
    state: Arc<HttpConnState>,
) -> hyper::Response<crate::conn_watch::ConnBody> {
    let busy = state
        .tracked
        .as_ref()
        .map(crate::conn_watch::ConnWatch::request);
    let (in_guard, mut out_guard) = state.park.as_ref().map(|p| p.exchange(&req)).unzip();
    let req = req.map(|body| crate::park::TrackedIn::new(body, in_guard));
    let Ok(resp) = crate::proxy::handle_ref(req, &state.info, &state.snapshot).await;
    if let Some(guard) = &mut out_guard {
        guard.response(&resp);
    }
    let http2 = state.park.is_none();
    let mut resp = resp.map(|inner| {
        let body = crate::conn_watch::ConnBody::new(inner, busy, out_guard);
        if http2 { body.over_http2() } else { body }
    });
    // An answer that would look like hyper's own for an
    // unparseable request is the service's, not to be replaced.
    if crate::malformed::is_lookalike(&resp) {
        state.seen.fetch_add(1, Ordering::Release);
    }
    if let Some(v) = state.alt_svc.clone() {
        resp.headers_mut().entry(http::header::ALT_SVC).or_insert(v);
    }
    resp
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
    let Ok(resp) = crate::proxy::handle_ref(req, &state.info, &state.snapshot).await;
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
    drain_wait: &mut watch::Receiver<bool>,
    expiry: Pin<&mut E>,
    plane: &DataPlane,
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
        state.tracked.as_ref(),
        limits.max_request_headers as usize,
        |req| crate::request_slots::serve::<Requests>((Asked::Whole(req), state.clone())),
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
        &plane.draining,
        drain_wait,
        expiry,
    )
    .await;
    match outcome {
        crate::http1_server::Outcome::Handoff { buf, due } => {
            if let Some(watch) = &state.tracked {
                watch.head_begun();
            }
            Some((buf.freeze(), due))
        }
        crate::http1_server::Outcome::Closed => None,
        crate::http1_server::Outcome::Expired(e) => {
            note_slow(plane, &state.info, e);
            None
        }
    }
}

/// Serves HTTP/1.1 on `io`; `first` holds what was already read from it,
/// and the whole first head is due by `first_due`.
///
/// Two deadlines, never both for one wait: a head that has begun (and a
/// connection's first one, begun or not) has `request_header_timeout_ms`;
/// a connection between two requests has `idle_connection_timeout_ms`.
#[allow(clippy::too_many_arguments)]
async fn serve_http_h1<IO>(
    io: IO,
    info: ConnInfo,
    plane: &DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
    first: bytes::BytesMut,
    first_due: tokio::time::Instant,
    mut draining: watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
{
    let park = crate::park::ParkState::new(plane.parker.clone());
    let PreparedHttpConn {
        watch,
        mut io,
        state,
    } = prepare_http_conn(io, info, plane, limits, alt_svc, Some(park.clone()));
    let mut due = first_due;
    if plane.http1_fast.load(Ordering::Relaxed) {
        // The gateway's own loop first; hyper from the first request that
        // is not of its shape.
        let expiry = expired(watch.as_deref(), Duration::ZERO);
        tokio::pin!(expiry);
        let Some((rest, rest_due)) = serve_plain_requests(
            &mut io,
            first,
            Some(first_due),
            limits,
            &state,
            &park,
            &mut draining,
            expiry,
            plane,
        )
        .await
        else {
            return;
        };
        io.replay(rest);
        park.resumed();
        due = rest_due;
    } else {
        io.replay(first.freeze());
    }
    // Most connections never come here. Boxed, what hyper needs is not in
    // the memory of all the others.
    Box::pin(serve_by_hyper(
        io, state, park, watch, plane, limits, due, draining,
    ))
    .await;
}

/// Serves HTTP/1.1 by hyper, and by the gateway's own loop again when the
/// connection has rested. The head hyper starts with is due by `due`.
#[allow(clippy::too_many_arguments)]
async fn serve_by_hyper<IO>(
    io: crate::malformed::Malformed<IO>,
    state: Arc<HttpConnState>,
    park: Arc<crate::park::ParkState>,
    watch: Option<Arc<crate::conn_watch::ConnWatch>>,
    plane: &DataPlane,
    limits: &ployrix_gateway_config::Limits,
    due: tokio::time::Instant,
    mut draining: watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
{
    let own = plane
        .http1_fast
        .load(Ordering::Relaxed)
        .then(|| state.clone());
    let info = state.info.clone();
    let (listener, peer) = (&info.on.listener, info.peer);
    let svc = service_fn(move |req| {
        let answer = crate::request_slots::serve::<Requests>((Asked::Hyper(req), state.clone()));
        async move { Ok::<_, std::convert::Infallible>(answer.await) }
    });
    let mut h1 = hyper::server::conn::http1::Builder::new();
    // hyper's own header timer runs from the end of an exchange, idle or
    // not: heads are timed below instead.
    h1.timer(TokioTimer::new())
        .header_read_timeout(None)
        .max_headers(limits.max_request_headers as usize)
        .keep_alive(true);
    if let Some(b) = limits.max_request_head_bytes {
        h1.max_buf_size(b as usize);
    }
    let head_timeout = Duration::from_millis(limits.request_header_timeout_ms);
    // One deadline future from here on, serving or parked.
    let expiry = expired(watch.as_deref(), Duration::ZERO);
    tokio::pin!(expiry);
    let nudged = park.nudged();
    tokio::pin!(nudged);
    // When the head hyper is receiving is due, and the count of heads
    // before it: the connection's first, one that began while hyper held
    // the resting connection, or one that ended a park.
    let mut head_due = Some((due, park.mark().0));
    let mut conn = h1.serve_connection(TokioIo::new(io), svc).with_upgrades();
    // Stopping, the connection closes after what is under way; and it does
    // for having been idle, with the time a slow reader has.
    let (mut stopping, mut closing) = (false, false);
    // hyper ended the connection for an error.
    let mut broken = false;
    // Until when a gateway that stops looks for a last request.
    let mut last_look: Option<Pin<Box<tokio::time::Sleep>>> = None;
    // There while hyper holds the end of an answer that waits for the
    // client, with the count of what the socket took by then.
    let mut ending: Option<(crate::conn_watch::Ending, u64)> = None;
    loop {
        if !stopping && last_look.is_none() && stops(&draining) {
            // A request that has already been read is taken up first: hyper,
            // told to stop before it has seen a byte, closes at once.
            let ended = std::future::poll_fn(|cx| {
                Poll::Ready(park.hyper_turn(|| Pin::new(&mut conn).poll(cx)))
            });
            if let Poll::Ready(res) = ended.await {
                broken = res.is_err();
                break;
            }
            if park.ready() {
                last_look = Some(Box::pin(tokio::time::sleep(LAST_LOOK)));
            } else {
                stopping = true;
                Pin::new(&mut conn).graceful_shutdown();
            }
        }
        // Serve until the connection ends or has sat idle between two
        // requests for long enough (the sweeper's nudge).
        let idle = tokio::select! {
            // In this order: hyper first, so a request that waited in the
            // socket while this task waited for its turn is taken up before
            // the nudge is looked at. Looked at first, the nudge would find
            // the connection idle and close it after that request.
            biased;
            res = std::future::poll_fn(|cx| {
                park.hyper_turn(|| Pin::new(&mut conn).poll(cx))
            }) => {
                if let Err(e) = res {
                    tracing::debug!(error = %e, "connection closed with error");
                    broken = true;
                }
                false
            }
            // Looked at after hyper, which read the bytes in this same turn.
            () = std::future::poll_fn(|_| {
                if head_awaited(head_due, &park).is_none() && park.take_begun() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }) => {
                if let Some(watch) = &watch {
                    watch.head_begun();
                }
                head_due = Some((tokio::time::Instant::now() + head_timeout, park.mark().0));
                continue;
            }
            () = std::future::poll_fn(|cx| {
                let Some(watch) = watch.as_ref().filter(|_| park.sending_the_end()) else {
                    ending = None;
                    return Poll::Pending;
                };
                let taken = park.taken();
                let (end, seen) = ending
                    .get_or_insert_with(|| (crate::conn_watch::Ending::new(watch), taken));
                if *seen != taken {
                    end.moved();
                    *seen = taken;
                }
                end.poll_late(cx)
            }) => {
                plane.metrics.client_limited("slow_reader");
                tracing::debug!(listener = %listener, peer = %peer, "client stopped reading, connection dropped");
                return;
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
            () = nudged.as_mut(), if !stopping && !closing && last_look.is_none() => {
                nudged.set(park.nudged());
                // A request may have arrived since, or begun to: then the
                // nudge is void.
                if !(park.ready() && park.idle_long()) || head_awaited(head_due, &park).is_some() {
                    continue;
                }
                true
            }
            // (Acted on above.)
            _ = draining.changed(), if !stopping && last_look.is_none() => continue,
            () = async {
                if let Some(look) = &mut last_look {
                    look.as_mut().await;
                }
            }, if last_look.is_some() => {
                last_look = None;
                // Finish in-flight requests, refuse new ones on this connection.
                stopping = true;
                Pin::new(&mut conn).graceful_shutdown();
                continue;
            }
            reason = expiry.as_mut() => {
                note_slow(plane, &info, reason);
                if reason != crate::conn_watch::Expiry::Idle || closing {
                    // Dropping the connection drops its requests' bodies, and
                    // with them the upstream connections they were reading.
                    return;
                }
                // Closed at once. A request that raced the decision still
                // finishes, under the limits any other has.
                closing = true;
                Pin::new(&mut conn).graceful_shutdown();
                expiry.set(expired(watch.as_deref(), patience(watch.as_deref())));
                continue;
            }
        };
        if !idle {
            break;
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
        // (Bytes hyper was given back and has not read stay hyper's.)
        if let Some(state) = own.as_ref().filter(|_| !io.has_replay()) {
            // Idle again: back to the gateway's own loop.
            let Some((rest, due)) = serve_plain_requests(
                &mut io,
                bytes::BytesMut::from(parts.read_buf),
                None,
                limits,
                state,
                &park,
                &mut draining,
                expiry.as_mut(),
                plane,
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
        // Empty lines that hyper read after the last request begin no head.
        let mut rest = parts.read_buf;
        while rest.starts_with(b"\r\n") {
            bytes::Buf::advance(&mut rest, 2);
        }
        io.replay(rest);
        if !io.has_replay() {
            // Until a byte of a head is there. A connection woken for less
            // (an empty line, a TLS record without data) would be a new one
            // to hyper, which waits for its first request: neither idle nor
            // done when the gateway stops.
            let mut passed = 0;
            let mut head = bytes::BytesMut::new();
            let mut last_look: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let woke = loop {
                let ready = tokio::select! {
                    biased;
                    r = std::future::poll_fn(|cx| crate::park::ParkIo::poll_park(io.inner_mut(), cx)) => r.is_ok(),
                    _ = draining.changed(), if last_look.is_none() => {
                        last_look = Some(Box::pin(tokio::time::sleep(LAST_LOOK)));
                        continue;
                    }
                    () = async {
                        if let Some(look) = &mut last_look {
                            look.as_mut().await;
                        }
                    }, if last_look.is_some() => false,
                    _ = expiry.as_mut() => {
                        tracing::debug!(listener = %listener, "parked connection closed by a connection limit");
                        false
                    }
                };
                if !ready {
                    break false;
                }
                let read = std::future::poll_fn(|cx| {
                    Poll::Ready(crate::http1_server::read_now(
                        io.inner_mut(),
                        &mut head,
                        cx,
                        crate::http1_server::READ_MIN,
                    ))
                });
                if matches!(read.await, Some(Ok(0) | Err(_))) {
                    break false;
                }
                crate::http1_server::pass_blank_lines(&mut head, &mut passed);
                if !head.is_empty() {
                    break true;
                }
                // (No buffer is held while it rests.)
                head = bytes::BytesMut::new();
            };
            io.replay(head.freeze());
            if !woke {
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
        // The head whose first bytes are there is due from here.
        if let Some(watch) = &watch {
            watch.head_begun();
        }
        head_due = Some((tokio::time::Instant::now() + head_timeout, park.mark().0));
        conn = h1
            .serve_connection(TokioIo::new(io), parts.service)
            .with_upgrades();
    }
    // hyper is done with the connection.
    if broken || park.left_unread() {
        let Some(parts) = conn.into_parts() else {
            return;
        };
        let mut io = parts.io.into_inner();
        // (An answer that broke off is left at once: its client is not to
        // take what it got for all of it.)
        if !broken || io.refused() {
            // Not held meanwhile: what hyper had read ahead. `parts.service`
            // is: it has the connection's place in the limits.
            drop(parts.read_buf);
            let most = if park.curt() { LINGER_CURT } else { LINGER };
            linger(io.inner_mut(), &mut draining, most).await;
        }
    }
}

/// How long a client that is still sending is listened to after its answer;
/// how long it may pause in that; and how long all of it takes when the
/// gateway stops, is overloaded or found the client too slow.
const LINGER: Duration = Duration::from_secs(30);
const LINGER_PAUSE: Duration = Duration::from_secs(5);
const LINGER_CURT: Duration = Duration::from_secs(1);
/// Read at once of what is thrown away.
const LINGER_READ: usize = 16 * 1024;

/// Reads what a client still sends after the end of its answer, and throws
/// it away. An answer can be complete before its request is (an upload that
/// is too large, a sign-in that is missing), and a socket that is closed
/// with bytes unread resets the connection: the client then loses what it
/// has not yet read of the answer. The gateway's side is closed already, so
/// a client that is done closes its own, and that ends this.
async fn linger<IO: AsyncRead + Unpin>(
    io: &mut IO,
    draining: &mut watch::Receiver<bool>,
    most: Duration,
) {
    let rest = async {
        let mut buf = vec![0; LINGER_READ];
        while let Ok(Ok(1..)) =
            tokio::time::timeout(LINGER_PAUSE, tokio::io::AsyncReadExt::read(io, &mut buf)).await
        {
        }
    };
    let stop = async {
        stopped(draining).await;
        tokio::time::sleep(LINGER_CURT).await;
    };
    tokio::select! {
        () = rest => {}
        () = stop => {}
        () = tokio::time::sleep(most) => {}
    }
}

/// When the head that hyper still waits for is due: `head_due` unless that
/// head has come.
fn head_awaited(
    head_due: Option<(tokio::time::Instant, u32)>,
    park: &crate::park::ParkState,
) -> Option<tokio::time::Instant> {
    head_due
        .filter(|(_, heads)| *heads == park.mark().0)
        .map(|(due, _)| due)
}

async fn serve_http_h2<IO>(
    io: IO,
    info: ConnInfo,
    plane: &DataPlane,
    limits: &ployrix_gateway_config::Limits,
    alt_svc: Option<http::HeaderValue>,
    first: bytes::Bytes,
    mut draining: watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + crate::park::ParkIo + 'static,
{
    let PreparedHttpConn {
        watch,
        mut io,
        state,
    } = prepare_http_conn(io, info, plane, limits, alt_svc, None);
    io.replay(first);
    let info = state.info.clone();
    let (listener, peer) = (&info.on.listener, info.peer);
    let resets = Arc::new(crate::resets::Resets::default());
    let svc = {
        let resets = resets.clone();
        service_fn(move |req| {
            // Dropped with the request when the client takes it back.
            let unanswered = resets.asked();
            let answer =
                crate::request_slots::serve::<Requests>((Asked::Hyper(req), state.clone()));
            async move {
                let answer = answer.await;
                unanswered.answered();
                Ok::<_, std::convert::Infallible>(answer)
            }
        })
    };
    let _shrinks = Shrinks(resets.clone());
    let mut h2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    h2.timer(TokioTimer::new())
        .max_concurrent_streams(H2_MAX_STREAMS)
        .max_header_list_size(h2_header_list_limit(limits))
        // h2's own bounds, written down: streams reset before they were
        // handed on, and streams reset for the client's protocol errors.
        .max_pending_accept_reset_streams(20)
        .max_local_error_reset_streams(1024)
        .max_send_buf_size(H2_SEND_BUFFER)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let conn = h2.serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);
    let expiry = expired(watch.as_deref(), Duration::ZERO);
    tokio::pin!(expiry);
    let (mut stopping, mut closing, mut resets_met) = (false, false, false);
    loop {
        if !stopping && stops(&draining) {
            // Finish in-flight requests, refuse new ones on this connection.
            stopping = true;
            conn.as_mut().graceful_shutdown();
        }
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(e) = res {
                    tracing::debug!(error = %e, "connection closed with error");
                }
                return;
            }
            // (Acted on above.)
            _ = draining.changed(), if !stopping => {}
            () = resets.too_many() => {
                plane.metrics.client_limited("rapid_resets");
                tracing::debug!(listener = %listener, peer = %peer, "client takes back its requests, connection closed");
                // Told once: one that goes on has not listened.
                if resets_met {
                    return;
                }
                resets_met = true;
                conn.as_mut().graceful_shutdown();
            }
            reason = expiry.as_mut() => {
                note_slow(plane, &info, reason);
                if reason != crate::conn_watch::Expiry::Idle || closing {
                    // Dropping the connection drops its requests' bodies, and
                    // with them the upstream connections they were reading.
                    return;
                }
                // GOAWAY, then closed. A request that raced the decision
                // still finishes, under the limits any other has.
                closing = true;
                conn.as_mut().graceful_shutdown();
                expiry.set(expired(watch.as_deref(), patience(watch.as_deref())));
            }
        }
    }
}

/// With an HTTP/2 connection go as many of the thread's free slots as it
/// had requests at once.
struct Shrinks(Arc<crate::resets::Resets>);

impl Drop for Shrinks {
    fn drop(&mut self) {
        crate::request_slots::drop_free(self.0.most_at_once());
    }
}

/// Concurrent streams per HTTP/2 connection: nginx's default, and what
/// browsers expect (RFC 9113 recommends no fewer than 100). Lower than
/// hyper's default so one connection holds fewer requests in the shared
/// gates and fewer header lists in memory.
const H2_MAX_STREAMS: u32 = 100;

/// What is kept of an answer for each HTTP/2 stream until the socket takes
/// it. A client may ask for a hundred large files, open every window and
/// read nothing: this and a piece read ahead, times [`H2_MAX_STREAMS`], is
/// what it can make a connection hold (hyper's own default is 400 KiB for
/// each). What compresses an answer has a bound of its own
/// ([`crate::compress`]).
const H2_SEND_BUFFER: usize = 64 * 1024;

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

/// How long a connection whose watch fired may take to finish.
fn patience(watch: Option<&crate::conn_watch::ConnWatch>) -> Duration {
    watch
        .and_then(crate::conn_watch::ConnWatch::patience)
        .unwrap_or_default()
}

/// The connection's watch firing; never when it has none.
async fn expired(
    watch: Option<&crate::conn_watch::ConnWatch>,
    after: Duration,
) -> crate::conn_watch::Expiry {
    if !after.is_zero() {
        tokio::time::sleep(after).await;
    }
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

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    /// Accepted connections are probed when quiet, without a call for each.
    /// Each worker has a socket of its own (Linux), and the address is
    /// still the gateway's alone.
    #[tokio::test]
    async fn a_listener_has_a_socket_per_worker_and_shares_its_address_with_nobody() {
        let mut spec: Listener = serde_json::from_value(serde_json::json!({
            "name": "web", "address": "127.0.0.1:0", "protocol": "http"
        }))
        .expect("listener");
        let bound = BoundListener::bind(&spec, 4).await.expect("bind");
        let sockets = bound.sockets.len();
        assert_eq!(sockets, if cfg!(target_os = "linux") { 4 } else { 1 });
        spec.address = bound.local_addr();
        for s in &bound.sockets {
            assert_eq!(s.local_addr().expect("address"), spec.address);
        }
        let again = BoundListener::bind(&spec, 4).await.expect_err("in use");
        assert_eq!(again.kind(), std::io::ErrorKind::AddrInUse);
        assert!(std::net::TcpListener::bind(spec.address).is_err());
        // Nothing of it stays: the address can be had again at once.
        drop(bound);
        let bound = BoundListener::bind(&spec, 2).await.expect("free again");
        assert_eq!(bound.local_addr(), spec.address);
        // Never more sockets than the bound, and one without workers.
        spec.address.set_port(0);
        let many = BoundListener::bind(&spec, 1000).await.expect("bind");
        assert!(many.sockets.len() <= MAX_SOCKETS);
        let none = BoundListener::bind(&spec, 0).await.expect("bind");
        assert_eq!(none.sockets.len(), 1);
    }

    #[tokio::test]
    async fn accepted_connections_inherit_the_keepalive() {
        let spec: Listener = serde_json::from_value(serde_json::json!({
            "name": "web", "address": "127.0.0.1:0", "protocol": "http"
        }))
        .expect("listener");
        let bound = BoundListener::bind(&spec, 1).await.expect("bind");
        let addr = bound.local_addr();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), bound.sockets[0].accept());
        let _client = client.expect("connect");
        let (accepted, _) = accepted.expect("accept");
        let socket = socket2::SockRef::from(&accepted);
        assert!(socket.keepalive().expect("option"));
        #[cfg(target_os = "linux")]
        assert_eq!(
            socket.tcp_keepalive_time().expect("option"),
            QUIET_BEFORE_PROBES
        );
    }
}
