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
const MAX_STREAMS: u32 = 256;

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
        .max_idle_timeout(Some(
            Duration::from_secs(30)
                .try_into()
                .map_err(|_| Http3Error::Tls("idle timeout".into()))?,
        ))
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
        listener: name.clone(),
        peer,
        tls: true,
        sni,
        // Never asked for over QUIC; validation keeps such routes away.
        client_cert: Default::default(),
        trusted,
        slot,
        places: None,
        requests: plane.client_requests.clone(),
        metrics: plane.metrics.clone(),
        peer_header: std::sync::OnceLock::new(),
        timers: std::sync::Mutex::new(Vec::new()),
    });
    let mut h3 = match h3::server::builder()
        .max_field_section_size(MAX_FIELD_SECTION)
        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(listener = %name, peer = %peer, error = %e, "HTTP/3 setup failed");
            return;
        }
    };
    let header_timeout = Duration::from_millis(limits.request_header_timeout_ms);
    let mut draining = plane.draining.clone();
    let mut going_away = *draining.borrow();
    if going_away {
        let _ = h3.shutdown(0).await;
    }
    loop {
        let next = tokio::select! {
            n = h3.accept() => n,
            _ = draining.changed(), if !going_away => {
                going_away = true;
                // GOAWAY: requests already open finish, no new ones.
                let _ = h3.shutdown(0).await;
                continue;
            }
        };
        match next {
            Ok(Some(resolver)) => {
                let info = info.clone();
                let snapshot = plane.snapshot.clone();
                tokio::spawn(async move {
                    let resolved =
                        tokio::time::timeout(header_timeout, resolver.resolve_request()).await;
                    match resolved {
                        Ok(Ok((req, stream))) => request(req, stream, info, snapshot).await,
                        Ok(Err(e)) => tracing::debug!(error = %e, "HTTP/3 request refused"),
                        Err(_) => tracing::debug!("HTTP/3 request headers timed out"),
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                if !e.is_h3_no_error() {
                    tracing::debug!(listener = %name, peer = %peer, error = %e, "HTTP/3 connection closed with an error");
                }
                break;
            }
        }
    }
}

type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn request(
    req: Request<()>,
    stream: Stream,
    info: Arc<ConnInfo>,
    snapshot: Arc<arc_swap::ArcSwap<crate::snapshot::Snapshot>>,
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
                    let _ = respond(&mut send, refusal).await;
                    recv.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                    return;
                }
                let _ = tx.try_send(Ok(Frame::data(first)));
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "HTTP/3 request body failed");
                return;
            }
            Err(_) => {}
        }
    }
    if !ended {
        tokio::spawn(read_body(recv, tx));
    }
    let body = RequestBody {
        rx,
        ended,
        remaining: declared,
    };
    let Ok(resp) = crate::proxy::handle(req.map(|()| body), info, snapshot).await;
    if let Err(e) = respond(&mut send, resp).await {
        if !e.is_h3_no_error() {
            tracing::debug!(error = %e, "HTTP/3 response failed");
        }
        send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
    }
}

async fn read_body(
    mut recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    tx: mpsc::Sender<Result<Frame<Bytes>, BoxError>>,
) {
    loop {
        match recv.recv_data().await {
            Ok(Some(mut b)) => {
                let chunk = b.copy_to_bytes(b.remaining());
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
) -> Result<(), h3::error::StreamError> {
    let (mut parts, mut body) = resp.into_parts();
    strip_connection_headers(&mut parts.headers);
    send.send_response(Response::from_parts(parts, ())).await?;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            // The upstream broke off: reset the stream rather than end it
            // cleanly, so the client knows the body is incomplete.
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return Ok(());
        };
        match frame.into_data() {
            Ok(data) => {
                if !data.is_empty() {
                    send.send_data(data).await?;
                }
            }
            Err(frame) => {
                if let Ok(mut t) = frame.into_trailers() {
                    strip_connection_headers(&mut t);
                    send.send_trailers(t).await?;
                    return Ok(());
                }
            }
        }
    }
    send.finish().await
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
