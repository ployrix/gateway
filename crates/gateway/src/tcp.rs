//! TCP routing and TLS passthrough for `tcp` listeners.
//!
//! A connection is relayed to an upstream byte for byte. When a route on
//! the listener names TLS server names, the gateway first reads the
//! client's ClientHello (parsed by rustls, never answered) to pick the
//! route, then replays those bytes to the upstream, which terminates TLS
//! itself.

use crate::balancer::{Attempt, Tried};
use crate::metrics::UpstreamError;
use crate::server::DataPlane;
use crate::snapshot::UpstreamRt;
use ployrix_gateway_config::{ProxyProtocolVersion, TcpRoute};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// ClientHello bytes read before giving up: a hello with post-quantum key
/// shares is under 2 KiB; one TLS record holds at most 16 KiB.
const MAX_HELLO: usize = 32 * 1024;
/// Buffer per direction of a relayed connection.
const BUFFER: usize = 8 * 1024;

#[derive(Debug)]
pub struct TcpRouteRt {
    pub id: Arc<str>,
    pub upstream: Arc<str>,
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    pub idle: Duration,
}

impl TcpRouteRt {
    pub fn new(r: &TcpRoute) -> Self {
        Self {
            id: r.id.as_str().into(),
            upstream: r.upstream.as_str().into(),
            proxy_protocol: r.send_proxy_protocol,
            idle: Duration::from_secs(r.idle_timeout_seconds),
        }
    }
}

/// The TCP routes of one listener.
#[derive(Debug, Default)]
pub struct TcpTable {
    exact: HashMap<Box<str>, Arc<TcpRouteRt>>,
    wildcard: HashMap<Box<str>, Arc<TcpRouteRt>>,
    catch_all: Option<Arc<TcpRouteRt>>,
}

impl TcpTable {
    /// Adds `route` for its server names (validated, unique per listener).
    pub fn insert(&mut self, sni: &[String], route: &Arc<TcpRouteRt>) {
        if sni.is_empty() {
            self.catch_all = Some(route.clone());
        }
        for h in sni {
            let h = h.to_ascii_lowercase();
            match h.strip_prefix("*.") {
                Some(parent) => self.wildcard.insert(parent.into(), route.clone()),
                None => self.exact.insert(h.into(), route.clone()),
            };
        }
    }

    /// Whether connections must open with a ClientHello.
    pub fn needs_sni(&self) -> bool {
        !self.exact.is_empty() || !self.wildcard.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        !self.needs_sni() && self.catch_all.is_none()
    }

    /// Route for a server name: exact, then wildcard, then the catch-all.
    pub fn find(&self, sni: Option<&str>) -> Option<&Arc<TcpRouteRt>> {
        sni.and_then(|s| {
            self.exact.get(s).or_else(|| {
                s.split_once('.')
                    .and_then(|(_, parent)| self.wildcard.get(parent))
            })
        })
        .or(self.catch_all.as_ref())
    }
}

#[derive(Debug, thiserror::Error)]
enum HelloError {
    #[error("connection closed before the ClientHello ended")]
    Eof,
    #[error("ClientHello larger than {MAX_HELLO} bytes")]
    TooLarge,
    #[error("not a TLS ClientHello: {0}")]
    NotTls(rustls::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads until a complete ClientHello is in `head`; returns its server
/// name, lower-cased. Every byte read stays in `head` for the upstream.
async fn read_hello<R: AsyncRead + Unpin>(
    stream: &mut R,
    head: &mut Vec<u8>,
) -> Result<Option<String>, HelloError> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut chunk = [0u8; 4096];
    loop {
        if head.len() >= MAX_HELLO {
            return Err(HelloError::TooLarge);
        }
        let want = chunk.len().min(MAX_HELLO - head.len());
        let n = stream.read(&mut chunk[..want]).await?;
        if n == 0 {
            return Err(HelloError::Eof);
        }
        head.extend_from_slice(&chunk[..n]);
        let mut rest = &chunk[..n];
        while !rest.is_empty() {
            acceptor.read_tls(&mut rest)?;
            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    return Ok(accepted
                        .client_hello()
                        .server_name()
                        .map(|s| s.trim_end_matches('.').to_ascii_lowercase()));
                }
                Ok(None) => {}
                Err((e, _alert)) => return Err(HelloError::NotTls(e)),
            }
        }
    }
}

/// Serves one accepted connection on a `tcp` listener. `peer` is the
/// client (after any PROXY header from a trusted balancer).
pub async fn serve(mut client: TcpStream, peer: SocketAddr, listener: Arc<str>, plane: DataPlane) {
    let snap = plane.snapshot.load_full();
    let Some(table) = snap.listeners.get(&listener).map(|t| &t.tcp) else {
        return;
    };
    let metrics = plane.metrics.clone();
    if snap
        .blocklist
        .as_ref()
        .is_some_and(|b| b.refuses(peer.ip()))
    {
        metrics.tcp_connection(&listener, "none", "blocked");
        return;
    }
    let mut head = Vec::new();
    let sni = if table.needs_sni() {
        let timeout = Duration::from_millis(snap.limits.tls_handshake_timeout_ms);
        match tokio::time::timeout(timeout, read_hello(&mut client, &mut head)).await {
            Ok(Ok(sni)) => sni,
            Ok(Err(e)) => {
                metrics.tcp_connection(&listener, "none", "bad_hello");
                tracing::debug!(listener = %listener, peer = %peer, error = %e, "TLS passthrough: no usable ClientHello");
                return;
            }
            Err(_) => {
                metrics.tcp_connection(&listener, "none", "bad_hello");
                tracing::debug!(listener = %listener, peer = %peer, "TLS passthrough: ClientHello timed out");
                return;
            }
        }
    } else {
        None
    };
    let Some(route) = table.find(sni.as_deref()).cloned() else {
        metrics.tcp_connection(&listener, "none", "no_route");
        tracing::debug!(listener = %listener, peer = %peer, sni = ?sni, "no tcp route");
        return;
    };
    let Some(mut up) = snap.upstreams.get(&route.upstream).cloned() else {
        return;
    };
    if !up.balancer.any_available()
        && let Some(fb) = up.fallback.as_ref().and_then(|f| snap.upstreams.get(f))
    {
        up = fb.clone();
    }
    // A long-lived connection must not pin the whole snapshot.
    drop(snap);
    // The upstream's concurrency limit covers relayed connections too.
    let _place = match &up.gate {
        None => None,
        Some(g) => match g.enter().await {
            Ok(p) => Some(p),
            Err(_) => {
                metrics.overloaded("upstream_connections");
                metrics.tcp_connection(&listener, &route.id, "overloaded");
                return;
            }
        },
    };

    let Some((upstream, attempt)) = connect(&up, peer).await else {
        metrics.tcp_connection(&listener, &route.id, "no_target");
        return;
    };
    let mut upstream = upstream;
    let mut preface = Vec::new();
    if let Some(v) = route.proxy_protocol {
        let local = client.local_addr().unwrap_or(peer);
        preface = crate::proxy_protocol::encode(v == ProxyProtocolVersion::V2, peer, local);
    }
    preface.extend_from_slice(&head);
    if !preface.is_empty()
        && let Err(e) = upstream.write_all(&preface).await
    {
        metrics.tcp_connection(&listener, &route.id, "upstream_error");
        tracing::debug!(route = %route.id, error = %e, "writing to the upstream failed");
        return;
    }
    metrics.tcp_connection(&listener, &route.id, "forwarded");
    // Draining does not cut relayed connections: the process's drain period
    // bounds them.
    if let Err(e) = relay(client, upstream, route.idle).await {
        tracing::debug!(route = %route.id, error = %e, "tcp connection ended with an error");
    }
    drop(attempt);
}

/// Connects to a target of `up`, trying others when it refuses. The attempt
/// stays alive with the connection so least-connections balancing counts it.
async fn connect(up: &Arc<UpstreamRt>, peer: SocketAddr) -> Option<(TcpStream, Attempt)> {
    let mut tried = Tried::default();
    let began = Instant::now();
    for tries in 0..Tried::MOST {
        if !crate::proxy::one_more(tries, began.into()) {
            break;
        }
        let Some(mut attempt) = up.balancer.pick(peer.ip(), &tried) else {
            up.metrics
                .upstream_error(&up.id, UpstreamError::NoHealthyTarget);
            return None;
        };
        let addr = attempt.address.clone();
        // Validation keeps Unix targets out of tcp routes' upstreams.
        let Some(sock) = addr.tcp() else {
            tracing::warn!(upstream = %up.id, target = %addr, "a unix target cannot serve a tcp route");
            attempt.report(false);
            up.metrics.upstream_error(&up.id, UpstreamError::Connect);
            tried.push(&attempt);
            continue;
        };
        match tokio::time::timeout(up.connect_timeout, TcpStream::connect(sock)).await {
            Ok(Ok(s)) => {
                attempt.connected();
                attempt.report(true);
                crate::client::tune(&s);
                return Some((s, attempt));
            }
            Ok(Err(e)) => {
                tracing::debug!(upstream = %up.id, target = %addr, error = %e, "tcp connect failed");
            }
            Err(_) => {
                tracing::debug!(upstream = %up.id, target = %addr, "tcp connect timed out");
            }
        }
        attempt.report(false);
        up.metrics.upstream_error(&up.id, UpstreamError::Connect);
        tried.push(&attempt);
    }
    None
}

/// Copies both ways until both sides finish, one side fails, or nothing
/// moves for `idle`. A side that finishes sending half-closes the other.
async fn relay(client: TcpStream, upstream: TcpStream, idle: Duration) -> std::io::Result<()> {
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let both = async {
        tokio::try_join!(
            copy(&mut cr, &mut uw, &last, start),
            copy(&mut ur, &mut cw, &last, start)
        )
        .map(|_| ())
    };
    let watch = async {
        loop {
            let since = Duration::from_millis(last.load(Ordering::Relaxed));
            let deadline = start + since + idle;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    };
    tokio::select! {
        r = both => r,
        () = watch => Ok(()),
    }
}

async fn copy<R, W>(r: &mut R, w: &mut W, last: &AtomicU64, start: Instant) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; BUFFER];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            // Pass the half-close on; the other direction may continue.
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        last.store(now, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: &str) -> Arc<TcpRouteRt> {
        Arc::new(TcpRouteRt {
            id: id.into(),
            upstream: "u".into(),
            proxy_protocol: None,
            idle: Duration::from_secs(1),
        })
    }

    #[test]
    fn names_pick_routes_exact_then_wildcard_then_catch_all() {
        let mut t = TcpTable::default();
        assert!(t.is_empty());
        t.insert(&["db.example.com".into()], &route("exact"));
        t.insert(&["*.example.com".into()], &route("wild"));
        assert!(t.find(Some("other.test")).is_none());
        t.insert(&[], &route("any"));
        assert!(t.needs_sni());
        let id = |s: Option<&str>| t.find(s).map(|r| r.id.to_string());
        assert_eq!(id(Some("db.example.com")).as_deref(), Some("exact"));
        assert_eq!(id(Some("x.example.com")).as_deref(), Some("wild"));
        assert_eq!(id(Some("a.b.example.com")).as_deref(), Some("any"));
        assert_eq!(id(None).as_deref(), Some("any"));
    }

    #[tokio::test]
    async fn a_client_hello_is_read_whole_and_kept() {
        // A real ClientHello from rustls' client, split into small writes.
        let roots = rustls::RootCertStore::empty();
        #[allow(deprecated)]
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("DB.Example.com").unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
        let mut hello = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        hello.extend_from_slice(b"trailing");

        let (mut a, mut b) = tokio::io::duplex(64);
        let sent = hello.clone();
        tokio::spawn(async move {
            for c in sent.chunks(7) {
                a.write_all(c).await.unwrap();
            }
        });
        let mut head = Vec::new();
        let sni = read_hello(&mut b, &mut head).await.unwrap();
        assert_eq!(sni.as_deref(), Some("db.example.com"));
        assert!(
            hello.starts_with(&head),
            "head is a prefix of what was sent"
        );

        // Plain text is refused.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut head = Vec::new();
        assert!(matches!(
            read_hello(&mut b, &mut head).await,
            Err(HelloError::NotTls(_))
        ));
    }
}
