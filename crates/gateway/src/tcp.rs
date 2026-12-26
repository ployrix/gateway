//! TCP routing for `tcp` listeners.
//!
//! A connection is relayed to an upstream byte for byte. When a route on
//! the listener names TLS server names or ends TLS itself, the gateway
//! first reads the client's ClientHello (parsed by rustls) to pick the
//! route. It then passes those bytes on, for the upstream to answer, or
//! answers them itself where the route has `tls`.
//!
//! PostgreSQL's clients ask in the clear whether there is TLS before they
//! begin it. The gateway says yes, and asks the same of an upstream that
//! gets TLS.

use crate::balancer::{Attempt, Tried};
use crate::endpoint::EndpointAddr;
use crate::metrics::UpstreamError;
use crate::router::Owners;
use crate::server::DataPlane;
use crate::snapshot::UpstreamRt;
use ployrix_gateway_config::{ProxyProtocolVersion, TcpRoute};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// ClientHello bytes read before giving up: a hello with post-quantum key
/// shares is under 2 KiB; one TLS record holds at most 16 KiB.
const MAX_HELLO: usize = 32 * 1024;
/// Buffer per direction of a relayed connection.
const BUFFER: usize = 8 * 1024;

/// PostgreSQL's request for TLS (`SSLRequest`): its length and a number no
/// version of the protocol has.
const POSTGRES_TLS: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
/// The same for GSSAPI, which some clients ask for first.
const POSTGRES_GSSAPI: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];

#[derive(Debug)]
pub struct TcpRouteRt {
    pub id: Arc<str>,
    pub tenant: Arc<str>,
    pub upstream: Arc<str>,
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    pub idle: Duration,
    /// TLS ends here; the protocols (ALPN) to agree on.
    pub tls: Option<Box<[Vec<u8>]>>,
}

impl TcpRouteRt {
    pub fn new(r: &TcpRoute) -> Self {
        let alpn = |t: &ployrix_gateway_config::TcpTls| {
            t.alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
        };
        Self {
            id: r.id.as_str().into(),
            tenant: r.tenant.as_str().into(),
            upstream: r.upstream.as_str().into(),
            proxy_protocol: r.send_proxy_protocol,
            idle: Duration::from_secs(r.idle_timeout_seconds),
            tls: r.tls.as_ref().map(alpn),
        }
    }
}

/// The TCP routes of one listener.
#[derive(Debug, Default)]
pub struct TcpTable {
    exact: HashMap<Box<str>, Arc<TcpRouteRt>>,
    wildcard: HashMap<Box<str>, Arc<TcpRouteRt>>,
    catch_all: Option<Arc<TcpRouteRt>>,
    /// Whose host names are kept from other tenants' catch-alls.
    kept: Arc<Owners>,
    /// Whose any host name is, for the catch-all that passes TLS on, if
    /// some are another tenant's.
    names: Option<Arc<Owners>>,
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

    /// Keeps the host names of `owners` from other tenants' catch-alls that
    /// end TLS: they would answer with the name's certificate.
    ///
    /// One that passes TLS on has none to show, but its target could get
    /// one: whoever answers a CA's validation (TLS-ALPN-01) for a name gets
    /// a certificate for it. So validations of `everybody`'s names are kept
    /// from it.
    pub fn keep(&mut self, owners: &Arc<Owners>, everybody: &Arc<Owners>) {
        self.kept = owners.clone();
        let passes_on = self.catch_all.as_ref().filter(|r| r.tls.is_none());
        self.names = passes_on
            .filter(|r| everybody.has_other_than(&r.tenant))
            .map(|_| everybody.clone());
    }

    /// Whether connections must open with a ClientHello.
    pub fn needs_hello(&self) -> bool {
        self.has_names() || self.catch_all.as_ref().is_some_and(|r| r.tls.is_some())
    }

    fn has_names(&self) -> bool {
        !self.exact.is_empty() || !self.wildcard.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        !self.has_names() && self.catch_all.is_none()
    }

    /// Route for a server name: exact, then wildcard, then the catch-all.
    /// `validates`: a CA asks (TLS-ALPN-01).
    pub fn find(&self, sni: Option<&str>, validates: bool) -> Option<&Arc<TcpRouteRt>> {
        let named = sni.and_then(|s| {
            self.exact.get(s).or_else(|| {
                s.split_once('.')
                    .and_then(|(_, parent)| self.wildcard.get(parent))
            })
        });
        let another = |r: &Arc<TcpRouteRt>| {
            let names = match r.tls {
                Some(_) => Some(&self.kept),
                None => self.names.as_ref().filter(|_| validates),
            };
            let owner = names.zip(sni).and_then(|(n, s)| n.owner(s));
            owner.is_some_and(|t| *t != *r.tenant)
        };
        named.or_else(|| self.catch_all.as_ref().filter(|r| !another(r)))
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
    #[error("neither TLS nor PostgreSQL's request for it")]
    Unknown,
    #[error("more came with PostgreSQL's request for TLS, before its answer")]
    Early,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// How a client began.
#[derive(Debug, Default, PartialEq, Eq)]
struct Hello {
    /// The server name asked for, lower-cased.
    sni: Option<String>,
    /// It asked for TLS as PostgreSQL's clients do, and was told yes.
    postgres: bool,
    /// A CA validates the name (TLS-ALPN-01).
    validates: bool,
}

/// The protocol name (ALPN) of a CA's validation (RFC 8737).
pub(crate) const ACME_TLS: &[u8] = b"acme-tls/1";

/// Whether a CA validates the name: that protocol is offered alone.
pub(crate) fn validates(hello: &rustls::server::ClientHello<'_>) -> bool {
    hello
        .alpn()
        .is_some_and(|mut p| p.next() == Some(ACME_TLS) && p.next().is_none())
}

/// Finds the ClientHello in what a client sends.
#[derive(Default)]
struct HelloReader {
    acceptor: rustls::server::Acceptor,
}

impl HelloReader {
    /// `more` came; the hello, once it is whole.
    fn read(&mut self, mut more: &[u8]) -> Result<Option<Hello>, HelloError> {
        while !more.is_empty() {
            self.acceptor.read_tls(&mut more)?;
            match self.acceptor.accept() {
                Ok(Some(accepted)) => {
                    let hello = accepted.client_hello();
                    let sni = hello.server_name();
                    return Ok(Some(Hello {
                        sni: sni.map(|s| s.trim_end_matches('.').to_ascii_lowercase()),
                        postgres: false,
                        validates: validates(&hello),
                    }));
                }
                Ok(None) => {}
                Err((e, _alert)) => return Err(HelloError::NotTls(e)),
            }
        }
        Ok(None)
    }
}

async fn more<R: AsyncRead + Unpin>(io: &mut R, head: &mut Vec<u8>) -> Result<(), HelloError> {
    let mut chunk = [0u8; 4096];
    let n = io.read(&mut chunk).await?;
    if n == 0 {
        return Err(HelloError::Eof);
    }
    head.extend_from_slice(&chunk[..n]);
    Ok(())
}

/// Answers PostgreSQL's requests before TLS, if there are any; `head` then
/// holds what the client sent after them. No TLS record begins with 0.
async fn postgres<S>(io: &mut S, head: &mut Vec<u8>) -> Result<bool, HelloError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut gssapi, mut tls) = (false, false);
    loop {
        if head.is_empty() {
            more(io, head).await?;
        }
        if head[0] != 0 {
            return Ok(tls);
        }
        while head.len() < POSTGRES_TLS.len() {
            more(io, head).await?;
        }
        let (request, rest) = head.split_at(POSTGRES_TLS.len());
        let answer = if request == POSTGRES_TLS && !tls {
            tls = true;
            b"S"
        } else if request == POSTGRES_GSSAPI && !gssapi && !tls {
            gssapi = true;
            b"N"
        } else {
            return Err(HelloError::Unknown);
        };
        // A client waits for the answer. What is there already was put in
        // by someone else, to be taken for a part of what TLS protects.
        if !rest.is_empty() {
            return Err(HelloError::Early);
        }
        io.write_all(answer).await?;
        head.clear();
    }
}

/// Reads until a complete ClientHello is in `head`, where every byte of it
/// stays.
async fn read_hello<S>(io: &mut S, head: &mut Vec<u8>) -> Result<Hello, HelloError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let postgres = postgres(io, head).await?;
    let mut reader = HelloReader::default();
    let mut seen = 0;
    loop {
        if let Some(hello) = reader.read(&head[seen..])? {
            return Ok(Hello { postgres, ..hello });
        }
        seen = head.len();
        if head.len() >= MAX_HELLO {
            return Err(HelloError::TooLarge);
        }
        more(io, head).await?;
    }
}

/// A connection some of whose bytes were read already; they are read again.
#[derive(Debug)]
struct Replayed {
    head: Vec<u8>,
    at: usize,
    io: TcpStream,
}

impl AsyncRead for Replayed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.at < me.head.len() {
            let n = buf.remaining().min(me.head.len() - me.at);
            buf.put_slice(&me.head[me.at..me.at + n]);
            me.at += n;
            if me.at == me.head.len() {
                me.head = Vec::new();
                me.at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Replayed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// What a client sends to a catch-all whose listener reads no ClientHello.
/// It goes on as it comes; but where it is a CA's validation of another
/// tenant's name, not to its end, and without one it has no answer.
struct Watched<R> {
    io: R,
    /// Until the first bytes have shown what it is.
    watch: Option<Watch>,
}

struct Watch {
    reader: HelloReader,
    names: Arc<Owners>,
    tenant: Arc<str>,
    seen: usize,
}

impl Watch {
    /// Whether to go on watching after `more`.
    fn go_on(&mut self, more: &[u8]) -> io::Result<bool> {
        // (Nothing but TLS's handshake begins so.)
        if self.seen == 0 && more.first() != Some(&0x16) {
            return Ok(false);
        }
        self.seen += more.len();
        match self.reader.read(more) {
            Ok(None) => Ok(self.seen < MAX_HELLO),
            Ok(Some(hello)) => {
                let owner = hello.sni.as_deref().and_then(|s| self.names.owner(s));
                if hello.validates && owner.is_some_and(|t| *t != *self.tenant) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TLS-ALPN-01 validation of another tenant's name",
                    ));
                }
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut me.io).poll_read(cx, buf))?;
        if let Some(w) = &mut me.watch
            && !w.go_on(&buf.filled()[before..])?
        {
            me.watch = None;
        }
        Poll::Ready(Ok(()))
    }
}

type ClientTls = tokio_rustls::server::TlsStream<Replayed>;
type TargetTls = tokio_rustls::client::TlsStream<TcpStream>;

/// A connection to a target. (Boxed: a session is many times the size of a
/// socket.)
enum Target {
    Plain(TcpStream),
    Tls(Box<TargetTls>),
}

/// What a target gets before anything is relayed.
struct Opening {
    /// The PROXY header.
    proxy: Vec<u8>,
    /// What was read of a client whose TLS is passed on.
    head: Vec<u8>,
    /// TLS is asked for as PostgreSQL's clients do, where the target gets
    /// any.
    postgres: bool,
    /// The protocol (ALPN) agreed on with the client.
    alpn: Option<Vec<u8>>,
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
    // For the ClientHello and, where TLS ends here, the whole handshake.
    let due = Instant::now() + Duration::from_millis(snap.limits.tls_handshake_timeout_ms);
    let mut hello = Hello::default();
    if table.needs_hello() {
        match tokio::time::timeout_at(due, read_hello(&mut client, &mut head)).await {
            Ok(Ok(h)) => hello = h,
            Ok(Err(e)) => {
                metrics.tcp_connection(&listener, "none", "bad_hello");
                tracing::debug!(listener = %listener, peer = %peer, error = %e, "no usable ClientHello");
                return;
            }
            Err(_) => {
                metrics.tcp_connection(&listener, "none", "bad_hello");
                tracing::debug!(listener = %listener, peer = %peer, "ClientHello timed out");
                return;
            }
        }
    }
    // A name this gateway has an order for is validated here; any other
    // is its target's to answer.
    #[cfg(feature = "acme")]
    if hello.validates
        && !hello.postgres
        && let Some(host) = &hello.sni
        && snap.challenges.tls(host).is_some()
    {
        drop(snap);
        let client = Replayed {
            head,
            at: 0,
            io: client,
        };
        let answered = tokio::time::timeout_at(due, validated(client, &plane)).await;
        let ok = matches!(answered, Ok(Ok(())));
        metrics.tcp_connection(
            &listener,
            "none",
            if ok { "validated" } else { "tls_failed" },
        );
        tracing::debug!(listener = %listener, peer = %peer, ok, "TLS-ALPN-01 validation");
        return;
    }
    let Some(route) = table.find(hello.sni.as_deref(), hello.validates).cloned() else {
        metrics.tcp_connection(&listener, "none", "no_route");
        tracing::debug!(listener = %listener, peer = %peer, sni = ?hello.sni, "no tcp route");
        return;
    };
    let Some(mut up) = snap.upstreams.get(&route.upstream).cloned() else {
        return;
    };
    if !up.balancer.any_available(&Tried::default())
        && let Some(fb) = up.fallback.as_ref().and_then(|f| snap.upstreams.get(f))
    {
        up = fb.clone();
    }
    // (With one, `find` has seen to it.)
    let names = table.names.clone().filter(|_| !table.needs_hello());
    // A long-lived connection must not pin the whole snapshot.
    drop(snap);
    let proxy = route.proxy_protocol.map_or_else(Vec::new, |v| {
        let local = client.local_addr().unwrap_or(peer);
        crate::proxy_protocol::encode(v == ProxyProtocolVersion::V2, peer, local)
    });
    let mut opening = Opening {
        proxy,
        head: Vec::new(),
        postgres: hello.postgres,
        alpn: None,
    };
    let Some(alpn) = &route.tls else {
        opening.head = head;
        let Some((target, attempt)) = reach(&up, &route, &listener, peer, &opening).await else {
            return;
        };
        // (Validation: only a route that ends TLS has TLS targets.)
        let Target::Plain(target) = target else {
            return;
        };
        let (cr, cw) = client.into_split();
        let (tr, tw) = target.into_split();
        let cr = Watched {
            io: cr,
            watch: names.map(|names| Watch {
                reader: HelloReader::default(),
                names,
                tenant: route.tenant.clone(),
                seen: 0,
            }),
        };
        ended(&route, relay(cr, cw, tr, tw, route.idle).await);
        drop(attempt);
        return;
    };
    let client = Replayed {
        head,
        at: 0,
        io: client,
    };
    let handshake = async {
        let config = plane
            .relayed_tls
            .config(alpn, &plane.snapshot, &plane.tls_provider)
            .map_err(io::Error::other)?;
        tokio_rustls::TlsAcceptor::from(config).accept(client).await
    };
    let client: ClientTls = match tokio::time::timeout_at(due, handshake).await {
        Ok(Ok(tls)) => tls,
        failed => {
            metrics.tls_failures(&listener).inc();
            metrics.tcp_connection(&listener, &route.id, "tls_failed");
            let why = failed.map_or_else(
                |_| "timed out".to_owned(),
                |r| r.map_or_else(|e| e.to_string(), |_| String::new()),
            );
            tracing::debug!(route = %route.id, peer = %peer, error = %why, "TLS handshake failed");
            return;
        }
    };
    opening.alpn = client.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let Some((target, attempt)) = reach(&up, &route, &listener, peer, &opening).await else {
        return;
    };
    let (cr, cw) = tokio::io::split(client);
    let over = match target {
        Target::Plain(t) => {
            let (tr, tw) = t.into_split();
            relay(cr, cw, tr, tw, route.idle).await
        }
        Target::Tls(t) => {
            let (tr, tw) = tokio::io::split(t);
            relay(cr, cw, tr, tw, route.idle).await
        }
    };
    ended(&route, over);
    drop(attempt);
}

/// The handshake that answers a CA, and nothing after it.
#[cfg(feature = "acme")]
async fn validated(client: Replayed, plane: &DataPlane) -> io::Result<()> {
    let config = plane
        .relayed_tls
        .config(&[ACME_TLS.to_vec()], &plane.snapshot, &plane.tls_provider)
        .map_err(io::Error::other)?;
    let mut tls = tokio_rustls::TlsAcceptor::from(config)
        .accept(client)
        .await?;
    tls.shutdown().await
}

fn ended(route: &TcpRouteRt, over: io::Result<()>) {
    // Draining does not cut relayed connections: the process's drain period
    // bounds them.
    if let Err(e) = over {
        tracing::debug!(route = %route.id, error = %e, "tcp connection ended with an error");
    }
}

/// A connection to a target of `up`, with its place under the upstream's
/// limit, counted.
async fn reach(
    up: &Arc<UpstreamRt>,
    route: &TcpRouteRt,
    listener: &str,
    peer: SocketAddr,
    opening: &Opening,
) -> Option<(Target, (Attempt, Option<crate::overload::Permit>))> {
    let place = match &up.gate {
        None => None,
        Some(g) => match g.enter().await {
            Ok(p) => Some(p),
            Err(_) => {
                up.metrics.overloaded("upstream_connections");
                up.metrics.tcp_connection(listener, &route.id, "overloaded");
                return None;
            }
        },
    };
    let Some((target, attempt)) = connect(up, peer, opening).await else {
        up.metrics.tcp_connection(listener, &route.id, "no_target");
        return None;
    };
    up.metrics.tcp_connection(listener, &route.id, "forwarded");
    Some((target, (attempt, place)))
}

/// Connects to a target of `up`, trying others when it refuses. The attempt
/// stays alive with the connection so least-connections balancing counts it.
async fn connect(
    up: &Arc<UpstreamRt>,
    peer: SocketAddr,
    opening: &Opening,
) -> Option<(Target, Attempt)> {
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
        match tokio::time::timeout(up.connect_timeout, open(&addr, up, opening)).await {
            Ok(Ok(s)) => {
                attempt.connected();
                attempt.report(true);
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

/// Connects to `addr` and sends what comes first. Another target can be
/// tried after a failure: none of it is the application's yet.
async fn open(addr: &EndpointAddr, up: &UpstreamRt, opening: &Opening) -> io::Result<Target> {
    let tls = match addr {
        EndpointAddr::Tls(t) => Some(t),
        _ => None,
    };
    // (Validation keeps Unix targets out of tcp routes' upstreams.)
    let at = tls.map(|t| t.addr()).or_else(|| addr.tcp());
    let at = at.ok_or_else(|| io::Error::other("a unix target cannot serve a tcp route"))?;
    let mut s = TcpStream::connect(at).await?;
    crate::client::tune(&s);
    let asks = opening.postgres && (tls.is_some() || !opening.head.is_empty());
    let mut first = opening.proxy.clone();
    first.extend_from_slice(if asks { &POSTGRES_TLS } else { &opening.head });
    if !first.is_empty() {
        s.write_all(&first).await?;
    }
    if asks {
        if s.read_u8().await? != b'S' {
            return Err(io::Error::other(
                "PostgreSQL there has no TLS, which the client asked for",
            ));
        }
        s.write_all(&opening.head).await?;
    }
    let Some(target) = tls else {
        return Ok(Target::Plain(s));
    };
    let client = up.client.tls().ok_or_else(|| {
        io::Error::other("TLS: no settings for this upstream (see the gateway's log)")
    })?;
    let alpn = opening.alpn.as_deref();
    let s = Box::pin(client.relayed(target, s, alpn)).await?;
    Ok(Target::Tls(Box::new(s)))
}

/// Copies both ways until both sides finish, one side fails, or nothing
/// moves for `idle`. A side that finishes sending half-closes the other.
async fn relay<CR, CW, UR, UW>(
    mut cr: CR,
    mut cw: CW,
    mut ur: UR,
    mut uw: UW,
    idle: Duration,
) -> io::Result<()>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    UR: AsyncRead + Unpin,
    UW: AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last = AtomicU64::new(0);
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

async fn copy<R, W>(r: &mut R, w: &mut W, last: &AtomicU64, start: Instant) -> io::Result<()>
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
        // (TLS keeps what its socket has no room for.)
        w.flush().await?;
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
            tenant: "t".into(),
            upstream: "u".into(),
            proxy_protocol: None,
            idle: Duration::from_secs(1),
            tls: None,
        })
    }

    #[test]
    fn names_pick_routes_exact_then_wildcard_then_catch_all() {
        let mut t = TcpTable::default();
        assert!(t.is_empty());
        t.insert(&["db.example.com".into()], &route("exact"));
        t.insert(&["*.example.com".into()], &route("wild"));
        assert!(t.find(Some("other.test"), false).is_none());
        t.insert(&[], &route("any"));
        assert!(t.needs_hello());
        let id = |s: Option<&str>| t.find(s, false).map(|r| r.id.to_string());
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
        let read = read_hello(&mut b, &mut head).await.unwrap();
        assert_eq!(read.sni.as_deref(), Some("db.example.com"));
        assert!(!read.postgres);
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
