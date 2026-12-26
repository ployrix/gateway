//! The request path: route, pick a target, forward, stream back.

use crate::balancer::{Attempt, Sent, Tried};
use crate::client::{Body, BoxError, InBody, empty, full};
use crate::endpoint::EndpointAddr;
use crate::host::{HostError, path_is_safe, request_host_parts};
use crate::limits::{BodyEnd, BodyLimits, BodyState, GuardedBody};
use crate::metrics::{RouteMetrics, UpstreamError};
use crate::middleware::CompiledMiddlewares;
use crate::router::{Action, Rewrite};
use crate::snapshot::{Snapshot, UpstreamRt};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::PathAndQuery;
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::Body as _;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

/// What a listener's connections share, held by each of them as one thing:
/// the parts are used by all workers, and counting a connection in each of
/// them would send their memory back and forth between processors.
#[derive(Debug)]
pub struct ConnShared {
    pub listener: Arc<str>,
    /// Requests in flight per client (shared by all connections).
    pub requests: Arc<crate::limits::ClientCounter>,
    pub metrics: Arc<crate::metrics::Metrics>,
}

#[cfg(test)]
impl ConnInfo {
    pub(crate) fn for_tests() -> Self {
        Self {
            on: Arc::new(ConnShared {
                listener: "web".into(),
                requests: Arc::default(),
                metrics: Arc::new(crate::metrics::Metrics::new()),
            }),
            peer: SocketAddr::from(([192, 0, 2, 7], 5555)),
            tls: true,
            sni: None,
            client_cert: Default::default(),
            trusted: None,
            slot: None,
            places: None,
            peer_header: std::sync::OnceLock::new(),
            timers: std::sync::Mutex::new(Vec::new()),
        }
    }
}

/// What the proxy knows about the client connection.
#[derive(Debug)]
pub struct ConnInfo {
    pub on: Arc<ConnShared>,
    pub peer: SocketAddr,
    pub tls: bool,
    /// Lower-cased SNI of a TLS connection.
    pub sni: Option<String>,
    /// The certificate the client showed, unverified (`client_cert`).
    pub client_cert: crate::client_cert::ClientCert,
    /// The listener's trusted proxies, when the peer is one of them: its
    /// forwarding headers are believed.
    pub trusted: Option<Arc<crate::net::Networks>>,
    /// The connection's per-client slot. Held as long as anything holds
    /// this `ConnInfo`, including an upgraded tunnel.
    pub slot: Option<crate::limits::Slot>,
    /// The connection's places in its listener's and the gateway's
    /// connection limits, held like `slot` (`None` for HTTP/3, which
    /// counts its connections itself, and the gateway's own requests).
    #[allow(dead_code)] // held for its drop, never read
    pub(crate) places: Option<ConnPlaces>,
    /// `peer`'s address as a header value, formatted on first use and
    /// then shared by the connection's requests.
    pub peer_header: std::sync::OnceLock<HeaderValue>,
    /// Connection-scoped pool of reusable [`tokio::time::Sleep`] timers for
    /// upstream response-header waits (`0` bytes until first proxied request,
    /// capped at 8 entries for multiplexed HTTP/2/3 connections). Reusing
    /// `Sleep` leverages Tokio's lock-free `extend_expiration` reset instead
    /// of locking the shared timer-wheel mutex twice per request.
    pub timers: std::sync::Mutex<Vec<std::pin::Pin<Box<tokio::time::Sleep>>>>,
}

const MAX_CONN_TIMERS: usize = 8;

/// A connection's place in its listener's limit and in the gateway's
/// total.
pub(crate) type ConnPlaces = (crate::overload::Permit, crate::overload::Permit);

impl ConnInfo {
    #[inline]
    pub(crate) fn take_timer(&self) -> Option<std::pin::Pin<Box<tokio::time::Sleep>>> {
        self.timers.try_lock().ok()?.pop()
    }

    #[inline]
    pub(crate) fn put_timer(&self, timer: std::pin::Pin<Box<tokio::time::Sleep>>) {
        if let Ok(mut list) = self.timers.try_lock()
            && list.len() < MAX_CONN_TIMERS
        {
            list.push(timer);
        }
    }

    /// The peer's address for `X-Forwarded-For` and `X-Real-IP`.
    fn peer_header(&self) -> HeaderValue {
        self.peer_header
            .get_or_init(|| ip_header(self.peer.ip()))
            .clone()
    }

    /// The trusted proxies that still apply to this connection: those it
    /// was accepted with, re-checked against the current snapshot so a
    /// reload that removes a proxy stops believing it on open connections
    /// too (trust is never added to an open connection).
    pub fn trusted_now(&self, snap: &Snapshot) -> Option<Arc<crate::net::Networks>> {
        self.trusted.as_ref()?;
        snap.listeners
            .get(&self.on.listener)
            .and_then(|t| t.trusted.clone())
            .filter(|t| t.contains(self.peer.ip()))
    }

    /// The client of a request: the peer, or (from a trusted proxy) the
    /// address `X-Forwarded-For` names.
    pub fn client(&self, trusted: Option<&crate::net::Networks>, headers: &HeaderMap) -> IpAddr {
        match trusted {
            None => self.peer.ip().to_canonical(),
            Some(t) => crate::net::client_behind(
                self.peer.ip(),
                t,
                headers
                    .get_all(X_FORWARDED_FOR)
                    .iter()
                    .map(HeaderValue::as_bytes),
            ),
        }
    }
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PORT: HeaderName = HeaderName::from_static("x-forwarded-port");
const X_FORWARDED_SERVER: HeaderName = HeaderName::from_static("x-forwarded-server");
const X_FORWARDED_PREFIX_HDR: HeaderName = HeaderName::from_static("x-forwarded-prefix");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const CLOSE_HDR: HeaderName = HeaderName::from_static("close");

/// Headers a client could send to impersonate what the gateway asserts.
/// They are dropped and set again from the connection (trusted proxies are
/// a later milestone).
#[cfg(test)]
const X_FORWARDED_PREFIX: &str = "x-forwarded-prefix";

const CLIENT_FORWARDING_HEADERS: [&str; 8] = [
    "x-forwarded-prefix",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-real-ip",
    "forwarded",
];

/// Whether `a` and `b` are the same header name once everything but letters
/// and digits is read as `-`: CGI, FastCGI, WSGI and nginx with
/// `underscores_in_headers` fold `_` and `-`, and PHP also `.`, so
/// `X_Real_IP` or `X.Real.IP` reaches such an upstream as `X-Real-IP`.
pub(crate) fn fold_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| x == y || !(x.is_ascii_alphanumeric() || y.is_ascii_alphanumeric()))
}

/// Whether a name has characters a folding upstream reads as `-`.
pub(crate) fn folds(name: &str) -> bool {
    name.bytes()
        .any(|b| !b.is_ascii_alphanumeric() && b != b'-')
}

/// A header the gateway asserts under a spelling that only an
/// folding upstream reads as the real one (`X_Forwarded_For`).
fn is_forwarding_alias(name: &HeaderName) -> bool {
    let n = name.as_str();
    folds(n) && CLIENT_FORWARDING_HEADERS.iter().any(|h| fold_eq(n, h))
}

/// A list as text: without the entries that are not. One a client made up
/// must not take the address with it that its proxy added to the line.
fn readable(v: &HeaderValue) -> Option<std::borrow::Cow<'_, str>> {
    if let Ok(s) = v.to_str() {
        return Some(s.into());
    }
    let kept: Vec<&str> = v
        .as_bytes()
        .split(|c| *c == b',')
        .filter_map(|e| std::str::from_utf8(e).ok())
        .filter(|e| e.is_ascii())
        .map(str::trim)
        .collect();
    (!kept.is_empty()).then(|| kept.join(", ").into())
}

pub async fn handle<B>(
    req: Request<B>,
    conn: Arc<ConnInfo>,
    snapshot: Arc<ArcSwap<Snapshot>>,
) -> Result<Response<Body>, Infallible>
where
    B: http_body::Body<Data = Bytes> + Send + Sync + 'static,
    B::Error: Into<BoxError>,
{
    handle_ref(req, &conn, &snapshot).await
}

pub async fn handle_ref<B>(
    #[cfg_attr(not(feature = "otel"), allow(unused_mut))] mut req: Request<B>,
    conn: &Arc<ConnInfo>,
    snapshot: &ArcSwap<Snapshot>,
) -> Result<Response<Body>, Infallible>
where
    B: http_body::Body<Data = Bytes> + Send + Sync + 'static,
    B::Error: Into<BoxError>,
{
    let started = Instant::now();
    let snap = snapshot.load();
    let (ask, multi_host) = crate::error_page::Ask::of_checked(&req);
    let parsed_host = asked_host(&ask, multi_host);
    let id = identify(&req, parsed_host.as_deref().ok(), conn, &snap, started);
    #[cfg(feature = "otel")]
    let span = crate::otel::start(
        &id.method,
        id.uri.path(),
        parsed_host.as_deref().ok(),
        conn.tls,
        id.client,
        req.headers_mut(),
    );
    let out = match conn
        .on
        .requests
        .acquire(id.client, snap.limits.effective_max_requests_per_client())
    {
        Ok(mut slot) => {
            let mut out = route_and_forward(
                req.map(|b| {
                    if b.is_end_stream() {
                        crate::client::empty()
                    } else {
                        crate::client::Body::from_boxed(b.map_err(Into::into).boxed())
                    }
                }),
                parsed_host.as_deref(),
                conn,
                id.origin(),
                &mut slot,
                &snap,
            )
            .await;
            // An upgraded tunnel took the slot; otherwise the request
            // counts until its response body is sent.
            hold_slot(&mut out.0, slot);
            out
        }
        Err(_) => {
            conn.on.metrics.client_limited("requests");
            (
                status_for(StatusCode::TOO_MANY_REQUESTS, "client_requests"),
                None,
                None,
                None,
                None,
            )
        }
    };
    Ok(conclude(
        out,
        &ask,
        id,
        conn,
        &snap,
        started,
        #[cfg(feature = "otel")]
        span,
    ))
}

/// The host a request names: its one `Host` header or its target's
/// authority, normalized.
pub(crate) fn asked_host(
    ask: &crate::error_page::Ask,
    multi_host: bool,
) -> Result<std::borrow::Cow<'_, str>, HostError> {
    if multi_host {
        Err(HostError::Conflicting)
    } else {
        request_host_parts(ask.authority.as_ref(), ask.host.as_ref())
    }
}

/// What is kept of a request for its answer's log line, and whom it is
/// from.
pub(crate) struct Identity {
    pub(crate) method: Method,
    /// A clone of the URI shares its bytes: no copy per request.
    pub(crate) uri: Uri,
    /// The access log's fields, read only when the log is on.
    logged: Option<(
        std::time::SystemTime,
        crate::access_log::SmallStr,
        crate::access_log::SmallStr,
        Version,
        u64,
    )>,
    version: Version,
    pub(crate) trusted: bool,
    pub(crate) client: IpAddr,
}

impl Identity {
    pub(crate) fn origin(&self) -> Origin {
        Origin {
            ip: self.client,
            trusted: self.trusted,
        }
    }
}

/// Reads from `req` who it is from and what its log line says. `host` is
/// the host it names when that is valid.
pub(crate) fn identify<B>(
    req: &Request<B>,
    host: Option<&str>,
    conn: &ConnInfo,
    snap: &Snapshot,
    started: Instant,
) -> Identity {
    let uri = req.uri().clone();
    let logged = snap.access_log.as_ref().map(|log| {
        (
            crate::access_log::wall_time_for(started),
            crate::access_log::SmallStr::from_str_slice(host.unwrap_or_default()),
            if log.keeps_query() {
                logged_target(
                    uri.path_and_query()
                        .map_or(uri.path(), PathAndQuery::as_str),
                    &snap.log_masked_query,
                )
            } else {
                crate::access_log::SmallStr::from_path_truncated(uri.path())
            },
            req.version(),
            req.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                .unwrap_or(0),
        )
    });
    let trusted = conn.trusted_now(snap);
    let client = conn.client(trusted.as_deref(), req.headers());
    Identity {
        method: req.method().clone(),
        uri,
        logged,
        version: req.version(),
        trusted: trusted.is_some(),
        client,
    }
}

/// Keeps the per-client request slot until the response body is sent.
pub(crate) fn hold_slot(resp: &mut Response<Body>, slot: Option<crate::limits::Slot>) {
    let Some(slot) = slot else { return };
    match resp.body_mut() {
        crate::client::Body::InFlight(inf) => return inf.hold_client_slot(slot),
        #[cfg(feature = "hosting")]
        crate::client::Body::File(file) => return file.hold_client_slot(slot),
        _ => {}
    }
    let inner = std::mem::replace(resp.body_mut(), empty());
    *resp.body_mut() = crate::client::Body::wrap(HoldBody { inner, _hold: slot });
}

/// The last steps of every request: the error page of a gateway-made
/// error, the route's duration metric, the access line and the access
/// log's record (written when the body has been sent).
pub(crate) fn conclude(
    out: Outcome<'_>,
    ask: &crate::error_page::Ask,
    id: Identity,
    conn: &ConnInfo,
    snap: &Snapshot,
    started: Instant,
    #[cfg(feature = "otel")] span: Option<crate::otel::RequestSpan>,
) -> Response<Body> {
    let (resp, mut route, mut upstream, target, metrics) = out;
    let Identity {
        method,
        uri,
        logged,
        version,
        trusted: _,
        client,
    } = id;
    let path = uri.path();
    let (resp, request_id) = crate::error_page::finish(resp, ask, snap.config.error_pages.branding);
    let status = resp.status();
    let elapsed = started.elapsed();
    #[cfg(feature = "otel")]
    if let Some(span) = span {
        span.finish(status, route.as_deref(), upstream.as_deref());
    }
    if let Some(m) = metrics {
        m.observe_duration(status, elapsed);
    }
    // Only API routes put a call on the answer (an empty extension map
    // otherwise: nothing to look up).
    #[cfg(feature = "api-gateway")]
    if let Some(call) = resp.extensions().get::<crate::api_gateway::ApiCall>() {
        call.record(status, elapsed);
    }
    // One atomic load unless somebody is watching.
    if snap.recent.watched(started) {
        #[cfg(feature = "api-gateway")]
        let consumer = resp
            .extensions()
            .get::<crate::api_gateway::ApiCall>()
            .and_then(|c| c.caller().0);
        #[cfg(not(feature = "api-gateway"))]
        let consumer = None;
        snap.recent.note(&crate::recent::Answered {
            started,
            elapsed,
            client,
            method: &method,
            ask,
            path,
            version,
            tls: conn.tls,
            listener: &conn.on.listener,
            status,
            why: crate::recent::why(&resp),
            route: route.as_ref(),
            upstream: upstream.as_ref(),
            target: target.as_ref(),
            cache: resp.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            consumer,
            request_id: request_id.as_deref(),
        });
    }
    let file = snap.access_log.as_ref().zip(logged);
    let shown_id = request_id
        .as_deref()
        .map(crate::access_log::SmallStr::from_str_slice);
    if let Some(log) = crate::process_log::requests() {
        // What the file's record needs too is shared, the rest handed over.
        let hand = |name: &mut Option<Arc<str>>| match file {
            Some(_) => name.clone(),
            None => name.take(),
        };
        log.push(crate::process_log::Entry::Request(
            crate::process_log::Answered {
                at: started + elapsed,
                listener: conn.on.listener.clone(),
                peer: client,
                method: method.clone(),
                path: crate::access_log::SmallStr::from_str_slice(path),
                status: status.as_u16(),
                route: hand(&mut route),
                upstream: hand(&mut upstream),
                target,
                request_id,
                elapsed,
            },
        ));
    } else {
        crate::process_log::Line {
            listener: &conn.on.listener,
            peer: client,
            method: &method,
            path,
            status: status.as_u16(),
            route: route.as_deref(),
            upstream: upstream.as_deref(),
            target: target.as_ref(),
            request_id: request_id.as_deref(),
            elapsed,
        }
        .event();
    }
    if let Some((log, (start, host, path, version, request_size))) = file {
        let record = crate::access_log::FastRecord {
            start,
            method,
            host,
            path,
            version,
            status: status.as_u16(),
            request_size,
            client: SocketAddr::new(
                client,
                if client == conn.peer.ip() {
                    conn.peer.port()
                } else {
                    0
                },
            ),
            router: route,
            service: upstream,
            entrypoint: conn.on.listener.clone(),
            request_id: shown_id,
        };
        return resp.map(|b| log.wrap_fast(b, record, started));
    }
    resp
}

/// The path and query as logged: API key parameters masked (`key=***`).
/// Without such parameters (nearly always) no allocation and no scan.
fn logged_target(pq: &str, masked: &[Box<str>]) -> crate::access_log::SmallStr {
    if !masked.is_empty()
        && let Some((path, query)) = pq.split_once('?')
    {
        let hit = |kv: &str| {
            let name = kv.split_once('=').map_or(kv, |(n, _)| n);
            // Matched as the API key check matches it: the exact name.
            masked.iter().any(|m| &**m == name)
        };
        if query.split('&').any(hit) {
            let mut out = String::with_capacity(pq.len());
            out.push_str(path);
            for (i, kv) in query.split('&').enumerate() {
                out.push(if i == 0 { '?' } else { '&' });
                if hit(kv) {
                    out.push_str(kv.split_once('=').map_or(kv, |(n, _)| n));
                    out.push_str("=***");
                } else {
                    out.push_str(kv);
                }
            }
            return crate::access_log::SmallStr::from_path_truncated(&out);
        }
    }
    crate::access_log::SmallStr::from_path_truncated(pq)
}

pub(crate) type Outcome<'a> = (
    Response<Body>,
    Option<Arc<str>>,
    Option<Arc<str>>,
    Option<EndpointAddr>,
    Option<&'a RouteMetrics>,
);

/// Who a request is from, as decided for this request.
///
/// Aligned like a pointer: an `async fn` keeps an argument of a smaller
/// alignment behind all its other state, and handing the call to its
/// caller then copies everything in between (1.5 KiB a request in
/// `forward`).
#[derive(Debug, Clone, Copy)]
#[repr(align(8))]
pub(crate) struct Origin {
    pub(crate) ip: IpAddr,
    /// The peer is a trusted proxy (its forwarding headers are kept).
    pub(crate) trusted: bool,
}

async fn route_and_forward<'a>(
    req: Request<InBody>,
    parsed_host: Result<&str, &HostError>,
    conn: &Arc<ConnInfo>,
    origin: Origin,
    slot: &mut Option<crate::limits::Slot>,
    snap: &'a Arc<Snapshot>,
) -> Outcome<'a> {
    let client = origin.ip;
    let (table, host) = match pre_route(&req, parsed_host, conn, snap) {
        Ok(found) => found,
        Err(out) => return out,
    };
    let unmatched = Some(&table.unmatched);
    if let Some(token) = challenge_token(&req, conn) {
        // What another node passes on is answered only for the host name
        // the order is for; the CA's own request by its token.
        let forwarded = req.headers().contains_key(crate::cluster::FORWARDED);
        let held = if forwarded {
            snap.challenges.get_for_host(token, host)
        } else {
            snap.challenges.get(token)
        };
        let answer = match held {
            Some(key_auth) => Some(Bytes::from(key_auth.into_boxed_bytes())),
            // Another node may have ordered it; a forwarded request is
            // never forwarded again. While memory is short only tokens held
            // here are answered: asking the peers about any token a client
            // makes up is outbound work an attacker could keep up.
            None => match &snap.config.cluster {
                Some(cl)
                    if !cl.challenge_peers.is_empty()
                        && !forwarded
                        && !snap.pressure.as_ref().is_some_and(|p| p.shedding()) =>
                {
                    Box::pin(crate::cluster::ask_peers(
                        client,
                        &cl.challenge_peers,
                        host,
                        token,
                    ))
                    .await
                }
                _ => None,
            },
        };
        if let Some(answer) = answer {
            let mut r = Response::new(full(answer));
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            return (r, None, None, None, unmatched);
        }
    }
    let Some(route) = table.router.find(
        host,
        req.method(),
        req.uri().path(),
        req.uri().query(),
        req.headers(),
    ) else {
        return (no_route(), None, None, None, unmatched);
    };
    // Read before the request is handed on.
    let https = route_https(route, origin, req.headers(), conn);
    let cors = crate::cors::ask(route, req.headers());
    let mut out = on_route(req, conn, origin, slot, snap, route, host, client).await;
    route_tail(&mut out.0, route, https, cors);
    out
}

/// What is refused before a route is looked for: a listener that is gone,
/// a host that is not one, an unsafe path, ambiguous framing, a
/// connection set up for another certificate. Otherwise the listener's
/// table and the request's host.
// The refusal is the answer itself, returned once per refused request;
// a box would only add an allocation.
#[allow(clippy::result_large_err)]
pub(crate) fn pre_route<'a, 'h, B>(
    req: &Request<B>,
    parsed_host: Result<&'h str, &HostError>,
    conn: &ConnInfo,
    snap: &'a Snapshot,
) -> Result<(&'a crate::snapshot::ListenerTable, &'h str), Outcome<'a>> {
    let Some(table) = snap.listeners.get(&conn.on.listener) else {
        return Err((no_route(), None, None, None, None));
    };
    let unmatched = Some(&table.unmatched);
    let Ok(host) = parsed_host else {
        return Err((
            status_for(StatusCode::BAD_REQUEST, "bad_host"),
            None,
            None,
            None,
            unmatched,
        ));
    };
    if !path_is_safe(req.uri().path()) || ambiguous_framing(req.headers()) {
        return Err((
            status_for(StatusCode::BAD_REQUEST, "unsafe_request"),
            None,
            None,
            None,
            unmatched,
        ));
    }
    // No tunnels, and no echo of a request the gateway has added the
    // operator's headers to: neither method is handed to an upstream, on
    // any protocol.
    // In any case: an upstream may read `trace` as TRACE.
    let method = req.method().as_str();
    if method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE") {
        return Err((
            status_for(StatusCode::METHOD_NOT_ALLOWED, "method"),
            None,
            None,
            None,
            unmatched,
        ));
    }
    if conn.tls && !same_certificate(snap, conn.sni.as_deref(), host) {
        // The connection was set up for another certificate (HTTP/2
        // connection reuse or a forged Host): refuse rather than let one
        // tenant's TLS session reach another tenant's route.
        return Err((
            status_for(StatusCode::MISDIRECTED_REQUEST, "other_certificate"),
            None,
            None,
            None,
            unmatched,
        ));
    }
    Ok((table, host))
}

/// The token of an ACME HTTP-01 challenge request: answered before
/// routing, on plain HTTP only.
pub(crate) fn challenge_token<'r, B>(req: &'r Request<B>, conn: &ConnInfo) -> Option<&'r str> {
    if conn.tls || req.method() != http::Method::GET {
        return None;
    }
    req.uri().path().strip_prefix(crate::acme::CHALLENGE_PREFIX)
}

/// The scheme a route's security headers are written for; only routes
/// with security headers look at it.
pub(crate) fn route_https(
    route: &crate::router::CompiledRoute,
    origin: Origin,
    headers: &HeaderMap,
    conn: &ConnInfo,
) -> bool {
    route.security.is_some() && forwarded_https(origin.trusted, headers, conn.tls)
}

/// What every answer on `route` gets on its way out, the gateway's own
/// refusals included.
pub(crate) fn route_tail(
    resp: &mut Response<Body>,
    route: &crate::router::CompiledRoute,
    https: bool,
    cors: crate::cors::Asked,
) {
    // The gateway's own errors on this route get the route's pages, and
    // only this route's.
    if let Some(p) = route.middlewares.as_ref().and_then(|m| m.errors.clone()) {
        resp.extensions_mut()
            .insert(crate::error_page::RouteErrorPages(p));
    }
    // The policy's headers in place of the application's, on refusals too:
    // a script could not tell a 401 from a broken network otherwise.
    if let Some(p) = route.middlewares.as_ref().and_then(|m| m.cors.as_deref()) {
        let preflight = resp
            .extensions_mut()
            .remove::<crate::cors::Preflight>()
            .is_some();
        p.apply(resp.headers_mut(), cors, preflight);
    }
    crate::sticky::finish(resp);
    // Last, so whatever the upstream, the route's response headers or the
    // gateway's refusals set is kept.
    if let Some(s) = &route.security {
        s.apply(resp.headers_mut(), https);
    }
}

/// What a request finds on entering its route.
pub(crate) struct Entered<'a> {
    pub(crate) shape: Shape,
    /// The route's browser cache policy and what it read from the request.
    browser: Option<(&'a crate::browser_cache::Policy, crate::browser_cache::Ask)>,
}

/// An answer made on `route` before its action ran.
pub(crate) fn refusal(resp: Response<Body>, route: &crate::router::CompiledRoute) -> Outcome<'_> {
    (
        resp,
        Some(route.id.clone()),
        None,
        None,
        Some(&route.metrics),
    )
}

/// The first steps on a matched route, none of which waits: memory
/// shedding, how the response will be shaped, and the route's access
/// checks (IP lists, countries, networks, rate limit, login guard, redirect). A
/// refusal is the answer.
pub(crate) fn route_entry<'a, B>(
    req: &mut Request<B>,
    conn: &ConnInfo,
    client: IpAddr,
    snap: &Snapshot,
    route: &'a crate::router::CompiledRoute,
    host: &str,
) -> Result<Entered<'a>, Response<Body>> {
    // Memory shedding, before any work is done for the request. Only
    // matched routes get here: ACME challenges are answered before routing
    // and the admin API is another listener.
    if snap.pressure.as_ref().is_some_and(|p| p.shedding()) {
        return Err(crate::overload::refused(
            &conn.on.metrics,
            "memory",
            std::time::Duration::from_secs(1),
        ));
    }
    if let Some(b) = &snap.blocklist
        && b.refuses(client)
    {
        return Err(status_for(StatusCode::FORBIDDEN, "blocklist"));
    }
    let shape = Shape {
        #[cfg(feature = "compression")]
        accepted: route
            .middlewares
            .as_ref()
            .filter(|m| m.compress)
            .map(|_| crate::compress::negotiate(req.headers()))
            .unwrap_or_default(),
        #[cfg(feature = "compression")]
        head: req.method() == http::Method::HEAD,
        #[cfg(feature = "compression")]
        client,
        #[cfg(feature = "compression")]
        defer: false,
        #[cfg(feature = "cache")]
        warm: false,
    };
    // Only the gateway's own requests carry this (see `warm`).
    #[cfg(feature = "cache")]
    req.headers_mut().remove(crate::cache::WARM_HEADER);
    // Read before the checks: basic auth removes the credentials it
    // verified, and they still make the answer the visitor's own.
    let browser = route
        .middlewares
        .as_deref()
        .and_then(|m| m.browser_cache.as_deref())
        .map(|p| (p, p.ask(req)));
    if let Some(mw) = &route.middlewares
        && let Some(resp) = mw.check_sync(req, client, host)
    {
        return Err(resp);
    }
    // The first thing that asks who the client is; after the access checks
    // and preflights, before anything that serves or waits.
    if let Some(c) = route
        .middlewares
        .as_ref()
        .and_then(|m| m.client_certificate.as_deref())
        && let Some(resp) = c.check(req, conn)
    {
        return Err(crate::recent::because(resp, "client_certificate"));
    }
    Ok(Entered { shape, browser })
}

/// The answer to a request the route's in-flight limit turned away.
pub(crate) fn route_gate_refused(
    conn: &ConnInfo,
    gate: &crate::overload::Gate,
    why: crate::overload::Refused,
) -> Response<Body> {
    let kind = match why {
        crate::overload::Refused::Full => "route_in_flight",
        crate::overload::Refused::Timeout => "route_queue_timeout",
    };
    crate::overload::refused(&conn.on.metrics, kind, gate.queue_timeout())
}

/// The tenant's share: no queue, a full tenant is refused at once so its
/// requests never wait in front of anyone else's.
pub(crate) fn tenant_place(
    route: &crate::router::CompiledRoute,
    conn: &ConnInfo,
) -> Result<Option<crate::overload::Permit>, Response<Body>> {
    match &route.tenant_gate {
        None => Ok(None),
        Some(g) => match g.try_enter() {
            Some(p) => Ok(Some(p)),
            None => Err(crate::overload::refused(
                &conn.on.metrics,
                "tenant_in_flight",
                std::time::Duration::ZERO,
            )),
        },
    }
}

/// The route's and the tenant's places.
pub(crate) type Held = (
    Option<crate::overload::Permit>,
    Option<crate::overload::Permit>,
);

/// The last steps of a route's action: the browser cache policy, and the
/// places kept until the response body is sent.
pub(crate) fn leave_route<'a>(
    mut out: Outcome<'a>,
    entered: &Entered<'_>,
    held: Held,
) -> Outcome<'a> {
    if let Some((p, ask)) = entered.browser {
        p.apply(ask, &mut out.0);
    }
    hold(out, held)
}

/// A request for `route`: its middlewares, then its action.
#[allow(clippy::too_many_arguments)]
async fn on_route<'a>(
    mut req: Request<InBody>,
    conn: &Arc<ConnInfo>,
    origin: Origin,
    slot: &mut Option<crate::limits::Slot>,
    snap: &'a Arc<Snapshot>,
    route: &'a crate::router::CompiledRoute,
    host: &str,
    client: IpAddr,
) -> Outcome<'a> {
    let entered = match route_entry(&mut req, conn, client, snap, route, host) {
        Ok(entered) => entered,
        Err(resp) => return refusal(resp, route),
    };
    let shape = entered.shape;
    let rid = Some(route.id.clone());
    if let Some(mw) = &route.middlewares
        && mw.has_async_checks()
        && let Some(resp) = Box::pin(mw.check_async(&mut req, client)).await
    {
        return refusal(resp, route);
    }
    let mut tenant = None;
    if let Some(auth) = route
        .middlewares
        .as_deref()
        .and_then(|m| m.forward_auth.as_deref())
    {
        // Waiting for the service counts as the tenant's request.
        tenant = match tenant_place(route, conn) {
            Ok(p) => p,
            Err(resp) => return refusal(resp, route),
        };
        if let Some(resp) = Box::pin(auth.check(&mut req, conn, origin, host)).await {
            return refusal(crate::recent::because(resp, "forward_auth"), route);
        }
    }
    // The route's in-flight limit: checked after the cheap refusals above,
    // so requests they turn away never take a place or wait for one.
    let held = match &route.gate {
        None => None,
        Some(g) => match g.enter().await {
            Ok(p) => Some(p),
            Err(why) => return refusal(route_gate_refused(conn, g, why), route),
        },
    };
    if tenant.is_none() {
        tenant = match tenant_place(route, conn) {
            Ok(p) => p,
            Err(resp) => return refusal(resp, route),
        };
    }
    let held = (held, tenant);
    #[cfg(feature = "api-gateway")]
    if let Some(call) = req.extensions_mut().remove::<crate::api_gateway::ApiCall>() {
        // The AI handler reads who called (budgets, usage).
        #[cfg(feature = "ai-gateway")]
        if matches!(&*route.action, Action::Ai(_)) {
            req.extensions_mut().insert(call.clone());
        }
        let mut out = Box::pin(act(req, conn, origin, slot, snap, route, host, shape, rid)).await;
        call.attach(&mut out.0);
        return leave_route(out, &entered, held);
    }
    let out = act(req, conn, origin, slot, snap, route, host, shape, rid).await;
    leave_route(out, &entered, held)
}

/// Keeps the route's and the tenant's places until the response body is
/// sent, or, for an upgraded tunnel, until the tunnel closes.
fn hold(mut out: Outcome<'_>, held: Held) -> Outcome<'_> {
    if let Some(tunnel) = out.0.extensions().get::<crate::overload::TunnelHold>() {
        tunnel.keep(held.0);
        tunnel.keep(held.1);
        return out;
    }
    if held.0.is_some() || held.1.is_some() {
        let permit = held;
        out.0 = out.0.map(|mut inner| match &mut inner {
            crate::client::Body::InFlight(inf) => {
                inf.hold_permits(permit);
                inner
            }
            #[cfg(feature = "hosting")]
            crate::client::Body::File(file) => {
                file.hold_permits(permit);
                inner
            }
            _ => crate::client::Body::wrap(crate::overload::HeldBody {
                inner,
                _held: permit,
            }),
        });
    }
    out
}

/// A request for `route` that passed its middlewares: the route's action.
#[allow(clippy::too_many_arguments)]
async fn act<'a>(
    req: Request<InBody>,
    conn: &Arc<ConnInfo>,
    origin: Origin,
    slot: &mut Option<crate::limits::Slot>,
    snap: &'a Arc<Snapshot>,
    route: &'a crate::router::CompiledRoute,
    host: &str,
    shape: Shape,
    rid: Option<Arc<str>>,
) -> Outcome<'a> {
    match &*route.action {
        Action::Respond(code) => (
            without_forbidden_body(with_response_headers(status(*code), route), req.method()),
            rid,
            None,
            None,
            Some(&route.metrics),
        ),
        Action::RespondText(code, text) => {
            let mut r = Response::new(full(text.clone()));
            *r.status_mut() = *code;
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            let r = without_forbidden_body(with_response_headers(r, route), req.method());
            (r, rid, None, None, Some(&route.metrics))
        }
        Action::RedirectHttps { status: code } => {
            let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
            let resp = match HeaderValue::try_from(format!("https://{host}{pq}")) {
                Ok(loc) => {
                    let mut r = Response::new(empty());
                    *r.status_mut() = *code;
                    r.headers_mut().insert(header::LOCATION, loc);
                    r
                }
                Err(_) => status(StatusCode::BAD_REQUEST),
            };
            (resp, rid, None, None, Some(&route.metrics))
        }
        Action::Redirect {
            status: code,
            location,
            keep_query,
        } => {
            // Only the query can come from the request, and only after the
            // document's own URL: the target's scheme, host and path are
            // fixed, so the route cannot be used as an open redirect.
            let loc = match req.uri().query().filter(|q| *keep_query && !q.is_empty()) {
                None => Ok(location.clone()),
                Some(q) => {
                    let sep = if location.as_bytes().contains(&b'?') {
                        '&'
                    } else {
                        '?'
                    };
                    let mut v = Vec::with_capacity(location.len() + 1 + q.len());
                    v.extend_from_slice(location.as_bytes());
                    v.push(sep as u8);
                    v.extend_from_slice(q.as_bytes());
                    HeaderValue::from_bytes(&v)
                }
            };
            let resp = match loc {
                Ok(loc) => {
                    let mut r = Response::new(empty());
                    *r.status_mut() = *code;
                    r.headers_mut().insert(header::LOCATION, loc);
                    with_response_headers(r, route)
                }
                Err(_) => status(StatusCode::BAD_REQUEST),
            };
            (resp, rid, None, None, Some(&route.metrics))
        }
        #[cfg(feature = "hosting")]
        Action::Static(site) => {
            #[cfg(feature = "compression")]
            let wants = shape.accepted;
            #[cfg(not(feature = "compression"))]
            let wants = crate::static_files::Wants;
            let mut resp = site.serve((&req).into(), wants).await;
            if let Some(mw) = &route.middlewares {
                mw.apply_response_headers(&mut resp);
            }
            #[cfg(feature = "compression")]
            if route.middlewares.as_ref().is_some_and(|m| m.compress) {
                resp = crate::compress::apply(resp, shape.accepted, shape.head, shape.client);
            }
            (resp, rid, None, None, Some(&route.metrics))
        }
        #[cfg(feature = "ai-gateway")]
        Action::Ai(ai) => {
            let resp = Box::pin(ai.serve(req)).await;
            (resp, rid, None, None, Some(&route.metrics))
        }
        #[cfg(not(feature = "hosting"))]
        Action::Unavailable => (
            status(StatusCode::NOT_IMPLEMENTED),
            rid,
            None,
            None,
            Some(&route.metrics),
        ),
        action => {
            #[cfg(feature = "cache")]
            if let (Some(cache), Some(policy)) = (
                snap.cache.as_ref(),
                route.middlewares.as_ref().and_then(|m| m.cache.as_ref()),
            ) {
                // Who the visitor is, for the private tier and its purge; the
                // cookies themselves are not kept.
                let ident = if policy.private_tier() {
                    policy.identity(req.headers())
                } else {
                    None
                };
                // Boxed: the cache's state is large, and keeping it out of
                // this future keeps every other request's future small
                // (it is moved on each request).
                // A GET or HEAD that carries a body is answered by the
                // upstream and neither read from nor written to the cache:
                // the key has no body in it, so an answer that depends on
                // one must not become every visitor's page.
                // Nor is a request whose host is spelled another way than
                // the one the cache keys (see `plain_host_spelling`).
                let bodyless = req.body().is_end_stream()
                    && plain_host_spelling(req.headers(), req.uri(), host);
                let (resp, up, target) = if bodyless && policy.admits(&req) {
                    Box::pin(cached(
                        req, conn, origin, slot, snap, route, host, shape, cache, policy, None,
                    ))
                    .await
                } else if bodyless && ident.is_some() && policy.private_eligible(&req) {
                    Box::pin(cached(
                        req,
                        conn,
                        origin,
                        slot,
                        snap,
                        route,
                        host,
                        shape,
                        cache,
                        policy,
                        ident.as_deref(),
                    ))
                    .await
                } else {
                    let (mut resp, up, target) = Box::pin(execute(
                        action,
                        req,
                        conn,
                        origin,
                        slot,
                        snap,
                        route.max_body,
                        route.middlewares.as_deref(),
                        host,
                        shape,
                    ))
                    .await;
                    // Before the response is returned: the next request
                    // after a save already misses.
                    cache.upstream_purge(
                        &route.tenant,
                        &route.id,
                        host,
                        ident.as_deref(),
                        policy.soft_purge,
                        resp.headers_mut(),
                        &conn.on.metrics,
                    );
                    conn.on.metrics.cache_result("BYPASS");
                    cache.count(
                        &route.tenant,
                        &crate::cache::normalize_host(host),
                        crate::cache::Outcome::Bypass,
                    );
                    (crate::cache::fill(resp, None, "BYPASS"), up, target)
                };
                return (resp, rid, up, target, Some(&route.metrics));
            }
            let (resp, up, target) = execute(
                action,
                req,
                conn,
                origin,
                slot,
                snap,
                route.max_body,
                route.middlewares.as_deref(),
                host,
                shape,
            )
            .await;
            // No cache reads them here: the upstream's purge, tag and
            // private-tier headers are the gateway's own and go no further.
            let mut resp = resp;
            strip_cache_control(resp.headers_mut());
            (resp, rid, up, target, Some(&route.metrics))
        }
    }
}

/// How the response is encoded for this client. (Aligned like a pointer,
/// as [`Origin`] is and for the same reason.)
#[derive(Debug, Clone, Copy)]
#[repr(align(8))]
pub(crate) struct Shape {
    #[cfg(feature = "compression")]
    pub(crate) accepted: crate::compress::Accepted,
    #[cfg(feature = "compression")]
    pub(crate) head: bool,
    /// Who holds what is compressed.
    #[cfg(feature = "compression")]
    pub(crate) client: IpAddr,
    /// The caller compresses (the cache stores the identity body first).
    #[cfg(feature = "compression")]
    pub(crate) defer: bool,
    /// The gateway's own request (warm-up): not counted as a visitor's.
    #[cfg(feature = "cache")]
    pub(crate) warm: bool,
}

/// Runs a forward or PHP action: the upstream's response with the route's
/// response headers and compression applied.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute(
    action: &Action,
    req: Request<InBody>,
    conn: &Arc<ConnInfo>,
    origin: Origin,
    slot: &mut Option<crate::limits::Slot>,
    snap: &Snapshot,
    max_body: Option<u64>,
    mw: Option<&CompiledMiddlewares>,
    host: &str,
    shape: Shape,
) -> (Response<Body>, Option<Arc<str>>, Option<EndpointAddr>) {
    // Only PHP sites use the host (SERVER_NAME).
    let _ = host;
    let head = req.method() == Method::HEAD;
    match action {
        #[cfg(feature = "hosting")]
        Action::Php(site) => {
            let ctx = crate::php::Ctx {
                conn,
                origin,
                host,
                limits: body_limits(snap, max_body),
                mw,
                #[cfg(feature = "compression")]
                wants: if shape.defer {
                    crate::compress::Accepted::default()
                } else {
                    shape.accepted
                },
                #[cfg(not(feature = "compression"))]
                wants: crate::static_files::Wants,
            };
            // Boxed: see `cached` in `on_route`.
            let resp = Box::pin(site.serve(req, ctx)).await;
            (route_finish(resp, mw, head, shape), None, None)
        }
        Action::Forward {
            upstream,
            resolved,
            fallback,
            rewrite,
            retry,
            mirror,
            // Only for finding the route.
            behind: _,
        } => {
            let mut req = req;
            let bodyless = {
                use http_body::Body as _;
                req.body().is_end_stream()
            };
            let serving = || {
                serving_upstream(
                    snap,
                    upstream,
                    resolved.as_ref(),
                    fallback.as_ref(),
                    bodyless,
                )
            };
            // A browser's gRPC, for an upstream that speaks the real one.
            // (The copy a mirror gets is the same call.)
            let web = crate::grpc_web::asked(&req) && serving().is_some_and(|up| up.h2);
            let web = if web {
                crate::grpc_web::call(&mut req)
            } else {
                None
            };
            if let Some(m) = mirror.as_deref() {
                match mirror_copy(m, req, origin.ip, snap).await {
                    Ok(r) => req = r,
                    Err(resp) => return (resp, None, None),
                }
            }
            let Some(up) = serving() else {
                return (status(StatusCode::BAD_GATEWAY), None, None);
            };
            let (resp, target) = forward(
                req,
                conn,
                origin,
                slot,
                up,
                rewrite.as_ref(),
                retry.as_deref(),
                mw,
                body_limits(snap, max_body),
                tunnel_idle(snap),
                None,
            )
            .await;
            let resp = match web {
                None => resp,
                Some(call) => call.answer(resp),
            };
            forwarded(resp, target, up, mw, head, shape)
        }
        _ => (status(StatusCode::NOT_IMPLEMENTED), None, None),
    }
}

/// A response the route's action made itself (`respond`, `redirect`) with
/// the route's `response_headers`, as every other action's response has
/// them. Applied over the gateway's defaults, so a route can replace
/// them; the security headers come later, in `route_tail`.
fn with_response_headers(
    mut resp: Response<Body>,
    route: &crate::router::CompiledRoute,
) -> Response<Body> {
    if let Some(mw) = &route.middlewares {
        mw.apply_response_headers(&mut resp);
    }
    resp
}

/// What a route does to its action's response: its error pages, its
/// response headers and its compression.
fn route_finish(
    resp: Response<Body>,
    mw: Option<&CompiledMiddlewares>,
    head: bool,
    shape: Shape,
) -> Response<Body> {
    // The route's pages replace the application's own errors it lists,
    // before anything (headers, compression, the cache) sees them.
    let mut resp = crate::error_page::intercept(resp, mw.and_then(|m| m.errors.as_deref()), head);
    if let Some(mw) = mw {
        mw.apply_response_headers(&mut resp);
        #[cfg(feature = "compression")]
        if mw.compress && !shape.defer {
            resp = crate::compress::apply(resp, shape.accepted, shape.head, shape.client);
        }
    }
    let _ = shape;
    resp
}

/// The upstream a forward goes to: the route's, or its fallback while
/// none of the route's targets is available. `None`: the route names an
/// upstream that is not there.
pub(crate) fn serving_upstream<'a>(
    snap: &'a Snapshot,
    upstream: &Arc<str>,
    resolved: Option<&'a Arc<UpstreamRt>>,
    fallback: Option<&'a Arc<UpstreamRt>>,
    bodyless: bool,
) -> Option<&'a Arc<UpstreamRt>> {
    let mut up = resolved.or_else(|| snap.upstreams.get(upstream))?;
    if !up.balancer.any_available(&Tried::of(bodyless)) {
        if let Some(f) = fallback {
            up = f;
        } else if let Some(fb) = up.fallback.as_deref()
            && let Some(f) = snap.upstreams.get(fb)
        {
            up = f;
        }
    }
    Some(up)
}

pub(crate) fn tunnel_idle(snap: &Snapshot) -> std::time::Duration {
    std::time::Duration::from_millis(snap.limits.tunnel_idle_timeout_ms)
}

/// A forward's answer as the route's: with what the route does to its
/// responses when a target was reached, and the upstream's name.
pub(crate) fn forwarded(
    resp: Response<Body>,
    target: Option<EndpointAddr>,
    up: &UpstreamRt,
    mw: Option<&CompiledMiddlewares>,
    head: bool,
    shape: Shape,
) -> (Response<Body>, Option<Arc<str>>, Option<EndpointAddr>) {
    // The gateway's own errors are not the route's responses.
    let resp = if target.is_some() {
        route_finish(resp, mw, head, shape)
    } else {
        resp
    };
    (resp, Some(up.id.clone()), target)
}

/// Sends a copy of `req` to the route's mirror when it is sampled, and
/// hands the request back (with its body read into memory when the copy
/// needs it). A body that cannot be read answers 400 or 413.
/// Longest wait for a mirrored request's body (at most 1 MiB).
const MIRROR_BODY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

async fn mirror_copy(
    m: &(
        crate::mirror::MirrorRt,
        Option<Arc<crate::snapshot::UpstreamRt>>,
    ),
    req: Request<InBody>,
    client: IpAddr,
    snap: &Snapshot,
) -> Result<Request<InBody>, Response<Body>> {
    use crate::mirror::Sample;
    let (rt, resolved) = m;
    let sample = rt.sample(&req);
    if matches!(sample, Sample::No) {
        return Ok(req);
    }
    let Some(up) = resolved
        .as_ref()
        .or_else(|| snap.upstreams.get(&rt.upstream))
    else {
        return Ok(req);
    };
    match sample {
        Sample::No => Ok(req),
        Sample::Bare => {
            rt.send(up, client, req.method(), req.uri(), req.headers(), None);
            Ok(req)
        }
        Sample::WithBody => {
            let (parts, body) = req.into_parts();
            let max = usize::try_from(rt.max_body).unwrap_or(usize::MAX);
            // Bounded in time too: a client trickling the body must not
            // hold the request's slot and permits.
            let read = tokio::time::timeout(
                MIRROR_BODY_DEADLINE,
                http_body_util::BodyExt::collect(http_body_util::Limited::new(body, max)),
            )
            .await;
            let bytes = match read {
                Ok(Ok(c)) => c.to_bytes(),
                Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
                    return Err(undelivered(StatusCode::PAYLOAD_TOO_LARGE));
                }
                Ok(Err(_)) => return Err(undelivered(StatusCode::BAD_REQUEST)),
                Err(_) => return Err(undelivered(StatusCode::REQUEST_TIMEOUT)),
            };
            rt.send(
                up,
                client,
                &parts.method,
                &parts.uri,
                &parts.headers,
                Some(bytes.clone()),
            );
            Ok(Request::from_parts(
                parts,
                Body::Full(Box::new(http_body_util::Full::new(bytes))),
            ))
        }
    }
}

/// Whether the request names its host the one way the cache keys it:
/// the normalized `host` (lower case, no trailing dot), alone or with a
/// port written without leading zeros. An application may render the host
/// it is told into the page, so every spelling the upstream is told needs
/// an entry of its own (`upstream_host_key`); letter case, a trailing dot
/// and zero-padded ports would give one host and URL an unbounded number
/// of them. Such requests are answered by the upstream and neither read
/// nor fill the cache. No allocation.
#[cfg(feature = "cache")]
fn plain_host_spelling(h: &HeaderMap, uri: &http::Uri, host: &str) -> bool {
    let raw = match h.get(header::HOST) {
        Some(v) => v.as_bytes(),
        None => match uri.authority() {
            Some(a) => a.as_str().as_bytes(),
            None => return true,
        },
    };
    match raw.strip_prefix(host.as_bytes()) {
        Some([]) => true,
        Some([b':', port @ ..]) => port.first().is_some_and(|d| *d != b'0'),
        _ => false,
    }
}

/// A cacheable request: answered from the cache, or fetched (one fetch
/// per key at a time) and stored.
/// The cache key's host when the upstream is told something other than
/// the normalized `host` (a port, another case, a trailing dot, a trusted
/// proxy's X-Forwarded-Host); `None`, without allocating, otherwise.
#[cfg(feature = "cache")]
fn upstream_host_key(h: &HeaderMap, uri: &http::Uri, trusted: bool, host: &str) -> Option<String> {
    let raw = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(http::uri::Authority::as_str))
        .unwrap_or(host);
    let fwd = if trusted {
        h.get(X_FORWARDED_HOST).and_then(|v| v.to_str().ok())
    } else {
        None
    };
    match fwd {
        None if raw == host => None,
        None => Some(raw.to_owned()),
        Some(f) => Some(format!("{raw} xfh={f}")),
    }
}

#[cfg(feature = "cache")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn cached(
    req: Request<InBody>,
    conn: &Arc<ConnInfo>,
    origin: Origin,
    slot: &mut Option<crate::limits::Slot>,
    snap: &Arc<Snapshot>,
    route: &crate::router::CompiledRoute,
    host: &str,
    shape: Shape,
    cache: &Arc<crate::cache::Cache>,
    policy: &Arc<crate::cache::Policy>,
    ident: Option<&str>,
) -> (Response<Body>, Option<Arc<str>>, Option<EndpointAddr>) {
    use crate::cache::{Found, Outcome, Pending};
    let head = req.method() == Method::HEAD;
    let pq = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();
    // Only the key drops ignored parameters; the upstream gets `pq`.
    let target = policy.key_target(&pq);
    // A request whose key left parameters out may be answered from the
    // cache, but what it fetches is not stored: the upstream may reflect
    // those parameters into the page everyone else would then get.
    let fill_ok = target.len() == pq.len();
    let device = policy.device(req.headers());
    // A visitor's page has a key of its own (the shared key plus who they
    // are); nothing else reads or writes it.
    // The scheme the upstream is told is part of the key: a page rendered
    // for http (http:// links and redirects) never answers an https visitor.
    let https = forwarded_https(origin.trusted, req.headers(), conn.tls);
    // The host the upstream is told, as sent: `victim.test:1337`,
    // `VICTIM.test.` and a trusted proxy's X-Forwarded-Host can change what
    // an application renders (absolute links, canonical redirects), so
    // they key entries of their own and never answer `victim.test`.
    let told = upstream_host_key(req.headers(), req.uri(), origin.trusted, host);
    let key = crate::cache::key_told(
        &route.tenant,
        &route.id,
        host,
        https,
        &target,
        device,
        ident,
        told.as_deref(),
    );
    drop(told);
    drop(target);
    let private = ident.is_some();
    // Taken before the upstream request: a purge during it drops the fill.
    let generation = cache.generation(&route.tenant, &route.id);
    let req_headers = req.headers().clone();
    let metrics = &conn.on.metrics;
    let warm = shape.warm;
    let record = |o: Outcome, label: &'static str| {
        // The gateway's own fetches are not visitors' requests.
        if warm {
            return;
        }
        metrics.cache_result(label);
        cache.count(&route.tenant, crate::cache::host_of(&key), o);
    };
    let mut stale = None;
    let mut guard = None;
    // The other request's fetch this one waited for, and since when.
    let mut waited: Option<(Arc<crate::cache::Fetch>, std::time::Instant)> = None;
    for round in 0..3 {
        let mut once_more = round == 0;
        match cache.find(&key, &req_headers).await {
            Found::Fresh(e) => {
                let (o, label) = if private {
                    (Outcome::PrivateHit, "HIT-PRIVATE")
                } else {
                    (Outcome::Hit, "HIT")
                };
                record(o, label);
                let r = serve(&e, cache, &key, &req_headers, head, label, policy, shape).await;
                return (r, None, None);
            }
            Found::StaleWhileRevalidate(e) => {
                if fill_ok && cache.start_refresh(&key) {
                    refresh(Refresh {
                        generation,
                        cache: cache.clone(),
                        policy: policy.clone(),
                        key: key.clone(),
                        tenant: route.tenant.clone(),
                        // A purged page is not asked "has it changed?".
                        entry: (!e.is_soft()).then(|| e.clone()),
                        headers: req_headers.clone(),
                        uri: pq.clone(),
                        conn: conn.clone(),
                        origin,
                        snap: snap.clone(),
                        action: route.action.clone(),
                        mw: route.middlewares.clone(),
                        host: host.to_owned(),
                        shape,
                    });
                }
                record(Outcome::Stale, "STALE");
                let r = serve(&e, cache, &key, &req_headers, head, "STALE", policy, shape).await;
                return (r, None, None);
            }
            Found::Stale(e) => {
                // The answer this request waited for may have taken longer
                // to arrive than it is fresh. All who waited would ask for
                // it again at once.
                use crate::cache::Answers;
                match waited.as_ref().map(|(f, since)| f.answers(&e, *since)) {
                    Some(Answers::Yes) => {
                        record(Outcome::Stale, "STALE");
                        let r = serve(&e, cache, &key, &req_headers, head, "STALE", policy, shape)
                            .await;
                        return (r, None, None);
                    }
                    Some(Answers::TheNext) => once_more = round == 1,
                    Some(Answers::No) | None => {}
                }
                if fill_ok {
                    stale = Some(e);
                }
            }
            Found::Miss => {}
        }
        if !once_more || !fill_ok {
            break;
        }
        match cache.begin(&key) {
            Ok(g) => {
                guard = Some(g);
                break;
            }
            Err(fetch) => {
                let since = waited
                    .take()
                    .map_or_else(std::time::Instant::now, |(_, since)| since);
                match cache.wait(&key, fetch, !head).await {
                    crate::cache::Waited::Ours(g) => {
                        guard = Some(g);
                        break;
                    }
                    crate::cache::Waited::Over(fetch) => waited = Some((fetch, since)),
                    crate::cache::Waited::Alone => {}
                }
            }
        }
    }
    let mut req = req;
    let mut ours = false;
    if let Some(e) = &stale
        && !e.is_soft()
        && !req_headers.contains_key(header::IF_NONE_MATCH)
        && !req_headers.contains_key(header::IF_MODIFIED_SINCE)
    {
        let (etag, modified) = e.validators();
        if let Some(t) = etag {
            req.headers_mut().insert(header::IF_NONE_MATCH, t);
            ours = true;
        }
        if let Some(d) = modified {
            req.headers_mut().insert(header::IF_MODIFIED_SINCE, d);
            ours = true;
        }
    }
    // A compressing route stores one identity body per key and encodes it
    // per client: the upstream is not asked for an encoding.
    let identity = policy.identity;
    if identity {
        req.headers_mut().remove(header::ACCEPT_ENCODING);
    }
    #[cfg(feature = "compression")]
    let exec_shape = Shape {
        defer: identity,
        ..shape
    };
    #[cfg(not(feature = "compression"))]
    let exec_shape = shape;
    let (mut resp, up, target) = execute(
        &route.action,
        req,
        conn,
        origin,
        slot,
        snap,
        route.max_body,
        route.middlewares.as_deref(),
        host,
        exec_shape,
    )
    .await;
    // The upstream purging its own entries (any response, any status). Not
    // when the gateway asked for the page itself: it did not change.
    if warm {
        crate::cache::Cache::ignore_purge_header(resp.headers_mut());
    } else {
        cache.upstream_purge(
            &route.tenant,
            &route.id,
            host,
            ident,
            policy.soft_purge,
            resp.headers_mut(),
            &conn.on.metrics,
        );
    }
    if let Some(e) = &stale {
        if ours && resp.status() == StatusCode::NOT_MODIFIED {
            let e = cache
                .refresh(
                    &key,
                    &req_headers,
                    e,
                    resp.headers(),
                    policy,
                    &route.tenant,
                    generation,
                )
                .unwrap_or_else(|| e.clone());
            record(Outcome::Revalidated, "REVALIDATED");
            let r = serve(
                &e,
                cache,
                &key,
                &req_headers,
                head,
                "REVALIDATED",
                policy,
                shape,
            )
            .await;
            return (r, up, target);
        }
        if crate::cache::failed(resp.status()) && e.usable_if_error() {
            record(Outcome::Stale, "STALE");
            let r = serve(e, cache, &key, &req_headers, head, "STALE", policy, shape).await;
            return (r, up, target);
        }
    }
    // The gateway's own errors and intercepted ones are never stored.
    let own_error = (target.is_none() && up.is_some()) || crate::error_page::is_marked(&resp);
    // An upstream that encodes anyway is passed on, not stored: the cache
    // holds identity bodies only.
    #[cfg(feature = "compression")]
    let encoded = identity && crate::compress::upstream_encoded(resp.headers());
    #[cfg(not(feature = "compression"))]
    let encoded = false;
    let pending = if head || own_error || encoded || !fill_ok {
        None
    } else {
        let fresh = if private {
            policy.private_freshness(resp.status(), resp.headers())
        } else {
            crate::cache::storable(policy, resp.status(), resp.headers())
        };
        fresh.map(|fresh| Pending {
            cache: cache.clone(),
            key: key.clone(),
            tenant: route.tenant.clone(),
            req: req_headers,
            fresh,
            guard: guard.take(),
            generation,
            identity,
        })
    };
    drop(guard);
    record(Outcome::Miss, "MISS");
    #[allow(unused_mut)]
    let mut resp = crate::cache::fill(resp, pending, "MISS");
    // The client that caused the fill gets its response compressed; the
    // stored copy (the fill's) stays identity.
    #[cfg(feature = "compression")]
    if identity && !own_error {
        resp = crate::compress::apply(resp, shape.accepted, shape.head, shape.client);
    }
    (resp, up, target)
}

/// A stored response for this client: encoded when the route compresses.
#[cfg(feature = "cache")]
#[allow(clippy::too_many_arguments)]
async fn serve(
    e: &Arc<crate::cache::Entry>,
    cache: &crate::cache::Cache,
    key: &Arc<str>,
    req: &HeaderMap,
    head: bool,
    label: &'static str,
    policy: &crate::cache::Policy,
    shape: Shape,
) -> Response<Body> {
    #[cfg(feature = "compression")]
    let mut r = e
        .respond_encoded(
            cache,
            key,
            req,
            head,
            label,
            policy.identity,
            shape.accepted.kept,
        )
        .await;
    #[cfg(not(feature = "compression"))]
    let mut r = {
        let _ = (cache, key, shape);
        e.respond(req, head, label)
    };
    if policy.mark_not_modified && r.status() == StatusCode::NOT_MODIFIED {
        r.extensions_mut().insert(crate::browser_cache::GatewayMade);
    }
    r
}

/// What a background refresh needs.
#[cfg(feature = "cache")]
pub(crate) struct Refresh {
    /// The route's purge generation when the refresh began.
    pub(crate) generation: u64,
    pub(crate) cache: Arc<crate::cache::Cache>,
    pub(crate) policy: Arc<crate::cache::Policy>,
    pub(crate) key: Arc<str>,
    pub(crate) tenant: Arc<str>,
    /// The stored page, to ask the upstream whether it changed (its
    /// validators); `None`: an unconditional request.
    pub(crate) entry: Option<Arc<crate::cache::Entry>>,
    pub(crate) headers: HeaderMap,
    pub(crate) uri: String,
    pub(crate) conn: Arc<ConnInfo>,
    pub(crate) origin: Origin,
    pub(crate) snap: Arc<Snapshot>,
    pub(crate) action: Arc<Action>,
    pub(crate) mw: Option<Arc<CompiledMiddlewares>>,
    pub(crate) host: String,
    pub(crate) shape: Shape,
}

/// Refreshes a stale entry in the background (stale-while-revalidate).
#[cfg(feature = "cache")]
pub(crate) fn refresh(r: Refresh) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        struct Done(Arc<crate::cache::Cache>, Arc<str>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.end_refresh(&self.1);
            }
        }
        let _done = Done(r.cache.clone(), r.key.clone());
        let mut headers = r.headers.clone();
        for h in [
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_MATCH,
            header::IF_UNMODIFIED_SINCE,
            header::IF_RANGE,
            header::CONTENT_LENGTH,
            header::TRANSFER_ENCODING,
        ] {
            headers.remove(h);
        }
        let identity = r.policy.identity;
        if identity {
            headers.remove(header::ACCEPT_ENCODING);
        }
        if let Some(entry) = &r.entry {
            let (etag, modified) = entry.validators();
            if let Some(t) = etag {
                headers.insert(header::IF_NONE_MATCH, t);
            }
            if let Some(d) = modified {
                headers.insert(header::IF_MODIFIED_SINCE, d);
            }
        }
        let Ok(mut req) = Request::builder()
            .method(Method::GET)
            .uri(r.uri.as_str())
            .body(crate::client::no_body())
        else {
            return false;
        };
        *req.headers_mut() = headers;
        #[cfg(feature = "compression")]
        let shape = Shape {
            head: false,
            defer: identity,
            ..r.shape
        };
        #[cfg(not(feature = "compression"))]
        let shape = r.shape;
        let (mut resp, _, _) = execute(
            &r.action,
            req,
            &r.conn,
            r.origin,
            &mut None,
            &r.snap,
            // It has no body.
            None,
            r.mw.as_deref(),
            &r.host,
            shape,
        )
        .await;
        // A refresh is the gateway's own request: what the response says
        // about purging is not acted on (it would loop).
        crate::cache::Cache::ignore_purge_header(resp.headers_mut());
        if resp.status() == StatusCode::NOT_MODIFIED
            && let Some(entry) = &r.entry
        {
            return r
                .cache
                .refresh(
                    &r.key,
                    &r.headers,
                    entry,
                    resp.headers(),
                    &r.policy,
                    &r.tenant,
                    r.generation,
                )
                .is_some();
        }
        // The page is gone, forbidden, or no longer cacheable: it is not
        // kept (a transient failure of the upstream keeps it, for
        // stale-if-error).
        let transient = resp.status().is_server_error()
            || resp.status() == StatusCode::TOO_MANY_REQUESTS
            || resp.status() == StatusCode::REQUEST_TIMEOUT;
        let gone = matches!(
            resp.status(),
            StatusCode::NOT_FOUND
                | StatusCode::GONE
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
        );
        #[cfg(feature = "compression")]
        let encoded = identity && crate::compress::upstream_encoded(resp.headers());
        #[cfg(not(feature = "compression"))]
        let encoded = false;
        let fresh = if gone || encoded {
            None
        } else {
            crate::cache::storable(&r.policy, resp.status(), resp.headers())
        };
        let Some(fresh) = fresh else {
            if !transient {
                r.cache.drop_entry(&r.key);
            }
            return false;
        };
        let (parts, body) = resp.into_parts();
        let began = std::time::Instant::now();
        if let Some(body) = crate::cache::collect(body, r.cache.max_object()).await {
            let stored = r.cache.insert_checked(
                &r.key,
                &r.headers,
                parts.status,
                parts.headers,
                body,
                fresh,
                &r.tenant,
                identity,
                r.generation,
                began.elapsed(),
            );
            return stored.is_some();
        }
        false
    })
}

/// `max` is the route's own largest body, if it has one.
pub(crate) fn body_limits(snap: &Snapshot, max: Option<u64>) -> BodyLimits {
    BodyLimits {
        max_bytes: max.unwrap_or(snap.limits.max_request_body_bytes),
        idle: std::time::Duration::from_millis(snap.limits.request_body_idle_timeout_ms),
        min_rate: snap.limits.min_request_body_rate,
        total: std::time::Duration::from_millis(snap.limits.request_body_timeout_ms),
    }
}

fn same_certificate(snap: &Snapshot, sni: Option<&str>, host: &str) -> bool {
    if sni == Some(host) {
        return snap.certs.for_sni(Some(host)).is_some();
    }
    match (snap.certs.for_sni(sni), snap.certs.for_sni(Some(host))) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

/// What a caller of [`forward`] already did for the first attempt.
#[derive(Debug)]
pub(crate) struct Resume {
    /// The upstream's place, already taken (`None`: it has no limit).
    pub(crate) place: Option<crate::overload::Permit>,
    /// The target already picked; `None`: none was available.
    pub(crate) attempt: Option<Attempt>,
    /// The attempt was made, and the request lost with a kept connection
    /// (`crate::client::NoAnswer`): it goes to that target once more, on a
    /// new one.
    pub(crate) lost: Option<Lost>,
}

/// What is known of a request that was lost: its path and its headers are
/// the upstream's by now ([`upstream_path`], [`upstream_request_headers`]),
/// and no longer those a target is picked by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Lost {
    pub(crate) key: crate::balancer::HashKey,
    /// When it was first sent: all its time limits run from there.
    pub(crate) since: std::time::Instant,
}

/// The path and query the upstream is asked for.
pub(crate) fn upstream_path(
    uri: &Uri,
    rewrite: Option<&Rewrite>,
) -> Result<PathAndQuery, Response<Body>> {
    match rewrite {
        Some(rw) => {
            let path = rw.apply(uri.path(), uri.query());
            let path = path.map_err(|e| status(e.status()))?;
            PathAndQuery::try_from(path).map_err(|_| status(StatusCode::BAD_REQUEST))
        }
        // Shares the request's bytes.
        None => Ok(uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"))),
    }
}

/// Makes a request's headers the upstream's, in place: sanitized, with
/// the forwarding headers the gateway asserts, the prefix a rewrite
/// removed and the route's request header rules.
pub(crate) fn upstream_request_headers(
    h: &mut HeaderMap,
    authority: Option<&http::uri::Authority>,
    conn: &ConnInfo,
    origin: Origin,
    upgrade: Option<&HeaderValue>,
    rewrite: Option<&Rewrite>,
    middlewares: Option<&CompiledMiddlewares>,
) {
    prepare_upstream_headers(h, authority, conn, origin, upgrade);
    if let Some(prefix) = rewrite.and_then(Rewrite::removed_prefix)
        && let Ok(v) = HeaderValue::try_from(prefix)
    {
        h.insert(X_FORWARDED_PREFIX_HDR, v);
    }
    if let Some(mw) = middlewares {
        mw.apply_request_headers(h);
    }
}

/// The request target of an HTTP/1.1 upstream request, in origin form.
pub(crate) fn origin_form(pq: &PathAndQuery) -> Uri {
    if pq.as_str() == "/" {
        Uri::default()
    } else {
        Uri::from(pq.clone())
    }
}

/// How long one attempt may wait for response headers, and when all
/// attempts together must have them (off unless configured).
pub(crate) fn deadlines(
    up: &UpstreamRt,
    policy: Option<&crate::retry::RetryRt>,
    forward_start: std::time::Instant,
) -> (std::time::Duration, Option<std::time::Instant>) {
    let header_timeout = policy
        .and_then(|p| p.per_try)
        .map_or(up.response_header_timeout, |t| {
            t.min(up.response_header_timeout)
        });
    // One deadline for every attempt together; off unless configured.
    let total = match (up.total, policy.and_then(|p| p.deadline)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
    .map(|t| forward_start + t);
    (header_timeout, total)
}

/// The upstream's response as the client's: without hop-by-hop headers,
/// in the client connection's version, its body keeping the target busy
/// and the upstream's place taken until it is sent. `sent` is how far the
/// request's body is, if it has one.
pub(crate) fn accepted(
    resp: Response<crate::client::UpstreamBody>,
    version: Version,
    attempt: Attempt,
    up: &UpstreamRt,
    place: Option<crate::overload::Permit>,
    sent: Option<Arc<BodyState>>,
) -> Response<Body> {
    let (mut p, b) = resp.into_parts();
    strip_hop_by_hop(&mut p.headers);
    // The client's connection has its own version; the
    // upstream's (HTTP/1.0, say) is not passed on.
    p.version = version;
    // The target counts as busy until the body is sent.
    let body = Body::InFlight(Box::new(InFlightBody::new(b, attempt, up, place, sent)));
    Response::from_parts(p, body)
}

/// An attempt that broke before an answer and is not tried again: the
/// status to answer. With a request body the error may be the client's (a
/// body over the limit, a client that stopped sending): only a bodyless
/// request blames the target.
pub(crate) fn attempt_broken(
    up: &UpstreamRt,
    attempt: &mut Attempt,
    sent: BodyEnd,
    bodyless: bool,
) -> StatusCode {
    match sent {
        BodyEnd::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        BodyEnd::TooSlow => StatusCode::REQUEST_TIMEOUT,
        BodyEnd::ClientError => StatusCode::BAD_REQUEST,
        end @ (BodyEnd::Sending | BodyEnd::Done) => {
            // Once the client sent everything, a failure is the
            // target's.
            if bodyless || end == BodyEnd::Done {
                attempt.report(false);
                attempt.count(StatusCode::BAD_GATEWAY);
            }
            up_error(up, UpstreamError::Protocol);
            StatusCode::BAD_GATEWAY
        }
    }
}

/// An attempt whose response headers did not come in time (`kind`: the
/// attempt's own timeout or the request's total budget): the answer is 504,
/// and the target is to blame if it had its time (`fair`).
pub(crate) fn attempt_timed_out(
    up: &UpstreamRt,
    attempt: &mut Attempt,
    kind: UpstreamError,
    fair: bool,
) -> StatusCode {
    if fair {
        attempt.report(false);
        attempt.count(StatusCode::GATEWAY_TIMEOUT);
    }
    up_error(up, kind);
    StatusCode::GATEWAY_TIMEOUT
}

/// Whether a request goes to yet another target after `tries` of them could
/// not be connected to, so that nothing of it was sent. Three in any case;
/// more while they refuse at once, so that nobody waits for all the
/// timeouts of an upstream whose network is gone.
pub(crate) fn one_more(tries: usize, began: std::time::Instant) -> bool {
    const AT_ONCE: std::time::Duration = std::time::Duration::from_secs(1);
    tries < 3 || (tries < Tried::MOST && began.elapsed() < AT_ONCE)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward(
    mut req: Request<InBody>,
    conn: &Arc<ConnInfo>,
    origin: Origin,
    slot: &mut Option<crate::limits::Slot>,
    up: &UpstreamRt,
    rewrite: Option<&Rewrite>,
    retry: Option<&crate::retry::RetryRt>,
    middlewares: Option<&CompiledMiddlewares>,
    limits: BodyLimits,
    tunnel_idle: std::time::Duration,
    // Boxed and nearly always `None`: one word of this future's state.
    mut resume: Option<Box<Resume>>,
) -> (Response<Body>, Option<EndpointAddr>) {
    if let Some(len) = content_length(req.headers())
        && len > limits.max_bytes
    {
        return (undelivered(StatusCode::PAYLOAD_TOO_LARGE), None);
    }
    let upgrade = upgrade_protocol(&req);
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
    let bodyless = req.body().is_end_stream();
    let (mut parts, body) = req.into_parts();
    let client = origin.ip;
    let pq = match upstream_path(&parts.uri, rewrite) {
        Ok(pq) => pq,
        Err(resp) => return (resp, None),
    };
    // Sanitize the incoming HeaderMap in place (zero HeaderMap allocation and
    // zero header cloning). On a bodyless connect failure, `UpstreamFailure`
    // hands the unsent request back so round 1 reuses these prepared headers.
    let mut in_headers = std::mem::take(&mut parts.headers);
    let kept = up.sticky.as_deref().map(|s| {
        let https = forwarded_https(origin.trusted, &in_headers, conn.tls);
        (s, s.ask(&in_headers, https))
    });
    let lost = resume.as_ref().and_then(|r| r.lost);
    let key = match lost {
        Some(l) => l.key,
        None => {
            let key = up.balancer.key(client, &in_headers, &parts.uri);
            upstream_request_headers(
                &mut in_headers,
                parts.uri.authority(),
                conn,
                origin,
                upgrade.as_ref(),
                rewrite,
                middlewares,
            );
            key
        }
    };
    let mut headers = Some(in_headers);
    // A request without a body has nothing to guard: no size, idle or rate
    // limit can apply, and no timer or shared state is set up for it.
    let guarded = (!bodyless).then(|| Arc::new(BodyState::new()));
    let nothing_sent = BodyState::default();
    let sent: &BodyState = guarded.as_deref().unwrap_or(&nothing_sent);
    let body: Body = match &guarded {
        None => empty(),
        Some(state) => Body::wrap(GuardedBody::new(body, limits, state.clone())),
    };

    let mut body = Some(body);
    let mut tried: Option<EndpointAddr> = None;
    let mut been = Tried::of(bodyless);
    let forward_start = lost.map_or_else(std::time::Instant::now, |l| l.since);
    let mut lost = lost.is_some();
    // When the first target is asked: later, if the request queues.
    let mut first_start = forward_start;
    // The route's retry policy, for a request it may retry (bodyless, with
    // an allowed method).
    let policy = retry.filter(|r| r.admit(&parts.method, bodyless));
    let rounds = policy.map_or(Tried::MOST as u32, |p| p.attempts);
    let (header_timeout, total) = deadlines(up, policy, forward_start);
    // What the caller already took for the first attempt.
    let (resumed, mut first) = match resume.take() {
        Some(r) => (Some(r.place), r.attempt),
        None => (None, None),
    };
    // The upstream's concurrency limit: a place for the whole request (all
    // attempts), kept until its response body is read.
    let mut place = match (resumed, &up.gate) {
        (Some(place), _) => {
            // A caller that resumes has asked the gate: no place means
            // there is no gate, never that one was skipped.
            debug_assert!(place.is_some() || up.gate.is_none());
            place
        }
        (None, None) => None,
        (None, Some(g)) => {
            let waited = match total {
                None => g.enter().await,
                Some(t) => tokio::time::timeout_at(t.into(), g.enter())
                    .await
                    .unwrap_or(Err(crate::overload::Refused::Timeout)),
            };
            first_start = std::time::Instant::now();
            match waited {
                Ok(p) => Some(p),
                Err(why) => {
                    let kind = match why {
                        crate::overload::Refused::Full => "upstream_connections",
                        crate::overload::Refused::Timeout => "upstream_queue_timeout",
                    };
                    return (
                        crate::overload::refused(&conn.on.metrics, kind, g.queue_timeout()),
                        None,
                    );
                }
            }
        }
    };
    // Without a policy another target is tried only when no connection
    // could be made: nothing was sent, so the request, and its body, can
    // go elsewhere whatever its method. (Or it was lost with a kept
    // connection: the client gives back only what may be repeated.) A
    // route's retry policy allows more reasons, within its budget.
    for round in 0..rounds {
        if total.is_some_and(|t| std::time::Instant::now() >= t) {
            up_error(up, UpstreamError::TotalTimeout);
            return (undelivered(StatusCode::GATEWAY_TIMEOUT), tried);
        }
        let picked = match first.take() {
            Some(attempt) => Some(attempt),
            None => kept
                .and_then(|(_, asked)| up.balancer.pick_kept(asked.target?, &been))
                .or_else(|| up.balancer.pick(key, &been))
                .or_else(|| {
                    // Every target has been tried: a policy begins again,
                    // with another one than the last if there is one.
                    if policy.is_none() || been.is_empty() {
                        return None;
                    }
                    been.only_last();
                    up.balancer
                        .pick(key, &been)
                        .or_else(|| up.balancer.pick(key, &Tried::default()))
                }),
        };
        let Some(mut attempt) = picked else {
            // None of them could be reached. (For the only target there is
            // a request without a body has always been answered 503.)
            if been.several() || (tried.is_some() && !bodyless) {
                break;
            }
            up_error(up, UpstreamError::NoHealthyTarget);
            let code = StatusCode::SERVICE_UNAVAILABLE;
            // Without a policy only a failed connection leads to a second look.
            let answer = if policy.is_none() && tried.is_some() {
                status_for(code, "upstream_connect")
            } else {
                status_for(code, "no_healthy_target")
            };
            return (answer, tried);
        };
        if let Some(state) = &guarded
            && let Some(trial) = attempt.trial_with_body()
        {
            state.on_trial(trial);
        }
        let addr = attempt.address.clone();
        if !attempt.has_authority() {
            return (status(StatusCode::BAD_REQUEST), None);
        }
        let uri = if !up.h2 && parts.method != Method::CONNECT {
            origin_form(&pq)
        } else {
            let Some(u) = upstream_uri(attempt.authority(&up.balancer), &pq) else {
                return (status(StatusCode::BAD_REQUEST), None);
            };
            u
        };
        let req_body = match body.take() {
            Some(b) => b,
            None if bodyless => empty(),
            None => break,
        };
        let Some(req_headers) = headers.take() else {
            break;
        };
        // A copy for a retry that cannot get the unsent request back.
        let spare = (policy.is_some() && round + 1 < rounds).then(|| req_headers.clone());
        let retry_now = |reason| {
            policy.is_some_and(|p| {
                round + 1 < rounds
                    && match reason {
                        crate::retry::Reason::Connect => p.on_connect(),
                        crate::retry::Reason::Timeout => p.on_timeout(),
                        crate::retry::Reason::Status => true,
                    }
                    && p.take(reason)
            })
        };
        // The time the targets before it took is not this one's.
        let attempt_start = if round > 0 || policy.is_some() {
            std::time::Instant::now()
        } else {
            first_start
        };
        if !bodyless {
            sent.progressed();
        }
        let mut out = Request::new(req_body);
        *out.method_mut() = parts.method.clone();
        *out.uri_mut() = uri;
        *out.version_mut() = if up.h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        *out.headers_mut() = req_headers;

        let result = {
            let pool = &up.client;
            let response =
                std::pin::pin!(pool.request_upstream_at(&addr, out, attempt_start, &mut lost));
            await_response(
                response,
                conn,
                attempt_start,
                header_timeout,
                limits.idle,
                sent,
                bodyless,
                total,
            )
            .await
        };
        match result {
            // The target answered before it had the whole body, and that is
            // broken by now: the answer would be cut off.
            Ok(Ok(_)) if !bodyless && sent.get().is_the_clients_fault() => {
                let code = attempt_broken(up, &mut attempt, sent.get(), bodyless);
                return (undelivered(code), Some(addr));
            }
            Ok(Ok(resp)) => {
                let body_sent = match (bodyless, sent.done_at()) {
                    (true, _) => Sent::NoBody,
                    (false, Some(at)) => Sent::At(at),
                    (false, None) => Sent::NotYet,
                };
                attempt.answered(resp.status(), body_sent);
                let new_cookie =
                    kept.and_then(|(s, asked)| s.cookie(asked, attempt.index(), resp.status()));
                if policy.is_some_and(|p| p.on_status(resp.status()))
                    && retry_now(crate::retry::Reason::Status)
                {
                    tracing::debug!(upstream = %up.id, target = %addr, status = resp.status().as_u16(), round, "retrying a response status");
                    drop(resp);
                    been.push(&attempt);
                    drop(attempt);
                    tried = Some(addr);
                    headers = spare;
                    backoff(policy, round, total).await;
                    continue;
                }
                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                    attempt.report(true);
                    let mut resp = resp.map(Body::from);
                    let mut out = switch_protocols(
                        &mut resp,
                        client_upgrade,
                        attempt,
                        (conn.clone(), slot.take(), place.take()),
                        tunnel_idle,
                    );
                    if let Some(c) = new_cookie {
                        out.extensions_mut().insert(c);
                    }
                    return (out, Some(addr));
                }
                let mut resp = accepted(
                    resp,
                    parts.version,
                    attempt,
                    up,
                    place.take(),
                    guarded.clone(),
                );
                if let Some(c) = new_cookie {
                    resp.extensions_mut().insert(c);
                }
                return (resp, Some(addr));
            }
            Ok(Err(mut e)) if e.is_connect() => {
                attempt.report(false);
                attempt.count(StatusCode::BAD_GATEWAY);
                up_error(up, UpstreamError::Connect);
                tracing::debug!(upstream = %up.id, target = %addr, round, error = %e, "connect failed");
                been.push(&attempt);
                tried = Some(addr);
                if let Some(unsent) = e.take_unsent() {
                    let (p, b) = unsent.into_parts();
                    headers = Some(p.headers);
                    if !bodyless {
                        body = Some(b);
                    }
                } else if spare.is_some() {
                    headers = spare;
                } else {
                    break;
                }
                if policy.is_some() {
                    if !retry_now(crate::retry::Reason::Connect) {
                        break;
                    }
                    backoff(policy, round, total).await;
                } else if !one_more(round as usize + 1, forward_start) {
                    break;
                }
            }
            Ok(Err(e))
                if bodyless
                    && sent.get() != BodyEnd::TooLarge
                    && retry_now(crate::retry::Reason::Connect) =>
            {
                // The target closed or broke the connection before an
                // answer: nothing reached the client, the request has no
                // body and its method is idempotent.
                attempt.report(false);
                attempt.count(StatusCode::BAD_GATEWAY);
                up_error(up, UpstreamError::Protocol);
                tracing::debug!(upstream = %up.id, target = %addr, round, error = %e, "retrying after an upstream error");
                been.push(&attempt);
                drop(attempt);
                tried = Some(addr);
                headers = spare;
                backoff(policy, round, total).await;
            }
            Ok(Err(e)) => {
                let code = attempt_broken(up, &mut attempt, sent.get(), bodyless);
                tracing::debug!(upstream = %up.id, target = %addr, error = %e, status = code.as_u16(), "upstream request failed");
                return (undelivered(code), Some(addr));
            }
            Err(_) if total.is_some_and(|t| std::time::Instant::now() >= t) => {
                // The total budget ran out. While the client is still
                // sending its body the time is the client's: 408, and the
                // target is not blamed.
                if !bodyless && sent.get() == BodyEnd::Sending {
                    return (undelivered(StatusCode::REQUEST_TIMEOUT), Some(addr));
                }
                // Nor is it when a queue, other targets or the client's
                // body took more than an eighth of the budget: a client may
                // end its body whenever it likes, just too late for a
                // target that answers well within the whole of it.
                let budget = total.map_or(header_timeout, |t| t - forward_start);
                let since = sent.done_at().unwrap_or(attempt_start);
                let fair = since.elapsed() >= header_timeout.min(budget / 8 * 7);
                let code = attempt_timed_out(up, &mut attempt, UpstreamError::TotalTimeout, fair);
                return (undelivered(code), Some(addr));
            }
            Err(_) => {
                let code = attempt_timed_out(up, &mut attempt, UpstreamError::Timeout, true);
                if retry_now(crate::retry::Reason::Timeout) {
                    been.push(&attempt);
                    drop(attempt);
                    tried = Some(addr);
                    headers = spare;
                    backoff(policy, round, total).await;
                    continue;
                }
                return (undelivered(code), Some(addr));
            }
        }
    }
    (
        status_for(StatusCode::BAD_GATEWAY, "upstream_connect"),
        tried,
    )
}

/// The wait before the next attempt of a retry policy, cut short by the
/// request's total deadline.
async fn backoff(
    policy: Option<&crate::retry::RetryRt>,
    round: u32,
    total: Option<std::time::Instant>,
) {
    let Some(p) = policy else { return };
    let wait = p.wait(round + 1);
    if wait.is_zero() {
        return;
    }
    let until = std::time::Instant::now() + wait;
    let until = total.map_or(until, |t| t.min(until));
    tokio::time::sleep_until(until.into()).await;
}

/// `http://<target><path and query>` from its parts (a Unix target is
/// written as the hex of its path, see [`crate::endpoint`]), without formatting
/// and parsing the whole URI again.
fn upstream_uri(authority: Option<http::uri::Authority>, pq: &PathAndQuery) -> Option<Uri> {
    let mut parts = http::uri::Parts::default();
    parts.scheme = Some(http::uri::Scheme::HTTP);
    parts.authority = Some(authority?);
    parts.path_and_query = Some(pq.clone());
    Uri::from_parts(parts).ok()
}

/// An address as a header value (always valid: digits, dots, colons).
fn ip_header(ip: IpAddr) -> HeaderValue {
    HeaderValue::try_from(ip.to_string()).unwrap_or_else(|_| HeaderValue::from_static("-"))
}

/// Waits for the upstream's response headers. The timeout runs from when
/// the request body has been sent (a long upload is governed by the body's
/// own idle, rate and total limits), so a slow client never blames a
/// target. A body that makes no progress for longer than `idle` without
/// the body guard firing was not being read: the upstream stalled, and
/// that is the upstream's timeout.
/// The future is pinned by the caller, so it is stored once, in the
/// caller's state, rather than copied into this one's as well.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn await_response<F, T>(
    mut fut: std::pin::Pin<&mut F>,
    conn: &ConnInfo,
    start: std::time::Instant,
    timeout: std::time::Duration,
    idle: std::time::Duration,
    sent: &BodyState,
    bodyless: bool,
    total: Option<std::time::Instant>,
) -> Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    let mut sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    loop {
        let from = if bodyless {
            Some(start)
        } else {
            match sent.get() {
                BodyEnd::Done => sent.done_at(),
                BodyEnd::Sending => None,
                // The body failed: the request future ends with its error.
                _ => Some(std::time::Instant::now()),
            }
        };
        let mut deadline = from.map_or_else(
            || std::time::Instant::now() + std::time::Duration::from_secs(1),
            |f| f + timeout,
        );
        // The request's total budget (`timeouts.total_ms`) ends every wait.
        let capped = total.is_some_and(|t| t <= deadline);
        if let Some(t) = total.filter(|_| capped) {
            deadline = t;
        }
        let tk_deadline = tokio::time::Instant::from_std(deadline);
        let mut armed = false;
        let step = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(v) = fut.as_mut().poll(cx) {
                return std::task::Poll::Ready(Ok(v));
            }
            if !armed {
                armed = true;
                if sleep.is_none() {
                    sleep = conn.take_timer();
                }
                match sleep.as_mut() {
                    // A timer set for an earlier request is left where it
                    // is while it would fire no later than this deadline:
                    // it is moved on when it fires (below), once in a
                    // timeout's length, not on every request.
                    Some(s) if s.deadline() <= tk_deadline => {}
                    Some(s) => s.as_mut().reset(tk_deadline),
                    None => sleep = Some(Box::pin(tokio::time::sleep_until(tk_deadline))),
                }
            }
            let Some(s) = sleep.as_mut() else {
                return std::task::Poll::Pending;
            };
            loop {
                if std::future::Future::poll(s.as_mut(), cx).is_pending() {
                    return std::task::Poll::Pending;
                }
                if tokio::time::Instant::now() >= tk_deadline {
                    return std::task::Poll::Ready(Err(()));
                }
                // Fired for an earlier deadline: on to this one.
                s.as_mut().reset(tk_deadline);
            }
        })
        .await;
        match step {
            Ok(v) => {
                if let Some(s) = sleep {
                    conn.put_timer(s);
                }
                return Ok(v);
            }
            Err(()) if capped || from.is_some() => return Err(()),
            // The guard fires at `idle` while it is polled; a second more
            // without it means nobody reads the body.
            Err(())
                if sent.get() == BodyEnd::Sending
                    && sent.since_progress() > idle + std::time::Duration::from_secs(1) =>
            {
                return Err(());
            }
            Err(()) => {}
        }
    }
}

/// A response body that holds a per-client request slot until it is sent.
struct HoldBody {
    inner: Body,
    _hold: crate::limits::Slot,
}

impl http_body::Body for HoldBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// A response body that holds its [`Attempt`] until it is finished or
/// dropped, so least connections sees the target as busy meanwhile.
/// With the upstream's `response_body_idle_ms` on, the body also fails
/// when the target sends nothing for that long while the gateway is
/// waiting for it, and the target is blamed (passive health, upstream
/// timeout metric). The clock only runs between the gateway asking for
/// more and the target answering: a client that reads slowly stops the
/// gateway from asking, so it can never make the target look stalled. Nor
/// is the target blamed for an answer that ends while the client had not
/// sent all of its request: that breaks the connection too.
#[derive(Debug)]
pub struct InFlightBody {
    inner: crate::client::UpstreamBody,
    attempt: Attempt,
    /// The upstream's concurrency place, when it has a limit.
    _place: Option<crate::overload::Permit>,
    _route_permits: (
        Option<crate::overload::Permit>,
        Option<crate::overload::Permit>,
    ),
    _client_slot: Option<crate::limits::Slot>,
    /// `None` when the timeout is off: the body is a plain pass-through.
    stall: Option<Box<StallWatch>>,
    access_log: Option<crate::access_log::AccessLogGuard>,
}

#[derive(Debug)]
struct StallWatch {
    idle: std::time::Duration,
    /// Created on the first wait, then reused.
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    waiting: bool,
    /// The passive health outcome is reported when the body ends, not at
    /// the headers: a target that answers and then stalls is not healthy.
    reported: bool,
    failed: bool,
    metrics: Arc<crate::metrics::Metrics>,
    upstream: Arc<str>,
    /// How far the request's body is, if it has one.
    sent: Option<Arc<BodyState>>,
}

impl InFlightBody {
    fn new(
        inner: crate::client::UpstreamBody,
        mut attempt: Attempt,
        up: &UpstreamRt,
        place: Option<crate::overload::Permit>,
        sent: Option<Arc<BodyState>>,
    ) -> Self {
        use http_body::Body as _;
        // Without the watch the headers are the outcome, as before; a
        // body that is already complete (HEAD, 204, 304, empty) is never
        // polled, so its headers are the outcome too. They are for a trial,
        // whose client may read for hours: a body that breaks off then is
        // the first failure of a target that is back.
        let watch = up.response_body_idle.filter(|_| !inner.is_end_stream());
        if watch.is_none() || attempt.is_trial() {
            attempt.report(true);
        }
        let stall = watch.map(|idle| {
            Box::new(StallWatch {
                idle,
                sleep: None,
                waiting: false,
                reported: false,
                failed: false,
                metrics: up.metrics.clone(),
                upstream: up.id.clone(),
                sent,
            })
        });
        Self {
            inner,
            attempt,
            _place: place,
            _route_permits: (None, None),
            _client_slot: None,
            stall,
            access_log: None,
        }
    }

    pub(crate) fn set_access_log(&mut self, guard: crate::access_log::AccessLogGuard) {
        self.access_log = Some(guard);
    }

    pub(crate) fn hold_permits(
        &mut self,
        permits: (
            Option<crate::overload::Permit>,
            Option<crate::overload::Permit>,
        ),
    ) {
        self._route_permits = permits;
    }

    pub(crate) fn hold_client_slot(&mut self, slot: crate::limits::Slot) {
        self._client_slot = Some(slot);
    }

    /// Reports the outcome once, when the watch defers it. There is none
    /// when the answer broke off before the client had sent everything:
    /// like [`attempt_broken`] before the answer.
    fn finish(&mut self, ok: bool) {
        if let Some(s) = self.stall.as_mut()
            && !s.reported
            && (ok || s.sent.as_ref().is_none_or(|b| b.get() == BodyEnd::Done))
        {
            s.reported = true;
            self.attempt.report(ok);
        }
    }
}

impl http_body::Body for InFlightBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        use std::task::Poll;
        let this = &mut *self;
        if this.stall.as_ref().is_some_and(|s| s.failed) {
            return Poll::Ready(None);
        }
        match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(al) = this.access_log.as_mut()
                    && let Some(data) = frame.data_ref()
                {
                    al.add_bytes(data.len());
                }
                if let Some(s) = this.stall.as_mut() {
                    s.waiting = false;
                    if this.inner.is_end_stream() {
                        this.finish(true);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.finish(true);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                this.finish(false);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => {
                let Some(s) = this.stall.as_mut() else {
                    return Poll::Pending;
                };
                if !s.waiting {
                    s.waiting = true;
                    let at = tokio::time::Instant::now() + s.idle;
                    match s.sleep.as_mut() {
                        Some(sleep) => sleep.as_mut().reset(at),
                        None => s.sleep = Some(Box::pin(tokio::time::sleep_until(at))),
                    }
                }
                let expired = s
                    .sleep
                    .as_mut()
                    .is_some_and(|sleep| sleep.as_mut().poll(cx).is_ready());
                if !expired {
                    return Poll::Pending;
                }
                s.failed = true;
                s.metrics
                    .upstream_error(&s.upstream, crate::metrics::UpstreamError::Timeout);
                tracing::debug!(upstream = %s.upstream, target = %this.attempt.address, "upstream response body stalled");
                this.finish(false);
                Poll::Ready(Some(Err("upstream response body stalled".into())))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) fn up_error(up: &UpstreamRt, kind: UpstreamError) {
    up.metrics.upstream_error(&up.id, kind);
}

/// Completes a protocol switch (WebSocket) by splicing both upgraded
/// connections once each side has finished its handshake. The tunnel
/// holds, for as long as it is open, everything the request held: the
/// client's connection (with its per-client slot and its places in the
/// listener's and the gateway's connection limits), its request slot, the
/// upstream's place, and (through the [`crate::overload::TunnelHold`] on
/// the 101, filled by `hold`) the route's and the tenant's places. It
/// closes after `idle` without a byte either way (zero: never).
fn switch_protocols(
    resp: &mut Response<Body>,
    client: Option<hyper::upgrade::OnUpgrade>,
    attempt: Attempt,
    hold: (
        Arc<ConnInfo>,
        Option<crate::limits::Slot>,
        Option<crate::overload::Permit>,
    ),
    idle: std::time::Duration,
) -> Response<Body> {
    let Some(client) = client else {
        // The client did not ask for an upgrade; a 101 is a protocol error.
        return status(StatusCode::BAD_GATEWAY);
    };
    let upstream = hyper::upgrade::on(&mut *resp);
    let later = crate::overload::TunnelHold::default();
    let kept = later.clone();
    tokio::spawn(async move {
        // The tunnel keeps the target busy while it is open.
        let _attempt = attempt;
        let _hold = (hold, kept);
        match tokio::try_join!(client, upstream) {
            Ok((c, u)) => {
                crate::tunnel::splice(TokioIo::new(c), TokioIo::new(u), idle).await;
            }
            Err(e) => tracing::debug!(error = %e, "upgrade failed"),
        }
    });
    let mut out = Response::new(empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    for (name, value) in resp.headers() {
        out.headers_mut().append(name, value.clone());
    }
    out.extensions_mut().insert(later);
    out
}

/// A request carrying both `Transfer-Encoding` and `Content-Length` is the
/// classic request-smuggling shape. hyper's HTTP/1 parser already drops
/// `Content-Length` in that case and closes the connection after the
/// response (RFC 9112 section 6.3); this check refuses the request outright
/// should a parser change ever let both through.
/// A request whose length two readers could take differently: both
/// `Transfer-Encoding` and `Content-Length`, more than one
/// `Content-Length`, or one that is not a plain decimal number (`5x`,
/// `+5`, `5, 5`; RFC 9112 section 6.3). HTTP/1 and HTTP/2 parsers refuse
/// most of these themselves; HTTP/3 hands every value on.
fn ambiguous_framing(h: &HeaderMap) -> bool {
    let mut lengths = h.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return false;
    };
    let v = length.as_bytes();
    lengths.next().is_some()
        || v.is_empty()
        || v.len() > 19
        || !v.iter().all(u8::is_ascii_digit)
        || h.contains_key(header::TRANSFER_ENCODING)
}

fn content_length(h: &HeaderMap) -> Option<u64> {
    h.get(header::CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// What the proxy makes of a request's declared length: whether it
/// refuses the framing, and the length it would act on. For the fuzz
/// target `content_length`.
#[doc(hidden)]
pub fn request_length_judgement(h: &HeaderMap) -> (bool, Option<u64>) {
    (ambiguous_framing(h), content_length(h))
}

/// `Some(protocol)` for an HTTP/1.1 upgrade request (`Connection: upgrade`
/// plus `Upgrade`).
fn upgrade_protocol<B>(req: &Request<B>) -> Option<HeaderValue> {
    if req.version() != Version::HTTP_11 || req.method() == Method::CONNECT {
        return None;
    }
    let wants = connection_tokens(req.headers()).any(|t| t.eq_ignore_ascii_case("upgrade"));
    if wants {
        req.headers().get(header::UPGRADE).cloned()
    } else {
        None
    }
}

fn connection_tokens(h: &HeaderMap) -> impl Iterator<Item = &str> {
    h.get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

const BIT_CONNECTION: u32 = 1 << 0;
const BIT_TE: u32 = 1 << 1;
const BIT_TRAILER: u32 = 1 << 2;
const BIT_TRANSFER_ENCODING: u32 = 1 << 3;
const BIT_UPGRADE: u32 = 1 << 4;
const BIT_PROXY_AUTHORIZATION: u32 = 1 << 5;
const BIT_PROXY_AUTHENTICATE: u32 = 1 << 6;
const BIT_KEEP_ALIVE: u32 = 1 << 7;
const BIT_PROXY_CONNECTION: u32 = 1 << 8;
const BIT_X_FORWARDED_PREFIX: u32 = 1 << 9;
const BIT_X_REAL_IP: u32 = 1 << 10;
const BIT_X_FORWARDED_FOR: u32 = 1 << 11;
const BIT_X_FORWARDED_PROTO: u32 = 1 << 12;
const BIT_X_FORWARDED_HOST: u32 = 1 << 13;
const BIT_X_FORWARDED_PORT: u32 = 1 << 14;
const BIT_X_FORWARDED_SERVER: u32 = 1 << 15;
const BIT_FORWARDED: u32 = 1 << 16;
const BIT_CLOSE: u32 = 1 << 17;

#[inline]
fn hop_by_hop_bit(name: &HeaderName) -> u32 {
    if *name == header::CONNECTION {
        BIT_CONNECTION
    } else if *name == header::TE {
        BIT_TE
    } else if *name == header::TRAILER {
        BIT_TRAILER
    } else if *name == header::TRANSFER_ENCODING {
        BIT_TRANSFER_ENCODING
    } else if *name == header::UPGRADE {
        BIT_UPGRADE
    } else if *name == header::PROXY_AUTHORIZATION {
        BIT_PROXY_AUTHORIZATION
    } else if *name == header::PROXY_AUTHENTICATE {
        BIT_PROXY_AUTHENTICATE
    } else if *name == KEEP_ALIVE {
        BIT_KEEP_ALIVE
    } else if *name == PROXY_CONNECTION {
        BIT_PROXY_CONNECTION
    } else {
        0
    }
}

#[inline]
fn is_standard_hop_token(t: &str) -> bool {
    t.eq_ignore_ascii_case("keep-alive")
        || t.eq_ignore_ascii_case("upgrade")
        || t.eq_ignore_ascii_case("connection")
        || t.eq_ignore_ascii_case("te")
        || t.eq_ignore_ascii_case("trailer")
        || t.eq_ignore_ascii_case("transfer-encoding")
        || t.eq_ignore_ascii_case("proxy-connection")
        || t.eq_ignore_ascii_case("proxy-authorization")
        || t.eq_ignore_ascii_case("proxy-authenticate")
}

fn remove_masked_headers(h: &mut HeaderMap, mask: u32, extra: Vec<HeaderName>) {
    if mask != 0 {
        for (bit, name) in [
            (BIT_CONNECTION, header::CONNECTION),
            (BIT_TE, header::TE),
            (BIT_TRAILER, header::TRAILER),
            (BIT_TRANSFER_ENCODING, header::TRANSFER_ENCODING),
            (BIT_UPGRADE, header::UPGRADE),
            (BIT_PROXY_AUTHORIZATION, header::PROXY_AUTHORIZATION),
            (BIT_PROXY_AUTHENTICATE, header::PROXY_AUTHENTICATE),
            (BIT_KEEP_ALIVE, KEEP_ALIVE),
            (BIT_PROXY_CONNECTION, PROXY_CONNECTION),
            (BIT_X_FORWARDED_PREFIX, X_FORWARDED_PREFIX_HDR),
            (BIT_X_REAL_IP, X_REAL_IP),
            (BIT_X_FORWARDED_FOR, X_FORWARDED_FOR),
            (BIT_X_FORWARDED_PROTO, X_FORWARDED_PROTO),
            (BIT_X_FORWARDED_HOST, X_FORWARDED_HOST),
            (BIT_X_FORWARDED_PORT, X_FORWARDED_PORT),
            (BIT_X_FORWARDED_SERVER, X_FORWARDED_SERVER),
            (BIT_FORWARDED, header::FORWARDED),
            (BIT_CLOSE, CLOSE_HDR),
        ] {
            if (mask & bit) != 0 {
                h.remove(name);
            }
        }
    }
    for name in extra {
        h.remove(name);
    }
}

/// The response headers an application talks to the gateway's cache with
/// (`crate::cache`: purge, tags in both spellings, the private tier).
const CACHE_CONTROL_HEADERS: [HeaderName; 4] = [
    HeaderName::from_static("x-ployrix-cache-purge"),
    HeaderName::from_static("x-cache-tags"),
    HeaderName::from_static("x-ployrix-cache-tags"),
    HeaderName::from_static("x-ployrix-cache-control"),
];

/// Removes the headers an upstream addresses to the gateway's cache from
/// a response that passes no cache (a route without a cache policy, a
/// document without a cache): they name content structure and are never
/// the client's. The cached path reads and removes them itself. One pass
/// over the names; nothing is looked up unless one is there.
pub(crate) fn strip_cache_control(h: &mut HeaderMap) {
    let mut found = 0u8;
    for name in h.keys() {
        let n = name.as_str().as_bytes();
        if n.len() < 12 || n[0] != b'x' || n[1] != b'-' {
            continue;
        }
        for (i, c) in CACHE_CONTROL_HEADERS.iter().enumerate() {
            if name == c {
                found |= 1 << i;
            }
        }
    }
    if found == 0 {
        return;
    }
    for (i, c) in CACHE_CONTROL_HEADERS.iter().enumerate() {
        if found & (1 << i) != 0 {
            h.remove(c);
        }
    }
}

/// Removes every copy of `name` the client sent, including spellings that
/// differ only in `_` or `.` for `-` (`X_Consumer_Id`): CGI, FastCGI, WSGI and
/// nginx with `underscores_in_headers` fold them, so an upstream would take
/// the forged one for the gateway's. Nothing is allocated unless such a
/// spelling is present.
pub(crate) fn strip_header(headers: &mut HeaderMap, name: &HeaderName) {
    headers.remove(name);
    let aliases: Vec<HeaderName> = headers
        .keys()
        .filter(|k| fold_eq(k.as_str(), name.as_str()))
        .cloned()
        .collect();
    for k in aliases {
        headers.remove(k);
    }
}

/// Takes `names`, headers the gateway set on the request, out of the
/// client's `Connection` header: a client that names one there would have
/// it removed as hop-by-hop before the upstream sees it.
pub(crate) fn keep_from_connection(h: &mut HeaderMap, names: &[HeaderName]) {
    let named = |t: &str| names.iter().any(|n| t.eq_ignore_ascii_case(n.as_str()));
    if !connection_tokens(h).any(named) {
        return;
    }
    let rest = connection_tokens(h)
        .filter(|t| !named(t))
        .collect::<Vec<_>>()
        .join(", ");
    match HeaderValue::try_from(rest) {
        Ok(v) if !v.is_empty() => {
            h.insert(header::CONNECTION, v);
        }
        _ => {
            h.remove(header::CONNECTION);
        }
    }
}

/// Removes hop-by-hop headers (RFC 9110 7.6.1), including any named in
/// `Connection`.
pub fn strip_hop_by_hop(h: &mut HeaderMap) {
    let mut mask = 0u32;
    for name in h.keys() {
        mask |= hop_by_hop_bit(name);
    }
    if mask == 0 {
        return;
    }
    let mut extra = Vec::new();
    if (mask & BIT_CONNECTION) != 0 {
        for t in connection_tokens(h) {
            if is_standard_hop_token(t) {
                continue;
            }
            if t.eq_ignore_ascii_case("close") {
                mask |= BIT_CLOSE;
            } else if let Ok(name) = HeaderName::from_bytes(t.as_bytes()) {
                extra.push(name);
            }
        }
    }
    remove_masked_headers(h, mask, extra);
}

/// The scheme the upstream is told in X-Forwarded-Proto: a trusted proxy's
/// own value (its first entry), otherwise this connection's.
pub(crate) fn forwarded_https(trusted: bool, incoming: &HeaderMap, tls: bool) -> bool {
    match incoming.get(X_FORWARDED_PROTO) {
        Some(v) if trusted => v
            .as_bytes()
            .split(|&b| b == b',')
            .next()
            .is_some_and(|p| p.trim_ascii().eq_ignore_ascii_case(b"https")),
        _ => tls,
    }
}

/// Sanitizes an incoming request's [`HeaderMap`] in place for forwarding
/// upstream: strips hop-by-hop headers, `Connection`-nominated headers,
/// spoofable forwarding headers, and underscore-folded forwarding aliases,
/// then asserts authoritative `X-Forwarded-*` and `X-Real-IP` headers.
pub(crate) fn prepare_upstream_headers(
    h: &mut HeaderMap,
    authority: Option<&http::uri::Authority>,
    conn: &ConnInfo,
    origin: Origin,
    upgrade: Option<&HeaderValue>,
) {
    let client = origin.ip;
    let trusted = origin.trusted;

    let mut mask = 0u32;
    let mut extra = Vec::new();
    for name in h.keys() {
        let hop = hop_by_hop_bit(name);
        if hop != 0 {
            mask |= hop;
            continue;
        }
        if *name == X_FORWARDED_PREFIX_HDR {
            mask |= BIT_X_FORWARDED_PREFIX;
        } else if *name == X_REAL_IP {
            mask |= BIT_X_REAL_IP;
        } else if !trusted {
            if *name == X_FORWARDED_FOR {
                mask |= BIT_X_FORWARDED_FOR;
            } else if *name == X_FORWARDED_PROTO {
                mask |= BIT_X_FORWARDED_PROTO;
            } else if *name == X_FORWARDED_HOST {
                mask |= BIT_X_FORWARDED_HOST;
            } else if *name == X_FORWARDED_PORT {
                mask |= BIT_X_FORWARDED_PORT;
            } else if *name == X_FORWARDED_SERVER {
                mask |= BIT_X_FORWARDED_SERVER;
            } else if *name == header::FORWARDED {
                mask |= BIT_FORWARDED;
            } else if is_forwarding_alias(name) {
                extra.push(name.clone());
            }
        } else if is_forwarding_alias(name) {
            // Spellings with `_` are never the gateway's, not even from a
            // trusted proxy: an upstream that folds them would take them for
            // the real header.
            extra.push(name.clone());
        }
    }

    let te_trailers = (mask & BIT_TE) != 0
        && h.get_all(header::TE).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
            })
        });

    let incoming_host = h.get(header::HOST).cloned();

    let peer_ip = conn.peer.ip();
    let peer = conn.peer_header();
    let chain = if trusted {
        let mut buf = String::new();
        let mut any_xff = false;
        for s in h.get_all(X_FORWARDED_FOR).iter().filter_map(readable) {
            if any_xff {
                buf.push_str(", ");
            }
            any_xff = true;
            buf.push_str(&s);
        }
        if !any_xff {
            Some(peer.clone())
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut buf, ", {peer_ip}");
            HeaderValue::try_from(buf).ok()
        }
    } else {
        Some(peer.clone())
    };

    if (mask & BIT_CONNECTION) != 0 {
        for t in connection_tokens(h) {
            if is_standard_hop_token(t) {
                continue;
            }
            if t.eq_ignore_ascii_case("close") {
                mask |= BIT_CLOSE;
            } else if let Ok(name) = HeaderName::from_bytes(t.as_bytes()) {
                extra.push(name);
            }
        }
    }

    remove_masked_headers(h, mask, extra);

    if te_trailers {
        h.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    if let Some(proto) = upgrade {
        h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        h.insert(header::UPGRADE, proto.clone());
    }
    if let Some(v) = chain {
        h.insert(X_FORWARDED_FOR, v);
    }
    // Most requests come straight from the client: the same value.
    h.insert(
        X_REAL_IP,
        if client == peer_ip {
            peer
        } else {
            ip_header(client)
        },
    );
    // Keep in step with `forwarded_https` (the cache key's scheme).
    if !(trusted && h.contains_key(X_FORWARDED_PROTO)) {
        h.insert(
            X_FORWARDED_PROTO,
            HeaderValue::from_static(if conn.tls { "https" } else { "http" }),
        );
    }
    // HTTP/2 and HTTP/3 clients name the host in `:authority` only; an
    // HTTP/1.1 upstream needs it as Host.
    let host = incoming_host.or_else(|| {
        let a = authority?;
        let v = HeaderValue::from_str(a.as_str()).ok()?;
        h.insert(header::HOST, v.clone());
        Some(v)
    });
    if !(trusted && h.contains_key(X_FORWARDED_HOST))
        && let Some(host) = host
    {
        h.insert(X_FORWARDED_HOST, host);
    }
}

#[cfg(any(feature = "hosting", test))]
pub(crate) fn upstream_headers(
    incoming: &HeaderMap,
    authority: Option<&http::uri::Authority>,
    conn: &ConnInfo,
    origin: Origin,
    upgrade: Option<&HeaderValue>,
) -> HeaderMap {
    let mut h = incoming.clone();
    prepare_upstream_headers(&mut h, authority, conn, origin, upgrade);
    h
}

/// A `respond` answer without its body where HTTP forbids one: a 204,
/// 205 or 304 never carries content (nor a length for it), and the
/// answer to a HEAD request is headers only, with the `Content-Length`
/// the GET answer has. Dropped here, before the protocol, because HTTP/3
/// sends whatever body it is given (and a stored document from an earlier
/// build may give such a status a `body`); the length is set as a header
/// because no protocol can take it from an empty body.
pub(crate) fn without_forbidden_body(mut r: Response<Body>, method: &Method) -> Response<Body> {
    if matches!(r.status().as_u16(), 204 | 205 | 304) {
        r.headers_mut().remove(header::CONTENT_LENGTH);
        *r.body_mut() = empty();
    } else if *method == Method::HEAD {
        if let Some(n) = r.body().size_hint().exact() {
            r.headers_mut()
                .entry(header::CONTENT_LENGTH)
                .or_insert_with(|| HeaderValue::from(n));
        }
        *r.body_mut() = empty();
    }
    r
}

/// The gateway's own answer with `code`. An error (4xx, 5xx) is marked:
/// [`crate::error_page::finish`] gives it the page, JSON or text the
/// client asked for before it leaves [`handle`]; the plain text body here
/// is what callers inside the gateway (and its tests) see.
pub fn status(code: StatusCode) -> Response<Body> {
    let text = code.canonical_reason().unwrap_or("Error");
    let mut r = Response::new(full(Bytes::from(format!("{} {text}\n", code.as_u16()))));
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if code.as_u16() >= 400 {
        r.extensions_mut().insert(crate::error_page::GatewayError {
            no_route: false,
            why: None,
        });
    }
    r
}

/// [`status`] with the reason people who watch requests are shown
/// ([`crate::recent`]).
pub(crate) fn status_for(code: StatusCode, why: &'static str) -> Response<Body> {
    crate::recent::because(status(code), why)
}

/// The answer to a request that could not be delivered, from the code its
/// attempt ended with ([`attempt_broken`], [`attempt_timed_out`]).
pub(crate) fn undelivered(code: StatusCode) -> Response<Body> {
    status_for(
        code,
        match code {
            StatusCode::PAYLOAD_TOO_LARGE => "body_too_large",
            StatusCode::REQUEST_TIMEOUT => "body_too_slow",
            StatusCode::BAD_REQUEST => "body_broken",
            StatusCode::GATEWAY_TIMEOUT => "upstream_timeout",
            _ => "upstream_broken",
        },
    )
}

/// The 404 for a request no route matches: always the built-in page (no
/// tenant's page answers for a host it does not own).
fn no_route() -> Response<Body> {
    let mut r = status(StatusCode::NOT_FOUND);
    r.extensions_mut().insert(crate::error_page::GatewayError {
        no_route: true,
        why: Some("no_route"),
    });
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_keys_in_the_query_are_masked_in_the_log() {
        let m: Box<[Box<str>]> = vec!["api_key".into()].into_boxed_slice();
        let t = |pq: &str, m: &[Box<str>]| logged_target(pq, m).as_str().to_owned();
        assert_eq!(t("/v1?api_key=s3cr3t&page=2", &m), "/v1?api_key=***&page=2");
        assert_eq!(t("/v1?page=2&api_key=x", &m), "/v1?page=2&api_key=***");
        assert_eq!(t("/v1?page=2", &m), "/v1?page=2");
        assert_eq!(t("/v1?xapi_key=1", &m), "/v1?xapi_key=1");
        assert_eq!(t("/v1?api_key=s3cr3t", &[]), "/v1?api_key=s3cr3t");
    }

    fn origin() -> Origin {
        Origin {
            ip: conn().peer.ip(),
            trusted: false,
        }
    }

    fn conn() -> ConnInfo {
        ConnInfo::for_tests()
    }

    #[cfg(feature = "cache")]
    #[test]
    fn only_one_spelling_of_a_host_and_port_uses_the_cache() {
        let spelled = |sent: &str, host: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_str(sent).expect("host"));
            plain_host_spelling(&h, &http::Uri::from_static("/"), host)
        };
        for (sent, host) in [
            ("h.test", "h.test"),
            ("h.test:8443", "h.test"),
            ("h.test:80", "h.test"),
            ("[::1]:8080", "[::1]"),
            ("192.0.2.1", "192.0.2.1"),
        ] {
            assert!(spelled(sent, host), "{sent}");
        }
        for (sent, host) in [
            ("H.test", "h.test"),
            ("h.TEST", "h.test"),
            ("h.test.", "h.test"),
            ("h.test.:80", "h.test"),
            ("h.test:080", "h.test"),
            ("h.test:00080", "h.test"),
            ("h.test:0", "h.test"),
            ("h.test:", "h.test"),
            ("h.testx", "h.test"),
            ("[::1]:08080", "[::1]"),
            ("[0:0:0:0:0:0:0:1]", "[::1]"),
        ] {
            assert!(!spelled(sent, host), "{sent}");
        }
        // HTTP/2: the authority stands in for a missing Host header.
        let uri = http::Uri::from_static("http://H.TEST/x");
        assert!(!plain_host_spelling(&HeaderMap::new(), &uri, "h.test"));
        let uri = http::Uri::from_static("http://h.test:8443/x");
        assert!(plain_host_spelling(&HeaderMap::new(), &uri, "h.test"));
    }

    #[test]
    fn the_caches_own_response_headers_are_removed_and_nothing_else() {
        let mut h = HeaderMap::new();
        for name in [
            "x-ployrix-cache-purge",
            "x-cache-tags",
            "x-ployrix-cache-tags",
            "x-ployrix-cache-control",
        ] {
            h.append(name, HeaderValue::from_static("post-1, /a"));
            h.append(name, HeaderValue::from_static("again"));
        }
        h.insert("x-cache", HeaderValue::from_static("upstream-hit"));
        h.insert("x-cache-tagsx", HeaderValue::from_static("kept"));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        strip_cache_control(&mut h);
        let left: Vec<&str> = h.keys().map(HeaderName::as_str).collect();
        assert_eq!(left.len(), 3, "{left:?}");
        for kept in ["x-cache", "x-cache-tagsx", "cache-control"] {
            assert!(h.contains_key(kept), "{kept}");
        }
        // The names are the cache's own.
        #[cfg(feature = "cache")]
        for name in [
            crate::cache::PURGE_HEADER,
            crate::cache::TAGS_HEADER,
            crate::cache::TAGS_HEADER_ALT,
            crate::cache::PRIVATE_HEADER,
        ] {
            assert!(CACHE_CONTROL_HEADERS.iter().any(|c| c == name), "{name}");
        }
    }

    #[test]
    fn hop_by_hop_and_spoofed_forwarding_headers_are_removed() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret"),
        );
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        h.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        h.insert("forwarded", HeaderValue::from_static("for=1.2.3.4"));
        h.insert(header::HOST, HeaderValue::from_static("a.example.com"));
        h.insert(header::TE, HeaderValue::from_static("trailers, gzip"));
        let out = upstream_headers(&h, None, &conn(), origin(), None);
        for gone in [
            "connection",
            "x-secret",
            "keep-alive",
            "transfer-encoding",
            "forwarded",
        ] {
            assert!(!out.contains_key(gone), "{gone}");
        }
        assert_eq!(out["x-forwarded-for"], "192.0.2.7");
        assert_eq!(out["x-real-ip"], "192.0.2.7");
        assert_eq!(out["x-forwarded-proto"], "https");
        assert_eq!(out["x-forwarded-host"], "a.example.com");
        assert_eq!(out["te"], "trailers");
        assert_eq!(out["host"], "a.example.com");
    }

    #[test]
    fn underscore_spellings_of_forwarding_headers_are_removed_even_from_a_trusted_proxy() {
        let mut h = HeaderMap::new();
        for n in [
            "x_real_ip",
            "x_forwarded_for",
            "x-forwarded_proto",
            "x_forwarded_host",
            "forwarded",
        ] {
            h.insert(
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_static("6.6.6.6"),
            );
        }
        h.insert("x_other", HeaderValue::from_static("kept"));
        for trusted in [false, true] {
            let o = Origin {
                trusted,
                ..origin()
            };
            let out = upstream_headers(&h, None, &conn(), o, None);
            for n in out.keys() {
                assert!(
                    !(n.as_str().contains('_') && n.as_str() != "x_other"),
                    "{n} (trusted: {trusted})"
                );
            }
            assert_eq!(out["x_other"], "kept");
            assert_ne!(out["x-real-ip"], "6.6.6.6");
        }
        assert!(fold_eq("x_real_ip", "x-real-ip"));
        assert!(!fold_eq("x_real_ipp", "x-real-ip"));
    }

    #[test]
    fn a_trusted_proxys_forwarding_headers_are_kept_but_not_its_prefix_or_real_ip() {
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("203.0.113.1"));
        h.append("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        h.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        h.insert("x-forwarded-host", HeaderValue::from_static("b.example"));
        h.insert("x-forwarded-prefix", HeaderValue::from_static("/spoof"));
        h.insert("x-real-ip", HeaderValue::from_static("10.9.9.9"));
        h.insert(header::CONNECTION, HeaderValue::from_static("X-Drop"));
        h.insert("x-drop", HeaderValue::from_static("1"));
        h.append("accept", HeaderValue::from_static("a"));
        h.append("accept", HeaderValue::from_static("b"));
        h.insert(header::HOST, HeaderValue::from_static("a.example.com"));
        let trusted = Origin {
            ip: "203.0.113.1".parse().expect("ip"),
            trusted: true,
        };
        let out = upstream_headers(&h, None, &conn(), trusted, None);
        assert_eq!(
            out["x-forwarded-for"],
            "203.0.113.1, 198.51.100.2, 192.0.2.7"
        );
        assert_eq!(out["x-forwarded-proto"], "http");
        assert_eq!(out["x-forwarded-host"], "b.example");
        assert_eq!(out["x-real-ip"], "203.0.113.1");
        assert!(!out.contains_key("x-forwarded-prefix"));
        assert!(!out.contains_key("x-drop"));
        assert!(!out.contains_key("connection"));
        let accept: Vec<_> = out.get_all("accept").iter().collect();
        assert_eq!(accept, ["a", "b"]);
        // The same from an untrusted peer: every forwarding header is the
        // gateway's own.
        let out = upstream_headers(&h, None, &conn(), origin(), None);
        assert_eq!(out["x-forwarded-for"], "192.0.2.7");
        assert_eq!(out["x-forwarded-proto"], "https");
        assert_eq!(out["x-forwarded-host"], "a.example.com");
        assert_eq!(out.get_all("x-forwarded-for").iter().count(), 1);
    }

    #[test]
    fn upgrade_headers_survive_only_for_upgrades() {
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let up = HeaderValue::from_static("websocket");
        let out = upstream_headers(&h, None, &conn(), origin(), Some(&up));
        assert_eq!(out["connection"], "upgrade");
        assert_eq!(out["upgrade"], "websocket");
        let out = upstream_headers(&h, None, &conn(), origin(), None);
        assert!(!out.contains_key("upgrade"));
    }

    #[test]
    fn upgrade_detection_needs_connection_token() {
        let req = |conn: &str| {
            Request::builder()
                .header(header::CONNECTION, conn)
                .header(header::UPGRADE, "websocket")
                .body(())
                .expect("req")
        };
        assert!(upgrade_protocol(&req("keep-alive, Upgrade")).is_some());
        assert!(upgrade_protocol(&req("keep-alive")).is_none());
    }

    #[test]
    fn the_forwarded_scheme_is_the_connections_unless_a_trusted_proxy_says() {
        let mut h = HeaderMap::new();
        assert!(forwarded_https(true, &h, true));
        assert!(!forwarded_https(true, &h, false));
        h.insert(X_FORWARDED_PROTO, HeaderValue::from_static("HTTPS, http"));
        assert!(
            forwarded_https(true, &h, false),
            "a trusted proxy's first entry"
        );
        assert!(
            !forwarded_https(false, &h, false),
            "an untrusted client's is ignored"
        );
        h.insert(X_FORWARDED_PROTO, HeaderValue::from_static("http"));
        assert!(!forwarded_https(true, &h, true));
    }

    fn reference_upstream_headers(
        incoming: &HeaderMap,
        authority: Option<&http::uri::Authority>,
        conn: &ConnInfo,
        origin: Origin,
        upgrade: Option<&HeaderValue>,
    ) -> HeaderMap {
        let client = origin.ip;
        let te_trailers = incoming.get_all(header::TE).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
            })
        });
        let trusted = origin.trusted;
        let listed: Vec<HeaderName> = connection_tokens(incoming)
            .filter_map(|t| HeaderName::from_bytes(t.as_bytes()).ok())
            .collect();
        let mut h = HeaderMap::with_capacity(incoming.keys_len() + 4);
        for (name, value) in incoming {
            let spoofable = CLIENT_FORWARDING_HEADERS.contains(&name.as_str())
                && (!trusted || name.as_str() == X_FORWARDED_PREFIX || *name == X_REAL_IP);
            let spoofable = spoofable || is_forwarding_alias(name);
            if !(spoofable || hop_by_hop_bit(name) != 0 || listed.contains(name)) {
                h.append(name.clone(), value.clone());
            }
        }
        let forwarded_for: Vec<String> = if trusted {
            incoming
                .get_all(X_FORWARDED_FOR)
                .iter()
                .filter_map(readable)
                .map(|v| v.into_owned())
                .collect()
        } else {
            Vec::new()
        };
        if te_trailers {
            h.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        if let Some(proto) = upgrade {
            h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            h.insert(header::UPGRADE, proto.clone());
        }
        let peer_ip = conn.peer.ip();
        let peer = conn.peer_header();
        let chain = if forwarded_for.is_empty() {
            Some(peer.clone())
        } else {
            HeaderValue::try_from(format!("{}, {peer_ip}", forwarded_for.join(", "))).ok()
        };
        if let Some(v) = chain {
            h.insert(X_FORWARDED_FOR, v);
        }
        h.insert(
            X_REAL_IP,
            if client == peer_ip {
                peer
            } else {
                ip_header(client)
            },
        );
        if !(trusted && h.contains_key(X_FORWARDED_PROTO)) {
            h.insert(
                X_FORWARDED_PROTO,
                HeaderValue::from_static(if conn.tls { "https" } else { "http" }),
            );
        }
        let host = incoming.get(header::HOST).cloned().or_else(|| {
            let a = authority?;
            let v = HeaderValue::from_str(a.as_str()).ok()?;
            h.insert(header::HOST, v.clone());
            Some(v)
        });
        if !(trusted && h.contains_key(X_FORWARDED_HOST))
            && let Some(host) = host
        {
            h.insert(X_FORWARDED_HOST, host);
        }
        h
    }

    proptest::proptest! {
        #[test]
        fn inplace_prepare_upstream_headers_matches_reference(
            entries in proptest::collection::vec(
                (
                    proptest::sample::select(vec![
                        "host",
                        "connection",
                        "keep-alive",
                        "close",
                        "te",
                        "trailer",
                        "transfer-encoding",
                        "upgrade",
                        "proxy-connection",
                        "proxy-authorization",
                        "x-forwarded-for",
                        "x-forwarded-proto",
                        "x-forwarded-host",
                        "x-forwarded-port",
                        "x-forwarded-server",
                        "x-forwarded-prefix",
                        "x-real-ip",
                        "forwarded",
                        "x_forwarded_for",
                        "x_real_ip",
                        "x-forwarded_proto",
                        "x_custom",
                        "x-secret",
                        "accept",
                    ]),
                    proptest::sample::select(vec![
                        "",
                        "a.example.com",
                        "keep-alive",
                        "close",
                        "keep-alive, x-secret, close",
                        "Upgrade",
                        "trailers, gzip",
                        "gzip",
                        "203.0.113.1",
                        "198.51.100.2",
                        "http",
                        "https",
                        "websocket",
                        "text/html",
                    ]),
                ),
                0..16,
            ),
            trusted in proptest::bool::ANY,
            tls in proptest::bool::ANY,
            has_authority in proptest::bool::ANY,
            has_upgrade in proptest::bool::ANY,
        ) {
            let mut h = HeaderMap::new();
            for (k, v) in entries {
                h.append(
                    HeaderName::from_bytes(k.as_bytes()).expect("name"),
                    HeaderValue::from_str(v).expect("val"),
                );
            }
            let mut c = conn();
            c.tls = tls;
            let o = Origin {
                ip: if trusted {
                    "203.0.113.9".parse().expect("ip")
                } else {
                    c.peer.ip()
                },
                trusted,
            };
            let auth = has_authority.then(|| http::uri::Authority::from_static("auth.example.com:8443"));
            let up = has_upgrade.then(|| HeaderValue::from_static("websocket"));

            let expected = reference_upstream_headers(&h, auth.as_ref(), &c, o, up.as_ref());
            let mut actual = h;
            prepare_upstream_headers(&mut actual, auth.as_ref(), &c, o, up.as_ref());

            proptest::prop_assert_eq!(actual.len(), expected.len());
            for key in expected.keys() {
                let exp_vals: Vec<_> = expected.get_all(key).iter().collect();
                let act_vals: Vec<_> = actual.get_all(key).iter().collect();
                proptest::prop_assert_eq!(act_vals, exp_vals, "mismatch on header {}", key);
            }
        }
    }
}
