//! The flat path: a plain forward served by one function. On wherever
//! the gateway's own loop is (`GATEWAY_HTTP1_FLAT=0` turns it off, as
//! does turning the loop off with `GATEWAY_HTTP1_FAST=0`).
//!
//! A request the gateway's own loop (`crate::http1_server`) parsed goes
//! through seven nested calls before its upstream is asked
//! (`crate::proxy`), each an `async fn` whose state holds the next one's.
//! For the commonest request none of them ever waits: a `GET` or `HEAD`
//! without a body, on a route that only forwards, to an HTTP/1.1 upstream
//! with a kept connection. That request is decided on by [`claim`], which
//! never waits and sets nothing up, and then served by [`serve_claimed`]
//! in one function that waits once, for the upstream's response head; the
//! loop sends the response as it sends every other.
//!
//! It decides nothing itself. Every check, limit, header rule, count and
//! log line is a function of `crate::proxy` that the nested path calls
//! too, in the same order; the response goes out through the same body
//! wrappers and the same writer (`crate::http1_server::exchange`), so
//! what a body holds until it is sent, and when it lets go, is unchanged.
//!
//! Whatever is not that request falls back:
//! - a request of another shape (a body, an upgrade), or on a route or
//!   to an upstream this path does not serve, is never taken: [`claim`]
//!   says so before anything had an effect or was allocated, and the
//!   loop hands the request to its handler. A connection whose requests
//!   keep being of that kind stops asking for a while ([`BackOff`]);
//! - once the route was entered (a rate-limit token may be spent), there
//!   is no going back: a refusal is answered here with the nested path's
//!   own answer, and a first attempt that cannot be made here (the
//!   upstream's limit is full, no target, no kept connection) is handed
//!   to [`crate::proxy::forward`] with what was already taken for it. So
//!   is a request that was lost with the kept connection it was sent on
//!   ([`NoAnswer`]): connecting is `forward`'s, and so is another target.

use crate::balancer::{Attempt, HashKey, Sent, Tried};
use crate::client::{NoAnswer, ProxyClient, RawLease, empty, goes_again};
use crate::conn_watch::ConnWatch;
use crate::http1_server::client_gone;
use crate::metrics::UpstreamError;
use crate::park::ParkIo;
use crate::proxy::{self, ConnInfo, Lost, Resume};
use crate::router::Action;
use crate::snapshot::{Snapshot, UpstreamRt};
use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Instant;
use tokio::io::AsyncRead;

/// Whether new gateways use the flat path: they do, unless the process
/// was started with `GATEWAY_HTTP1_FLAT=0` (or `false`), or without the
/// loop the path is part of (`GATEWAY_HTTP1_FAST=0`).
pub(crate) fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        switched_on(
            crate::http1_server::enabled(),
            std::env::var("GATEWAY_HTTP1_FLAT").ok().as_deref(),
        )
    })
}

/// [`enabled`] for a loop that is on or off and a value of
/// `GATEWAY_HTTP1_FLAT`.
fn switched_on(own_loop: bool, var: Option<&str>) -> bool {
    own_loop && !matches!(var, Some("0" | "false"))
}

/// Whether `req` can be one for this path at all, by what it is alone:
/// without a body and of the shape the gateway's own upstream exchange
/// sends (`H1Pool::request_upstream_at` asks the same of the request it
/// sends; nothing between here and there adds what `sends` refuses), and
/// not traced (a traced request gets a span and trace headers of its
/// own).
#[inline]
fn shape_ok(req: &Request<Bytes>) -> bool {
    if !req.body().is_empty() || !crate::http1_upstream::sends(req) {
        return false;
    }
    #[cfg(feature = "otel")]
    if crate::otel::enabled() {
        return false;
    }
    true
}

/// When a connection stops asking whether its requests are for the flat
/// path. A connection whose requests go to routes the path does not
/// serve (a cached site, say) would pay for the question with every
/// request and never get anything for it: after [`BackOff::AFTER`]
/// requests in a row that were not the path's by their route, the next
/// ones are not asked about, twice as many each time it happens again,
/// up to [`BackOff::MOST`]. The first request that is the path's starts
/// it over.
///
/// Not asking is always right: the handler serves every request, the
/// same way. A request that is not the path's by its shape alone (a
/// body, an upgrade) says nothing about the connection's routes and is
/// not counted. A new configuration is noticed when the connection asks
/// again, at most [`BackOff::MOST`] requests later.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BackOff {
    /// Requests in a row that were not the path's by their route.
    misses: u8,
    /// Requests still to be passed by.
    skip: u8,
    /// How many were passed by the last time.
    span: u8,
}

impl BackOff {
    const AFTER: u8 = 2;
    const MOST: u8 = 64;

    /// Whether the next request is asked about.
    #[inline]
    pub(crate) fn asks(&mut self) -> bool {
        if self.skip == 0 {
            return true;
        }
        self.skip -= 1;
        false
    }

    /// A request was not the path's, by its route or its upstream.
    #[inline]
    pub(crate) fn missed(&mut self) {
        self.misses = self.misses.saturating_add(1);
        if self.misses >= Self::AFTER {
            self.span = match self.span {
                0 => Self::AFTER,
                n => n.saturating_mul(2).min(Self::MOST),
            };
            self.skip = self.span;
        }
    }

    /// A request was the path's.
    #[inline]
    pub(crate) fn served(&mut self) {
        *self = Self::default();
    }
}

/// What the flat path needs of a client connection whose loop sends
/// bodies of type `B`.
#[derive(Debug)]
pub(crate) struct Ctx<'a, B> {
    pub(crate) info: &'a Arc<ConnInfo>,
    pub(crate) snapshot: &'a ArcSwap<Snapshot>,
    /// The connection's deadlines, when it has any.
    pub(crate) watch: Option<&'a Arc<ConnWatch>>,
    /// The `Alt-Svc` value of a connection whose listener serves HTTP/3.
    pub(crate) alt_svc: Option<&'a HeaderValue>,
    /// Requests whose upstream was asked here.
    pub(crate) served: &'a crate::metrics::ShardedCounter,
    /// What the loop's handler does to an answer before it is sent
    /// (`server::plain_answer`).
    pub(crate) answer: Answer<B>,
}

/// An answer as the loop sends it, made of the chain's: its body watched
/// for the connection's deadlines, `Alt-Svc` added.
pub(crate) type Answer<B> = fn(
    Response<crate::client::Body>,
    Option<crate::conn_watch::Busy>,
    Option<&HeaderValue>,
) -> Response<B>;

/// What [`claim`] found a request to be.
// `Mine` is the common answer and is moved once, into the request's
// state: a box would be an allocation for every request.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Claimed<'s> {
    /// Not of the path's shape (a body, an upgrade, a traced request).
    Shape,
    /// Of its shape, but on a route or to an upstream it does not serve,
    /// or a request the handler refuses or answers itself.
    Route,
    /// The path's: [`serve_claimed`] answers it.
    Mine(Claim<'s>),
}

/// A request that is the flat path's, with what was found out about it:
/// nothing is looked up twice. Holds the client's request slot; dropped
/// unserved, it gives the slot back and nothing else was done.
pub(crate) struct Claim<'s> {
    route: &'s Arc<crate::router::CompiledRoute>,
    upstream: &'s Arc<str>,
    resolved: Option<&'s Arc<UpstreamRt>>,
    fallback: Option<&'s Arc<UpstreamRt>>,
    rewrite: Option<&'s crate::router::Rewrite>,
    up: &'s Arc<UpstreamRt>,
    ask: crate::error_page::Ask,
    id: proxy::Identity,
    slot: Option<crate::limits::Slot>,
    started: Instant,
}

/// Whose request `req` is. Never waits, allocates nothing for a request
/// that is not the path's, and nothing down to the last step (the
/// client's request slot, held by the claim) has an effect: a request
/// that is not claimed goes to the handler as if nobody had looked.
///
/// The steps are the first ones of `proxy::handle_ref` and what it calls,
/// by the same functions.
pub(crate) fn claim<'s>(
    req: &Request<Bytes>,
    conn: &Arc<ConnInfo>,
    snap: &'s Snapshot,
) -> Claimed<'s> {
    if !shape_ok(req) {
        return Claimed::Shape;
    }
    let started = Instant::now();
    // `handle_ref`.
    let (ask, multi_host) = crate::error_page::Ask::of_checked(req);
    let parsed_host = proxy::asked_host(&ask, multi_host);
    // `route_and_forward`. A request it refuses or answers itself (an
    // ACME challenge, no route) is the nested path's to answer.
    let Ok((table, host)) = proxy::pre_route(req, parsed_host.as_deref(), conn, snap) else {
        return Claimed::Route;
    };
    if proxy::challenge_token(req, conn).is_some() {
        return Claimed::Route;
    }
    let Some(route) = table.router.find(
        host,
        req.method(),
        req.uri().path(),
        req.uri().query(),
        req.headers(),
    ) else {
        return Claimed::Route;
    };
    // Asked again here although `flat_ok` implies it: a check that waits
    // must never be skipped.
    if !route.flat_ok
        || route
            .middlewares
            .as_deref()
            .is_some_and(|m| m.has_async_checks())
    {
        return Claimed::Route;
    }
    let Action::Forward {
        upstream,
        resolved,
        fallback,
        rewrite,
        retry: None,
        mirror: None,
        behind: _,
    } = &*route.action
    else {
        return Claimed::Route;
    };
    // `execute`. An upstream that is not there is its 502.
    let up = proxy::serving_upstream(snap, upstream, resolved.as_ref(), fallback.as_ref(), true);
    let Some(up) = up.filter(|up| upstream_ok(up)) else {
        return Claimed::Route;
    };
    let id = proxy::identify(req, Some(host), conn, snap, started);
    // The per-client request limit; over it, the nested path answers 429
    // (and counts it, once).
    let Ok(slot) = conn
        .on
        .requests
        .acquire(id.client, snap.limits.effective_max_requests_per_client())
    else {
        return Claimed::Route;
    };
    drop(parsed_host);
    Claimed::Mine(Claim {
        route,
        upstream,
        resolved: resolved.as_ref(),
        fallback: fallback.as_ref(),
        rewrite: rewrite.as_ref(),
        up,
        ask,
        id,
        slot,
        started,
    })
}

/// Whether `up` is an upstream the flat path asks itself: HTTP/1.1 over
/// the pool the gateway's own exchange uses, with no visitor's target to
/// keep (`sticky`). (A watch on the response
/// body, `response_body_idle`, is no obstacle: the body is wrapped by the
/// same `proxy::accepted` as on the nested path.)
fn upstream_ok(up: &UpstreamRt) -> bool {
    matches!(up.client, ProxyClient::Http1(_)) && !up.h2 && up.sticky.is_none()
}

/// `fut`'s output, or `None` when the client went away first.
fn unless_gone<'a, IO, F>(
    io: &'a mut IO,
    buf: &'a mut BytesMut,
    mut fut: Pin<&'a mut F>,
) -> impl Future<Output = Option<F::Output>> + 'a
where
    IO: AsyncRead + Unpin + ParkIo,
    F: Future,
{
    poll_fn(move |cx| {
        if let Poll::Ready(v) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if client_gone(io, buf, cx) {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
}

/// What could be had for the first attempt without waiting.
enum First {
    /// The upstream's place, a target and a kept connection to it.
    Mine(Option<crate::overload::Permit>, Attempt, RawLease),
    /// Something has to be waited for, or there is nothing to try:
    /// [`proxy::forward`] goes on with what was taken (`None`: nothing).
    Chain(Option<Box<Resume>>),
}

/// The first steps of [`proxy::forward`]'s first round, in its order,
/// each only as far as it goes without waiting.
fn first_attempt(up: &UpstreamRt, key: HashKey, now: Instant, total: Option<Instant>) -> First {
    // An upstream chosen after a wait may be one this path does not ask
    // itself: all of the forward is `forward`'s then.
    if !upstream_ok(up) {
        return First::Chain(None);
    }
    let place = match &up.gate {
        None => None,
        Some(g) => match g.try_enter() {
            Some(p) => Some(p),
            // Full: the wait in the queue is `forward`'s.
            None => return First::Chain(None),
        },
    };
    let rest = |place, attempt| {
        First::Chain(Some(Box::new(Resume {
            place,
            attempt,
            lost: None,
        })))
    };
    if total.is_some_and(|t| now >= t) {
        return rest(place, None);
    }
    let Some(attempt) = up.balancer.pick(key, &Tried::default()) else {
        return rest(place, None);
    };
    if !attempt.has_authority() {
        return rest(place, Some(attempt));
    }
    match up.client.lease(&attempt.address, now) {
        Some(lease) => First::Mine(place, attempt, lease),
        // No kept connection: connecting is `forward`'s.
        None => rest(place, Some(attempt)),
    }
}

/// The answer to a request [`claim`] took, as the loop's handler would
/// hand it to the loop; `None` when the client went away first. From its
/// first step on the request has effects (a rate-limit token may be
/// spent), so whatever happens is answered here: a refusal with the
/// nested path's own answer, and a first attempt that cannot be made
/// here by [`proxy::forward`].
///
/// The steps and their order are those of `proxy::handle_ref` and what it
/// calls; the names in the comments are the functions that take each step
/// on the nested path.
#[allow(clippy::too_many_lines)]
pub(crate) async fn serve_claimed<'s, IO, B>(
    io: &mut IO,
    buf: &mut BytesMut,
    mut req: Request<Bytes>,
    claim: Claim<'s>,
    ctx: &Ctx<'_, B>,
    snap: &'s Snapshot,
) -> Option<Response<B>>
where
    IO: AsyncRead + Unpin + ParkIo,
{
    let conn = ctx.info;
    let Claim {
        route,
        upstream,
        resolved,
        fallback,
        rewrite,
        mut up,
        ask,
        id,
        mut slot,
        started,
    } = claim;
    let mw = route.middlewares.as_deref();
    // ---- From here the request is answered here.
    let busy = ctx.watch.map(ConnWatch::request);
    let origin = id.origin();
    let head = req.method() == Method::HEAD;
    let https = proxy::route_https(route, origin, req.headers(), conn);
    let cors = crate::cors::ask(route, req.headers());
    let mut answer: proxy::Outcome<'_> = 'route: {
        // `on_route`.
        // The host is for redirects, which do not get here (`flat_ok`).
        let entered = match proxy::route_entry(&mut req, conn, origin.ip, snap, route, "") {
            Ok(entered) => entered,
            Err(resp) => break 'route proxy::refusal(resp, route),
        };
        let mut queued = false;
        let route_place = match &route.gate {
            None => None,
            Some(g) => {
                let place = match g.try_enter() {
                    Some(p) => Ok(p),
                    // Full: into the queue (which looks once more first).
                    None => {
                        queued = true;
                        let mut wait = Box::pin(g.enter());
                        match unless_gone(io, buf, wait.as_mut()).await {
                            Some(place) => place,
                            None => return None,
                        }
                    }
                };
                match place {
                    Ok(p) => Some(p),
                    Err(why) => {
                        break 'route proxy::refusal(
                            proxy::route_gate_refused(conn, g, why),
                            route,
                        );
                    }
                }
            }
        };
        let tenant = match proxy::tenant_place(route, conn) {
            Ok(p) => p,
            Err(resp) => break 'route proxy::refusal(resp, route),
        };
        let held = (route_place, tenant);
        // `execute` chooses the upstream here, after the wait for a place.
        // The choice above was made before it: targets may have gone or
        // come back while the request was queued, so it is made again, and
        // answered as `execute` answers when the upstream is not there.
        if queued {
            match proxy::serving_upstream(snap, upstream, resolved, fallback, true) {
                Some(again) => up = again,
                None => {
                    break 'route proxy::leave_route(
                        (
                            proxy::status(StatusCode::BAD_GATEWAY),
                            Some(route.id.clone()),
                            None,
                            None,
                            Some(&route.metrics),
                        ),
                        &entered,
                        held,
                    );
                }
            }
        }
        // `forward`.
        let (resp, target) = 'forward: {
            let limits = proxy::body_limits(snap, route.max_body);
            let pq = match proxy::upstream_path(req.uri(), rewrite) {
                Ok(pq) => pq,
                Err(resp) => break 'forward (resp, None),
            };
            let forward_start = Instant::now();
            let (header_timeout, total) = proxy::deadlines(up, None, forward_start);
            let key = up.balancer.key(origin.ip, req.headers(), req.uri());
            let (place, mut attempt, mut lease) = match first_attempt(up, key, forward_start, total)
            {
                First::Mine(place, attempt, lease) => (place, attempt, lease),
                First::Chain(resume) => {
                    // The request is as `on_route` would hand it on.
                    let mut rest = Box::pin(proxy::forward(
                        req.map(|_| empty()),
                        conn,
                        origin,
                        &mut slot,
                        up,
                        rewrite,
                        None,
                        mw,
                        limits,
                        proxy::tunnel_idle(snap),
                        resume,
                    ));
                    match unless_gone(io, buf, rest.as_mut()).await {
                        Some(answer) => break 'forward answer,
                        None => return None,
                    }
                }
            };
            ctx.served.inc();
            let (mut parts, _) = req.into_parts();
            let mut headers = std::mem::take(&mut parts.headers);
            proxy::upstream_request_headers(
                &mut headers,
                parts.uri.authority(),
                conn,
                origin,
                None,
                rewrite,
                mw,
            );
            let mut sending = Request::new(());
            *sending.method_mut() = parts.method;
            *sending.uri_mut() = proxy::origin_form(&pq);
            *sending.version_mut() = parts.version;
            *sending.headers_mut() = headers;
            if !crate::http1_upstream::sends(&sending) {
                // Not reachable: the request was of that shape, and
                // neither the forwarding headers nor a flat route's header
                // rules (`CompiledMiddlewares::flat_ok`) add what `sends`
                // refuses. Should that ever change, the request is not
                // sent by an exchange that would misframe it.
                tracing::error!(route = %route.id, "a flat request lost its shape; not sent");
                break 'forward (proxy::status(StatusCode::INTERNAL_SERVER_ERROR), None);
            }
            lease.encode(&sending);
            drop(sending);
            // The upstream's answer, within its timeouts, for as long as
            // the client is there. A client that leaves, a timeout or an
            // error ends the wait; the connection, not given back, closes.
            let nothing_sent = crate::limits::BodyState::default();
            let result = {
                let trip = std::pin::pin!(lease.round_trip(head));
                let waited = std::pin::pin!(proxy::await_response(
                    trip,
                    conn,
                    forward_start,
                    header_timeout,
                    limits.idle,
                    &nothing_sent,
                    true,
                    total,
                ));
                unless_gone(io, buf, waited).await
            };
            // (`None`: the client left.)
            let result = result?;
            let addr = attempt.address.clone();
            match result {
                Ok(Ok(upstream_head)) => {
                    let resp = lease.into_response(upstream_head);
                    attempt.answered(resp.status(), Sent::NoBody);
                    (
                        proxy::accepted(resp, parts.version, attempt, up, place, None),
                        Some(addr),
                    )
                }
                Ok(Err(NoAnswer { unheard, source })) => {
                    // The connection was a kept one, and the request is a
                    // `GET` or a `HEAD`: it may be repeated.
                    if let Some(again) = unheard.then(|| lease.request_again()).flatten() {
                        goes_again(&addr, &source);
                        let since = forward_start;
                        let resume = Box::new(Resume {
                            place,
                            attempt: Some(attempt),
                            lost: Some(Lost { key, since }),
                        });
                        // Its path and headers are the upstream's already.
                        // (Who asks and the limits are looked up again: those
                        // who wait for an answer need not hold them.)
                        let mut rest = Box::pin(proxy::forward(
                            again,
                            conn,
                            id.origin(),
                            &mut slot,
                            up,
                            None,
                            None,
                            None,
                            proxy::body_limits(snap, route.max_body),
                            proxy::tunnel_idle(snap),
                            Some(resume),
                        ));
                        match unless_gone(io, buf, rest.as_mut()).await {
                            Some(answer) => break 'forward answer,
                            None => return None,
                        }
                    }
                    let code = proxy::attempt_broken(up, &mut attempt, nothing_sent.get(), true);
                    tracing::debug!(upstream = %up.id, target = %addr, error = %source, status = code.as_u16(), "upstream request failed");
                    (proxy::undelivered(code), Some(addr))
                }
                Err(()) => {
                    let kind = if total.is_some_and(|t| Instant::now() >= t) {
                        UpstreamError::TotalTimeout
                    } else {
                        UpstreamError::Timeout
                    };
                    // (Asked at once, it had all of either time.)
                    let code = proxy::attempt_timed_out(up, &mut attempt, kind, true);
                    (proxy::undelivered(code), Some(addr))
                }
            }
        };
        // `execute`, `act`, `on_route`.
        let (mut resp, upstream, target) =
            proxy::forwarded(resp, target, up, mw, head, entered.shape);
        // A flat route has no cache: what the upstream says to one goes
        // no further (as `act` does for a route without one).
        proxy::strip_cache_control(resp.headers_mut());
        proxy::leave_route(
            (
                resp,
                Some(route.id.clone()),
                upstream,
                target,
                Some(&route.metrics),
            ),
            &entered,
            held,
        )
    };
    // `route_and_forward`, `handle_ref`.
    proxy::route_tail(&mut answer.0, route, https, cors);
    proxy::hold_slot(&mut answer.0, slot);
    let resp = proxy::conclude(
        answer,
        &ask,
        id,
        conn,
        snap,
        started,
        #[cfg(feature = "otel")]
        None,
    );
    // `server::handle_plain_request`. The loop lets go of the
    // configuration when it has this, before it sends it, as when
    // `handle_ref` returns.
    Some((ctx.answer)(resp, busy, ctx.alt_svc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(listener: &tokio::net::TcpListener) -> Arc<ConnInfo> {
        Arc::new(ConnInfo {
            peer: listener.local_addr().expect("addr"),
            tls: false,
            ..ConnInfo::for_tests()
        })
    }

    fn plain() -> Request<Bytes> {
        let mut req = Request::new(Bytes::new());
        req.headers_mut()
            .insert(http::header::HOST, HeaderValue::from_static("h.test"));
        req
    }

    fn body_as_it_is(
        resp: Response<crate::client::Body>,
        _: Option<crate::conn_watch::Busy>,
        _: Option<&HeaderValue>,
    ) -> Response<crate::client::Body> {
        resp
    }

    /// The point of the path: what a request keeps while it is served is
    /// small. (The nested path's future is several times this.)
    #[tokio::test]
    async fn the_state_of_a_request_is_small() {
        use serde_json::json;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut io, _) = listener.accept().await.expect("accept");
        let info = conn(&listener);
        // Without a listener table the request is nobody's here.
        let empty = Snapshot::empty();
        assert!(matches!(claim(&plain(), &info, &empty), Claimed::Route));
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        let cfg = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes())
            .expect("a valid document");
        let gw = crate::control::Gateway::new(None);
        gw.apply(cfg).await.expect("applied");
        let snap = gw.snapshot();
        let snapshot = ArcSwap::from_pointee(Snapshot::empty());
        let served = crate::metrics::ShardedCounter::default();
        let ctx = Ctx {
            info: &info,
            snapshot: &snapshot,
            watch: None,
            alt_svc: None,
            served: &served,
            answer: body_as_it_is,
        };
        let Claimed::Mine(claimed) = claim(&plain(), &info, &snap) else {
            panic!("a plain forward is the path's");
        };
        let mut buf = BytesMut::new();
        let fut = serve_claimed(&mut io, &mut buf, plain(), claimed, &ctx, &snap);
        let size = std::mem::size_of_val(&fut);
        println!("flat request future: {size} bytes");
        // (An unoptimized build keeps a place for every moved value.)
        assert!(size <= 4096, "{size} bytes");
    }

    /// When a connection stops asking, and when it asks again.
    #[test]
    fn a_connection_backs_off_from_routes_that_are_not_flat() {
        let mut b = BackOff::default();
        // One miss alone changes nothing.
        assert!(b.asks());
        b.missed();
        assert!(b.asks());
        // The second in a row: the next two requests are passed by.
        b.missed();
        assert_eq!([b.asks(), b.asks(), b.asks()], [false, false, true]);
        // Still not the path's: twice as many each time, up to the most.
        let mut spans = Vec::new();
        for _ in 0..8 {
            b.missed();
            let mut passed = 0;
            while !b.asks() {
                passed += 1;
            }
            spans.push(passed);
        }
        assert_eq!(spans, [4, 8, 16, 32, 64, 64, 64, 64]);
        // The first request that is the path's starts it over.
        b.served();
        assert!(b.asks());
        b.missed();
        assert!(b.asks(), "one miss after a hit changes nothing");
        b.missed();
        assert_eq!([b.asks(), b.asks(), b.asks()], [false, false, true]);
        // A hit between two misses: they are not in a row.
        let mut b = BackOff::default();
        for _ in 0..10 {
            b.missed();
            assert!(b.asks());
            b.served();
            assert!(b.asks());
        }
        // Three bytes of a connection's state.
        assert_eq!(std::mem::size_of::<BackOff>(), 3);
    }

    #[test]
    fn the_switch_is_on_unless_turned_off() {
        // On by default, wherever the loop is.
        assert!(switched_on(true, None));
        assert!(switched_on(true, Some("1")));
        assert!(switched_on(true, Some("true")));
        assert!(switched_on(true, Some("")));
        // Turned off by its own variable.
        assert!(!switched_on(true, Some("0")));
        assert!(!switched_on(true, Some("false")));
        // Never without the loop, whatever its own variable says.
        for var in [None, Some("1"), Some("true"), Some("0")] {
            assert!(!switched_on(false, var), "{var:?}");
        }
    }

    #[test]
    fn only_a_request_of_the_paths_shape_is_looked_at() {
        assert!(shape_ok(&plain()));
        let mut head = plain();
        *head.method_mut() = Method::HEAD;
        assert!(shape_ok(&head));
        let mut body = plain();
        *body.body_mut() = Bytes::from_static(b"abc");
        assert!(!shape_ok(&body));
        let mut upgrade = plain();
        upgrade
            .headers_mut()
            .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(!shape_ok(&upgrade));
        let mut connect = plain();
        *connect.method_mut() = Method::CONNECT;
        assert!(!shape_ok(&connect));
        // Such a request is told apart from one on a route that is not
        // the path's: it says nothing about the connection's routes.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let info = Arc::new(ConnInfo {
            peer: listener.local_addr().expect("addr"),
            tls: false,
            ..ConnInfo::for_tests()
        });
        let empty = Snapshot::empty();
        assert!(matches!(claim(&body, &info, &empty), Claimed::Shape));
        assert!(matches!(claim(&plain(), &info, &empty), Claimed::Route));
    }

    /// Which routes the flat path takes: a plain forward and nothing
    /// else. One route per feature that is not its to serve.
    #[tokio::test]
    async fn only_a_plain_forward_is_a_flat_route() {
        use serde_json::json;
        let forward = json!({"type": "forward", "upstream": "u"});
        let root = std::env::temp_dir();
        // (path, flat, what makes the route what it is)
        // (Not changed in a build without the features below.)
        #[allow(unused_mut)]
        let mut cases = vec![
            ("plain", true, json!({})),
            (
                "rewritten",
                true,
                json!({"action": {"type": "forward", "upstream": "u",
                "rewrite": {"type": "replace_prefix", "with": "/"}}}),
            ),
            (
                "sync-rules",
                true,
                json!({"middlewares": {
                "ip_allowlist": ["127.0.0.0/8"],
                "request_headers": {"x-added": "yes", "x-gone": ""},
                "response_headers": {"x-route": "r"},
                "security_headers": {"profile": "strict"}}}),
            ),
            ("retry", false, json!({"retry": {"attempts": 2}})),
            (
                "mirror",
                false,
                json!({"mirror": {"upstream": "shadow", "percent": 10}}),
            ),
            (
                "browser-cache",
                false,
                json!({"middlewares": {"browser_cache": {"preset": "static"}}}),
            ),
            (
                "errors",
                false,
                json!({"middlewares": {"errors": {"pages": {"5xx": "<p>down</p>"}}}}),
            ),
            (
                "basic-auth",
                false,
                json!({"middlewares": {"basic_auth": [{"username": "ops",
                "hash": "$2b$04$abcdefghijklmnopqrstuuBjQ4lqk0bSEUkWZp8bzVHtwxLBGZk1e"}]}}),
            ),
            (
                "respond",
                false,
                json!({"action": {"type": "respond", "status": 204}}),
            ),
            (
                "redirect",
                false,
                json!({"action": {"type": "redirect_https"}}),
            ),
            (
                "set-expect",
                false,
                json!({"middlewares": {"request_headers": {"expect": "100-continue"}}}),
            ),
        ];
        #[cfg(feature = "compression")]
        cases.push((
            "compress",
            false,
            json!({"middlewares": {"compress": true}}),
        ));
        #[cfg(feature = "cache")]
        cases.push((
            "cache",
            false,
            json!({"middlewares": {"cache": {"default_ttl_seconds": 60}}}),
        ));
        #[cfg(feature = "api-gateway")]
        cases.push(("api", false, json!({"middlewares": {"api_key": {}}})));
        #[cfg(feature = "hosting")]
        cases.push((
            "static",
            false,
            json!({"action": {"type": "static", "root": root}}),
        ));
        let _ = &root;
        let routes: Vec<_> = cases
            .iter()
            .map(|(id, _, extra)| {
                let mut route = json!({"id": id, "tenant": "t", "listeners": ["web"],
                    "hosts": ["h.test"], "path_prefix": format!("/{id}"), "action": forward});
                for (k, v) in extra.as_object().expect("an object") {
                    route[k] = v.clone();
                }
                route
            })
            .collect();
        #[allow(unused_mut)]
        let mut doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [
                {"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]},
                {"id": "shadow", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
            "routes": routes
        });
        // The sections two of the features need, where they are built.
        #[cfg(feature = "cache")]
        {
            doc["cache"] = json!({"memory_bytes": 1 << 20, "max_object_bytes": 1 << 16});
        }
        #[cfg(feature = "api-gateway")]
        {
            doc["api_gateway"] = json!({});
        }
        let cfg = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes())
            .expect("a valid document");
        let gw = crate::control::Gateway::new(None);
        gw.apply(cfg).await.expect("applied");
        let snap = gw.snapshot();
        let table = &snap.listeners["web"];
        for (id, flat, _) in &cases {
            let route = table
                .router
                .find(
                    "h.test",
                    &Method::GET,
                    &format!("/{id}/x"),
                    None,
                    &http::HeaderMap::new(),
                )
                .unwrap_or_else(|| panic!("route {id}"));
            assert_eq!(&*route.id, *id);
            assert_eq!(route.flat_ok, *flat, "route {id}");
        }
        // A rule that sets a header the request's framing is read from
        // is refused when a document is checked; were one to get past
        // that, its route is not a flat one.
        for name in [
            "te",
            "content-length",
            "transfer-encoding",
            "expect",
            "upgrade",
            "connection",
        ] {
            let rule = json!({"request_headers": {name: "x"}});
            let mut with_rule = doc.clone();
            with_rule["routes"][0]["middlewares"] = rule.clone();
            // (`Expect` alone may be set by a document: the table above
            // has its route.)
            assert_eq!(
                ployrix_gateway_config::GatewayConfig::from_json(with_rule.to_string().as_bytes())
                    .is_err(),
                name != "expect",
                "{name}"
            );
            let rule: ployrix_gateway_config::Middlewares =
                serde_json::from_value(rule).expect("a rule");
            let compiled = crate::middleware::CompiledMiddlewares::compile(
                &rule,
                None,
                None,
                None,
                None,
                &crate::middleware::a_route("r"),
            )
            .expect("compiles")
            .expect("some");
            assert!(!compiled.flat_ok(), "{name}");
        }
        // The same rule for a header that says nothing of the framing.
        let rule: ployrix_gateway_config::Middlewares =
            serde_json::from_value(json!({"request_headers": {"x-added": "x"}})).expect("a rule");
        let compiled = crate::middleware::CompiledMiddlewares::compile(
            &rule,
            None,
            None,
            None,
            None,
            &crate::middleware::a_route("r"),
        )
        .expect("compiles")
        .expect("some");
        assert!(compiled.flat_ok());
    }
}
