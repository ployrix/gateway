//! Per-route middlewares, compiled once per snapshot.
//!
//! Order on a request (the same as Ployrix's Traefik routers): IP allow
//! list and country filter (403), rate limit by client address (429),
//! redirect (301/302/307/308), basic auth (401), API authentication (401/403/503 or
//! an OIDC login redirect), then rate limits by consumer, key or subject
//! and quotas (429; all of the `api_gateway` module); then the path
//! rewrite and request headers on the way upstream, and response headers
//! on the way back.
//!
//! Every structure here is bounded: rate-limit state per route holds at
//! most [`MAX_RATE_CLIENTS`] client entries (further clients share one
//! bucket), verified credentials are cached for [`AUTH_CACHE_TTL`] in at
//! most [`MAX_AUTH_CACHE`] entries, and at most one bcrypt verification per
//! CPU runs at a time.

use crate::client::{Body, empty};
use crate::geoip::{AsnFilter, CountryFilter};
use crate::metrics::Metrics;
use crate::net::in_network;
use crate::proxy::status;
#[cfg(feature = "api-gateway")]
use crate::shared_usage::Coming;
use crate::shared_usage::{ALONE_AFTER, Exchange, Incoming, LimitKey, Share};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use ployrix_gateway_config::shared_usage::LetThrough;
use ployrix_gateway_config::{AccessStep, Middlewares, parse_cidr};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const MAX_RATE_CLIENTS: usize = 65_536;
pub const MAX_AUTH_CACHE: usize = 4_096;
pub const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);

/// What `countries` and `asn` need to compile: the live databases, the
/// route's id for the metric, and where to count.
#[derive(Debug, Clone, Copy)]
pub struct GeoCtx<'a> {
    pub db: &'a crate::geoip::Databases,
    pub route: &'a str,
    pub metrics: &'a Arc<Metrics>,
}

/// What becomes of a header, in the order the rules of a map run: what is
/// added comes to what was set.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderRule {
    Remove,
    Set(HeaderValue),
    Add(HeaderValue),
}

/// The `redirect` rule: what comes before the host the request asked for
/// and after it, or a whole origin before nothing.
#[derive(Debug)]
struct Redirect {
    before: Box<str>,
    /// None when the origin names a host of its own.
    after_host: Option<Box<str>>,
    path: Option<crate::router::Rewrite>,
    code: StatusCode,
}

impl Redirect {
    fn new(r: &ployrix_gateway_config::OriginRedirect, prefix: &str) -> Result<Self, String> {
        let (before, after) = match r.to.split_once(ployrix_gateway_config::REQUESTED_HOST) {
            Some((before, after)) => (before, Some(after.into())),
            None => (r.to.as_str(), None),
        };
        Ok(Self {
            before: before.into(),
            after_host: after,
            path: (r.path.as_ref())
                .map(|p| crate::router::Rewrite::new(p, prefix))
                .transpose()
                .map_err(|e| format!("redirect: {e}"))?,
            // Validation allows only these four.
            code: match r.code() {
                301 => StatusCode::MOVED_PERMANENTLY,
                307 => StatusCode::TEMPORARY_REDIRECT,
                308 => StatusCode::PERMANENT_REDIRECT,
                _ => StatusCode::FOUND,
            },
        })
    }

    /// Whether requests for `path` are sent on. Where an expression is to
    /// change the path, those it is in: another would be sent to where it
    /// is already.
    fn is_for(&self, path: &str) -> bool {
        self.path.as_ref().is_none_or(|p| p.changes(path))
    }

    /// `host`: the one the request asks for, normalized. The path of the
    /// answer always starts with `/`, so nothing of it is read as a host.
    fn answer(&self, uri: &http::Uri, host: &str) -> Result<HeaderValue, StatusCode> {
        let mut to = self.before.to_string();
        if let Some(after) = &self.after_host {
            if host.is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
            to.push_str(host);
            to.push_str(after);
        }
        match &self.path {
            Some(p) => {
                let path = p.apply(uri.path(), uri.query());
                to.push_str(&path.map_err(crate::router::NoPath::status)?);
            }
            None => to.push_str(uri.path_and_query().map_or("/", |pq| pq.as_str())),
        }
        HeaderValue::try_from(to).map_err(|_| StatusCode::BAD_REQUEST)
    }
}

#[derive(Debug)]
pub struct CompiledMiddlewares {
    /// The access checks in the order they run (`order`), the first
    /// `access_len` of them.
    access: [AccessStep; AccessStep::CANONICAL.len()],
    access_len: u8,
    deny: Box<[(IpAddr, u8)]>,
    allow: Option<Box<[(IpAddr, u8)]>>,
    /// The route's CORS policy (`cors`).
    pub(crate) cors: Option<Box<crate::cors::Policy>>,
    countries: Option<CountryFilter>,
    asn: Option<Box<AsnFilter>>,
    /// The buckets outlive the snapshot while the route's limit stays as
    /// it is (`keep_rate_state`).
    rate: Option<Arc<RateLimiter<IpAddr>>>,
    redirect: Option<Box<Redirect>>,
    auth: Option<BasicAuth>,
    request_headers: Box<[(HeaderName, HeaderRule)]>,
    response_headers: Box<[(HeaderName, HeaderRule)]>,
    pub compress: bool,
    #[cfg(feature = "cache")]
    pub cache: Option<Arc<crate::cache::Policy>>,
    /// The route's browser cache policy (`browser_cache`).
    pub browser_cache: Option<Box<crate::browser_cache::Policy>>,
    /// Set by the snapshot (the counts outlive it).
    pub guard: Option<Arc<crate::login_guard::Guard>>,
    /// The external sign-in service (`forward_auth`), asked by the proxy
    /// after the checks here.
    pub forward_auth: Option<Box<crate::forward_auth::ForwardAuth>>,
    /// The client certificate the route wants (`client_certificate`),
    /// checked by `proxy::route_entry`, which knows the connection.
    pub(crate) client_certificate: Option<Box<crate::client_cert::Policy>>,
    /// The route's error pages (`errors`).
    pub errors: Option<Arc<crate::error_page::RoutePages>>,
    /// API authentication, keyed rate limits and quotas (`api_key`, `jwt`,
    /// `introspection`, `oidc`, `quota`, `rate_limit.key`).
    #[cfg(feature = "api-gateway")]
    api: Option<crate::api_gateway::RouteApi>,
}

/// What `api_key` and `jwt` compile against: the document's consumers and
/// JWT providers (the `api_gateway` module's runtime).
#[cfg(feature = "api-gateway")]
pub type ApiCtx<'a> = Option<&'a crate::api_gateway::ApiRuntime>;
#[cfg(not(feature = "api-gateway"))]
pub type ApiCtx<'a> = Option<&'a std::convert::Infallible>;

/// A route of tenant `t`.
#[cfg(test)]
pub(crate) fn a_route(id: &str) -> ployrix_gateway_config::Route {
    let route = serde_json::json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": ["*"],
        "action": {"type": "respond", "status": 200}});
    serde_json::from_value(route).expect("a route")
}

impl CompiledMiddlewares {
    /// `None` when the route has no middleware. `m` must have passed
    /// validation; an entry that does not compile makes the whole route
    /// unusable (`Err`) rather than silently weaker.
    /// `error_files`: the pages read from the route's `errors.dir` when the
    /// configuration was applied. `geo`: needed (with a database) by a
    /// route that uses `countries` or `asn`. `of`: the route.
    pub fn compile(
        m: &Middlewares,
        error_files: Option<&std::collections::BTreeMap<String, String>>,
        geo: Option<GeoCtx<'_>>,
        api: ApiCtx<'_>,
        forward_auth: Option<crate::forward_auth::ForwardAuth>,
        of: &ployrix_gateway_config::Route,
    ) -> Result<Option<Self>, String> {
        if m.is_empty() {
            return Ok(None);
        }
        // Given by the caller, which knows the upstreams.
        if m.forward_auth.is_some() != forward_auth.is_some() {
            return Err("forward_auth without its service".into());
        }
        #[cfg(feature = "api-gateway")]
        let api = crate::api_gateway::RouteApi::compile(m, api, &of.id, &of.tenant)?;
        #[cfg(not(feature = "api-gateway"))]
        if api.is_none() && m.uses_api_gateway() {
            return Err("this gateway was built without the API Gateway".into());
        }
        let networks = |list: &[String]| {
            list.iter()
                .map(|e| parse_cidr(e))
                .collect::<Result<Box<[_]>, _>>()
        };
        let deny = networks(&m.ip_denylist)?;
        let allow = if m.ip_allowlist.is_empty() {
            None
        } else {
            Some(networks(&m.ip_allowlist)?)
        };
        let countries = match (&m.countries, geo) {
            (None, _) => None,
            (Some(c), Some(g)) => {
                let db = g.db.country.clone();
                let db = db.ok_or("countries needs the geoip database")?;
                Some(CountryFilter::new(c, db, g.route, g.metrics.clone())?)
            }
            (Some(_), None) => return Err("countries needs the geoip database".into()),
        };
        let asn = match (&m.asn, geo) {
            (None, _) => None,
            (Some(c), Some(g)) => {
                let db = g.db.asn.clone();
                let db = db.ok_or("asn needs the geoip.asn_database")?;
                Some(Box::new(AsnFilter::new(c, db, g.route, g.metrics.clone())))
            }
            (Some(_), None) => return Err("asn needs the geoip.asn_database".into()),
        };
        let headers = |map: &std::collections::BTreeMap<String, String>| {
            let mut rules = Vec::with_capacity(map.len());
            for (k, v) in map {
                let name = ployrix_gateway_config::ruled_header(k);
                let adds = name.len() < k.len();
                let name = HeaderName::try_from(name).map_err(|e| e.to_string())?;
                let value = HeaderValue::try_from(v.as_str()).map_err(|e| e.to_string())?;
                let rule = match (v.is_empty(), adds) {
                    (true, _) => HeaderRule::Remove,
                    (_, false) => HeaderRule::Set(value),
                    (_, true) => HeaderRule::Add(value),
                };
                rules.push((name, rule));
            }
            rules.sort_by_key(|(_, r)| matches!(r, HeaderRule::Add(_)));
            Ok::<Box<[_]>, String>(rules.into())
        };
        // Answers may be the visitor's own.
        let identified = !m.basic_auth.is_empty()
            || m.api_auth()
            || m.forward_auth.is_some()
            || m.client_certificate.is_some();
        let order = m.access_order();
        let mut access = [AccessStep::IpAllowlist; AccessStep::CANONICAL.len()];
        access[..order.len()].copy_from_slice(&order);
        Ok(Some(Self {
            access,
            access_len: order.len() as u8,
            deny,
            allow,
            cors: m
                .cors
                .as_ref()
                .map(|c| crate::cors::Policy::compile(c).map(Box::new))
                .transpose()?,
            countries,
            asn,
            rate: m
                .rate_limit
                .filter(|r| r.key.is_ip())
                .map(|r| Arc::new(RateLimiter::of(&r))),
            redirect: (m.redirect.as_ref())
                .map(|r| Redirect::new(r, &of.path_prefix).map(Box::new))
                .transpose()?,
            auth: (!m.basic_auth.is_empty()).then(|| BasicAuth::new(&m.basic_auth)),
            request_headers: headers(&m.request_headers)?,
            response_headers: headers(&m.response_headers)?,
            compress: m.compress,
            #[cfg(feature = "cache")]
            cache: m.cache.as_ref().map(|p| {
                let mut policy = crate::cache::Policy::new(p, m.compress);
                policy.mark_not_modified = m.browser_cache.is_some();
                policy.authenticated = identified;
                Arc::new(policy)
            }),
            // Every answer on a route that authenticates is the visitor's.
            browser_cache: m
                .browser_cache
                .as_ref()
                .map(|b| Box::new(crate::browser_cache::Policy::new(b, identified))),
            guard: None,
            forward_auth: forward_auth.map(Box::new),
            client_certificate: m
                .client_certificate
                .as_ref()
                .map(|c| crate::client_cert::Policy::compile(c).map(Box::new))
                .transpose()?,
            errors: m
                .errors
                .as_ref()
                .map(|e| crate::error_page::RoutePages::new(e, error_files).map(Arc::new))
                .transpose()?,
            #[cfg(feature = "api-gateway")]
            api,
        }))
    }

    /// Swaps the route's rate-limit buckets for the lasting ones of this
    /// tenant and route, so a configuration change that leaves the limit
    /// as it is does not hand every client a fresh burst. `limit`: the
    /// route's `rate_limit` as compiled.
    pub(crate) fn keep_rate_state(
        &mut self,
        states: &RateStates,
        tenant: &str,
        route: &str,
        limit: &ployrix_gateway_config::RateLimit,
        keep: &mut std::collections::HashSet<String>,
    ) {
        let key = format!("{tenant}\u{0}{route}");
        let by_ip = self.rate.is_some();
        if by_ip {
            self.rate = Some(states.by_ip.get(&key, limit));
        }
        #[cfg(feature = "api-gateway")]
        let by_key = !by_ip
            && self
                .api
                .as_mut()
                .is_some_and(|api| api.keep_rate_state(|| states.by_key.get(&key, limit)));
        #[cfg(not(feature = "api-gateway"))]
        let by_key = false;
        if by_ip || by_key {
            keep.insert(key);
        }
    }

    /// Runs the checks; `Some(response)` ends the request there. On success
    /// the `Authorization` header that carried basic-auth credentials is
    /// removed. `host`: the one asked for, normalized.
    pub async fn check<B>(
        &self,
        req: &mut Request<B>,
        peer: IpAddr,
        host: &str,
    ) -> Option<Response<Body>> {
        if let Some(resp) = self.check_sync(req, peer, host) {
            return Some(resp);
        }
        if self.has_async_checks()
            && let Some(resp) = self.check_async(req, peer).await
        {
            return Some(resp);
        }
        // Only the proxy can ask the sign-in service; without its answer
        // nothing passes.
        self.forward_auth
            .is_some()
            .then(|| status(StatusCode::SERVICE_UNAVAILABLE))
    }

    /// Synchronous middleware checks (IP lists, country and network
    /// filters, rate limiter, login guard, redirects, CORS preflight) with zero
    /// async state.
    pub(crate) fn check_sync<B>(
        &self,
        req: &mut Request<B>,
        peer: IpAddr,
        host: &str,
    ) -> Option<Response<Body>> {
        let peer = peer.to_canonical();
        // Browsers follow no redirect of a preflight: it is answered here,
        // by whatever refuses its client or by the policy.
        let preflight = self
            .cors
            .as_deref()
            .filter(|_| crate::cors::preflight(req.method(), req.headers()).is_some());
        for step in &self.access[..usize::from(self.access_len)] {
            let (refused, why) = match step {
                AccessStep::IpDenylist => (self.check_deny(peer), "ip_denylist"),
                AccessStep::IpAllowlist => (self.check_allow(peer), "ip_allowlist"),
                AccessStep::Countries => (self.check_countries(peer), "countries"),
                AccessStep::Asn => (self.check_asn(peer), "asn"),
                AccessStep::RateLimit => (self.check_rate(peer), "rate_limit"),
                AccessStep::LoginGuard => (self.check_guard(req, peer), "login_guard"),
                AccessStep::Redirect if preflight.is_some() => continue,
                // What the route is there to do, not a refusal.
                AccessStep::Redirect => match self.check_redirect(req, host) {
                    Some(resp) => return Some(resp),
                    None => continue,
                },
            };
            if let Some(resp) = refused {
                return Some(crate::recent::because(resp, why));
            }
        }
        preflight.map(|p| p.answer(req.headers()))
    }

    #[inline]
    fn check_deny(&self, peer: IpAddr) -> Option<Response<Body>> {
        self.deny
            .iter()
            .any(|(net, bits)| in_network(peer, *net, *bits))
            .then(|| status(StatusCode::FORBIDDEN))
    }

    #[inline]
    fn check_allow(&self, peer: IpAddr) -> Option<Response<Body>> {
        let allow = self.allow.as_ref()?;
        (!allow
            .iter()
            .any(|(net, bits)| in_network(peer, *net, *bits)))
        .then(|| status(StatusCode::FORBIDDEN))
    }

    #[inline]
    fn check_countries(&self, peer: IpAddr) -> Option<Response<Body>> {
        let c = self.countries.as_ref()?;
        (!c.permits(peer)).then(|| status(StatusCode::FORBIDDEN))
    }

    #[inline]
    fn check_asn(&self, peer: IpAddr) -> Option<Response<Body>> {
        let c = self.asn.as_ref()?;
        (!c.permits(peer)).then(|| status(StatusCode::FORBIDDEN))
    }

    #[inline]
    fn check_rate(&self, peer: IpAddr) -> Option<Response<Body>> {
        let rate = self.rate.as_ref()?;
        (!rate.allow(peer, Instant::now())).then(|| status(StatusCode::TOO_MANY_REQUESTS))
    }

    fn check_guard<B>(&self, req: &Request<B>, peer: IpAddr) -> Option<Response<Body>> {
        let g = self.guard.as_ref()?;
        if (self.takes_passwords() || g.covers(req.uri().path()))
            && let Some(left) = g.banned(peer, Instant::now())
        {
            return Some(crate::login_guard::refused(left));
        }
        // Every POST to a counted path is an attempt (the answer is no
        // reliable sign of success: applications redirect after failures
        // too). The attempt that reaches the limit still goes through.
        if req.method() == http::Method::POST && g.counts(req.uri().path()) {
            g.posted(peer, Instant::now());
        }
        None
    }

    fn check_redirect<B>(&self, req: &Request<B>, host: &str) -> Option<Response<Body>> {
        let rule = self.redirect.as_ref()?;
        if !rule.is_for(req.uri().path()) {
            return None;
        }
        Some(match rule.answer(req.uri(), host) {
            Ok(loc) => {
                let mut r = Response::new(empty());
                *r.status_mut() = rule.code;
                r.headers_mut().insert(header::LOCATION, loc);
                r
            }
            Err(code) => status(code),
        })
    }

    /// Whether this route has async middleware checks (`basic_auth` or API
    /// Gateway auth/quotas), allowing callers to box the cold async future
    /// out of every request's hot-path state machine.
    #[inline]
    pub(crate) fn has_async_checks(&self) -> bool {
        #[cfg(feature = "api-gateway")]
        if self.api.is_some() {
            return true;
        }
        self.auth.is_some() || self.forward_auth.is_some()
    }

    /// Async middleware checks (`basic_auth` bcrypt verification and API
    /// Gateway JWT/OIDC/introspection/quotas).
    pub(crate) async fn check_async<B>(
        &self,
        req: &mut Request<B>,
        peer: IpAddr,
    ) -> Option<Response<Body>> {
        let watch = self
            .guard
            .as_deref()
            .map(|guard| crate::login_guard::Watch {
                guard,
                client: peer.to_canonical(),
            });
        let too_many = |wait| {
            let resp = crate::login_guard::refused(wait);
            Some(crate::recent::because(resp, "login_guard"))
        };
        if let Some(auth) = &self.auth {
            let ok = match auth
                .verify(req.headers().get(header::AUTHORIZATION), watch)
                .await
            {
                Ok(ok) => ok,
                Err(wait) => return too_many(wait),
            };
            if !ok {
                let mut r = crate::proxy::status_for(StatusCode::UNAUTHORIZED, "basic_auth");
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"restricted\", charset=\"UTF-8\""),
                );
                return Some(r);
            }
            req.headers_mut().remove(header::AUTHORIZATION);
        }
        #[cfg(feature = "api-gateway")]
        if let Some(api) = &self.api {
            return match api.check(req, watch).await {
                Ok(refused) => refused,
                Err(wait) => too_many(wait),
            };
        }
        None
    }

    /// Whether visitors sign in with a password on every request.
    fn takes_passwords(&self) -> bool {
        #[cfg(feature = "api-gateway")]
        if self.api.as_ref().is_some_and(|a| a.takes_passwords()) {
            return true;
        }
        self.auth.is_some()
    }

    /// Whether a request must pass something before it can reach the
    /// cache that the gateway's own requests would not pass (basic
    /// authentication, a redirect): such a route is not warmed.
    #[cfg(feature = "cache")]
    pub fn gates_requests(&self) -> bool {
        #[cfg(feature = "api-gateway")]
        if self.api.is_some() {
            return true;
        }
        self.auth.is_some()
            || self.forward_auth.is_some()
            || self.client_certificate.is_some()
            || self.redirect.is_some()
    }

    /// Whether a request on a route with these middlewares can be served
    /// by the flat path (`crate::http1_flat`), which runs the checks that
    /// never wait and the header rules, and nothing else. Every field is
    /// named: a new one does not build until it is decided here.
    pub(crate) fn flat_ok(&self) -> bool {
        let Self {
            // The access checks `check_sync` runs.
            access: _,
            access_len: _,
            deny: _,
            allow: _,
            // Preflights are answered by `check_sync`, headers are set by
            // `proxy::route_tail`.
            cors: _,
            countries: _,
            asn: _,
            rate: _,
            guard: _,
            // Such a route forwards nothing; the flat path does not know
            // the host its answer may need.
            redirect,
            // Checked by `proxy::route_entry`.
            client_certificate: _,
            // Checked by `check_async`, which waits.
            auth,
            forward_auth,
            request_headers,
            // Set by `apply_response_headers`.
            response_headers: _,
            compress,
            #[cfg(feature = "cache")]
            cache,
            browser_cache,
            errors,
            #[cfg(feature = "api-gateway")]
            api,
        } = self;
        if redirect.is_some() {
            return false;
        }
        #[cfg(feature = "cache")]
        if cache.is_some() {
            return false;
        }
        #[cfg(feature = "api-gateway")]
        if api.is_some() {
            return false;
        }
        // A rule that sets a header the upstream reads the request's
        // framing from would change which exchange may send the request.
        // The list is the exchange's own, so the two cannot drift apart;
        // `Connection` could name any of them.
        let reframes = request_headers.iter().any(|(name, value)| {
            *value != HeaderRule::Remove
                && (crate::http1_upstream::UNSENDABLE.contains(name) || name == header::CONNECTION)
        });
        auth.is_none()
            && forward_auth.is_none()
            && !*compress
            && browser_cache.is_none()
            && errors.is_none()
            && !reframes
    }

    pub fn apply_request_headers(&self, h: &mut HeaderMap) {
        set_headers(h, &self.request_headers, false);
    }

    pub fn apply_response_headers<B>(&self, resp: &mut http::Response<B>) {
        let renews = resp.status() == StatusCode::NOT_MODIFIED;
        set_headers(resp.headers_mut(), &self.response_headers, renews);
    }
}

/// `renews`: a 304, whose headers take the place of those of the page that
/// a cache or a browser has. A value added to a header that it does not
/// have would push out the page's own (`Vary`, a policy); that page got the
/// value when it was stored.
fn set_headers(h: &mut HeaderMap, list: &[(HeaderName, HeaderRule)], renews: bool) {
    for (name, rule) in list {
        match rule {
            HeaderRule::Set(v) => {
                h.insert(name.clone(), v.clone());
            }
            HeaderRule::Add(_) if renews && !h.contains_key(name) => {}
            HeaderRule::Add(v) => {
                h.append(name.clone(), v.clone());
            }
            HeaderRule::Remove => {
                h.remove(name);
            }
        }
    }
}

/// Generic cell rate algorithm: a request is allowed when the key's
/// theoretical arrival time, advanced by one emission interval, stays
/// within `burst` intervals of now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gcra {
    /// Nanoseconds per allowed request.
    interval: u64,
    /// `interval * burst`.
    tolerance: u64,
}

impl Gcra {
    pub(crate) fn new(average: u32, burst: u32, period: Duration) -> Self {
        let period_ns = u64::try_from(period.as_nanos()).unwrap_or(u64::MAX);
        let interval = (period_ns / u64::from(average.max(1))).max(1);
        Self {
            interval,
            tolerance: interval.saturating_mul(u64::from(burst.max(1))),
        }
    }

    /// Admits a request at `now` (nanoseconds on the limiter's clock), or
    /// says how many nanoseconds until one would be admitted.
    pub(crate) fn step(&self, tat: &mut u64, now: u64) -> Result<(), u64> {
        let next = (*tat).max(now).saturating_add(self.interval);
        if next - now <= self.tolerance {
            *tat = next;
            Ok(())
        } else {
            Err(next - now - self.tolerance)
        }
    }
}

/// Nanoseconds since the process's first use of a limiter: a clock that
/// limiter state kept across configuration changes can share.
pub(crate) fn limiter_clock(now: Instant) -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    u64::try_from(now.saturating_duration_since(start).as_nanos()).unwrap_or(u64::MAX)
}

/// One bucket (a consumer's own rate limit), kept across configuration
/// changes while its settings stay the same.
#[cfg(feature = "api-gateway")]
#[derive(Debug)]
pub(crate) struct RateCell {
    gcra: Gcra,
    state: Mutex<CellState>,
}

#[cfg(feature = "api-gateway")]
#[derive(Debug, Default)]
struct CellState {
    tat: u64,
    /// Let through since the last exchange with other gateways.
    spent: u32,
    coming: Option<Coming>,
}

#[cfg(feature = "api-gateway")]
impl RateCell {
    pub(crate) fn new(average: u32, burst: u32, period: Duration) -> Self {
        Self {
            gcra: Gcra::new(average, burst, period),
            state: Mutex::default(),
        }
    }

    /// `Err(wait)` when the request is over the limit.
    pub(crate) fn check(&self, now: Instant) -> Result<(), Duration> {
        let now = limiter_clock(now);
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let s = &mut *s;
        if let Some(c) = &mut s.coming {
            c.settle(&mut s.tat, now);
        }
        self.gcra
            .step(&mut s.tat, now)
            .map_err(Duration::from_nanos)?;
        s.spent = s.spent.saturating_add(1);
        Ok(())
    }

    /// Takes in what other gateways let through and gives what was let
    /// through here since the last time (0 after a silence).
    pub(crate) fn exchange(&self, others: u32, x: Exchange) -> u32 {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let s = &mut *s;
        if let Some(c) = &mut s.coming {
            c.settle(&mut s.tat, x.now);
        }
        s.coming = (others > 0 || s.coming.is_some_and(|c| !c.over())).then(|| {
            let Gcra {
                interval,
                tolerance,
            } = self.gcra;
            Coming::more(
                s.coming.as_ref(),
                others,
                interval,
                tolerance,
                x.now,
                x.over,
            )
        });
        let spent = std::mem::take(&mut s.spent);
        if x.fresh { spent } else { 0 }
    }
}

/// Lasting rate-limit buckets by tenant and route (as the login guard's
/// counts): a route whose `rate_limit` did not change keeps its limiter
/// across configuration changes. Bounded by the number of routes: entries
/// of routes that are gone, or no longer limited, are forgotten at each
/// change (`retain`).
#[derive(Debug, Default)]
pub struct RateStates {
    by_ip: Kept<IpAddr>,
    #[cfg(feature = "api-gateway")]
    by_key: Kept<Arc<str>>,
}

impl RateStates {
    /// Forgets limiters no longer configured (`keep`: `tenant\0route`
    /// keys in use).
    pub fn retain(&self, keep: &std::collections::HashSet<String>) {
        self.by_ip.retain(keep);
        #[cfg(feature = "api-gateway")]
        self.by_key.retain(keep);
    }

    /// Exchanges every limiter's counts with other gateways: takes
    /// `incoming` in and adds ours to `out` (at most `max` there); `true`:
    /// more is left.
    pub(crate) fn exchange(
        &self,
        incoming: &Incoming<'_>,
        x: Exchange,
        out: &mut Vec<LetThrough>,
        max: usize,
    ) -> bool {
        let more = self.by_ip.exchange(incoming, x, out, max);
        #[cfg(feature = "api-gateway")]
        let more = self.by_key.exchange(incoming, x, out, max) | more;
        more
    }

    /// Routes with buckets kept now.
    #[cfg(test)]
    pub(crate) fn routes(&self) -> usize {
        let n = self.by_ip.0.lock().map_or(0, |m| m.len());
        #[cfg(feature = "api-gateway")]
        let n = n + self.by_key.0.lock().map_or(0, |m| m.len());
        n
    }
}

/// Limiters with the settings they were made for.
type KeptMap<K> = HashMap<String, (ployrix_gateway_config::RateLimit, Arc<RateLimiter<K>>)>;

#[derive(Debug)]
struct Kept<K>(Mutex<KeptMap<K>>);

impl<K> Default for Kept<K> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<K: LimitKey> Kept<K> {
    fn exchange(
        &self,
        incoming: &Incoming<'_>,
        x: Exchange,
        out: &mut Vec<LetThrough>,
        max: usize,
    ) -> bool {
        // Off the map before any limiter is locked: a change of the
        // configuration waits for the map.
        let limiters: Vec<_> = match self.0.lock() {
            Ok(m) => m.iter().map(|(k, (_, l))| (k.clone(), l.clone())).collect(),
            Err(_) => return false,
        };
        let mut more = false;
        for (name, limiter) in limiters {
            let theirs = incoming.get(name.as_str()).map_or(&[][..], Vec::as_slice);
            more |= limiter.exchange(&name, theirs, x, out, max);
        }
        more
    }

    /// The limiter of `key`: the one kept when it was made for the same
    /// settings, else a new one (which replaces it).
    fn get(&self, key: &str, limit: &ployrix_gateway_config::RateLimit) -> Arc<RateLimiter<K>> {
        let Ok(mut m) = self.0.lock() else {
            return Arc::new(RateLimiter::of(limit));
        };
        if let Some((was, limiter)) = m.get(key)
            && was == limit
        {
            return limiter.clone();
        }
        let limiter = Arc::new(RateLimiter::of(limit));
        m.insert(key.to_owned(), (*limit, limiter.clone()));
        limiter
    }

    fn retain(&self, keep: &std::collections::HashSet<String>) {
        if let Ok(mut m) = self.0.lock() {
            m.retain(|k, _| keep.contains(k));
        }
    }
}

/// Buckets shared by the keys that arrive while a limiter's table is full.
/// A key always lands in the same one, and which one cannot be predicted
/// from outside (the limiter's own random hash state), so a flood of new
/// keys limits a late client together with a small share of the others,
/// never with all of them.
const OVERFLOW_BUCKETS: usize = 1024;

/// GCRA per key (a client address, or a consumer, key or subject on API
/// routes). At most [`MAX_RATE_CLIENTS`] keys are tracked; further keys
/// share [`OVERFLOW_BUCKETS`] buckets by hash.
#[derive(Debug)]
pub(crate) struct RateLimiter<K = IpAddr> {
    gcra: Gcra,
    clients: Mutex<HashMap<K, u64>>,
    /// For keys that arrive while the table is full: empty until the
    /// first such key, then [`OVERFLOW_BUCKETS`] long.
    overflow: Mutex<Vec<u64>>,
    /// Until when (limiter clock) requests let through are remembered for
    /// other gateways, and theirs count here: past, when there are none.
    shared_until: std::sync::atomic::AtomicU64,
    /// Locked after `clients`.
    share: Mutex<Share<K>>,
    /// Picks a key's overflow bucket.
    overflow_hash: std::collections::hash_map::RandomState,
    /// When a full table was last swept (limiter clock): at most once a
    /// second, so a flood of new keys cannot make every request scan the
    /// table.
    last_sweep: std::sync::atomic::AtomicU64,
}

/// The rate-limit key of a client: IPv4 as is, IPv6 by its /64 (one
/// host can use a whole /64).
use crate::limits::client_key;

impl<K: LimitKey> RateLimiter<K> {
    pub(crate) fn new(average: u32, burst: u32, period: Duration) -> Self {
        Self {
            gcra: Gcra::new(average, burst, period),
            clients: Mutex::new(HashMap::new()),
            overflow: Mutex::new(Vec::new()),
            shared_until: std::sync::atomic::AtomicU64::new(0),
            share: Mutex::default(),
            overflow_hash: std::collections::hash_map::RandomState::new(),
            last_sweep: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A limiter for a route's `rate_limit`.
    pub(crate) fn of(limit: &ployrix_gateway_config::RateLimit) -> Self {
        Self::new(
            limit.average,
            limit.burst,
            Duration::from_secs(limit.period_seconds.into()),
        )
    }

    /// `Err(wait)` when `key` is over the limit.
    pub(crate) fn check(&self, key: K, now: Instant) -> Result<(), Duration> {
        let now = limiter_clock(now);
        let wait = Duration::from_nanos;
        let Ok(mut clients) = self.clients.lock() else {
            return Ok(());
        };
        let shared = self.shared_until.load(std::sync::atomic::Ordering::Relaxed) > now;
        if let Some(tat) = clients.get_mut(&key) {
            return self.step(&key, tat, now, shared).map_err(wait);
        }
        let last = self.last_sweep.load(std::sync::atomic::Ordering::Relaxed);
        if clients.len() >= MAX_RATE_CLIENTS && now.saturating_sub(last) >= 1_000_000_000 {
            // Keys whose bucket is full again carry no state worth keeping.
            self.last_sweep
                .store(now, std::sync::atomic::Ordering::Relaxed);
            clients.retain(|_, tat| *tat > now);
        }
        if clients.len() >= MAX_RATE_CLIENTS {
            drop(clients);
            use std::hash::BuildHasher as _;
            let slot = (self.overflow_hash.hash_one(&key) % OVERFLOW_BUCKETS as u64) as usize;
            return self
                .overflow
                .lock()
                .map(|mut buckets| {
                    if buckets.is_empty() {
                        buckets.resize(OVERFLOW_BUCKETS, 0);
                    }
                    self.gcra.step(&mut buckets[slot], now).map_err(wait)
                })
                .unwrap_or(Ok(()));
        }
        let mut tat = 0;
        let ok = self.step(&key, &mut tat, now, shared);
        clients.insert(key, tat);
        ok.map_err(wait)
    }

    /// Decides on a key's bucket, with what other gateways let through
    /// when there are any.
    fn step(&self, key: &K, tat: &mut u64, now: u64, shared: bool) -> Result<(), u64> {
        if !shared {
            return self.gcra.step(tat, now);
        }
        let mut share = self.share.lock().unwrap_or_else(|e| e.into_inner());
        share.settle(key, tat, now);
        self.gcra.step(tat, now)?;
        share.spend(key, MAX_RATE_CLIENTS);
        Ok(())
    }

    fn exchange(
        &self,
        name: &str,
        incoming: &[(&str, u32)],
        x: Exchange,
        out: &mut Vec<LetThrough>,
        max: usize,
    ) -> bool {
        let alone = u64::try_from(ALONE_AFTER.as_nanos()).unwrap_or(u64::MAX);
        self.shared_until.store(
            x.now.saturating_add(alone),
            std::sync::atomic::Ordering::Relaxed,
        );
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let mut share = self.share.lock().unwrap_or_else(|e| e.into_inner());
        share.settle_all(&mut clients, x.now, MAX_RATE_CLIENTS);
        drop(clients);
        let Gcra {
            interval,
            tolerance,
        } = self.gcra;
        share.exchange(
            name,
            incoming,
            interval,
            tolerance,
            MAX_RATE_CLIENTS,
            x,
            out,
            max,
        )
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.clients.lock().map_or(0, |c| c.len())
    }
}

impl RateLimiter<IpAddr> {
    fn allow(&self, client: IpAddr, now: Instant) -> bool {
        self.check(client_key(client), now).is_ok()
    }
}

#[derive(Debug)]
struct BasicAuth {
    users: HashMap<Box<str>, Arc<str>>,
    /// The users' hashes again: what an unknown name is checked against.
    decoys: Box<[Arc<str>]>,
    /// HMAC of a verified `user:password` with its hash → expiry.
    cache: Mutex<HashMap<[u8; 32], Instant>>,
    /// The HMAC's key, new for each list: what the cache holds is worth
    /// nothing to somebody who reads it but not the key. `None` without
    /// random numbers: nothing is cached then.
    cache_key: Option<ring::hmac::Key>,
}

/// Longest wait for a verification slot.
const BCRYPT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

fn bcrypt_slots() -> &'static Arc<Semaphore> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| {
        let n = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
        Arc::new(Semaphore::new(n))
    })
}

impl BasicAuth {
    fn new(users: &[ployrix_gateway_config::BasicAuthUser]) -> Self {
        let users: HashMap<Box<str>, Arc<str>> = users
            .iter()
            .map(|u| (u.username.as_str().into(), u.hash.as_str().into()))
            .collect();
        let mut decoys: Vec<Arc<str>> = users.values().cloned().collect();
        decoys.sort_unstable();
        Self {
            decoys: decoys.into(),
            users,
            cache: Mutex::new(HashMap::new()),
            cache_key: ring::hmac::Key::generate(
                ring::hmac::HMAC_SHA256,
                &ring::rand::SystemRandom::new(),
            )
            .ok(),
        }
    }

    /// The hash an unknown `user` is checked against (and refused whatever
    /// comes of it), so that a wrong name takes as long as a wrong password:
    /// how long depends on the cost in the hash. One of the users' own,
    /// chosen by the name with the hashes themselves as the key: the same
    /// one on every route and node with this list and after every reload (a
    /// name whose time changes would not be a user's), and not to be told
    /// from outside. Where the costs differ, a time still says which users
    /// it may be; one cost for all says nothing.
    fn decoy(&self, user: &str) -> Option<Arc<str>> {
        let n = u64::try_from(self.decoys.len()).ok()?;
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        for hash in &self.decoys {
            ctx.update(&(hash.len() as u64).to_be_bytes());
            ctx.update(hash.as_bytes());
        }
        ctx.update(user.as_bytes());
        let first = *ctx.finish().as_ref().first_chunk::<8>()?;
        let at = u64::from_be_bytes(first).checked_rem(n)?;
        self.decoys.get(usize::try_from(at).ok()?).cloned()
    }

    /// Whether the header has the name and password of a user. `Err`: the
    /// client `watch` counts for has tried too often, for so long.
    async fn verify(
        &self,
        header: Option<&HeaderValue>,
        watch: Option<crate::login_guard::Watch<'_>>,
    ) -> Result<bool, std::time::Duration> {
        let Some((user, password)) = header.and_then(|h| decode_basic(h.as_bytes())) else {
            return Ok(false);
        };
        let known = self.users.get(user.as_str()).cloned();
        let Some(hash) = known.clone().or_else(|| self.decoy(&user)) else {
            return Ok(false);
        };
        let key = self
            .cache_key
            .as_ref()
            .map(|k| cache_key(k, &user, &password, &hash));
        let remembered = || {
            known.is_some()
                && key.as_ref().is_some_and(|key| {
                    let now = Instant::now();
                    self.cache
                        .lock()
                        .is_ok_and(|c| c.get(key).is_some_and(|exp| *exp > now))
                })
        };
        if remembered() {
            return Ok(true);
        }
        let attempt = match watch {
            Some(w) => Some(w.attempt(&user, (&password, &hash)).await?),
            None => None,
        };
        // Others with the same password may have been waited for.
        if attempt.is_some() && remembered() {
            return Ok(true);
        }
        // Known to be wrong: that costs no more work.
        if attempt.as_ref().is_some_and(|a| a.repeated()) {
            return Ok(false);
        }
        // A flood of wrong passwords must not queue genuine sign-ins
        // forever: past this wait the request is refused.
        let Ok(Ok(permit)) =
            tokio::time::timeout(BCRYPT_WAIT, bcrypt_slots().clone().acquire_owned()).await
        else {
            return Ok(false);
        };
        let check = hash.clone();
        let is_user = known.is_some();
        // Counted where it is checked: a client that has gone tried too.
        let ok = tokio::task::spawn_blocking(move || {
            use crate::login_guard::Outcome;
            let _permit = permit;
            let ok = bcrypt::verify(password.as_bytes(), &check).unwrap_or(false) && is_user;
            if let Some(a) = attempt {
                a.end(if ok { Outcome::Right } else { Outcome::Wrong });
            }
            ok
        })
        .await
        .unwrap_or(false);
        let now = Instant::now();
        if ok
            && let Some(key) = key
            && let Ok(mut c) = self.cache.lock()
        {
            if c.len() >= MAX_AUTH_CACHE {
                c.retain(|_, exp| *exp > now);
                if c.len() >= MAX_AUTH_CACHE {
                    c.clear();
                }
            }
            c.insert(key, now + AUTH_CACHE_TTL);
        }
        Ok(ok)
    }
}

fn cache_key(key: &ring::hmac::Key, user: &str, password: &str, hash: &str) -> [u8; 32] {
    let mut ctx = ring::hmac::Context::with_key(key);
    for part in [user, password, hash] {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part.as_bytes());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// `Basic <base64(user:password)>` → (user, password).
pub(crate) fn decode_basic(value: &[u8]) -> Option<(String, String)> {
    let (scheme, rest) = value.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let raw = base64_decode(rest.trim_ascii())?;
    let text = String::from_utf8(raw).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

/// Standard base64 with padding; `None` on anything else. Inputs are capped
/// at 4 KiB. (By hand because the `base64` crate is part of some features
/// only; a test holds the two against each other.)
fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(4) || input.len() > 4096 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let chunks = input.len() / 4;
    for (i, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let last = i + 1 == chunks;
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (j, c) in chunk.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(*c)? };
            n = (n << 6) | v;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_match_by_prefix_and_family() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_network(ip("10.1.2.3"), ip("10.0.0.0"), 8));
        assert!(!in_network(ip("11.1.2.3"), ip("10.0.0.0"), 8));
        assert!(in_network(ip("1.2.3.4"), ip("0.0.0.0"), 0));
        assert!(in_network(ip("192.0.2.7"), ip("192.0.2.7"), 32));
        assert!(!in_network(ip("192.0.2.8"), ip("192.0.2.7"), 32));
        assert!(in_network(ip("2001:db8::5"), ip("2001:db8::"), 32));
        assert!(!in_network(ip("2001:db9::5"), ip("2001:db8::"), 32));
        assert!(!in_network(ip("10.0.0.1"), ip("::"), 0), "families differ");
        // A v4-mapped peer is compared as IPv4.
        assert!(in_network(
            ip("::ffff:10.0.0.1").to_canonical(),
            ip("10.0.0.0"),
            8
        ));
    }

    #[test]
    fn keyed_limits_are_bounded_and_evict_idle_keys() {
        let rl: RateLimiter<std::sync::Arc<str>> = RateLimiter::new(1, 1, Duration::from_secs(1));
        let t0 = Instant::now() + Duration::from_secs(5);
        for i in 0..MAX_RATE_CLIENTS + 10 {
            let _ = rl.check(format!("consumer-{i}").into(), t0);
        }
        assert_eq!(rl.tracked(), MAX_RATE_CLIENTS, "the table stops growing");
        // A key past the cap is counted in an overflow bucket: limited,
        // not free.
        let _ = rl.check("late-1".into(), t0);
        assert!(rl.check("late-1".into(), t0).is_err());
        // Once buckets are full again, idle keys are swept for new ones.
        let later = t0 + Duration::from_secs(10);
        assert!(rl.check("late-2".into(), later).is_ok());
        assert!(rl.tracked() <= 1, "idle keys evicted: {}", rl.tracked());
        // Consumer keys are independent of each other.
        assert!(rl.check("a".into(), later).is_ok());
        assert!(rl.check("a".into(), later).is_err());
        assert!(rl.check("b".into(), later).is_ok());
    }

    #[test]
    fn rate_limit_allows_the_burst_then_the_average() {
        let rl: RateLimiter = RateLimiter::new(10, 3, Duration::from_secs(1));
        let c = "192.0.2.1".parse().unwrap();
        let t0 = Instant::now() + Duration::from_secs(5);
        assert!((0..3).all(|_| rl.allow(c, t0)), "burst");
        assert!(!rl.allow(c, t0));
        // One interval (100 ms) later one more request fits.
        assert!(rl.allow(c, t0 + Duration::from_millis(100)));
        assert!(!rl.allow(c, t0 + Duration::from_millis(100)));
        // Another client has its own bucket.
        assert!(rl.allow("192.0.2.2".parse().unwrap(), t0));
    }

    #[test]
    fn a_redirect_keeps_or_changes_host_and_path() {
        let go = |to: &str, path: serde_json::Value, uri: &str, host: &str| {
            let r = serde_json::json!({"to": to, "path": path});
            let r = serde_json::from_value(r).expect("a redirect");
            let rule = Redirect::new(&r, "/old").expect("compiles");
            let uri: http::Uri = uri.parse().expect("uri");
            if !rule.is_for(uri.path()) {
                return None;
            }
            let to = rule.answer(&uri, host).ok()?;
            Some(to.to_str().expect("text").to_owned())
        };
        let same = serde_json::Value::Null;
        let page = serde_json::json!({"type": "replace", "path": "/new"});
        let moved = serde_json::json!({"type": "replace_prefix", "with": "/new"});
        let cut = serde_json::json!({"type": "replace_prefix", "with": "/"});
        for (to, path, uri, host, want) in [
            (
                "https://b.test",
                &same,
                "/old/x?a=1",
                "a.test",
                "https://b.test/old/x?a=1",
            ),
            (
                "http://{host}:8080",
                &same,
                "/old",
                "a.test",
                "http://a.test:8080/old",
            ),
            ("https://{host}", &same, "/", "[::1]", "https://[::1]/"),
            (
                "https://{host}",
                &page,
                "/old/x?a=1",
                "a.test",
                "https://a.test/new?a=1",
            ),
            (
                "https://b.test:1",
                &moved,
                "/old/x?a=1",
                "a.test",
                "https://b.test:1/new/x?a=1",
            ),
            (
                "https://{host}",
                &moved,
                "/old",
                "a.test",
                "https://a.test/new",
            ),
            // Whatever is left of the path is never read as a host.
            (
                "https://{host}",
                &cut,
                "/old//evil.test/x",
                "a.test",
                "https://a.test/evil.test/x",
            ),
            ("https://{host}", &cut, "/old", "a.test", "https://a.test/"),
        ] {
            let got = go(to, path.clone(), uri, host);
            assert_eq!(got.as_deref(), Some(want), "{to} {path} {uri}");
        }
        assert_eq!(go("https://{host}", same, "/", ""), None);
        // An expression sends on the paths it is in, and no other: the new
        // one would be sent to itself again and again.
        let blog = serde_json::json!({
            "type": "replace_regex", "regex": "^/blog/([0-9]+)/(.*)$", "with": "/posts/$2",
        });
        assert_eq!(
            go(
                "https://{host}",
                blog.clone(),
                "/blog/7/a%20b?x=1",
                "a.test"
            )
            .as_deref(),
            Some("https://a.test/posts/a%20b?x=1")
        );
        assert_eq!(go("https://{host}", blog, "/posts/a", "a.test"), None);
    }

    #[test]
    fn mapped_allow_entries_are_their_ipv4_range_never_everything() {
        let m = Middlewares {
            ip_allowlist: vec!["::ffff:203.0.113.5".into(), "::ffff:10.0.0.0/104".into()],
            ..Middlewares::default()
        };
        let c = CompiledMiddlewares::compile(&m, None, None, None, None, &a_route("r"))
            .expect("compiles")
            .expect("some");
        let allowed = |a: &str| {
            let peer: IpAddr = a.parse().unwrap();
            let peer = peer.to_canonical();
            c.allow
                .as_ref()
                .expect("list")
                .iter()
                .any(|(n, b)| in_network(peer, *n, *b))
        };
        assert!(allowed("203.0.113.5"));
        assert!(allowed("::ffff:203.0.113.5"));
        assert!(allowed("10.200.0.1"));
        assert!(!allowed("203.0.113.6"), "fails closed");
        assert!(!allowed("192.0.2.1"));
        assert!(!in_network(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.0".parse().unwrap(),
            200
        ));
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let rl: RateLimiter = RateLimiter::new(1, 1, Duration::from_secs(60));
        let t = Instant::now() + Duration::from_secs(1);
        assert!(rl.allow("2001:db8:1:2::1".parse().unwrap(), t));
        assert!(
            !rl.allow("2001:db8:1:2:ffff::9".parse().unwrap(), t),
            "same /64"
        );
        assert!(
            rl.allow("2001:db8:1:3::1".parse().unwrap(), t),
            "another /64"
        );
    }

    fn full_table(rl: &RateLimiter) {
        let mut c = rl.clients.lock().unwrap();
        for i in 0..MAX_RATE_CLIENTS {
            let ip = IpAddr::from(u32::try_from(i).unwrap().to_be_bytes());
            c.insert(ip, u64::MAX);
        }
    }

    #[test]
    fn a_full_client_table_still_limits_every_late_client() {
        let rl: RateLimiter = RateLimiter::new(1, 1, Duration::from_secs(3600));
        let t = Instant::now() + Duration::from_secs(1);
        full_table(&rl);
        let late = |i: u8| IpAddr::from([203, 0, 113, i]);
        let _ = rl.allow(late(1), t);
        assert!(!rl.allow(late(1), t), "a late client is limited, not free");
        assert_eq!(rl.clients.lock().unwrap().len(), MAX_RATE_CLIENTS);
        assert_eq!(
            rl.overflow.lock().unwrap().len(),
            OVERFLOW_BUCKETS,
            "the overflow buckets are a fixed number"
        );
    }

    #[test]
    fn late_clients_of_a_full_table_do_not_all_share_one_bucket() {
        let rl: RateLimiter = RateLimiter::new(1, 1, Duration::from_secs(3600));
        let t = Instant::now() + Duration::from_secs(1);
        assert!(rl.overflow.lock().unwrap().is_empty(), "made when needed");
        full_table(&rl);
        // One request each from 64 late clients: were they one bucket,
        // only the first would pass.
        let passed = (0..64u8)
            .filter(|i| rl.allow(IpAddr::from([198, 51, 100, *i]), t))
            .count();
        assert!(passed >= 48, "{passed} of 64 late clients passed");
        // And each is still held to the limit.
        let again = (0..64u8)
            .filter(|i| rl.allow(IpAddr::from([198, 51, 100, *i]), t))
            .count();
        assert_eq!(again, 0);
    }

    #[test]
    fn buckets_outlive_a_change_that_leaves_the_limit_alone() {
        use ployrix_gateway_config::{RateLimit, RateLimitKey};
        let states = RateStates::default();
        let limit = RateLimit {
            average: 1,
            burst: 1,
            period_seconds: 600,
            key: RateLimitKey::Ip,
        };
        let m = Middlewares {
            rate_limit: Some(limit),
            ..Middlewares::default()
        };
        let compiled = |limit: &RateLimit,
                        route: &str,
                        keep: &mut std::collections::HashSet<String>| {
            let m = Middlewares {
                rate_limit: Some(*limit),
                ..m.clone()
            };
            let mut c = CompiledMiddlewares::compile(&m, None, None, None, None, &a_route(route))
                .expect("compiles")
                .expect("some");
            c.keep_rate_state(&states, "t", route, limit, keep);
            c
        };
        let peer: IpAddr = "192.0.2.7".parse().unwrap();
        let mut keep = std::collections::HashSet::new();
        assert!(compiled(&limit, "r", &mut keep).check_rate(peer).is_none());
        // The same route compiled again: the client is still over.
        assert!(compiled(&limit, "r", &mut keep).check_rate(peer).is_some());
        // Another route of the tenant has its own buckets.
        assert!(
            compiled(&limit, "other", &mut keep)
                .check_rate(peer)
                .is_none()
        );
        // A changed limit starts anew.
        let wider = RateLimit { burst: 2, ..limit };
        assert!(compiled(&wider, "r", &mut keep).check_rate(peer).is_none());
        // Routes that are gone are forgotten.
        assert_eq!(states.routes(), 2);
        states.retain(&["t\u{0}other".to_owned()].into_iter().collect());
        assert_eq!(states.routes(), 1);
        assert!(compiled(&wider, "r", &mut keep).check_rate(peer).is_none());
    }

    #[test]
    fn basic_credentials_decode_strictly() {
        assert_eq!(
            decode_basic(b"Basic dXNlcjpwYXNz"),
            Some(("user".into(), "pass".into()))
        );
        assert_eq!(
            decode_basic(b"basic dTpwOng="),
            Some(("u".into(), "p:x".into()))
        );
        for bad in [
            &b"Bearer dXNlcjpwYXNz"[..],
            b"Basic dXNlcjpwYXN",
            b"Basic dXNlcnBhc3M=",
            b"Basic d=Nlcjpw",
            b"Basic ",
            b"Basic",
        ] {
            assert_eq!(decode_basic(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    proptest::proptest! {
        /// The decoder here and the `base64` crate read the same.
        #[test]
        fn base64_is_read_as_the_crate_reads_it(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..80),
            text in "[A-Za-z0-9+/=_ -]{1,24}",
        ) {
            use base64::Engine as _;
            use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
            // Bits after the last byte are let go, as clients send them.
            let theirs = GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
            );
            let encoded = theirs.encode(&bytes);
            proptest::prop_assert_eq!(base64_decode(encoded.as_bytes()), Some(bytes));
            proptest::prop_assert_eq!(base64_decode(text.as_bytes()), theirs.decode(&text).ok());
        }
    }

    /// What is remembered of a sign-in differs with every list, so it
    /// cannot be looked up in a table made beforehand.
    #[test]
    fn remembered_sign_ins_are_keyed() {
        let one = BasicAuth::new(&[]);
        let two = BasicAuth::new(&[]);
        let of = |a: &BasicAuth, p: &str| {
            cache_key(a.cache_key.as_ref().expect("random numbers"), "ops", p, "h")
        };
        assert_eq!(of(&one, "s3cret"), of(&one, "s3cret"));
        assert_ne!(of(&one, "s3cret"), of(&one, "s3cret2"));
        assert_ne!(of(&one, "s3cret"), of(&two, "s3cret"));
    }

    #[tokio::test]
    async fn bcrypt_users_are_verified_and_cached() {
        let hash = bcrypt::hash("s3cret", 4).unwrap();
        let auth = BasicAuth::new(&[ployrix_gateway_config::BasicAuthUser {
            username: "ops".into(),
            hash,
        }]);
        let hv = |s: &str| HeaderValue::try_from(s).unwrap();
        // ops:s3cret
        assert_eq!(
            auth.verify(Some(&hv("Basic b3BzOnMzY3JldA==")), None).await,
            Ok(true)
        );
        assert_eq!(auth.cache.lock().unwrap().len(), 1);
        assert_eq!(
            auth.verify(Some(&hv("Basic b3BzOnMzY3JldA==")), None).await,
            Ok(true)
        );
        // ops:wrong, nobody:s3cret, none
        assert_eq!(
            auth.verify(Some(&hv("Basic b3BzOndyb25n")), None).await,
            Ok(false)
        );
        assert_eq!(
            auth.verify(Some(&hv("Basic bm9ib2R5OnMzY3JldA==")), None)
                .await,
            Ok(false)
        );
        assert_eq!(auth.verify(None, None).await, Ok(false));
    }

    /// An unknown name is checked against a hash of the cost the users'
    /// have, and refused even with that user's password.
    #[tokio::test]
    async fn an_unknown_user_costs_what_a_known_one_does() {
        let user = |name: &str, cost| ployrix_gateway_config::BasicAuthUser {
            username: name.into(),
            hash: bcrypt::hash("s3cret", cost).expect("hash"),
        };
        let (ops, dev) = (user("ops", 5), user("dev", 5));
        let auth = BasicAuth::new(&[ops.clone(), dev.clone()]);
        // Another route or node, or the next configuration.
        let again = BasicAuth::new(&[dev, ops]);
        for name in ["nobody", "root", "admin", ""] {
            let decoy = auth.decoy(name).expect("a decoy");
            assert!(decoy.starts_with("$2b$05$"), "{decoy}");
            assert_eq!(again.decoy(name), Some(decoy), "the same everywhere");
        }
        // Names spread over the users.
        let seen: std::collections::HashSet<_> =
            (0..64).filter_map(|n| auth.decoy(&n.to_string())).collect();
        assert_eq!(seen.len(), 2);
        // nobody:s3cret
        let hv = HeaderValue::from_static("Basic bm9ib2R5OnMzY3JldA==");
        assert_eq!(auth.verify(Some(&hv), None).await, Ok(false));
        assert!(auth.cache.lock().expect("lock").is_empty());
    }

    /// `n` gateways that share a limit, each with a client's requests of
    /// `rate` per second, for `secs`; exchanged every second. Returns what
    /// passed in all.
    fn passed(limit: (u32, u32, u64), n: usize, rate: u64, secs: u64, share: bool) -> u64 {
        let (average, burst, period) = limit;
        let made = || RateLimiter::<IpAddr>::new(average, burst, Duration::from_secs(period));
        let gateways: Vec<_> = (0..n).map(|_| made()).collect();
        let key = IpAddr::from([192, 0, 2, 1]);
        let start = Instant::now() + Duration::from_secs(3_600);
        let mut told: Vec<u32> = vec![0; n];
        let mut passed = 0;
        for tick in 0..secs * 1_000 {
            let now = start + Duration::from_millis(tick);
            if share && tick % 1_000 == 0 {
                let text = key.to_string();
                for (i, g) in gateways.iter().enumerate() {
                    let theirs = [(text.as_str(), std::mem::take(&mut told[i]))];
                    let mut out = Vec::new();
                    let x = Exchange {
                        now: limiter_clock(now),
                        over: 1_000_000_000,
                        fresh: tick > 0,
                    };
                    g.exchange("r", &theirs, x, &mut out, 100);
                    for l in out {
                        for (j, t) in told.iter_mut().enumerate() {
                            *t += if i == j { 0 } else { l.2 };
                        }
                    }
                }
            }
            // Spread over the gateways in turn, at an even pace.
            let all = rate * n as u64;
            let due = |t: u64| t * all / 1_000;
            for r in due(tick)..due(tick + 1) {
                let g = &gateways[usize::try_from(r).unwrap() % n];
                passed += u64::from(g.check(key, now).is_ok());
            }
        }
        passed
    }

    #[test]
    fn a_limit_shared_by_gateways_holds_over_all_of_them() {
        // 100 a second, burst 20, three gateways that get 100 each.
        let alone = passed((100, 20, 1), 3, 100, 30, false);
        assert!(alone > 8_900, "{alone}");
        let shared = passed((100, 20, 1), 3, 100, 30, true);
        assert!((2_800..=3_400).contains(&shared), "{shared}");
        // A client below the limit is never refused: 99 in all.
        assert_eq!(passed((100, 20, 1), 3, 33, 30, true), 33 * 3 * 30);
        // A slow limit (6 a minute, all at once if need be): four minutes
        // of one request a second and gateway.
        let shared = passed((6, 6, 60), 3, 1, 240, true);
        assert!((24..=36).contains(&shared), "{shared}");
        let alone = passed((6, 6, 60), 3, 1, 240, false);
        assert!(alone > 80, "{alone}");
        // One gateway that is told nothing decides as before.
        assert_eq!(
            passed((100, 20, 1), 1, 150, 10, true),
            passed((100, 20, 1), 1, 150, 10, false)
        );
    }

    #[cfg(feature = "api-gateway")]
    #[test]
    fn a_consumers_own_limit_counts_other_gateways_too() {
        let cell = RateCell::new(10, 5, Duration::from_secs(10));
        let start = Instant::now() + Duration::from_secs(3_600);
        let at = |s: u64| start + Duration::from_secs(s);
        let x = |s: u64, fresh: bool| Exchange {
            now: limiter_clock(at(s)),
            over: 1_000_000_000,
            fresh,
        };
        assert!(cell.check(at(0)).is_ok());
        assert_eq!(cell.exchange(4, x(0, true)), 1);
        assert_eq!(cell.exchange(0, x(0, true)), 0);
        // Its own request and the others' four fill the bucket.
        assert!(cell.check(at(1)).is_ok(), "one second's worth is free");
        assert!(cell.check(at(1)).is_err());
        // Told after a silence: not at all.
        assert_eq!(cell.exchange(0, x(20, false)), 0);
    }
}
