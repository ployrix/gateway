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
use crate::geoip::{CountryFilter, GeoDb};
use crate::metrics::Metrics;
use crate::net::in_network;
use crate::proxy::status;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use ployrix_gateway_config::{AccessStep, Middlewares, parse_cidr};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const MAX_RATE_CLIENTS: usize = 65_536;
pub const MAX_AUTH_CACHE: usize = 4_096;
pub const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);

/// What `countries` needs to compile: the live country database, the
/// route's id and the metrics to count refusals in.
#[derive(Debug)]
pub struct GeoCtx<'a> {
    pub db: Option<&'a Arc<GeoDb>>,
    pub route: &'a str,
    pub metrics: &'a Arc<Metrics>,
}

#[derive(Debug)]
pub struct CompiledMiddlewares {
    /// The access checks in the order they run (`order`), the first
    /// `access_len` of them.
    access: [AccessStep; 6],
    access_len: u8,
    deny: Box<[(IpAddr, u8)]>,
    allow: Option<Box<[(IpAddr, u8)]>>,
    /// The route's CORS policy (`cors`).
    pub(crate) cors: Option<Box<crate::cors::Policy>>,
    countries: Option<CountryFilter>,
    /// The buckets outlive the snapshot while the route's limit stays as
    /// it is (`keep_rate_state`).
    rate: Option<Arc<RateLimiter<IpAddr>>>,
    redirect: Option<(Box<str>, StatusCode)>,
    auth: Option<BasicAuth>,
    request_headers: Box<[(HeaderName, Option<HeaderValue>)]>,
    response_headers: Box<[(HeaderName, Option<HeaderValue>)]>,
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

impl CompiledMiddlewares {
    /// `None` when the route has no middleware. `m` must have passed
    /// validation; an entry that does not compile makes the whole route
    /// unusable (`Err`) rather than silently weaker.
    /// `error_files`: the pages read from the route's `errors.dir` when the
    /// configuration was applied. `geo`: needed (with a database) by a
    /// route that uses `countries`.
    pub fn compile(
        m: &Middlewares,
        error_files: Option<&std::collections::BTreeMap<String, String>>,
        geo: Option<GeoCtx<'_>>,
        api: ApiCtx<'_>,
        forward_auth: Option<crate::forward_auth::ForwardAuth>,
        route: &str,
        tenant: &str,
    ) -> Result<Option<Self>, String> {
        if m.is_empty() {
            return Ok(None);
        }
        // Given by the caller, which knows the upstreams.
        if m.forward_auth.is_some() != forward_auth.is_some() {
            return Err("forward_auth without its service".into());
        }
        #[cfg(feature = "api-gateway")]
        let api = crate::api_gateway::RouteApi::compile(m, api, route, tenant)?;
        #[cfg(not(feature = "api-gateway"))]
        let _ = (route, tenant);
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
            (
                Some(c),
                Some(GeoCtx {
                    db: Some(db),
                    route,
                    metrics,
                }),
            ) => Some(CountryFilter::new(c, db.clone(), route, metrics.clone())?),
            (Some(_), _) => return Err("countries needs the geoip database".into()),
        };
        let headers = |map: &std::collections::BTreeMap<String, String>| {
            map.iter()
                .map(|(k, v)| {
                    let name = HeaderName::try_from(k.as_str()).map_err(|e| e.to_string())?;
                    let value = if v.is_empty() {
                        None
                    } else {
                        Some(HeaderValue::try_from(v.as_str()).map_err(|e| e.to_string())?)
                    };
                    Ok((name, value))
                })
                .collect::<Result<Box<[_]>, String>>()
        };
        // Answers may be the visitor's own.
        let identified = !m.basic_auth.is_empty()
            || m.api_auth()
            || m.forward_auth.is_some()
            || m.client_certificate.is_some();
        let order = m.access_order();
        let mut access = [AccessStep::IpAllowlist; 6];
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
            rate: m
                .rate_limit
                .filter(|r| r.key.is_ip())
                .map(|r| Arc::new(RateLimiter::of(&r))),
            redirect: m.redirect.as_ref().map(|r| {
                (
                    r.to.as_str().into(),
                    // Validation allows only these four.
                    match r.code() {
                        301 => StatusCode::MOVED_PERMANENTLY,
                        307 => StatusCode::TEMPORARY_REDIRECT,
                        308 => StatusCode::PERMANENT_REDIRECT,
                        _ => StatusCode::FOUND,
                    },
                )
            }),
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
    /// removed.
    pub async fn check<B>(&self, req: &mut Request<B>, peer: IpAddr) -> Option<Response<Body>> {
        if let Some(resp) = self.check_sync(req, peer) {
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

    /// Synchronous middleware checks (IP lists, GeoIP country filter,
    /// rate limiter, login guard, redirects, CORS preflight) with zero
    /// async state.
    pub(crate) fn check_sync<B>(
        &self,
        req: &mut Request<B>,
        peer: IpAddr,
    ) -> Option<Response<Body>> {
        let peer = peer.to_canonical();
        // Browsers follow no redirect of a preflight: it is answered here,
        // by whatever refuses its client or by the policy.
        let preflight = self
            .cors
            .as_deref()
            .filter(|_| crate::cors::preflight(req.method(), req.headers()).is_some());
        for step in &self.access[..usize::from(self.access_len)] {
            let refused = match step {
                AccessStep::IpDenylist => self.check_deny(peer),
                AccessStep::IpAllowlist => self.check_allow(peer),
                AccessStep::Countries => self.check_countries(peer),
                AccessStep::RateLimit => self.check_rate(peer),
                AccessStep::LoginGuard => self.check_guard(req, peer),
                AccessStep::Redirect if preflight.is_some() => None,
                AccessStep::Redirect => self.check_redirect(req),
            };
            if refused.is_some() {
                return refused;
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
    fn check_rate(&self, peer: IpAddr) -> Option<Response<Body>> {
        let rate = self.rate.as_ref()?;
        (!rate.allow(peer, Instant::now())).then(|| status(StatusCode::TOO_MANY_REQUESTS))
    }

    fn check_guard<B>(&self, req: &Request<B>, peer: IpAddr) -> Option<Response<Body>> {
        let g = self.guard.as_ref()?;
        if (self.auth.is_some() || g.covers(req.uri().path()))
            && let Some(left) = g.banned(peer, Instant::now())
        {
            let mut r = status(StatusCode::TOO_MANY_REQUESTS);
            r.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(left.as_secs().max(1)),
            );
            return Some(r);
        }
        // Every POST to a counted path is an attempt (the answer is no
        // reliable sign of success: applications redirect after failures
        // too). The attempt that reaches the limit still goes through.
        if req.method() == http::Method::POST && g.counts(req.uri().path()) {
            g.record(peer, false, Instant::now());
        }
        None
    }

    fn check_redirect<B>(&self, req: &Request<B>) -> Option<Response<Body>> {
        let (origin, code) = self.redirect.as_ref()?;
        let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        Some(match HeaderValue::try_from(format!("{origin}{pq}")) {
            Ok(loc) => {
                let mut r = Response::new(empty());
                *r.status_mut() = *code;
                r.headers_mut().insert(header::LOCATION, loc);
                r
            }
            Err(_) => status(StatusCode::BAD_REQUEST),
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
        let peer = peer.to_canonical();
        if let Some(auth) = &self.auth {
            let ok = auth.verify(req.headers().get(header::AUTHORIZATION)).await;
            // A request without credentials is the browser asking for
            // them, not a failed login.
            if let Some(g) = &self.guard
                && req.headers().contains_key(header::AUTHORIZATION)
            {
                g.record(peer, ok, Instant::now());
            }
            if !ok {
                let mut r = status(StatusCode::UNAUTHORIZED);
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"restricted\", charset=\"UTF-8\""),
                );
                return Some(r);
            }
            req.headers_mut().remove(header::AUTHORIZATION);
        }
        #[cfg(feature = "api-gateway")]
        if let Some(api) = &self.api
            && let Some(refused) = api.check(req).await
        {
            return Some(refused);
        }
        None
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
            rate: _,
            redirect: _,
            guard: _,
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
            value.is_some()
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
        set_headers(h, &self.request_headers);
    }

    pub fn apply_response_headers(&self, h: &mut HeaderMap) {
        set_headers(h, &self.response_headers);
    }
}

fn set_headers(h: &mut HeaderMap, list: &[(HeaderName, Option<HeaderValue>)]) {
    for (name, value) in list {
        match value {
            Some(v) => {
                h.insert(name.clone(), v.clone());
            }
            None => {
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
    tat: Mutex<u64>,
}

#[cfg(feature = "api-gateway")]
impl RateCell {
    pub(crate) fn new(average: u32, burst: u32, period: Duration) -> Self {
        Self {
            gcra: Gcra::new(average, burst, period),
            tat: Mutex::new(0),
        }
    }

    /// `Err(wait)` when the request is over the limit.
    pub(crate) fn check(&self, now: Instant) -> Result<(), Duration> {
        let now = limiter_clock(now);
        let mut tat = self.tat.lock().unwrap_or_else(|e| e.into_inner());
        self.gcra.step(&mut tat, now).map_err(Duration::from_nanos)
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

impl<K: std::hash::Hash + Eq> Kept<K> {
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

impl<K: std::hash::Hash + Eq> RateLimiter<K> {
    pub(crate) fn new(average: u32, burst: u32, period: Duration) -> Self {
        Self {
            gcra: Gcra::new(average, burst, period),
            clients: Mutex::new(HashMap::new()),
            overflow: Mutex::new(Vec::new()),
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
        if let Some(tat) = clients.get_mut(&key) {
            return self.gcra.step(tat, now).map_err(wait);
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
        let ok = self.gcra.step(&mut tat, now);
        clients.insert(key, tat);
        ok.map_err(wait)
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
    /// SHA-256 of a verified `user:password` with its hash → expiry.
    cache: Mutex<HashMap<[u8; 32], Instant>>,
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

    async fn verify(&self, header: Option<&HeaderValue>) -> bool {
        let Some((user, password)) = header.and_then(|h| decode_basic(h.as_bytes())) else {
            return false;
        };
        let known = self.users.get(user.as_str()).cloned();
        let Some(hash) = known.clone().or_else(|| self.decoy(&user)) else {
            return false;
        };
        let key = cache_key(&user, &password, &hash);
        let now = Instant::now();
        if known.is_some()
            && self
                .cache
                .lock()
                .is_ok_and(|c| c.get(&key).is_some_and(|exp| *exp > now))
        {
            return true;
        }
        // A flood of wrong passwords must not queue genuine sign-ins
        // forever: past this wait the request is refused.
        let Ok(Ok(permit)) =
            tokio::time::timeout(BCRYPT_WAIT, bcrypt_slots().clone().acquire_owned()).await
        else {
            return false;
        };
        let check = hash.clone();
        let ok = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            bcrypt::verify(password.as_bytes(), &check).unwrap_or(false)
        })
        .await
        .unwrap_or(false);
        let ok = ok && known.is_some();
        if ok && let Ok(mut c) = self.cache.lock() {
            if c.len() >= MAX_AUTH_CACHE {
                c.retain(|_, exp| *exp > now);
                if c.len() >= MAX_AUTH_CACHE {
                    c.clear();
                }
            }
            c.insert(key, now + AUTH_CACHE_TTL);
        }
        ok
    }
}

fn cache_key(user: &str, password: &str, hash: &str) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [user, password, hash] {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part.as_bytes());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// `Basic <base64(user:password)>` → (user, password).
fn decode_basic(value: &[u8]) -> Option<(String, String)> {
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
/// at 4 KiB.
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
    fn mapped_allow_entries_are_their_ipv4_range_never_everything() {
        let m = Middlewares {
            ip_allowlist: vec!["::ffff:203.0.113.5".into(), "::ffff:10.0.0.0/104".into()],
            ..Middlewares::default()
        };
        let c = CompiledMiddlewares::compile(&m, None, None, None, None, "r", "t")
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
        let compiled =
            |limit: &RateLimit, route: &str, keep: &mut std::collections::HashSet<String>| {
                let m = Middlewares {
                    rate_limit: Some(*limit),
                    ..m.clone()
                };
                let mut c = CompiledMiddlewares::compile(&m, None, None, None, None, route, "t")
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

    #[tokio::test]
    async fn bcrypt_users_are_verified_and_cached() {
        let hash = bcrypt::hash("s3cret", 4).unwrap();
        let auth = BasicAuth::new(&[ployrix_gateway_config::BasicAuthUser {
            username: "ops".into(),
            hash,
        }]);
        let hv = |s: &str| HeaderValue::try_from(s).unwrap();
        // ops:s3cret
        assert!(auth.verify(Some(&hv("Basic b3BzOnMzY3JldA=="))).await);
        assert_eq!(auth.cache.lock().unwrap().len(), 1);
        assert!(auth.verify(Some(&hv("Basic b3BzOnMzY3JldA=="))).await);
        // ops:wrong, nobody:s3cret, none
        assert!(!auth.verify(Some(&hv("Basic b3BzOndyb25n"))).await);
        assert!(!auth.verify(Some(&hv("Basic bm9ib2R5OnMzY3JldA=="))).await);
        assert!(!auth.verify(None).await);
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
        assert!(!auth.verify(Some(&hv)).await);
        assert!(auth.cache.lock().expect("lock").is_empty());
    }
}
