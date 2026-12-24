//! The API Gateway module: consumers, API-key, JWT, token introspection,
//! OpenID Connect login and LDAP passwords per route
//! (`middlewares.api_key`, `jwt`, `introspection`, `oidc`, `ldap`), then
//! per-consumer rate limits and quotas, and usage analytics.
//!
//! Everything a request reads is built when a document is applied: the
//! consumer table (key id → digest, scopes, expiry, quota), per JWT
//! provider the cached public keys (refreshed by a task, see [`jwks`]),
//! introspection clients and their caches, OIDC clients and their
//! sessions, LDAP directories and the sign-ins they confirmed. Checking an API key is one hash lookup, one SHA-256 and a
//! fixed-length comparison; no lock is taken. Credentials are removed from
//! the request before it is forwarded, and the consumer header (if any) is
//! always the gateway's.
//!
//! What outlives a document ([`Shared`]): quota counters, analytics,
//! consumers' rate-limit buckets, introspection caches, OIDC sessions and
//! LDAP sign-ins (the last four while their settings do not change).
//!
//! Nothing here logs a key, a token, a secret, a password or a cookie.

pub mod analytics;
pub mod introspection;
pub mod jwks;
pub mod jwt;
pub mod ldap;
pub mod oidc;
pub mod outbound;
pub mod quota;

use crate::client::Body;
use crate::metrics::Metrics;
use crate::middleware::{RateCell, RateLimiter};
use crate::proxy::status;
use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode};
use ployrix_gateway_config::api_gateway::{
    ApiGatewaySettings, QuotaSettings, parse_api_key_hash, split_api_key,
};
use ployrix_gateway_config::shared_usage::{CONSUMERS, LetThrough};
use ployrix_gateway_config::{ConfigError, GatewayConfig, Middlewares, RateLimit, RateLimitKey};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Longest token subject used as a name (longer ones are counted by the
/// token's digest).
const MAX_SUBJECT_LEN: usize = 256;

/// The header read by default besides `Authorization: Bearer`.
pub const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// SHA-256 of a presented key, as the document stores it.
pub fn key_digest(key: &str) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Equal without an early exit (both sides are fixed-length digests).
fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug)]
struct ConsumerRt {
    id: Arc<str>,
    enabled: bool,
    /// Index into [`Consumers::tenants`]; `None` = any tenant's routes.
    tenant: Option<u32>,
    quota: Option<quota::Limits>,
    limiter: Option<Arc<RateCell>>,
}

struct KeyRt {
    id: Arc<str>,
    digest: [u8; 32],
    consumer: usize,
    scopes: Box<[Box<str>]>,
    expires_at: Option<u64>,
    revoked: bool,
    quota: Option<quota::Limits>,
}

impl std::fmt::Debug for KeyRt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRt")
            .field("id", &self.id)
            .field("consumer", &self.consumer)
            .field("expires_at", &self.expires_at)
            .field("revoked", &self.revoked)
            .finish_non_exhaustive()
    }
}

/// Consumers' rate-limit buckets by consumer id, with the settings they
/// were made for.
type Limiters = HashMap<Box<str>, (RateLimit, Arc<RateCell>)>;

/// The consumers of a document, for the request path.
#[derive(Debug, Default)]
pub struct Consumers {
    consumers: Vec<ConsumerRt>,
    keys: HashMap<Box<str>, KeyRt>,
    /// (provider, subject) → consumer.
    subjects: HashMap<(Box<str>, Box<str>), usize>,
    /// The tenants consumers name, numbered; a route's tenant is looked up
    /// once when it is compiled, so a request compares two integers.
    tenants: HashMap<Box<str>, u32>,
}

/// A digest no key has: compared against when the key id is unknown, so
/// an unknown id costs what a wrong secret costs.
const NO_DIGEST: [u8; 32] = [0xa5; 32];

impl Consumers {
    pub fn new(a: &ApiGatewaySettings) -> Self {
        Self::build(a, &Limiters::new()).0
    }

    /// The table, and the consumers' rate-limit buckets: those in `prior`
    /// with unchanged settings are kept (their counts with them).
    fn build(a: &ApiGatewaySettings, prior: &Limiters) -> (Self, Limiters) {
        let mut out = Self::default();
        let mut limiters = Limiters::new();
        for c in &a.consumers {
            let idx = out.consumers.len();
            let tenant = c.tenant.as_deref().map(|t| {
                let next = out.tenants.len() as u32;
                *out.tenants.entry(t.into()).or_insert(next)
            });
            let limiter = c.rate_limit.map(|rl| {
                let cell = match prior.get(c.id.as_str()) {
                    Some((was, cell)) if *was == rl => cell.clone(),
                    _ => Arc::new(RateCell::new(
                        rl.average,
                        rl.burst,
                        Duration::from_secs(rl.period_seconds.into()),
                    )),
                };
                limiters.insert(c.id.as_str().into(), (rl, cell.clone()));
                cell
            });
            out.consumers.push(ConsumerRt {
                id: c.id.as_str().into(),
                enabled: c.enabled,
                tenant,
                quota: c.quota.as_ref().map(quota::Limits::from),
                limiter,
            });
            for k in &c.api_keys {
                // Validated; a digest that does not parse leaves the key out.
                let Some(digest) = parse_api_key_hash(&k.hash) else {
                    continue;
                };
                out.keys.insert(
                    k.id.as_str().into(),
                    KeyRt {
                        id: k.id.as_str().into(),
                        digest,
                        consumer: idx,
                        scopes: k.scopes.iter().map(|s| s.as_str().into()).collect(),
                        expires_at: k.expires_at,
                        revoked: k.revoked,
                        quota: k.quota.as_ref().map(quota::Limits::from),
                    },
                );
            }
            for s in &c.jwt_subjects {
                out.subjects
                    .insert((s.provider.as_str().into(), s.subject.as_str().into()), idx);
            }
        }
        (out, limiters)
    }

    /// The number a route of `tenant` is checked against (`None`: no
    /// consumer belongs to that tenant).
    fn tenant_id(&self, tenant: &str) -> Option<u32> {
        self.tenants.get(tenant).copied()
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.consumers.len(), self.keys.len())
    }

    /// The consumer, key and scopes of an active key, or `None` (unknown
    /// id, wrong secret, revoked, expired, disabled consumer) — one answer
    /// for all of them.
    fn authenticate(
        &self,
        key: &str,
        now: u64,
        tenant: Option<u32>,
    ) -> Option<(usize, &KeyRt, &[Box<str>])> {
        let (id, _) = split_api_key(key)?;
        let presented = key_digest(key);
        let entry = self.keys.get(id);
        let matches = digests_equal(&presented, entry.map_or(&NO_DIGEST, |e| &e.digest));
        let e = entry.filter(|_| matches)?;
        if e.revoked || e.expires_at.is_some_and(|x| now >= x) {
            return None;
        }
        let c = self.consumers.get(e.consumer)?;
        (c.enabled && c.tenant.is_none_or(|t| Some(t) == tenant))
            .then_some((e.consumer, e, &*e.scopes))
    }

    fn by_subject(&self, provider: &str, subject: &str) -> Option<usize> {
        self.subjects
            .get(&(Box::from(provider), Box::from(subject)))
            .copied()
    }

    fn get(&self, i: usize) -> Option<&ConsumerRt> {
        self.consumers.get(i)
    }
}

/// What [`Shared`] holds now, in numbers.
#[derive(Debug, Clone, Copy)]
pub struct Held {
    pub introspectors: usize,
    /// Remembered introspection answers.
    pub answers: usize,
    pub oidc_clients: usize,
    pub sessions: usize,
    pub directories: usize,
    /// Remembered LDAP sign-ins.
    pub sign_ins: usize,
}

/// What outlives documents: quota counters, analytics, and (while their
/// settings stay) consumers' rate-limit buckets, introspection clients
/// with their caches and OIDC clients with their sessions.
#[derive(Debug)]
pub struct Shared {
    pub quotas: Arc<quota::QuotaStore>,
    pub analytics: Arc<analytics::Analytics>,
    metrics: Arc<Metrics>,
    introspectors: Mutex<HashMap<Box<str>, Arc<introspection::Introspector>>>,
    oidc: Mutex<HashMap<Box<str>, Arc<oidc::Client>>>,
    ldap: Mutex<HashMap<Box<str>, Arc<ldap::Directory>>>,
    limiters: Mutex<Limiters>,
}

impl Shared {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            quotas: Arc::default(),
            analytics: Arc::new(analytics::Analytics::new(metrics.clone())),
            metrics,
            introspectors: Mutex::default(),
            oidc: Mutex::default(),
            ldap: Mutex::default(),
            limiters: Mutex::default(),
        }
    }

    /// Makes `rt`'s clients and buckets the live ones (`None`: none).
    pub fn commit(&self, rt: Option<&ApiRuntime>) {
        *self.introspectors.lock().unwrap_or_else(|e| e.into_inner()) =
            rt.map(|r| r.introspectors.clone()).unwrap_or_default();
        *self.oidc.lock().unwrap_or_else(|e| e.into_inner()) =
            rt.map(|r| r.oidc.clone()).unwrap_or_default();
        *self.ldap.lock().unwrap_or_else(|e| e.into_inner()) =
            rt.map(|r| r.ldap.clone()).unwrap_or_default();
        *self.limiters.lock().unwrap_or_else(|e| e.into_inner()) =
            rt.map(|r| r.limiters.clone()).unwrap_or_default();
    }

    /// Exchanges consumers' own rate limits with other gateways; as
    /// [`crate::middleware::RateStates::exchange`].
    pub(crate) fn exchange_limits(
        &self,
        incoming: &crate::shared_usage::Incoming<'_>,
        x: crate::shared_usage::Exchange,
        out: &mut Vec<LetThrough>,
        max: usize,
    ) -> bool {
        let theirs: HashMap<&str, u32> = incoming
            .get(CONSUMERS)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let limiters = self.limiters.lock().unwrap_or_else(|e| e.into_inner());
        for (id, (_, cell)) in &*limiters {
            let n = cell.exchange(theirs.get(&**id).copied().unwrap_or(0), x);
            // At most one entry per consumer: a document has no more of
            // them than fit.
            if n > 0 && out.len() < max.saturating_mul(2) {
                out.push(LetThrough(CONSUMERS.to_owned(), id.to_string(), n));
            }
        }
        false
    }

    /// Introspection providers', OIDC clients' and LDAP directories' state
    /// (`GET /api-gateway/providers`).
    pub fn statuses(&self) -> serde_json::Value {
        let mut intro: Vec<_> = self
            .introspectors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|i| i.status())
            .collect();
        intro.sort_by(|a, b| a.id.cmp(&b.id));
        let mut oidc: Vec<_> = self
            .oidc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|c| c.status())
            .collect();
        oidc.sort_by(|a, b| a.id.cmp(&b.id));
        let mut ldap: Vec<_> = self
            .ldap
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|d| d.status())
            .collect();
        ldap.sort_by(|a, b| a.id.cmp(&b.id));
        serde_json::json!({
            "introspection_providers": intro,
            "oidc_clients": oidc,
            "ldap_directories": ldap,
        })
    }

    /// A live OIDC client (tests).
    #[doc(hidden)]
    pub fn oidc_client(&self, id: &str) -> Option<Arc<oidc::Client>> {
        self.oidc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// A live introspection provider (tests).
    #[doc(hidden)]
    pub fn introspector(&self, id: &str) -> Option<Arc<introspection::Introspector>> {
        self.introspectors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// What it holds now (introspection providers, OIDC clients, LDAP
    /// directories and what they remember).
    pub fn footprint(&self) -> Held {
        let intro = self.introspectors.lock().unwrap_or_else(|e| e.into_inner());
        let oidc = self.oidc.lock().unwrap_or_else(|e| e.into_inner());
        let ldap = self.ldap.lock().unwrap_or_else(|e| e.into_inner());
        Held {
            introspectors: intro.len(),
            answers: intro.values().map(|i| i.cached_len()).sum(),
            oidc_clients: oidc.len(),
            sessions: oidc.values().map(|c| c.counts().0).sum(),
            directories: ldap.len(),
            sign_ins: ldap.values().map(|d| d.cached_len()).sum(),
        }
    }

    /// Current usage of consumers', keys' and routes' quotas, for the
    /// document `cfg` (`GET /api-gateway/quotas`), optionally for one
    /// consumer.
    pub fn quota_report(&self, cfg: &GatewayConfig, consumer: Option<&str>) -> serde_json::Value {
        let now = now_unix();
        let mut rows = Vec::new();
        let mut row = |subject: String, kind: &str, who: &str, limits: quota::Limits| {
            let used = self.quotas.used(&subject, now);
            let windows: Vec<serde_json::Value> = (0..4)
                .filter_map(|w| {
                    let limit = limits.0[w]?;
                    let (_, end) = quota::window(w, now);
                    Some(serde_json::json!({
                        "window": quota::WINDOWS[w], "limit": limit, "used": used[w],
                        "remaining": limit.saturating_sub(used[w]), "resets_at": end,
                    }))
                })
                .collect();
            rows.push(serde_json::json!({"kind": kind, "subject": who, "windows": windows}));
        };
        let Some(a) = &cfg.api_gateway else {
            return serde_json::json!({"now_unix": now, "counters": 0, "quotas": []});
        };
        for c in &a.consumers {
            if consumer.is_some_and(|x| x != c.id) {
                continue;
            }
            if let Some(q) = &c.quota {
                row(subject_consumer(&c.id), "consumer", &c.id, q.into());
            }
            for k in &c.api_keys {
                if let Some(q) = &k.quota {
                    row(
                        subject_key(&k.id),
                        "key",
                        &format!("{}/{}", c.id, k.id),
                        q.into(),
                    );
                }
            }
            for r in &cfg.routes {
                if let Some(q) = r.middlewares.quota.as_ref().filter(|q| !q.is_empty()) {
                    row(
                        subject_route(&r.id, &c.id),
                        "route",
                        &format!("{}/{}", r.id, c.id),
                        (&**q).into(),
                    );
                }
            }
        }
        serde_json::json!({"now_unix": now, "counters": self.quotas.len(), "quotas": rows})
    }
}

fn subject_consumer(id: &str) -> String {
    format!("c:{id}")
}
fn subject_key(id: &str) -> String {
    format!("k:{id}")
}
fn subject_route(route: &str, who: &str) -> String {
    format!("r:{route}\u{0}{who}")
}

/// What the routes of one document use.
#[derive(Debug)]
pub struct ApiRuntime {
    pub consumers: Arc<Consumers>,
    /// `jwt_providers` by id.
    pub providers: HashMap<Box<str>, Arc<jwks::Provider>>,
    /// The providers behind `oidc_clients`, by `oidc:<id>`.
    pub oidc_providers: HashMap<Box<str>, Arc<jwks::Provider>>,
    pub introspectors: HashMap<Box<str>, Arc<introspection::Introspector>>,
    pub ldap: HashMap<Box<str>, Arc<ldap::Directory>>,
    pub oidc: HashMap<Box<str>, Arc<oidc::Client>>,
    pub quotas: Arc<quota::QuotaStore>,
    pub analytics: Arc<analytics::Analytics>,
    pub quota_settings: QuotaSettings,
    metrics: Arc<Metrics>,
    limiters: Limiters,
}

impl ApiRuntime {
    /// The runtime for `cfg` (control path): `None` when the document has
    /// no `api_gateway` section. Providers and clients whose entry did not
    /// change are the running ones (keys, caches, sessions and tasks
    /// kept).
    pub fn prepare(
        cfg: &GatewayConfig,
        registry: &jwks::Registry,
        shared: &Shared,
    ) -> Result<Option<Arc<Self>>, ConfigError> {
        let Some(a) = &cfg.api_gateway else {
            return Ok(None);
        };
        let providers = registry.prepare(&a.jwt_providers)?;
        let oidc_providers =
            registry.prepare_keyed(a.oidc_clients.iter().enumerate().map(|(i, c)| {
                (
                    format!("oidc:{}", c.id),
                    oidc::provider_spec(c),
                    format!("api_gateway.oidc_clients[{i}]"),
                )
            }))?;
        let mut introspectors = HashMap::new();
        {
            let live = shared
                .introspectors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (i, p) in a.introspection_providers.iter().enumerate() {
                let it = match live.get(p.id.as_str()) {
                    Some(running) if running.spec() == p => running.clone(),
                    _ => Arc::new(introspection::Introspector::new(
                        p,
                        &format!("api_gateway.introspection_providers[{i}]"),
                    )?),
                };
                introspectors.insert(p.id.as_str().into(), it);
            }
        }
        let mut clients = HashMap::new();
        {
            let live = shared.oidc.lock().unwrap_or_else(|e| e.into_inner());
            for (i, c) in a.oidc_clients.iter().enumerate() {
                let Some(provider) = oidc_providers.get(format!("oidc:{}", c.id).as_str()) else {
                    continue;
                };
                let client = match live.get(c.id.as_str()) {
                    Some(running)
                        if running.spec() == c && Arc::ptr_eq(running.provider(), provider) =>
                    {
                        running.clone()
                    }
                    _ => Arc::new(oidc::Client::new(
                        c,
                        provider.clone(),
                        &format!("api_gateway.oidc_clients[{i}]"),
                    )?),
                };
                clients.insert(c.id.as_str().into(), client);
            }
        }
        let mut directories = HashMap::new();
        {
            let live = shared.ldap.lock().unwrap_or_else(|e| e.into_inner());
            for (i, d) in a.ldap_directories.iter().enumerate() {
                let it = match live.get(d.id.as_str()) {
                    Some(running) if running.spec() == d => running.clone(),
                    _ => Arc::new(ldap::Directory::new(
                        d,
                        &format!("api_gateway.ldap_directories[{i}]"),
                    )?),
                };
                directories.insert(d.id.as_str().into(), it);
            }
        }
        let (consumers, limiters) = {
            let prior = shared.limiters.lock().unwrap_or_else(|e| e.into_inner());
            Consumers::build(a, &prior)
        };
        shared.analytics.configure(&a.analytics);
        Ok(Some(Arc::new(Self {
            consumers: Arc::new(consumers),
            providers,
            oidc_providers,
            introspectors,
            ldap: directories,
            oidc: clients,
            quotas: shared.quotas.clone(),
            analytics: shared.analytics.clone(),
            quota_settings: a.quotas,
            metrics: shared.metrics.clone(),
            limiters,
        })))
    }

    /// Every JWT provider to keep running: `jwt_providers` and the OIDC
    /// clients' own.
    pub fn all_providers(&self) -> HashMap<Box<str>, Arc<jwks::Provider>> {
        let mut all = self.providers.clone();
        all.extend(
            self.oidc_providers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        all
    }
}

/// Who a request authenticated as.
#[derive(Debug, Default)]
struct Identity {
    /// Index into the consumer table.
    consumer: Option<usize>,
    /// The consumer's id, or the namespaced subject
    /// (`jwt:<provider>:<sub>`, `oauth:<provider>:<sub>`,
    /// `oidc:<client>:<sub>`, `ldap:<directory>:<name>`).
    name: Option<Arc<str>>,
    /// The API key's id and quota.
    key: Option<(Arc<str>, Option<quota::Limits>)>,
    /// What keyed rate limits and route quotas count by when there is no
    /// `name` (a token without a usable subject): the token's digest.
    anonymous: Option<Arc<str>>,
}

/// Where a route reads the API key.
#[derive(Debug)]
enum KeySource {
    /// `Authorization: Bearer` or `X-API-Key`.
    Default,
    Bearer,
    Header(HeaderName),
}

#[derive(Debug)]
struct ApiKeyCheck {
    source: KeySource,
    query: Option<Box<str>>,
    scopes: Box<[Box<str>]>,
    consumer_header: Option<HeaderName>,
}

/// How a bearer token (JWT or opaque) is verified.
#[derive(Debug)]
enum TokenSource {
    Jwt(Arc<jwks::Provider>),
    Introspection(Arc<introspection::Introspector>),
}

#[derive(Debug)]
struct TokenCheck {
    source: TokenSource,
    /// The id subjects are namespaced and mapped with.
    provider: Box<str>,
    /// `jwt` or `oauth`, for subjects that are no consumer's.
    namespace: &'static str,
    scopes: Box<[Box<str>]>,
    require_consumer: bool,
    consumer_header: Option<HeaderName>,
    forward_token: bool,
}

#[derive(Debug)]
struct OidcCheck {
    client: Arc<oidc::Client>,
    consumer_header: Option<HeaderName>,
    email_header: Option<HeaderName>,
    /// Any one of these; empty: everybody who can log in.
    groups: Vec<String>,
    groups_header: Option<HeaderName>,
}

#[derive(Debug)]
struct LdapCheck {
    directory: Arc<ldap::Directory>,
    /// Any one of these; empty: everybody in the directory.
    groups: Vec<ldap::Wanted>,
    user_header: Option<HeaderName>,
    email_header: Option<HeaderName>,
    groups_header: Option<HeaderName>,
}

/// A route's API authentication.
#[derive(Debug)]
enum RouteAuth {
    ApiKey(ApiKeyCheck),
    Token(TokenCheck),
    Oidc(OidcCheck),
    Ldap(LdapCheck),
}

/// A route's per-key rate limit (`rate_limit` with a `key` other than
/// `ip`).
#[derive(Debug)]
struct KeyedLimit {
    key: RateLimitKey,
    /// Outlives the snapshot while the limit stays as it is.
    limiter: Arc<RateLimiter<Arc<str>>>,
    average: u32,
    period: u32,
}

/// Everything the `api_gateway` module does on one route: authentication,
/// then the route's keyed rate limit, the consumer's own rate limit, the
/// quotas, and the request's analytics series.
#[derive(Debug)]
pub struct RouteApi {
    route: Arc<str>,
    consumers: Arc<Consumers>,
    tenant: Option<u32>,
    auth: RouteAuth,
    rate: Option<KeyedLimit>,
    /// `Some(limits)`: the route's own quota per caller (empty: exempt).
    route_quota: Option<quota::Limits>,
    quotas: Arc<quota::QuotaStore>,
    analytics: Arc<analytics::Analytics>,
    metrics: Arc<Metrics>,
}

/// What travels from the middleware to the end of the request: the
/// analytics series to count the answer in, and the `RateLimit` headers to
/// add to it.
#[derive(Debug, Clone)]
pub struct ApiCall {
    series: Arc<analytics::Series>,
    headers: Option<(HeaderValue, HeaderValue)>,
    /// The consumer id and API key id the request authenticated with
    /// (the AI Gateway's budgets and usage are kept by them).
    consumer: Option<Arc<str>>,
    key: Option<Arc<str>>,
}

/// `RateLimit-Policy` (draft-ietf-httpapi-ratelimit-headers).
pub const RATELIMIT_POLICY: HeaderName = HeaderName::from_static("ratelimit-policy");
/// `RateLimit` (draft-ietf-httpapi-ratelimit-headers).
pub const RATELIMIT: HeaderName = HeaderName::from_static("ratelimit");

impl ApiCall {
    /// Adds the headers to the answer and keeps the call on it (counted
    /// when the response is finished, see [`ApiCall::record`]).
    pub fn attach(self, resp: &mut Response<Body>) {
        if let Some((policy, current)) = &self.headers {
            let h = resp.headers_mut();
            h.insert(RATELIMIT_POLICY, policy.clone());
            h.insert(RATELIMIT, current.clone());
        }
        resp.extensions_mut().insert(self);
    }

    pub fn record(&self, status: StatusCode, elapsed: Duration) {
        self.series.record(status.as_u16(), elapsed);
    }

    /// The consumer id and the API key id of the caller, when known.
    pub fn caller(&self) -> (Option<Arc<str>>, Option<Arc<str>>) {
        (self.consumer.clone(), self.key.clone())
    }
}

fn header_name(s: &str) -> Result<HeaderName, String> {
    HeaderName::try_from(s.to_ascii_lowercase()).map_err(|e| e.to_string())
}

fn scopes(list: &[String]) -> Box<[Box<str>]> {
    list.iter().map(|s| s.as_str().into()).collect()
}

impl RouteApi {
    /// The route's pipeline, or `None` when it uses nothing of the module.
    /// An entry that cannot be compiled is an error (the route is left out
    /// rather than served unguarded).
    pub fn compile(
        m: &Middlewares,
        api: Option<&ApiRuntime>,
        route: &str,
        tenant: &str,
    ) -> Result<Option<Self>, String> {
        if !m.uses_api_gateway() {
            return Ok(None);
        }
        let api = api.ok_or("API authentication needs the api_gateway section")?;
        let token = |source, provider: &str, namespace, j: &ployrix_gateway_config::JwtAuth| {
            Ok::<_, String>(RouteAuth::Token(TokenCheck {
                source,
                provider: provider.into(),
                namespace,
                scopes: scopes(&j.scopes),
                require_consumer: j.require_consumer,
                consumer_header: j.consumer_header.as_deref().map(header_name).transpose()?,
                forward_token: j.forward_token,
            }))
        };
        let other_tenant = |owner: Option<&str>, what: &str, id: &str| {
            if owner.is_some_and(|t| t != tenant) {
                Err(format!("{what} '{id}' belongs to another tenant"))
            } else {
                Ok(())
            }
        };
        let auth = if let Some(k) = &m.api_key {
            let source = match k.header.as_deref() {
                None => KeySource::Default,
                Some(h) if h.eq_ignore_ascii_case("authorization") => KeySource::Bearer,
                Some(h) => KeySource::Header(header_name(h)?),
            };
            RouteAuth::ApiKey(ApiKeyCheck {
                source,
                query: k.query_parameter.as_deref().map(Box::from),
                scopes: scopes(&k.scopes),
                consumer_header: k.consumer_header.as_deref().map(header_name).transpose()?,
            })
        } else if let Some(j) = &m.jwt {
            let p = api
                .providers
                .get(j.provider.as_str())
                .ok_or_else(|| format!("no JWT provider '{}'", j.provider))?;
            other_tenant(p.tenant(), "JWT provider", &j.provider)?;
            token(TokenSource::Jwt(p.clone()), &j.provider, "jwt", j)?
        } else if let Some(j) = &m.introspection {
            let p = api
                .introspectors
                .get(j.provider.as_str())
                .ok_or_else(|| format!("no introspection provider '{}'", j.provider))?;
            other_tenant(p.tenant(), "introspection provider", &j.provider)?;
            token(
                TokenSource::Introspection(p.clone()),
                &j.provider,
                "oauth",
                j,
            )?
        } else if let Some(o) = &m.oidc {
            let c = api
                .oidc
                .get(o.client.as_str())
                .ok_or_else(|| format!("no OIDC client '{}'", o.client))?;
            other_tenant(c.tenant(), "OIDC client", &o.client)?;
            RouteAuth::Oidc(OidcCheck {
                client: c.clone(),
                consumer_header: o.consumer_header.as_deref().map(header_name).transpose()?,
                email_header: o.email_header.as_deref().map(header_name).transpose()?,
                groups: o.groups.clone(),
                groups_header: o.groups_header.as_deref().map(header_name).transpose()?,
            })
        } else if let Some(l) = &m.ldap {
            let d = api
                .ldap
                .get(l.directory.as_str())
                .ok_or_else(|| format!("no LDAP directory '{}'", l.directory))?;
            other_tenant(d.tenant(), "LDAP directory", &l.directory)?;
            RouteAuth::Ldap(LdapCheck {
                directory: d.clone(),
                groups: l.groups.iter().map(|g| ldap::Wanted::new(g)).collect(),
                user_header: l.user_header.as_deref().map(header_name).transpose()?,
                email_header: l.email_header.as_deref().map(header_name).transpose()?,
                groups_header: l.groups_header.as_deref().map(header_name).transpose()?,
            })
        } else {
            return Err("quota and keyed rate limits need API authentication".into());
        };
        Ok(Some(Self {
            route: route.into(),
            consumers: api.consumers.clone(),
            tenant: api.consumers.tenant_id(tenant),
            auth,
            rate: m.rate_limit.filter(|r| !r.key.is_ip()).map(|r| KeyedLimit {
                key: r.key,
                limiter: Arc::new(RateLimiter::of(&r)),
                average: r.average,
                period: r.period_seconds,
            }),
            route_quota: m.quota.as_deref().map(quota::Limits::from),
            quotas: api.quotas.clone(),
            analytics: api.analytics.clone(),
            metrics: api.metrics.clone(),
        }))
    }

    /// Swaps the route's keyed rate-limit buckets for the lasting ones
    /// (`lasting`), when the route has such a limit.
    pub(crate) fn keep_rate_state(
        &mut self,
        lasting: impl FnOnce() -> Arc<RateLimiter<Arc<str>>>,
    ) -> bool {
        match &mut self.rate {
            Some(rate) => {
                rate.limiter = lasting();
                true
            }
            None => false,
        }
    }

    /// Whether visitors sign in with a password on every request, which
    /// the route's login guard counts.
    pub(crate) fn takes_passwords(&self) -> bool {
        matches!(self.auth, RouteAuth::Ldap(_))
    }

    fn call(&self, who: &Identity) -> ApiCall {
        ApiCall {
            series: self.analytics.series(
                &self.route,
                who.name.as_ref(),
                who.key.as_ref().map(|(k, _)| k),
            ),
            headers: None,
            consumer: who
                .consumer
                .and_then(|i| self.consumers.get(i))
                .map(|c| c.id.clone()),
            key: who.key.as_ref().map(|(k, _)| k.clone()),
        }
    }

    /// Refuses with `resp`, counted in analytics and Prometheus.
    fn refuse(
        &self,
        who: &Identity,
        reason: &'static str,
        mut resp: Response<Body>,
    ) -> Response<Body> {
        self.metrics.api_refused(&self.route, reason);
        let call = self.call(who);
        resp.extensions_mut().insert(call);
        crate::recent::because(
            resp,
            match reason {
                "unauthorized" => "api_unauthorized",
                "forbidden" => "api_forbidden",
                "unavailable" => "api_unavailable",
                "quota_exceeded" => "api_quota",
                _ => "api_rate_limit",
            },
        )
    }

    /// Authenticates and authorizes `req`, then applies rate limits and
    /// quotas. On success the credential is removed (unless a token route
    /// forwards it), the consumer header set, and the [`ApiCall`] put in
    /// the request's extensions; `Some(response)` refuses the request (the
    /// call is in the response's extensions). `Err`: the client `watch`
    /// counts for has tried too many passwords, for so long.
    pub async fn check<B>(
        &self,
        req: &mut Request<B>,
        watch: Option<crate::login_guard::Watch<'_>>,
    ) -> Result<Option<Response<Body>>, Duration> {
        let who = match &self.auth {
            RouteAuth::Ldap(l) => l
                .user(req, watch)
                .await?
                .and_then(|user| l.identity(self, req, &user)),
            RouteAuth::ApiKey(k) => k.check(self, req),
            RouteAuth::Token(t) => t.check(self, req).await,
            RouteAuth::Oidc(o) => o.check(self, req).await,
        };
        Ok(match who {
            Ok(who) => self.count(req, &who),
            Err(resp) => Some(self.not_let_in(resp)),
        })
    }

    /// The answer to a request whose sender is not known or not allowed.
    fn not_let_in(&self, mut resp: Response<Body>) -> Response<Body> {
        let reason = match resp.status() {
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => "unavailable",
            // A login redirect, the callback or logout: no refusal.
            _ => {
                let call = self.call(&Identity::default());
                resp.extensions_mut().insert(call);
                return resp;
            }
        };
        self.refuse(&Identity::default(), reason, resp)
    }

    /// Applies the rate limits and quotas of `who`, who may come in.
    fn count<B>(&self, req: &mut Request<B>, who: &Identity) -> Option<Response<Body>> {
        let now = Instant::now();
        if let Some(rl) = &self.rate {
            let key = match rl.key {
                RateLimitKey::ApiKey => who
                    .key
                    .as_ref()
                    .map_or_else(|| self.limit_key(who), |(k, _)| k.clone()),
                RateLimitKey::Ip | RateLimitKey::Consumer | RateLimitKey::Subject => {
                    self.limit_key(who)
                }
            };
            if let Err(wait) = rl.limiter.check(key, now) {
                return Some(self.refuse(
                    who,
                    "rate_limited",
                    too_many(wait, Some(("route", rl.average, rl.period))),
                ));
            }
        }
        let consumer = who.consumer.and_then(|i| self.consumers.get(i));
        if let Some(cell) = consumer.and_then(|c| c.limiter.as_ref())
            && let Err(wait) = cell.check(now)
        {
            return Some(self.refuse(who, "rate_limited", too_many(wait, None)));
        }
        let mut call = self.call(who);
        match self.quotas_take(who, consumer) {
            Ok(usage) => call.headers = usage.and_then(|u| u.headers()),
            Err(usage) => {
                let mut resp = status(StatusCode::TOO_MANY_REQUESTS);
                let wait = usage.tightest().map_or(60, |(_, _, reset)| reset.max(1));
                let h = resp.headers_mut();
                h.insert(header::RETRY_AFTER, HeaderValue::from(wait));
                if let Some((policy, current)) = usage.headers() {
                    h.insert(RATELIMIT_POLICY, policy);
                    h.insert(RATELIMIT, current);
                }
                return Some(self.refuse(who, "quota_exceeded", resp));
            }
        }
        req.extensions_mut().insert(call);
        None
    }

    /// Who a keyed rate limit or a route quota counts: the identity's
    /// name, else the token's digest, else the whole route (never nobody,
    /// which would be no limit). Never a consumer id: those have no `:`.
    fn limit_key(&self, who: &Identity) -> Arc<str> {
        who.name
            .clone()
            .or_else(|| who.anonymous.clone())
            .unwrap_or_else(|| Arc::from(format!("route:{}", self.route)))
    }

    /// Counts the request against the quotas that apply: the route's own
    /// (per caller) when it has one, else the key's and the consumer's.
    /// `Ok(usage)`: the tightest usage, for the headers; `Err(usage)`: the
    /// quota that refused (nothing counted).
    fn quotas_take(
        &self,
        who: &Identity,
        consumer: Option<&ConsumerRt>,
    ) -> Result<Option<quota::Usage>, quota::Usage> {
        let now = now_unix();
        let mut subjects: Vec<(String, quota::Limits)> = Vec::with_capacity(2);
        match &self.route_quota {
            Some(l) if l.is_empty() => {}
            Some(l) => subjects.push((subject_route(&self.route, &self.limit_key(who)), *l)),
            None => {
                if let Some((id, Some(l))) = &who.key {
                    subjects.push((subject_key(id), *l));
                }
                if let Some(c) = consumer
                    && let Some(l) = c.quota
                {
                    subjects.push((subject_consumer(&c.id), l));
                }
            }
        }
        let mut taken: Vec<&str> = Vec::new();
        let mut tightest: Option<quota::Usage> = None;
        let left = |u: &quota::Usage| u.tightest().map(|(_, left, _)| left);
        for (s, l) in &subjects {
            match self.quotas.take(s, l, now) {
                Ok(u) => {
                    taken.push(s);
                    if tightest.is_none_or(|t| left(&u) < left(&t)) {
                        tightest = Some(u);
                    }
                }
                Err(u) => {
                    for t in taken {
                        self.quotas.give_back(t, now);
                    }
                    return Err(u);
                }
            }
        }
        Ok(tightest)
    }
}

/// 429 for a rate limit: `Retry-After` in whole seconds (at least 1), and
/// for a route's limit the policy (`q` requests per `w` seconds).
fn too_many(wait: Duration, policy: Option<(&str, u32, u32)>) -> Response<Body> {
    let mut r = status(StatusCode::TOO_MANY_REQUESTS);
    let secs = (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1);
    let h = r.headers_mut();
    h.insert(header::RETRY_AFTER, HeaderValue::from(secs));
    if let Some((name, q, w)) = policy
        && let (Ok(p), Ok(c)) = (
            HeaderValue::try_from(format!("\"{name}\";q={q};w={w}")),
            HeaderValue::try_from(format!("\"{name}\";r=0;t={secs}")),
        )
    {
        h.insert(RATELIMIT_POLICY, p);
        h.insert(RATELIMIT, c);
    }
    r
}

fn unauthorized(challenge: &'static str) -> Response<Body> {
    let mut r = status(StatusCode::UNAUTHORIZED);
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(challenge),
    );
    r
}

fn forbidden_scope(bearer: bool) -> Response<Body> {
    let mut r = status(StatusCode::FORBIDDEN);
    if bearer {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"insufficient_scope\""),
        );
    }
    r
}

fn unavailable() -> Response<Body> {
    let mut r = status(StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
    r
}

fn has_scopes(granted: &[impl AsRef<str>], needed: &[Box<str>]) -> bool {
    needed
        .iter()
        .all(|n| granted.iter().any(|g| g.as_ref() == &**n))
}

/// The value after `Bearer ` (scheme case-insensitive), or `None`.
fn bearer(v: &HeaderValue) -> Option<&str> {
    let s = v.to_str().ok()?;
    let (scheme, rest) = s.split_at_checked(7)?;
    scheme
        .eq_ignore_ascii_case("bearer ")
        .then(|| rest.trim_matches(' '))
}

/// The one value of header `name`: `Err` when it is repeated.
fn single<'a, B>(req: &'a Request<B>, name: &HeaderName) -> Result<Option<&'a HeaderValue>, ()> {
    let mut all = req.headers().get_all(name).iter();
    let first = all.next();
    if all.next().is_some() {
        return Err(());
    }
    Ok(first)
}

fn strip_header<B>(req: &mut Request<B>, name: &HeaderName) {
    crate::proxy::strip_header(req.headers_mut(), name);
}

/// Sets the consumer header after removing every copy the client sent.
fn set_consumer<B>(req: &mut Request<B>, name: Option<&HeaderName>, value: &str) -> bool {
    set_header(req, name, value, 256)
}

/// The groups' names in header `name` (see [`oidc::groups_header`]).
fn set_groups<B>(req: &mut Request<B>, name: Option<&HeaderName>, groups: &[String]) {
    if name.is_some() {
        let _ = set_header(req, name, &oidc::groups_header(groups), usize::MAX);
    }
}

fn set_header<B>(
    req: &mut Request<B>,
    name: Option<&HeaderName>,
    value: &str,
    longest: usize,
) -> bool {
    let Some(name) = name else {
        return true;
    };
    strip_header(req, name);
    match HeaderValue::try_from(value) {
        Ok(v) if value.len() <= longest => {
            req.headers_mut().insert(name.clone(), v);
            crate::proxy::keep_from_connection(req.headers_mut(), std::slice::from_ref(name));
            true
        }
        _ => false,
    }
}

impl ApiKeyCheck {
    fn check<B>(&self, api: &RouteApi, req: &mut Request<B>) -> Result<Identity, Response<Body>> {
        const CHALLENGE: &str = "Bearer realm=\"api\"";
        // Every copy the client sent goes, whatever happens next.
        if let Some(h) = &self.consumer_header {
            strip_header(req, h);
        }
        let mut found: Vec<String> = Vec::with_capacity(1);
        let mut ambiguous = false;
        let mut from_header =
            |req: &Request<B>, name: &HeaderName, bearer_form: bool| match single(req, name) {
                Err(()) => ambiguous = true,
                Ok(None) => {}
                Ok(Some(v)) => {
                    let value = if bearer_form {
                        bearer(v)
                    } else {
                        v.to_str().ok().map(|s| s.trim_matches(' '))
                    };
                    match value {
                        Some(k) => found.push(k.to_owned()),
                        None if bearer_form => {}
                        None => ambiguous = true,
                    }
                }
            };
        match &self.source {
            KeySource::Default => {
                from_header(req, &header::AUTHORIZATION, true);
                from_header(req, &X_API_KEY, false);
            }
            KeySource::Bearer => from_header(req, &header::AUTHORIZATION, true),
            KeySource::Header(h) => from_header(req, h, false),
        }
        let mut query_rest = None;
        if let Some(param) = &self.query
            && let Some(q) = req.uri().query()
        {
            let mut rest = Vec::new();
            for pair in q.split('&') {
                match pair.split_once('=') {
                    Some((name, value)) if name == &**param => found.push(value.to_owned()),
                    None if pair == &**param => ambiguous = true,
                    _ => rest.push(pair),
                }
            }
            query_rest = Some(rest.join("&"));
        }
        if ambiguous || found.len() != 1 {
            return Err(unauthorized(CHALLENGE));
        }
        let key = &found[0];
        let Some((idx, k, granted)) = api.consumers.authenticate(key, now_unix(), api.tenant)
        else {
            return Err(unauthorized(CHALLENGE));
        };
        if !has_scopes(granted, &self.scopes) {
            return Err(forbidden_scope(false));
        }
        let consumer_id = api.consumers.get(idx).map(|c| c.id.clone());
        let who = Identity {
            consumer: Some(idx),
            name: consumer_id.clone(),
            key: Some((k.id.clone(), k.quota)),
            anonymous: None,
        };
        // The credential is not forwarded.
        match &self.source {
            KeySource::Default => {
                if req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(bearer)
                    .is_some()
                {
                    req.headers_mut().remove(header::AUTHORIZATION);
                }
                strip_header(req, &X_API_KEY);
            }
            KeySource::Bearer => {
                req.headers_mut().remove(header::AUTHORIZATION);
            }
            KeySource::Header(h) => strip_header(req, h),
        }
        if let Some(rest) = query_rest
            && strip_query(req, &rest).is_err()
        {
            return Err(status(StatusCode::BAD_REQUEST));
        }
        if !set_consumer(
            req,
            self.consumer_header.as_ref(),
            consumer_id.as_deref().unwrap_or(""),
        ) {
            return Err(status(StatusCode::INTERNAL_SERVER_ERROR));
        }
        Ok(who)
    }
}

/// Replaces the request's query with `rest` (the pairs that remain).
fn strip_query<B>(req: &mut Request<B>, rest: &str) -> Result<(), ()> {
    let path = req.uri().path();
    let pq = if rest.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{rest}")
    };
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(pq.parse().map_err(|_| ())?);
    *req.uri_mut() = http::Uri::from_parts(parts).map_err(|_| ())?;
    Ok(())
}

/// The consumer a subject of `provider` is (in this route's tenant), and
/// the identity sent upstream: the consumer's id, or the subject
/// namespaced so that an identity provider's user called `acme` is not
/// consumer `acme` to the upstream (consumer ids cannot contain `:`).
fn subject_identity(
    api: &RouteApi,
    provider: &str,
    namespace: &str,
    subject: Option<&str>,
) -> (Option<usize>, Option<Arc<str>>) {
    let consumer = subject
        .and_then(|s| api.consumers.by_subject(provider, s))
        // Another tenant's consumer is no consumer here.
        .filter(|i| {
            api.consumers
                .get(*i)
                .is_some_and(|c| c.tenant.is_none_or(|t| Some(t) == api.tenant))
        });
    let name = match (consumer.and_then(|i| api.consumers.get(i)), subject) {
        (Some(c), _) => Some(c.id.clone()),
        (None, Some(sub)) => Some(Arc::from(format!("{namespace}:{provider}:{sub}"))),
        (None, None) => None,
    };
    (consumer, name)
}

impl TokenCheck {
    async fn check<B>(
        &self,
        api: &RouteApi,
        req: &mut Request<B>,
    ) -> Result<Identity, Response<Body>> {
        const CHALLENGE: &str = "Bearer realm=\"api\"";
        const INVALID: &str = "Bearer realm=\"api\", error=\"invalid_token\"";
        if let Some(h) = &self.consumer_header {
            strip_header(req, h);
        }
        let token = match single(req, &header::AUTHORIZATION) {
            Ok(Some(v)) => match bearer(v) {
                Some(t) => t.to_owned(),
                None => return Err(unauthorized(CHALLENGE)),
            },
            _ => return Err(unauthorized(CHALLENGE)),
        };
        let (subject, granted) = match &self.source {
            TokenSource::Jwt(p) => {
                let Ok(parsed) = jwt::parse(&token, &p.algorithms) else {
                    return Err(unauthorized(INVALID));
                };
                let set = match p.keys_for(parsed.kid.as_deref()).await {
                    jwks::Keys::Ready(set) => set,
                    jwks::Keys::Unavailable => return Err(unavailable()),
                };
                let verified = set
                    .candidates(parsed.kid.as_deref(), parsed.alg)
                    .iter()
                    .any(|k| k.verify(parsed.alg, parsed.signing_input, &parsed.signature));
                if !verified {
                    return Err(unauthorized(INVALID));
                }
                let Ok(claims) = parsed.claims(&p.rules, now_unix()) else {
                    return Err(unauthorized(INVALID));
                };
                // As for introspection: a subject longer than a name is no
                // name (the token's digest counts instead).
                let subject = claims
                    .subject
                    .filter(|s| !s.is_empty() && s.len() <= MAX_SUBJECT_LEN);
                (subject, claims.scopes)
            }
            TokenSource::Introspection(i) => {
                // Only the size is bounded here: to the provider any value
                // is just a string.
                if token.is_empty() || token.len() > jwt::MAX_TOKEN_LEN {
                    return Err(unauthorized(INVALID));
                }
                match i.check(&token).await {
                    introspection::Verdict::Active(a) => (a.subject.clone(), a.scopes.clone()),
                    introspection::Verdict::Inactive => return Err(unauthorized(INVALID)),
                    introspection::Verdict::Unavailable => return Err(unavailable()),
                }
            }
        };
        let (consumer, name) =
            subject_identity(api, &self.provider, self.namespace, subject.as_deref());
        if consumer
            .and_then(|i| api.consumers.get(i))
            .is_some_and(|c| !c.enabled)
        {
            return Err(unauthorized(INVALID));
        }
        if self.require_consumer && consumer.is_none() {
            return Err(status(StatusCode::FORBIDDEN));
        }
        if !has_scopes(&granted, &self.scopes) {
            return Err(forbidden_scope(true));
        }
        if !self.forward_token {
            req.headers_mut().remove(header::AUTHORIZATION);
        }
        if self.consumer_header.is_some()
            && !name
                .as_deref()
                .is_some_and(|n| set_consumer(req, self.consumer_header.as_ref(), n))
        {
            // The upstream was promised an identity this token cannot
            // give in a header.
            return Err(unauthorized(INVALID));
        }
        let anonymous = name.is_none().then(|| {
            let d = key_digest(&token);
            let hex: String = d[..16].iter().map(|b| format!("{b:02x}")).collect();
            Arc::from(format!("{}:{}:#{hex}", self.namespace, self.provider))
        });
        Ok(Identity {
            consumer,
            name,
            key: None,
            anonymous,
        })
    }
}

impl OidcCheck {
    async fn check<B>(
        &self,
        api: &RouteApi,
        req: &mut Request<B>,
    ) -> Result<Identity, Response<Body>> {
        for h in [
            &self.consumer_header,
            &self.email_header,
            &self.groups_header,
        ]
        .into_iter()
        .flatten()
        {
            strip_header(req, h);
        }
        let session = match self.client.step(req).await {
            oidc::Step::Pass(s) => s,
            oidc::Step::Respond(r) => return Err(r),
        };
        if !self.groups.is_empty() && !session.groups.iter().any(|g| self.groups.contains(g)) {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let (consumer, name) =
            subject_identity(api, &self.client.id, "oidc", Some(&session.subject));
        if consumer
            .and_then(|i| api.consumers.get(i))
            .is_some_and(|c| !c.enabled)
        {
            return Err(status(StatusCode::FORBIDDEN));
        }
        if let Some(n) = &name
            && !set_consumer(req, self.consumer_header.as_ref(), n)
        {
            return Err(status(StatusCode::FORBIDDEN));
        }
        if let Some(e) = &session.email {
            // An address that does not fit a header is left out.
            let _ = set_consumer(req, self.email_header.as_ref(), e);
        }
        if !session.groups.is_empty() {
            set_groups(req, self.groups_header.as_ref(), &session.groups);
        }
        Ok(Identity {
            consumer,
            name,
            key: None,
            anonymous: None,
        })
    }
}

impl LdapCheck {
    /// Whose name and password the request has. The outer `Err`: its
    /// client has tried too many, for so long.
    async fn user<B>(
        &self,
        req: &mut Request<B>,
        watch: Option<crate::login_guard::Watch<'_>>,
    ) -> Result<Result<Arc<ldap::User>, Response<Body>>, Duration> {
        const CHALLENGE: &str = "Basic realm=\"restricted\", charset=\"UTF-8\"";
        for h in [&self.user_header, &self.email_header, &self.groups_header]
            .into_iter()
            .flatten()
        {
            strip_header(req, h);
        }
        let given = single(req, &header::AUTHORIZATION)
            .ok()
            .flatten()
            .and_then(|v| crate::middleware::decode_basic(v.as_bytes()));
        let Some((user, password)) = given else {
            return Ok(Err(unauthorized(CHALLENGE)));
        };
        // The application never sees the password.
        strip_header(req, &header::AUTHORIZATION);
        let password = zeroize::Zeroizing::new(password);
        Ok(match self.directory.check(&user, &password, watch).await? {
            ldap::Verdict::Known(u) => Ok(u),
            ldap::Verdict::Refused => Err(unauthorized(CHALLENGE)),
            ldap::Verdict::Unavailable => Err(unavailable()),
        })
    }

    /// Who `user` is to the route, told to the application in headers.
    fn identity<B>(
        &self,
        api: &RouteApi,
        req: &mut Request<B>,
        user: &ldap::User,
    ) -> Result<Identity, Response<Body>> {
        if !self.groups.is_empty()
            && !user
                .groups
                .iter()
                .any(|g| self.groups.iter().any(|w| w.is(g)))
        {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let (consumer, name) = subject_identity(api, &self.directory.id, "ldap", Some(&user.name));
        if consumer
            .and_then(|i| api.consumers.get(i))
            .is_some_and(|c| !c.enabled)
        {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let one = |s: &str| oidc::groups_header(std::slice::from_ref(&s.to_owned()));
        if !set_header(req, self.user_header.as_ref(), &one(&user.name), 1_024) {
            return Err(status(StatusCode::FORBIDDEN));
        }
        if let Some(e) = &user.email {
            // An address that does not fit a header is left out.
            let _ = set_consumer(req, self.email_header.as_ref(), e);
        }
        if self.groups_header.is_some() && !user.groups.is_empty() {
            let names: Vec<String> = user.groups.iter().map(|g| g.name.clone()).collect();
            set_groups(req, self.groups_header.as_ref(), &names);
        }
        Ok(Identity {
            consumer,
            name,
            key: None,
            anonymous: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::api_gateway::{ApiKey, Consumer};

    const KEY: &str =
        "pgk_0123456789abcdef_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn settings(expires_at: Option<u64>, revoked: bool, enabled: bool) -> ApiGatewaySettings {
        ApiGatewaySettings {
            consumers: vec![Consumer {
                id: "acme".into(),
                name: "Acme".into(),
                tenant: None,
                tags: vec![],
                enabled,
                api_keys: vec![ApiKey {
                    id: "0123456789abcdef".into(),
                    hash: format!("sha256:{}", hex(key_digest(KEY))),
                    scopes: vec!["read".into()],
                    label: None,
                    created_at: None,
                    expires_at,
                    revoked,
                    quota: None,
                }],
                jwt_subjects: vec![],
                quota: None,
                rate_limit: None,
            }],
            ..ApiGatewaySettings::default()
        }
    }

    #[test]
    fn keys_authenticate_only_while_active() {
        let c = Consumers::new(&settings(Some(100), false, true));
        let (idx, _, scopes) = c.authenticate(KEY, 99, None).expect("active");
        assert_eq!(&*c.get(idx).unwrap().id, "acme");
        assert_eq!(scopes.len(), 1);
        assert!(c.authenticate(KEY, 100, None).is_none(), "expired");
        let wrong = KEY.replace("ff00", "ff01");
        assert!(c.authenticate(&wrong, 1, None).is_none(), "wrong secret");
        let unknown = KEY.replace("0123456789abcdef", "fedcba9876543210");
        assert!(c.authenticate(&unknown, 1, None).is_none(), "unknown id");
        assert!(c.authenticate("pgk_short", 1, None).is_none());
        assert!(c.authenticate(&KEY.to_uppercase(), 1, None).is_none());
        let revoked = Consumers::new(&settings(None, true, true));
        assert!(revoked.authenticate(KEY, 1, None).is_none());
        let disabled = Consumers::new(&settings(None, false, false));
        assert!(disabled.authenticate(KEY, 1, None).is_none());
    }

    #[test]
    fn bearer_values_are_read_case_insensitively() {
        let v = |s: &str| HeaderValue::try_from(s).unwrap();
        assert_eq!(bearer(&v("Bearer abc")), Some("abc"));
        assert_eq!(bearer(&v("bearer abc")), Some("abc"));
        assert_eq!(bearer(&v("Basic abc")), None);
        assert_eq!(bearer(&v("Bearer")), None);
    }

    #[test]
    fn consumer_buckets_survive_a_rebuild_with_the_same_settings() {
        let mut a = settings(None, false, true);
        a.consumers[0].rate_limit = Some(RateLimit {
            average: 1,
            burst: 1,
            period_seconds: 3_600,
            key: RateLimitKey::Ip,
        });
        let (c1, l1) = Consumers::build(&a, &Limiters::new());
        let cell = c1.consumers[0].limiter.clone().unwrap();
        assert!(cell.check(Instant::now()).is_ok());
        let (c2, l2) = Consumers::build(&a, &l1);
        assert!(Arc::ptr_eq(
            &cell,
            c2.consumers[0].limiter.as_ref().unwrap()
        ));
        assert!(
            c2.consumers[0]
                .limiter
                .as_ref()
                .unwrap()
                .check(Instant::now())
                .is_err()
        );
        a.consumers[0].rate_limit.as_mut().unwrap().average = 2;
        let (c3, _) = Consumers::build(&a, &l2);
        assert!(!Arc::ptr_eq(
            &cell,
            c3.consumers[0].limiter.as_ref().unwrap()
        ));
    }

    #[test]
    fn rate_limit_answers_say_when_to_come_back() {
        let r = too_many(Duration::from_millis(1_500), Some(("route", 10, 60)));
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "2");
        assert_eq!(r.headers()[RATELIMIT_POLICY], "\"route\";q=10;w=60");
        assert_eq!(r.headers()[RATELIMIT], "\"route\";r=0;t=2");
        let r = too_many(Duration::from_millis(10), None);
        assert_eq!(r.headers()[header::RETRY_AFTER], "1");
        assert!(r.headers().get(RATELIMIT).is_none());
    }
}
