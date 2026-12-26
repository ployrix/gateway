//! Host and path routing over a compiled, immutable table.
//!
//! Order (deterministic, independent of document order):
//! 1. an exact host match beats a wildcard match;
//! 2. then the higher `priority`;
//! 3. then an exact path before a prefix, then the longer path (of a
//!    `path_regex`, the plain text it begins with), then one with a
//!    `path_regex` before one without, and the longer expression;
//! 4. then a route with methods before one without (a route that does not
//!    list the request's method is skipped), then more header conditions,
//!    then more query conditions (a route whose conditions do not all match
//!    is skipped): Gateway API's HTTPRoute precedence;
//! 5. then the route id (lexicographic): routes with overlapping method
//!    sets reach it, and it keeps the order total.
//!
//! A host name of the installation's own (a route of the tenant
//! [`SYSTEM_TENANT`] names it) is not for another tenant's route for every
//! host, on no listener, and with `exclusive_hosts` no tenant's is
//! ([`Router::keep`]).

use crate::metrics::RouteMetrics;
use ployrix_gateway_config::path_regex::PathRegex;
use ployrix_gateway_config::path_replace::Replacement;
use ployrix_gateway_config::{GatewayConfig, SYSTEM_TENANT};
use std::collections::HashMap;
use std::sync::Arc;

/// What a matched route does; shared by every listener table it is in.
#[derive(Debug)]
pub struct CompiledRoute {
    pub id: Arc<str>,
    pub tenant: Arc<str>,
    pub path_prefix: Box<str>,
    /// `path_prefix` is the whole path.
    pub path_exact: bool,
    /// Must be found in the path as well.
    pub path_regex: Option<Arc<PathRegex>>,
    pub priority: i32,
    /// Headers that must all be present with such a value.
    pub headers: Box<[(http::HeaderName, Wanted)]>,
    /// Query parameters that must all be present ([`condition`]).
    pub query: Box<[Box<[u8]>]>,
    /// Methods the route takes; empty: all.
    pub methods: Box<[http::Method]>,
    /// Shared by every listener the route is on (one rate-limit state).
    pub middlewares: Option<Arc<crate::middleware::CompiledMiddlewares>>,
    pub action: Arc<Action>,
    /// Counters of this route on this listener.
    pub metrics: RouteMetrics,
    /// The route's in-flight limit (`limits.max_in_flight`), shared by
    /// every listener the route is on; `None` when off.
    pub(crate) gate: Option<Arc<crate::overload::Gate>>,
    /// The tenant's in-flight limit, shared by all its routes; `None`
    /// when off.
    pub(crate) tenant_gate: Option<Arc<crate::overload::Gate>>,
    /// Largest request body (`limits.max_request_body_bytes` of the route).
    pub(crate) max_body: Option<u64>,
    /// Security headers added to the route's responses; `None` when off.
    pub security: Option<Arc<crate::security_headers::Policy>>,
    /// The route's requests may be served by the flat path
    /// (`crate::http1_flat`): see [`flat_ok`].
    pub(crate) flat_ok: bool,
    /// What the route asks of those it lets in (`Route::access_rules`), a
    /// number for each: equal numbers of one snapshot are equal rules.
    pub(crate) rules: Box<[u64]>,
}

/// What a header condition asks of the header's value.
#[derive(Debug, Clone)]
pub enum Wanted {
    Exactly(http::HeaderValue),
    Like(Arc<PathRegex>),
    /// The same of all its lines as one value.
    Joined(Box<Wanted>),
}

impl Wanted {
    fn is_met(&self, value: &[u8]) -> bool {
        match self {
            Self::Exactly(v) => v.as_bytes() == value,
            Self::Like(x) => x.is_value(value),
            Self::Joined(one) => one.is_met(value),
        }
    }

    /// Whether the header `name` is there with what is asked for.
    fn is_met_by(&self, name: &http::HeaderName, headers: &http::HeaderMap) -> bool {
        let mut lines = headers
            .get_all(name)
            .iter()
            .map(http::HeaderValue::as_bytes);
        if !matches!(self, Self::Joined(_)) {
            return lines.any(|v| self.is_met(v));
        }
        match (lines.next(), lines.next()) {
            (None, _) => false,
            (Some(one), None) => self.is_met(one),
            (Some(first), Some(second)) => {
                let all: Vec<&[u8]> = [first, second].into_iter().chain(lines).collect();
                self.is_met(&all.join(&b", "[..]))
            }
        }
    }

    /// The expression that is looked for; `None` where the value is named.
    pub(crate) fn expression(&self) -> Option<&Arc<PathRegex>> {
        match self {
            Self::Exactly(_) => None,
            Self::Like(x) => Some(x),
            Self::Joined(one) => one.expression(),
        }
    }
}

impl CompiledRoute {
    /// Whether the route sends every visitor to HTTPS at the same name, and
    /// asks nobody first (`forward_auth` would show the request, cookies and
    /// all, to a server of its tenant's).
    fn only_to_https(&self) -> bool {
        matches!(*self.action, Action::RedirectHttps { .. })
            && self.middlewares.as_ref().is_none_or(|m| m.flat_ok())
    }

    /// How many header conditions it has, and how many name their value.
    fn told_headers(&self) -> (usize, usize) {
        (
            self.headers.len(),
            (self.headers.iter())
                .filter(|(_, w)| w.expression().is_none())
                .count(),
        )
    }

    /// Whether nobody who passes this route gets by a rule of `other`.
    fn covers(&self, other: &Self) -> bool {
        let refused = match &*other.action {
            Action::Respond(s) | Action::RespondText(s, _) => {
                s.is_client_error() || s.is_server_error()
            }
            _ => false,
        };
        // An answer of the gateway's own shows nothing of an application.
        !self.action.serves()
            || (!refused && other.rules.iter().all(|rule| self.rules.contains(rule)))
    }

    /// How closely the route describes a path: among those that match one,
    /// the greatest serves it (at the same priority).
    fn closeness(&self) -> (bool, usize, usize) {
        let regex = self.path_regex.as_deref();
        (
            self.path_exact,
            self.path_prefix
                .len()
                .max(regex.map_or(0, PathRegex::closeness)),
            regex.map_or(0, |r| r.pattern().len()),
        )
    }

    /// Whether every path the route matches begins with `script`, whole.
    fn names(&self, script: &str) -> bool {
        let fixed = self.path_regex.as_ref().map_or("", |r| r.fixed());
        prefix_matches(script, &self.path_prefix) || prefix_matches(script, fixed)
    }

    /// A prefix, by whole segments, of every path the route matches.
    fn within(&self) -> &str {
        let regex = self.path_regex.as_ref().map_or("", |r| r.fixed());
        let segments = &regex[..regex.rfind('/').unwrap_or(0)];
        if segments.len() > self.path_prefix.len() {
            segments
        } else {
            &self.path_prefix
        }
    }
}

/// Whether a route with this action and these middlewares is of the kind
/// the flat path (`crate::http1_flat`) serves: a plain forward, with
/// nothing that waits before the upstream is asked and nothing that
/// reshapes the response body. What the upstream itself must be like is
/// looked at per request, when it is known which one serves.
///
/// Every field is named (no `..`): a new one does not build until someone
/// decides here whether the flat path covers it.
pub(crate) fn flat_ok(
    action: &Action,
    middlewares: Option<&crate::middleware::CompiledMiddlewares>,
) -> bool {
    let Action::Forward {
        upstream: _,
        resolved: _,
        behind: _,
        fallback: _,
        // Applied by `proxy::upstream_path`, which both paths call.
        rewrite: _,
        retry,
        mirror,
    } = action
    else {
        return false;
    };
    retry.is_none() && mirror.is_none() && middlewares.is_none_or(|m| m.flat_ok())
}

#[derive(Debug)]
pub enum Action {
    Forward {
        upstream: Arc<str>,
        /// Pre-resolved upstream runtime from `Snapshot::compile` so hot-path
        /// forwarding skips per-request `HashMap<Arc<str>, _>` SipHash lookups.
        resolved: Option<Arc<crate::snapshot::UpstreamRt>>,
        /// The application, where `resolved` is the firewall before it.
        behind: Option<Arc<crate::snapshot::UpstreamRt>>,
        fallback: Option<Arc<crate::snapshot::UpstreamRt>>,
        rewrite: Option<Rewrite>,
        /// The route's retry policy; `None`: another target is asked only
        /// when no connection could be made.
        retry: Option<Box<crate::retry::RetryRt>>,
        /// The route's mirror and its upstream, resolved when compiled.
        mirror: Option<
            Box<(
                crate::mirror::MirrorRt,
                Option<Arc<crate::snapshot::UpstreamRt>>,
            )>,
        >,
    },
    RedirectHttps {
        status: http::StatusCode,
    },
    /// A fixed redirect: `location` is the document's `to`, checked when
    /// the document was validated.
    Redirect {
        status: http::StatusCode,
        location: http::HeaderValue,
        keep_query: bool,
    },
    Respond(http::StatusCode),
    /// The status with this plain text, sent as it is (no error page).
    RespondText(http::StatusCode, bytes::Bytes),
    #[cfg(feature = "hosting")]
    Static(Arc<crate::static_files::Site>),
    #[cfg(feature = "hosting")]
    Php(Arc<crate::php::PhpSite>),
    /// A route this build cannot serve (refused at apply; never matched).
    #[cfg(not(feature = "hosting"))]
    Unavailable,
    /// The AI Gateway's OpenAI-compatible API.
    #[cfg(feature = "ai-gateway")]
    Ai(Arc<crate::ai_gateway::RouteAi>),
}

impl Action {
    /// Whether requests get to an application or to files.
    fn serves(&self) -> bool {
        !matches!(
            self,
            Self::RedirectHttps { .. }
                | Self::Redirect { .. }
                | Self::Respond(_)
                | Self::RespondText(..)
        )
    }

    /// Whether both send requests to one application, as far as can be seen
    /// from here.
    fn same_application(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Forward {
                    upstream,
                    resolved,
                    behind,
                    ..
                },
                Self::Forward {
                    upstream: u,
                    resolved: r,
                    behind: b,
                    ..
                },
            ) => {
                let (a, b) = (
                    behind.as_ref().or(resolved.as_ref()),
                    b.as_ref().or(r.as_ref()),
                );
                upstream == u
                    || a.zip(b).is_some_and(|(a, b)| {
                        let (x, y) = (a.balancer.endpoints(), b.balancer.endpoints());
                        a.id == b.id || x.iter().any(|x| y.iter().any(|y| x.address == y.address))
                    })
            }
            #[cfg(feature = "hosting")]
            _ => match (self.files(), other.files()) {
                (Some(a), Some(b)) => a.shares_files(b),
                _ => false,
            },
            #[cfg(not(feature = "hosting"))]
            _ => false,
        }
    }

    /// The files of a site.
    #[cfg(feature = "hosting")]
    fn files(&self) -> Option<&crate::static_files::Site> {
        match self {
            Self::Php(p) => Some(p.files()),
            Self::Static(s) => Some(s),
            _ => None,
        }
    }

    /// Whether the route's responses can be cached (a forward or a PHP site).
    pub fn is_cacheable(&self) -> bool {
        match self {
            Self::Forward { .. } => true,
            #[cfg(feature = "hosting")]
            Self::Php(_) => true,
            _ => false,
        }
    }
}

/// A compiled path rewrite (see the config's `PathRewrite`).
#[derive(Debug)]
pub enum Rewrite {
    Replace(Box<str>),
    ReplacePrefix { prefix: Box<str>, with: Box<str> },
    ReplaceRegex(Box<Replacement>),
}

/// Why a request's path cannot be rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPath {
    /// It is too long to look for the expression in, or becomes so.
    TooLong,
    /// What the expression makes of it is no path that is sent on: a dot
    /// segment, for one, that the parts put together.
    Unsafe,
}

impl NoPath {
    pub fn status(self) -> http::StatusCode {
        match self {
            Self::TooLong => http::StatusCode::URI_TOO_LONG,
            Self::Unsafe => http::StatusCode::BAD_REQUEST,
        }
    }
}

impl Rewrite {
    /// `prefix`: the route's own. Fails for an expression that validation
    /// refuses.
    pub fn new(r: &ployrix_gateway_config::PathRewrite, prefix: &str) -> Result<Self, String> {
        use ployrix_gateway_config::PathRewrite;
        Ok(match r {
            PathRewrite::Replace { path } => Self::Replace(path.as_str().into()),
            PathRewrite::ReplacePrefix { with } => Self::ReplacePrefix {
                prefix: prefix.into(),
                with: with.as_str().into(),
            },
            PathRewrite::ReplaceRegex { regex, with } => Self::ReplaceRegex(Box::new(
                Replacement::new(regex, with)
                    .map_err(|(field, why)| format!("rewrite.{field}: {why}"))?,
            )),
        })
    }

    /// The upstream path and query for a request path and query. It
    /// always starts with `/`.
    ///
    /// A prefix is taken off at a segment boundary only. A route matched
    /// through another spelling (`/app;x/y` or `/;x/app/y` for `/app`)
    /// has it taken off the path as it was matched (`/y`). A route the
    /// request is held to through a PHP front controller's name
    /// (`/index.php/private/x` for `/private`, see [`Router::find`]) does
    /// not have the prefix at its start in either spelling: the path goes
    /// to the upstream as it came, because there the script named first
    /// does the routing and reads the rest as its path info. The route's
    /// rules (credentials, address rules) have been applied all the same.
    ///
    /// An expression is looked for in the path as it came and, if it is not
    /// in it, in the path as it was matched: what is put back is always
    /// something the expression has seen.
    pub fn apply(&self, path: &str, query: Option<&str>) -> Result<String, NoPath> {
        let read;
        let at_boundary = |rest: &&str| rest.is_empty() || rest.starts_with('/');
        let mut out = match self {
            Self::Replace(p) => p.to_string(),
            Self::ReplaceRegex(x) => {
                let on = |path: &str| {
                    let (text, at) = read_escapes_at(path);
                    x.apply(&text, &at, path).map_err(|_| NoPath::TooLong)
                };
                match (on(path)?, match_path(path)) {
                    (Some(out), _) => out,
                    (None, std::borrow::Cow::Owned(read)) => {
                        on(&read)?.unwrap_or_else(|| path.to_owned())
                    }
                    (None, _) => path.to_owned(),
                }
            }
            Self::ReplacePrefix { prefix, with } => {
                let rest = if &**prefix == "/" {
                    Some(path)
                } else {
                    match strip_escaped(path, prefix).filter(at_boundary) {
                        Some(rest) => Some(rest),
                        None => {
                            read = match_path(path);
                            strip_escaped(&read, prefix).filter(at_boundary)
                        }
                    }
                };
                match rest {
                    None => path.to_owned(),
                    Some("") => with.to_string(),
                    Some(rest) if &**with == "/" => rest.to_owned(),
                    Some(rest) => format!("{}{rest}", with.trim_end_matches('/')),
                }
            }
        };
        // `/api//x` stripped of `/api` must not reach the app as `//x`,
        // which many frameworks read as a scheme-relative URL.
        let slashes = out.bytes().take_while(|b| *b == b'/').count();
        out.drain(..slashes.saturating_sub(1));
        if !out.starts_with('/') {
            out.insert(0, '/');
        }
        if matches!(self, Self::ReplaceRegex(_)) && !crate::host::path_is_safe(&out) {
            return Err(NoPath::Unsafe);
        }
        if let Some(q) = query {
            out.push('?');
            out.push_str(q);
        }
        Ok(out)
    }

    /// Whether it changes `path`: an expression may not be in it.
    pub fn changes(&self, path: &str) -> bool {
        let Self::ReplaceRegex(x) = self else {
            return true;
        };
        let on = |path: &str| {
            let (text, at) = read_escapes_at(path);
            !matches!(x.apply(&text, &at, path), Ok(None))
        };
        on(path) || matches!(match_path(path), std::borrow::Cow::Owned(read) if on(&read))
    }

    /// The prefix removed from the path, for `X-Forwarded-Prefix`.
    pub fn removed_prefix(&self) -> Option<&str> {
        match self {
            Self::ReplacePrefix { prefix, .. } if &**prefix != "/" => Some(prefix),
            _ => None,
        }
    }
}

/// The routes of one host pattern, in match order.
#[derive(Debug, Default)]
struct RouteBucket {
    routes: Vec<Arc<CompiledRoute>>,
    /// For a host with many routes: where to look, instead of at each.
    index: Option<PathIndex>,
}

/// Routes of a host from which on they are indexed; fewer are faster to go
/// through one by one.
const INDEX_FROM: usize = 24;

/// Which routes of a bucket can match a path, by their own path. It only
/// proposes: [`matches`] decides on each, and the first in match order wins.
#[derive(Debug)]
struct PathIndex {
    /// By the route's path without slashes at its end; positions ascending.
    by_path: HashMap<Box<str>, Vec<u32>>,
    /// The lengths of the keys, each once: a request costs at most one
    /// lookup per length, whatever its path looks like.
    lengths: Box<[usize]>,
}

fn index_key(path: &str) -> &str {
    path.trim_end_matches('/')
}

impl PathIndex {
    fn of(routes: &[Arc<CompiledRoute>]) -> Option<Self> {
        if routes.len() < INDEX_FROM {
            return None;
        }
        let mut by_path: HashMap<Box<str>, Vec<u32>> = HashMap::new();
        let mut lengths = std::collections::BTreeSet::new();
        for (i, r) in routes.iter().enumerate() {
            let key = index_key(r.within());
            lengths.insert(key.len());
            by_path
                .entry(key.into())
                .or_default()
                .push(u32::try_from(i).ok()?);
        }
        Some(Self {
            by_path,
            lengths: lengths.into_iter().collect(),
        })
    }

    /// The first position that `ok` takes, among the routes whose path is
    /// where `path` or one of its segments ends.
    fn first(&self, path: &str, ok: impl Fn(usize) -> bool) -> Option<usize> {
        let mut best = usize::MAX;
        for &len in &self.lengths {
            // `/` and `;` end a segment, as in `prefix_matches`. The empty
            // key is the route for `/`.
            let ends = len == 0 || matches!(path.as_bytes().get(len), None | Some(b'/' | b';'));
            let Some(key) = path.get(..len).filter(|_| ends) else {
                continue;
            };
            // Beyond the best so far nothing can win.
            if let Some(i) = (self.by_path.get(key).into_iter().flatten())
                .map(|i| *i as usize)
                .take_while(|i| *i < best)
                .find(|i| ok(*i))
            {
                best = i;
            }
        }
        (best != usize::MAX).then_some(best)
    }
}

/// Routes of one listener.
#[derive(Debug, Default)]
pub struct Router {
    exact: HashMap<Box<str>, RouteBucket>,
    /// Compact flat slice that takes over `exact` in [`Router::finish`] when it has at most 8 hosts,
    /// so small host tables avoid SipHash-1-3 on every request while larger
    /// multi-tenant tables retain `O(1)` HashDoS-resistant `HashMap` lookup.
    exact_small: Box<[(Box<str>, RouteBucket)]>,
    /// Keyed by the part after `*.`: `*.example.com` is stored as `example.com`.
    wildcard: HashMap<Box<str>, RouteBucket>,
    /// Routes for host `*`: any host no other route takes.
    any: RouteBucket,
    /// The host names that are kept for their tenants, whatever listener
    /// they are routed on.
    kept: Arc<Owners>,
    /// Whether visitors arrive over HTTPS.
    https: bool,
}

/// Host names, each with the tenant it belongs to.
#[derive(Debug, Default)]
pub struct Owners {
    exact: HashMap<Box<str>, Arc<str>>,
    /// Keyed as in [`Router`].
    wildcard: HashMap<Box<str>, Arc<str>>,
}

impl Owners {
    /// The names to keep of a document: those of the installation's own
    /// tenant, or everybody's where it says so.
    pub fn of(cfg: &GatewayConfig) -> Self {
        Self::those(cfg, |t| cfg.exclusive_hosts || t == SYSTEM_TENANT)
    }

    /// Everybody's names.
    pub fn everybody(cfg: &GatewayConfig) -> Self {
        Self::those(cfg, |_| true)
    }

    fn those(cfg: &GatewayConfig, kept: impl Fn(&str) -> bool) -> Self {
        let mut out = Self::default();
        let http = cfg.routes.iter().map(|r| (&r.tenant, &r.hosts));
        let tcp = cfg.tcp_routes.iter().map(|r| (&r.tenant, &r.sni));
        for (tenant, hosts) in http.chain(tcp).filter(|(t, _)| kept(t)) {
            let tenant: Arc<str> = tenant.as_str().into();
            for h in hosts.iter().filter(|h| *h != "*") {
                out.insert(h, tenant.clone());
            }
        }
        out
    }

    fn insert(&mut self, host: &str, tenant: Arc<str>) {
        match host.strip_prefix("*.") {
            Some(parent) => self.wildcard.insert(parent.into(), tenant),
            None => {
                // An address is asked for by its reverse name when a
                // certificate for it is validated over TLS (RFC 8738).
                if let Some(reverse) = ployrix_gateway_config::reverse_name(host) {
                    let it = self.exact.entry(reverse.into());
                    it.or_insert_with(|| tenant.clone());
                }
                self.exact.insert(host.into(), tenant)
            }
        };
    }

    /// Whether a name belongs to another than `tenant`.
    pub(crate) fn has_other_than(&self, tenant: &str) -> bool {
        let mut all = self.exact.values().chain(self.wildcard.values());
        all.any(|t| **t != *tenant)
    }

    /// Whose `host` is, if it is kept.
    pub(crate) fn owner(&self, host: &str) -> Option<&str> {
        let below = || self.wildcard.get(host.split_once('.')?.1);
        self.exact.get(host).or_else(below).map(|t| &**t)
    }
}

impl Router {
    /// Keeps the host names of `owners` from other tenants' routes for every
    /// host.
    ///
    /// A browser sends the cookie of a host name to every port of it, and
    /// this gateway shows the name's certificate on every listener. So one
    /// where the panel has no route, with another tenant's route for `*`,
    /// would hand that tenant the session of whoever opens it. Every other
    /// kind of host is one tenant's already (the document is refused
    /// otherwise).
    ///
    /// Where the tenant's own routes take nothing, another's that only sends
    /// to HTTPS at the same name answers, but on a listener that is `https`
    /// already.
    pub fn keep(&mut self, owners: &Arc<Owners>, https: bool) {
        self.kept = owners.clone();
        self.https = https;
    }

    pub fn insert(&mut self, host_pattern: &str, route: Arc<CompiledRoute>) {
        if host_pattern == "*" {
            self.any.routes.push(route);
            return;
        }
        let (map, key) = match host_pattern.strip_prefix("*.") {
            Some(parent) => (&mut self.wildcard, parent),
            None => (&mut self.exact, host_pattern),
        };
        map.entry(key.into()).or_default().routes.push(route);
    }

    /// Sorts every bucket into match order. Call once after all inserts.
    pub fn finish(&mut self) {
        debug_assert!(self.exact_small.is_empty(), "finished twice");
        for bucket in self
            .exact
            .values_mut()
            .chain(self.wildcard.values_mut())
            .chain(std::iter::once(&mut self.any))
        {
            bucket.routes.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| b.closeness().cmp(&a.closeness()))
                    .then_with(|| (!b.methods.is_empty()).cmp(&!a.methods.is_empty()))
                    .then_with(|| b.told_headers().cmp(&a.told_headers()))
                    .then_with(|| b.query.len().cmp(&a.query.len()))
                    .then_with(|| a.id.cmp(&b.id))
            });
            bucket.routes.shrink_to_fit();
            bucket.index = PathIndex::of(&bucket.routes);
        }
        if self.exact.len() <= 8 {
            self.exact_small = std::mem::take(&mut self.exact).into_iter().collect();
        }
    }

    /// `host` must already be normalized by [`crate::host::normalize`].
    ///
    /// A CORS preflight belongs to the route of the request it asks about:
    /// with a policy, that route answers it (`OPTIONS` need not be among
    /// its methods, and never reaches its action). No other route's policy
    /// may, or a wide one would permit requests to a route that has none.
    pub fn find(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        self.find_own(host, method, path, query, headers)
            .or_else(|| self.to_https(host, method, path, query, headers))
    }

    /// Another tenant's route for every host that sends to HTTPS, for a kept
    /// name. Its own routes must have been asked: they would be found by
    /// other readings of the path if this one were among them.
    fn to_https(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        if self.https || self.any.routes.is_empty() {
            return None;
        }
        self.kept.owner(host)?;
        let merged = match_path(path);
        let path = &*read_escapes(&merged);
        let query = &Query::new(query);
        let ok = |r: &CompiledRoute| r.only_to_https();
        first_match(&self.any, method, path, query, headers, &ok)
    }

    /// The route among those of the tenant whose `host` is, or of everybody
    /// if it is kept for none.
    fn find_own(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        let has_policy =
            |r: &&Arc<CompiledRoute>| r.middlewares.as_ref().is_some_and(|m| m.cors.is_some());
        let query = &Query::new(query);
        if let Some(asked) = crate::cors::preflight(method, headers) {
            if let Some(r) = http::Method::from_bytes(asked)
                .ok()
                .and_then(|m| self.find_for(host, &m, path, query, headers))
                .filter(has_policy)
            {
                return Some(r);
            }
            return self
                .find_for(host, method, path, query, headers)
                .filter(|r| !has_policy(r));
        }
        self.find_for(host, method, path, query, headers)
    }

    fn find_for(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: &Query<'_>,
        headers: &http::HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        let merged = match_path(path);
        let path = &*read_escapes(&merged);
        // What no route takes as written is not served by a script's name.
        let found = self.find_read(host, method, path, query, headers)?;
        // `/index.php/private/x` is `/private/x` to an application behind
        // a PHP front controller, `/blog/index.php/private/x` is
        // `/blog/private/x` (or `/private/x`, depending on where the
        // application sits), and both run the script itself. Which of them
        // an upstream makes of it cannot be known here, so the request
        // goes to the closest of their routes that asks for everything the
        // others ask for: neither does a rule on `/private` stay behind
        // when it is asked for through the script's name, nor one on the
        // script's directory when the rest names an open path. A route that
        // takes the path as written too has been weighed against the one
        // found: `/remote.php` stays open on a site that asks for a
        // password on `/`.
        if front_routed(path).is_none() {
            return Some(found);
        }
        let mut readings = Vec::new();
        if !read_scripts(path, true, 0, &mut readings) {
            return None;
        }
        // The script runs whatever is found, so its own rules may be left
        // behind only by a route that names it: one for `.css` files does
        // not open `/admin.php/x.css`.
        let first = readings.iter().find(|r| r.script);
        let named = first.is_some_and(|r| found.names(&r.path));
        // Whether the application the request goes to is the root's, which
        // may read the rest of the path from there. A route for `/` alone
        // says little about it: it often only redirects.
        let of_root = std::cell::LazyCell::new(|| {
            let root = |also: fn(&CompiledRoute) -> bool| {
                self.find_where(host, method, "/", query, headers, also)
                    .is_some_and(|r| found.action.same_application(&r.action))
            };
            found.within() == "/" && !found.path_exact || root(|_| true) || root(|r| !r.path_exact)
        });
        let of_root =
            |to: &CompiledRoute| !named && (found.action.same_application(&to.action) || *of_root);
        let mut routes: Vec<(&Arc<CompiledRoute>, &Reading)> = Vec::new();
        for r in &readings {
            match self.find_read(host, method, &r.path, query, headers) {
                Some(to) if r.likely || of_root(to) => routes.push((to, r)),
                // Nobody opened the script that would run.
                None if r.script && r.likely && !named => return None,
                _ => {}
            }
        }
        let mut by_closeness: Vec<&Arc<CompiledRoute>> = std::iter::once(found)
            .chain(routes.iter().filter(|(_, r)| !r.script).map(|(to, _)| *to))
            .collect();
        by_closeness.sort_by_key(|r| std::cmp::Reverse((r.priority, r.closeness())));
        by_closeness.extend(routes.iter().filter(|(_, r)| r.script).map(|(to, _)| *to));
        // An expression that is only found in what follows the script has
        // been weighed as the rule for that, not for the script.
        let of_script = |to: &CompiledRoute| {
            to.path_regex
                .as_ref()
                .is_none_or(|x| first.is_some_and(|r| x.is_match(&r.path)))
        };
        let weighed = |to: &Arc<CompiledRoute>, r: &Reading| {
            !Arc::ptr_eq(found, to)
                && (named || !r.script && of_script(to))
                && matches(to, method, path, query, headers)
        };
        by_closeness.into_iter().find(|c| {
            c.covers(found) && routes.iter().all(|(to, r)| weighed(to, r) || c.covers(to))
        })
    }

    fn find_read(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: &Query<'_>,
        headers: &http::HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        self.find_where(host, method, path, query, headers, |_| true)
    }

    /// The route for `path` among those that `also` takes.
    fn find_where(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: &Query<'_>,
        headers: &http::HeaderMap,
        also: impl Fn(&CompiledRoute) -> bool,
    ) -> Option<&Arc<CompiledRoute>> {
        let first_match = |bucket| first_match(bucket, method, path, query, headers, &also);
        let exact_bucket = if !self.exact_small.is_empty() {
            self.exact_small
                .iter()
                .find(|(h, _)| &**h == host)
                .map(|(_, b)| b)
        } else {
            self.exact.get(host)
        };
        if let Some(r) = exact_bucket.and_then(first_match) {
            return Some(r);
        }
        // Single-label wildcard: `*.example.com` covers `a.example.com`
        // but neither `example.com` nor `a.b.example.com`.
        if !self.wildcard.is_empty()
            && let Some(r) = host
                .split_once('.')
                .and_then(|(_, parent)| self.wildcard.get(parent))
                .and_then(first_match)
        {
            return Some(r);
        }
        if self.any.routes.is_empty() {
            return None;
        }
        let Some(owner) = self.kept.owner(host) else {
            return first_match(&self.any);
        };
        let theirs = |r: &CompiledRoute| *r.tenant == *owner && also(r);
        self::first_match(&self.any, method, path, query, headers, &theirs)
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.exact_small.is_empty()
            && self.wildcard.is_empty()
            && self.any.routes.is_empty()
    }

    /// Every route once per host pattern it is on: `Some(host)` for an
    /// exact host, `None` for a wildcard or `*`.
    pub fn each(&self, mut f: impl FnMut(Option<&str>, &Arc<CompiledRoute>)) {
        let small = self.exact_small.iter().map(|(h, b)| (h, b));
        for (h, b) in self.exact.iter().chain(small) {
            b.routes.iter().for_each(|r| f(Some(h), r));
        }
        for b in self.wildcard.values().chain([&self.any]) {
            b.routes.iter().for_each(|r| f(None, r));
        }
    }
}

fn first_match<'a>(
    bucket: &'a RouteBucket,
    method: &http::Method,
    path: &str,
    query: &Query<'_>,
    headers: &http::HeaderMap,
    also: &impl Fn(&CompiledRoute) -> bool,
) -> Option<&'a Arc<CompiledRoute>> {
    let ok = |r: &CompiledRoute| matches(r, method, path, query, headers) && also(r);
    match &bucket.index {
        None => bucket.routes.iter().find(|r| ok(r)),
        Some(index) => index
            .first(path, |i| ok(&bucket.routes[i]))
            .map(|i| &bucket.routes[i]),
    }
}

fn matches(
    r: &CompiledRoute,
    method: &http::Method,
    path: &str,
    query: &Query<'_>,
    headers: &http::HeaderMap,
) -> bool {
    (r.methods.is_empty() || r.methods.contains(method))
        && (if r.path_exact {
            *r.path_prefix == *path
        } else {
            prefix_matches(&r.path_prefix, path)
        })
        && r.path_regex.as_ref().is_none_or(|x| x.is_match(path))
        && r.headers
            .iter()
            .all(|(name, want)| want.is_met_by(name, headers))
        && r.query.iter().all(|c| query.has(c))
}

/// A query condition as [`Query`] looks it up: decoded name, NUL, value.
/// Neither can hold a NUL (validation), so no parameter reads as another.
pub(crate) fn condition(name: &str, value: &str) -> Box<[u8]> {
    [name.as_bytes(), b"\0", value.as_bytes()].concat().into()
}

/// A request's query, taken apart once and only when a route asks: many
/// routes that differ by a parameter cost one pass over a long query.
struct Query<'a> {
    raw: Option<&'a str>,
    /// Parameters as sent, by a hash of what they read as.
    read: std::cell::OnceCell<HashMap<u64, &'a str>>,
    hash: std::hash::RandomState,
}

impl<'a> Query<'a> {
    fn new(raw: Option<&'a str>) -> Self {
        Self {
            raw,
            read: Default::default(),
            hash: Default::default(),
        }
    }

    /// Whether a parameter fits. Any occurrence counts: applications differ
    /// in the one they read.
    fn has(&self, condition: &[u8]) -> bool {
        use std::hash::BuildHasher;
        let Some(raw) = self.raw else { return false };
        let read = self.read.get_or_init(|| {
            let mut read = HashMap::new();
            let mut plain = Vec::new();
            for pair in raw.split('&').filter(|p| !p.is_empty()) {
                parameter(pair, &mut plain);
                read.entry(self.hash.hash_one(&plain[..])).or_insert(pair);
            }
            read
        });
        read.get(&self.hash.hash_one(condition))
            .is_some_and(|pair| {
                let mut plain = Vec::new();
                parameter(pair, &mut plain);
                plain == condition
            })
    }
}

/// `name=value` as sent, written to `out` like a [`condition`].
fn parameter(pair: &str, out: &mut Vec<u8>) {
    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
    out.clear();
    out.extend(decoded(name));
    out.push(0);
    out.extend(decoded(value));
}

/// The bytes of a form-encoded name or value. A `%` without two hex digits
/// stands for itself.
pub(crate) fn decoded(s: &str) -> impl Iterator<Item = u8> + '_ {
    let mut rest = s.as_bytes();
    std::iter::from_fn(move || {
        let (&first, after) = rest.split_first()?;
        rest = after;
        Some(match (first, after) {
            (b'+', _) => b' ',
            (b'%', [h, l, tail @ ..]) => {
                let hex = |b: u8| char::from(b).to_digit(16);
                match (hex(*h), hex(*l)) {
                    (Some(h), Some(l)) => {
                        rest = tail;
                        (h * 16 + l) as u8
                    }
                    _ => first,
                }
            }
            _ => first,
        })
    })
}

/// The path routes are matched by: one slash per separator and no `;`
/// parameters, as an origin server resolves it (nginx, Apache and file
/// systems merge slashes; servlet containers drop a segment's `;params`
/// and then an empty segment). Without it `//private/x` or
/// `/;a=b/private/x` would pass by the route for `/private`, and what that
/// route asks for (a credential, an address rule), and reach the same
/// origin through the route for `/`. The request itself is not rewritten.
/// Escapes are read after it ([`read_escapes`]).
/// Borrowed, with one pass and no allocation, for a path that has neither.
pub fn match_path(path: &str) -> std::borrow::Cow<'_, str> {
    let b = path.as_bytes();
    let mut prev = 0u8;
    let mut plain = true;
    for &c in b {
        if c == b';' || (c == b'/' && prev == b'/') {
            plain = false;
            break;
        }
        prev = c;
    }
    if plain {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    let mut open_end = false;
    for seg in path.split('/') {
        let name = seg.split(';').next().unwrap_or(seg);
        open_end = name.is_empty();
        if !open_end {
            out.push('/');
            out.push_str(name);
        }
    }
    if open_end || out.is_empty() {
        out.push('/');
    }
    std::borrow::Cow::Owned(out)
}

/// `path` with its escapes read, as an application reads them: a rule on
/// `/@admin` is about `/%40admin` too. What cannot be shown as text
/// (control characters, bytes that are not UTF-8) stays escaped, in upper
/// case. For a path [`crate::host::path_is_safe`] accepts, reading them
/// adds no separator, parameter or dot segment. Borrowed without escapes.
pub fn read_escapes(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains('%') {
        return std::borrow::Cow::Borrowed(path);
    }
    let b = path.as_bytes();
    let mut bytes = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match escape_at(b, i) {
            Some(read) => {
                if read < 0x20 || read == 0x7f {
                    bytes.extend_from_slice(format!("%{read:02X}").as_bytes());
                } else {
                    bytes.push(read);
                }
                i += 3;
            }
            None => {
                bytes.push(c);
                i += 1;
            }
        }
    }
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for byte in chunk.invalid() {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    std::borrow::Cow::Owned(out)
}

/// [`read_escapes`], and where in `path` each byte of it begins; the end of
/// `path` comes last.
fn read_escapes_at(path: &str) -> (std::borrow::Cow<'_, str>, Vec<usize>) {
    let b = path.as_bytes();
    if !path.contains('%') {
        return (std::borrow::Cow::Borrowed(path), (0..=b.len()).collect());
    }
    let mut bytes = Vec::with_capacity(b.len());
    let mut from = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let read = escape_at(b, i);
        bytes.push(read.unwrap_or(c));
        from.push(i);
        i += if read.is_some() { 3 } else { 1 };
    }
    let mut text = String::with_capacity(bytes.len());
    let mut at = Vec::with_capacity(bytes.len() + 1);
    let mut n = 0;
    for chunk in bytes.utf8_chunks() {
        // Control characters and what is no text stay escaped.
        for c in chunk.valid().chars() {
            if c.is_ascii_control() {
                text.push_str(&format!("%{:02X}", u32::from(c)));
                at.extend([from[n], from[n] + 1, from[n] + 2]);
            } else {
                text.push(c);
                at.extend_from_slice(&from[n..n + c.len_utf8()]);
            }
            n += c.len_utf8();
        }
        for byte in chunk.invalid() {
            text.push_str(&format!("%{byte:02X}"));
            at.extend([from[n], from[n] + 1, from[n] + 2]);
            n += 1;
        }
    }
    at.push(b.len());
    (std::borrow::Cow::Owned(text), at)
}

/// The byte an escape at `i` stands for.
fn escape_at(b: &[u8], i: usize) -> Option<u8> {
    let hex = |at: usize| {
        b.get(at)
            .and_then(|c| char::from(*c).to_digit(16))
            .and_then(|d| u8::try_from(d).ok())
    };
    (b.get(i) == Some(&b'%')).then_some(())?;
    Some(hex(i + 1)? * 16 + hex(i + 2)?)
}

/// `path` without `prefix`, which may be written with escapes in it.
fn strip_escaped<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let b = path.as_bytes();
    let mut i = 0;
    for want in prefix.bytes() {
        match escape_at(b, i) {
            Some(read) if read == want => i += 3,
            None if b.get(i) == Some(&want) => i += 1,
            _ => return None,
        }
    }
    path.get(i..)
}

/// A path that runs through a PHP script, split around the script's
/// segment: the directory before it and the path after it
/// (`/index.php/wp-json/x` gives `("", "/wp-json/x")`,
/// `/blog/index.php/private/x` gives `("/blog", "/private/x")`), as a
/// front controller reads it. The first segment that ends in `.php` and
/// has a path after it is the script, as a server that splits the path
/// info takes it. One pass over the bytes, nothing allocated.
pub fn front_routed(path: &str) -> Option<(&str, &str)> {
    let b = path.as_bytes();
    if !b.starts_with(b"/") {
        return None;
    }
    // The end of a segment `….php` that is followed by `/`.
    let end = b
        .windows(5)
        .position(|w| w[..4].eq_ignore_ascii_case(b".php") && w[4] == b'/')?
        + 4;
    let start = b[..end].iter().rposition(|&c| c == b'/')?;
    Some((&path[..start], &path[end..]))
}

/// Scripts in one path that are looked at; no application nests as many.
const MAX_SCRIPTS: usize = 4;

/// What an application may make of a path that runs through a script.
struct Reading {
    path: String,
    /// The script itself, which runs.
    script: bool,
    /// Not one that takes a script in a directory for the root's: that is
    /// so where the root's application lives in a directory (WordPress in
    /// `/wp`, its site at `/`), and nowhere else.
    likely: bool,
}

/// Adds what `path` may be read as, for every script in it: the script,
/// and the rest of the path in its directory and at the root, where the
/// rest may name another script. `false`: there are too many.
fn read_scripts(path: &str, likely: bool, depth: usize, out: &mut Vec<Reading>) -> bool {
    let Some((dir, inner)) = front_routed(path) else {
        return true;
    };
    if depth == MAX_SCRIPTS {
        return false;
    }
    let mut add = |path: String, script: bool, likely: bool| {
        if !out
            .iter()
            .any(|r| r.script == script && (r.likely || !likely) && r.path == path)
        {
            out.push(Reading {
                path,
                script,
                likely,
            });
            return true;
        }
        false
    };
    add(path[..path.len() - inner.len()].to_owned(), true, likely);
    let in_dir = format!("{dir}{inner}");
    let more = add(in_dir.clone(), false, likely);
    let at_root = !dir.is_empty() && add(inner.to_owned(), false, false);
    (!more || read_scripts(&in_dir, likely, depth + 1, out))
        && (!at_root || read_scripts(inner, false, depth + 1, out))
}

/// Segment-boundary prefix match: `/api` matches `/api`, `/api/`,
/// `/api/x` and `/api;x` (a servlet container reads `;x` as a parameter of
/// the segment `api`, so the route for `/api` must take it), but not
/// `/apix`. `/` matches everything.
pub fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with(['/', ';']),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: &str, prefix: &str, priority: i32) -> Arc<CompiledRoute> {
        Arc::new(CompiledRoute {
            id: id.into(),
            tenant: "t".into(),
            path_prefix: prefix.into(),
            path_exact: false,
            path_regex: None,
            priority,
            headers: Box::default(),
            query: Box::default(),
            methods: Box::default(),
            flat_ok: false,
            rules: Box::default(),
            middlewares: None,
            action: forward("u"),
            metrics: crate::metrics::Metrics::new().route("l", id),
            gate: None,
            tenant_gate: None,
            max_body: None,
            security: None,
        })
    }

    fn forward(upstream: &str) -> Arc<Action> {
        Arc::new(Action::Forward {
            upstream: upstream.into(),
            resolved: None,
            behind: None,
            fallback: None,
            rewrite: None,
            retry: None,
            mirror: None,
        })
    }

    fn regex(id: &str, prefix: &str, pattern: &str) -> Arc<CompiledRoute> {
        let mut r = Arc::into_inner(route(id, prefix, 0)).expect("one owner");
        r.path_regex = Some(Arc::new(PathRegex::new(pattern).expect(pattern)));
        Arc::new(r)
    }

    #[test]
    fn expressions_are_as_specific_as_their_plain_beginning() {
        let mut r = Router::default();
        for one in [
            route("all", "/", 0),
            route("api", "/api", 0),
            route("private", "/private", 0),
            route("orders", "/api/v2/orders", 0),
            regex("versions", "/", "^/api/v[0-9]+/"),
            regex("scripts", "/", r"\.php$"),
            regex("numbers", "/items", "/[0-9]+$"),
            regex("longer", "/", r"\.(php|phtml)$"),
        ] {
            r.insert("a.test", one);
        }
        r.finish();
        let h = http::HeaderMap::new();
        let find = |p: &str| {
            r.find("a.test", &http::Method::GET, p, None, &h)
                .map(|r| r.id.to_string())
                .expect("a route")
        };
        assert_eq!(find("/x"), "all");
        assert_eq!(find("/api/x"), "api");
        assert_eq!(find("/api/v1/x"), "versions");
        assert_eq!(find("/api/v1"), "api");
        // A longer plain path stays closer than a shorter beginning.
        assert_eq!(find("/api/v2/orders/7"), "orders");
        // What is written about a folder holds for the scripts in it.
        assert_eq!(find("/private/x.php"), "private");
        assert_eq!(find("/x.php"), "longer");
        // Both conditions hold.
        assert_eq!(find("/items/42"), "numbers");
        assert_eq!(find("/items/x"), "all");
        assert_eq!(find("/other/42"), "all");
        // Other spellings of a path do not pass by an expression.
        assert_eq!(find("//api//v1;a=b/x"), "versions");
        assert_eq!(find("/index.php/api/v1/x"), "versions");
    }

    proptest::proptest! {
        /// The index of a large bucket finds what going through its routes
        /// one by one does.
        #[test]
        fn the_path_index_finds_the_same_route(
            routes in proptest::collection::vec(
                ("(/[ab;é]{0,2}){0,3}/?", proptest::bool::ANY, 0..2i32, 0..3u8,
                 proptest::option::of("\\^?(/[ab]{1,2}){0,2}(/b[ab]\\+|a\\$)?")), INDEX_FROM..60),
            paths in proptest::collection::vec("(/[abc;é]{0,2}){0,5}/?|\\*", 1..20),
        ) {
            let mut r = Router::default();
            for (i, (path, exact, priority, method, regex)) in routes.iter().enumerate() {
                let path = if path.is_empty() { "/" } else { path };
                let mut one = Arc::into_inner(route(&format!("r{i}"), path, *priority)).expect("one owner");
                one.path_exact = *exact;
                one.path_regex = regex.as_deref().filter(|x| !exact && !x.is_empty())
                    .map(|x| Arc::new(PathRegex::new(x).expect(x)));
                one.methods = match method {
                    0 => [http::Method::GET].into(),
                    1 => [http::Method::POST].into(),
                    _ => Box::default(),
                };
                r.insert("*", Arc::new(one));
            }
            r.finish();
            proptest::prop_assert!(r.any.index.is_some());
            let (q, h) = (Query::new(None), http::HeaderMap::new());
            for path in &paths {
                for m in [http::Method::GET, http::Method::POST] {
                    let slow = r.any.routes.iter().find(|r| matches(r, &m, path, &q, &h));
                    let fast = first_match(&r.any, &m, path, &q, &h, &|_| true);
                    proptest::prop_assert_eq!(fast.map(|r| &r.id), slow.map(|r| &r.id), "{} {}", m, path);
                }
            }
        }
    }

    /// `s` as a browser or a script might send it: `how` says for each byte
    /// whether it is escaped, and in which case. A `=` may stay as it is in
    /// a value.
    fn encoded(s: &str, how: &[u8]) -> String {
        s.bytes()
            .zip(how.iter().cycle())
            .map(|(b, how)| match (b, how) {
                (b' ', 0) => "+".into(),
                (b'a'..=b'z' | b'=', 0) => char::from(b).to_string(),
                (_, 1) => format!("%{b:02x}"),
                _ => format!("%{b:02X}"),
            })
            .collect()
    }

    proptest::proptest! {
        /// A condition fits exactly the queries that carry its parameter,
        /// however it is encoded and whatever stands around it.
        #[test]
        fn a_query_condition_fits_what_was_sent(
            sent in proptest::collection::vec(("[ab%&=+ é]{0,3}", "[ab%&=+ é]{0,3}"), 0..12),
            asked in ("[ab%&=+ é]{0,3}", "[ab%&=+ é]{0,3}"),
            how in proptest::collection::vec(0..3u8, 1..6),
            // Its names have a letter no other has.
            noise in proptest::collection::vec("(z[ab%=+]{0,3})?", 0..4),
        ) {
            let pairs: Vec<_> = sent
                .iter()
                .map(|(n, v)| {
                    let name = encoded(n, &how).replace('=', "%3D");
                    format!("{name}={}", encoded(v, &how))
                })
                .collect();
            let raw = pairs.join("&");
            // Other parameters, also badly encoded ones, change nothing.
            let noisy = format!("{}&{raw}&{}", noise.join("&"), noise.join("&"));
            for raw in [raw, noisy] {
                let q = Query::new(Some(&raw));
                for (n, v) in sent.iter().chain([&asked]) {
                    let there = sent.iter().any(|(a, b)| (a, b) == (n, v));
                    proptest::prop_assert_eq!(q.has(&condition(n, v)), there, "{:?} {:?} in {}", n, v, raw);
                }
            }
        }
    }

    fn found<'a>(r: &'a Router, host: &str, path: &str) -> Option<&'a str> {
        r.find(
            host,
            &http::Method::GET,
            path,
            None,
            &http::HeaderMap::new(),
        )
        .map(|r| &*r.id)
    }

    #[test]
    fn prefix_matching_respects_segments() {
        assert!(prefix_matches("/", "/anything"));
        assert!(prefix_matches("/api", "/api"));
        assert!(prefix_matches("/api", "/api/v1"));
        assert!(!prefix_matches("/api", "/apix"));
        assert!(!prefix_matches("/api", "/"));
        // A servlet path parameter does not take the request elsewhere.
        assert!(prefix_matches("/api", "/api;jsessionid=1"));
        assert!(prefix_matches("/admin", "/admin;x/users"));
        assert!(!prefix_matches("/admin", "/adminx;y"));
        for (raw, read) in [
            ("/", "/"),
            ("/a/b", "/a/b"),
            ("/a/b/", "/a/b/"),
            ("//", "/"),
            ("//private/x", "/private/x"),
            ("///private//x", "/private/x"),
            ("//private", "/private"),
            ("//private/", "/private/"),
            ("/;/private/x", "/private/x"),
            ("/;a=b/private/x", "/private/x"),
            ("/api;v=1/private/x", "/api/private/x"),
            ("/private;x", "/private"),
            ("/private/;x", "/private/"),
            ("/a;x/;y/b;z;w", "/a/b"),
            (";", "/"),
        ] {
            assert_eq!(match_path(raw), read, "{raw}");
        }
        assert!(matches!(match_path("/a/b"), std::borrow::Cow::Borrowed(_)));
    }

    /// Every path over a small alphabet, up to eight characters: the
    /// matched form has one slash per separator and no parameters, is
    /// stable when read again, and a route for `/p` takes exactly the
    /// paths whose first named segment is `p`.
    #[test]
    fn the_matched_path_has_no_second_spelling() {
        const ALPHABET: [char; 4] = ['/', ';', 'p', 'x'];
        let mut paths = vec![String::from("/")];
        let mut from = 0;
        for _ in 0..7 {
            let until = paths.len();
            for i in from..until {
                for c in ALPHABET {
                    let mut next = paths[i].clone();
                    next.push(c);
                    paths.push(next);
                }
            }
            from = until;
        }
        for raw in &paths {
            let read = match_path(raw);
            assert!(read.starts_with('/'), "{raw} -> {read}");
            assert!(
                !read.contains("//") && !read.contains(';'),
                "{raw} -> {read}"
            );
            assert_eq!(match_path(&read), read, "{raw}");
            let first = raw
                .split('/')
                .map(|seg| seg.split(';').next().unwrap_or(seg))
                .find(|name| !name.is_empty());
            assert_eq!(
                prefix_matches("/p", &read),
                first == Some("p"),
                "{raw} -> {read}"
            );
        }
    }

    #[test]
    fn exact_beats_wildcard_then_priority_then_longest_prefix() {
        let mut r = Router::default();
        r.insert("*.example.com", route("wild", "/", 100));
        r.insert("a.example.com", route("root", "/", 0));
        r.insert("a.example.com", route("api", "/api", 0));
        r.insert("a.example.com", route("api-hi", "/api/admin", -5));
        r.insert("a.example.com", route("prio", "/", 10));
        r.finish();
        // Priority 10 beats longer prefixes with lower priority.
        assert_eq!(found(&r, "a.example.com", "/api/x"), Some("prio"));
        assert_eq!(found(&r, "b.example.com", "/"), Some("wild"));
        assert_eq!(found(&r, "x.b.example.com", "/"), None);
        assert_eq!(found(&r, "example.com", "/"), None);
    }

    #[test]
    fn a_route_with_methods_takes_only_those_and_goes_first() {
        let mut r = Router::default();
        let mut post = route("post", "/api", 0);
        Arc::get_mut(&mut post).unwrap().methods = Box::new([http::Method::POST]);
        r.insert("h", route("any", "/api", 0));
        r.insert("h", post);
        r.finish();
        let find = |m: http::Method| {
            r.find("h", &m, "/api/x", None, &http::HeaderMap::new())
                .map(|r| &*r.id)
        };
        assert_eq!(find(http::Method::POST), Some("post"));
        assert_eq!(find(http::Method::GET), Some("any"));
        // Alone, a method route answers nothing for other methods.
        let mut only = Router::default();
        let mut post = route("post", "/", 0);
        Arc::get_mut(&mut post).unwrap().methods = Box::new([http::Method::POST]);
        only.insert("h", post);
        only.finish();
        assert!(
            only.find("h", &http::Method::GET, "/", None, &http::HeaderMap::new())
                .is_none()
        );
    }

    #[test]
    fn a_method_condition_outranks_more_header_conditions() {
        // Gateway API: a method match ranks above the number of header
        // matches. Both routes match a POST carrying the header.
        let mut r = Router::default();
        let mut post = route("post", "/", 0);
        Arc::get_mut(&mut post).unwrap().methods = Box::new([http::Method::POST]);
        let mut hdr = route("hdr", "/", 0);
        Arc::get_mut(&mut hdr).unwrap().headers = Box::new([(
            http::HeaderName::from_static("x-v"),
            Wanted::Exactly(http::HeaderValue::from_static("1")),
        )]);
        r.insert("h", hdr);
        r.insert("h", post);
        r.finish();
        let mut h = http::HeaderMap::new();
        h.insert("x-v", http::HeaderValue::from_static("1"));
        let id = |m: http::Method| r.find("h", &m, "/", None, &h).map(|r| &*r.id);
        assert_eq!(id(http::Method::POST), Some("post"));
        assert_eq!(id(http::Method::GET), Some("hdr"));
    }

    #[test]
    fn query_conditions_read_the_query_as_an_application_does() {
        let mut r = Router::default();
        r.insert("h", route("rest", "/", 0));
        let mut one = route("one", "/", 0);
        Arc::get_mut(&mut one).unwrap().query = Box::new([condition("v", "a b")]);
        let mut two = route("two", "/", 0);
        Arc::get_mut(&mut two).unwrap().query =
            Box::new([condition("v", "a b"), condition("debug", "")]);
        r.insert("h", one);
        r.insert("h", two);
        r.finish();
        let h = http::HeaderMap::new();
        for (query, want) in [
            (None, "rest"),
            (Some(""), "rest"),
            (Some("v=a+b"), "one"),
            (Some("x=1&v=a%20b"), "one"),
            (Some("%76=%61%20b"), "one"),
            (Some("v=1&v=a+b"), "one"),
            (Some("v=a+b&debug"), "two"),
            (Some("debug=&v=a+b"), "two"),
            (Some("v=a+b&debug=1"), "one"),
            (Some("V=a+b"), "rest"),
            (Some("v=a+b%"), "rest"),
            (Some("v=a+b%2"), "rest"),
            (Some("v=a+bc"), "rest"),
            (Some("v"), "rest"),
        ] {
            let got = r.find("h", &http::Method::GET, "/x", query, &h);
            assert_eq!(got.map(|r| &*r.id), Some(want), "{query:?}");
        }
        assert!(Query::new(Some("a=%zz")).has(&condition("a", "%zz")));
    }

    #[test]
    fn longest_prefix_wins_at_equal_priority() {
        let mut r = Router::default();
        r.insert("h", route("root", "/", 0));
        r.insert("h", route("api", "/api", 0));
        r.insert("h", route("admin", "/api/admin", 0));
        r.finish();
        assert_eq!(found(&r, "h", "/api/admin/users"), Some("admin"));
        assert_eq!(found(&r, "h", "/api/adminx"), Some("api"));
        // `;params` cannot move a request off the stricter route.
        assert_eq!(
            found(&r, "h", "/api/admin;jsessionid=1/users"),
            Some("admin")
        );
        assert_eq!(found(&r, "h", "/other"), Some("root"));
    }

    #[test]
    fn a_name_of_the_installations_own_is_not_for_everybodys_route() {
        let with = |id: &str, tenant: &str, action: Arc<Action>| {
            let mut r = Arc::into_inner(route(id, "/", 0)).expect("one owner");
            r.tenant = tenant.into();
            r.action = action;
            Arc::new(r)
        };
        let to_https = || {
            Arc::new(Action::RedirectHttps {
                status: http::StatusCode::PERMANENT_REDIRECT,
            })
        };
        let mut kept = Owners::default();
        for h in ["admin.example.com", "*.own.test"] {
            kept.insert(h, SYSTEM_TENANT.into());
        }
        for h in ["shop.test", "*.shop.test"] {
            kept.insert(h, "shop".into());
        }
        let kept = Arc::new(kept);
        let router = |any: Arc<CompiledRoute>| {
            let mut r = Router::default();
            r.insert("*", any);
            let mut admin = Arc::into_inner(route("admin", "/panel", 0)).expect("one owner");
            admin.tenant = SYSTEM_TENANT.into();
            r.insert("both.own.test", Arc::new(admin));
            r.finish();
            r.keep(&kept, false);
            r
        };
        let theirs = router(with("theirs", "t", forward("u")));
        for (host, path, takes) in [
            ("admin.example.com", "/", None),
            ("admin.example.com", "/.well-known/acme-challenge/x", None),
            ("x.own.test", "/", None),
            ("both.own.test", "/panel", Some("admin")),
            ("both.own.test", "/other", None),
            ("own.test", "/", Some("theirs")),
            ("a.b.own.test", "/", Some("theirs")),
            ("example.com", "/", Some("theirs")),
            ("xadmin.example.com", "/", Some("theirs")),
            ("shop.test", "/", None),
            ("www.shop.test", "/", None),
            ("a.www.shop.test", "/", Some("theirs")),
        ] {
            assert_eq!(found(&theirs, host, path), takes, "{host}{path}");
        }
        // The owner's own for every host answers for its names.
        let shops = router(with("shops", "shop", forward("u")));
        assert_eq!(found(&shops, "www.shop.test", "/"), Some("shops"));
        assert_eq!(found(&shops, "admin.example.com", "/"), None);
        // The installation's own, and one that only sends to HTTPS.
        let own = router(with("own", SYSTEM_TENANT, forward("u")));
        assert_eq!(found(&own, "admin.example.com", "/"), Some("own"));
        let https = router(with("https", "t", to_https()));
        assert_eq!(found(&https, "admin.example.com", "/"), Some("https"));
        assert_eq!(found(&https, "shop.test", "/"), Some("https"));
        let mut there = router(with("https", "t", to_https()));
        there.keep(&kept, true);
        assert_eq!(found(&there, "shop.test", "/"), None);
        assert_eq!(found(&there, "free.test", "/"), Some("https"));
    }

    /// Another tenant's route to HTTPS takes what the owner of a name has no
    /// route for, and changes nothing in what its routes take.
    #[test]
    fn a_route_to_https_opens_no_path_of_the_owner_of_a_name() {
        let of = |id: &str, path: &str, tenant: &str, action: Action| {
            let mut r = Arc::into_inner(route(id, path, 0)).expect("one owner");
            r.tenant = tenant.into();
            r.action = Arc::new(action);
            Arc::new(r)
        };
        let to_https = || Action::RedirectHttps {
            status: http::StatusCode::PERMANENT_REDIRECT,
        };
        let app = || Arc::into_inner(forward("blog")).expect("one owner");
        let mut kept = Owners::default();
        kept.insert("a.test", "a".into());
        let kept = Arc::new(kept);
        let router = |others: bool| {
            let mut r = Router::default();
            r.insert("a.test", of("blog", "/blog", "a", app()));
            r.insert("*", of("rest", "/files", "a", app()));
            if others {
                r.insert("*", of("https", "/", "b", to_https()));
                r.insert("*", of("closer", "/files/x", "b", to_https()));
            }
            r.finish();
            r.keep(&kept, false);
            r
        };
        let (alone, beside) = (router(false), router(true));
        for path in [
            "/blog",
            "/blog/x",
            "/files/x",
            "/files/x/y",
            "/",
            "/other",
            "/admin.php",
            "/admin.php/blog/x",
            "/admin/index.php/blog/x",
            "/index.php/blog",
        ] {
            let own = found(&alone, "a.test", path);
            let https = found(&beside, "a.test", path);
            assert_eq!(https, own.or(Some("https")), "{path}");
        }
        assert_eq!(found(&alone, "a.test", "/admin.php/blog/x"), None);
    }

    #[test]
    fn exact_host_without_matching_path_falls_back_to_wildcard() {
        let mut r = Router::default();
        r.insert("a.example.com", route("api", "/api", 0));
        r.insert("*.example.com", route("wild", "/", 0));
        r.finish();
        assert_eq!(found(&r, "a.example.com", "/web"), Some("wild"));
    }

    #[test]
    fn order_does_not_depend_on_insertion_order() {
        let routes = [
            ("a", "/x", 1),
            ("b", "/x/y", 1),
            ("c", "/", 2),
            ("d", "/x", 0),
        ];
        let mut first = Router::default();
        let mut second = Router::default();
        for (id, p, prio) in routes {
            first.insert("h", route(id, p, prio));
        }
        for (id, p, prio) in routes.iter().rev() {
            second.insert("h", route(id, p, *prio));
        }
        first.finish();
        second.finish();
        for path in ["/", "/x", "/x/y", "/x/y/z", "/q"] {
            assert_eq!(
                found(&first, "h", path),
                found(&second, "h", path),
                "{path}"
            );
        }
    }

    #[test]
    fn an_expression_is_looked_for_in_every_value_of_a_header() {
        let agent = http::header::USER_AGENT;
        let with = |id: &str, want: Wanted| {
            Arc::new(CompiledRoute {
                headers: Box::new([(agent.clone(), want)]),
                ..Arc::into_inner(route(id, "/", 0)).expect("unique")
            })
        };
        let like = |p: &str| Wanted::Like(Arc::new(PathRegex::for_value(p).expect(p)));
        let mut r = Router::default();
        r.insert("a.test", route("plain", "/", 0));
        r.insert("a.test", with("a-like", like("(?i)bot")));
        r.insert(
            "a.test",
            with(
                "named",
                Wanted::Exactly(http::HeaderValue::from_static("Bot/1")),
            ),
        );
        r.finish();
        let id = |values: &[&'static [u8]]| {
            let mut h = http::HeaderMap::new();
            for v in values {
                h.append(&agent, http::HeaderValue::from_bytes(v).expect("value"));
            }
            r.find("a.test", &http::Method::GET, "/", None, &h)
                .map(|r| r.id.to_string())
        };
        assert_eq!(id(&[]).as_deref(), Some("plain"));
        assert_eq!(id(&[b"curl/8"]).as_deref(), Some("plain"));
        assert_eq!(id(&[b"GoogleBOT/2"]).as_deref(), Some("a-like"));
        assert_eq!(id(&[b"curl/8", b"x\xffbot"]).as_deref(), Some("a-like"));
        // The one that names the value goes before the expression.
        assert_eq!(id(&[b"Bot/1"]).as_deref(), Some("named"));
    }

    /// The import of an NGINX configuration numbers its routes by this.
    #[test]
    fn of_two_expressions_that_are_found_the_lower_id_counts() {
        let agent = http::header::USER_AGENT;
        let with = |id: &str, x: &str| {
            let like = Wanted::Like(Arc::new(PathRegex::for_value(x).expect(x)));
            Arc::new(CompiledRoute {
                headers: Box::new([(agent.clone(), Wanted::Joined(Box::new(like)))]),
                ..Arc::into_inner(route(id, "/", 0)).expect("unique")
            })
        };
        let mut r = Router::default();
        for (id, x) in [("a-010", "."), ("a-002", "^b"), ("a", "^a"), ("a-009", "c")] {
            r.insert("a.test", with(id, x));
        }
        r.finish();
        for (value, wanted) in [
            ("abc", "a"),
            ("bc", "a-002"),
            ("dc", "a-009"),
            ("d", "a-010"),
        ] {
            let mut h = http::HeaderMap::new();
            h.insert(&agent, http::HeaderValue::from_static(value));
            let found = r.find("a.test", &http::Method::GET, "/", None, &h);
            assert_eq!(found.map(|r| &*r.id), Some(wanted), "{value}");
        }
    }

    #[test]
    fn joined_lines_of_a_header_are_one_value() {
        let proto = http::HeaderName::from_static("x-forwarded-proto");
        let https = || Wanted::Exactly(http::HeaderValue::from_static("https"));
        let like = |p: &str| Wanted::Like(Arc::new(PathRegex::for_value(p).expect(p)));
        let met = |want: &Wanted, lines: &[&'static str]| {
            let mut h = http::HeaderMap::new();
            for v in lines {
                h.append(&proto, http::HeaderValue::from_static(v));
            }
            want.is_met_by(&proto, &h)
        };
        let joined = |want: Wanted| Wanted::Joined(Box::new(want));
        // Alone each is any of the lines.
        for lines in [&["https"][..], &["https", "http"], &["http", "https"]] {
            assert!(met(&https(), lines), "{lines:?}");
            assert_eq!(met(&joined(https()), lines), lines.len() == 1, "{lines:?}");
        }
        assert!(!met(&joined(https()), &[]) && !met(&joined(like("^")), &[]));
        let both = joined(like("^https, http, x$"));
        assert!(met(&both, &["https", "http", "x"]) && met(&both, &["https, http", "x"]));
        assert!(!met(&both, &["https", "http"]) && !met(&like("^https, http"), &["https", "http"]));
        // One that names the value still goes before an expression.
        let with = |id: &str, want: Wanted| {
            Arc::new(CompiledRoute {
                headers: Box::new([(proto.clone(), want)]),
                ..Arc::into_inner(route(id, "/", 0)).expect("unique")
            })
        };
        let mut r = Router::default();
        r.insert("a.test", with("any", joined(like("."))));
        r.insert("a.test", with("exact", joined(https())));
        r.finish();
        let id = |v: &'static str| {
            let mut h = http::HeaderMap::new();
            h.append(&proto, http::HeaderValue::from_static(v));
            r.find("a.test", &http::Method::GET, "/", None, &h)
                .map(|r| r.id.to_string())
        };
        assert_eq!(id("https").as_deref(), Some("exact"));
        assert_eq!(id("http").as_deref(), Some("any"));
        assert_eq!(id(""), None);
    }

    #[test]
    fn header_conditions_must_all_match_and_win_over_plain_routes() {
        let verify = Arc::new(CompiledRoute {
            headers: vec![(
                http::HeaderName::from_static("x-ployrix-verify"),
                Wanted::Exactly(http::HeaderValue::from_static("abc")),
            )]
            .into(),
            ..Arc::into_inner(route("verify", "/", 0)).expect("unique")
        });
        let mut r = Router::default();
        r.insert("a.test", route("plain", "/", 0));
        r.insert("a.test", verify);
        r.finish();
        let mut h = http::HeaderMap::new();
        assert_eq!(
            r.find("a.test", &http::Method::GET, "/", None, &h)
                .map(|r| &*r.id),
            Some("plain")
        );
        h.insert("x-ployrix-verify", http::HeaderValue::from_static("abd"));
        assert_eq!(
            r.find("a.test", &http::Method::GET, "/", None, &h)
                .map(|r| &*r.id),
            Some("plain")
        );
        h.append("X-Ployrix-Verify", http::HeaderValue::from_static("abc"));
        assert_eq!(
            r.find("a.test", &http::Method::GET, "/x", None, &h)
                .map(|r| &*r.id),
            Some("verify")
        );
    }

    #[test]
    fn an_expression_changes_the_path_and_keeps_what_was_sent() {
        let rw = |regex: &str, with: &str| {
            let r = ployrix_gateway_config::PathRewrite::ReplaceRegex {
                regex: regex.into(),
                with: with.into(),
            };
            Rewrite::new(&r, "/").expect(regex)
        };
        let api = rw("^/api/v([0-9]+)/(.*)$", "/$2/v$1");
        let ok = |rw: &Rewrite, path: &str, query: Option<&str>| rw.apply(path, query).expect(path);
        assert_eq!(ok(&api, "/api/v2/users", Some("a=1")), "/users/v2?a=1");
        // Escapes are read to match and sent on as they came.
        assert_eq!(ok(&api, "/%61pi/v2/a%20b%3Fc", None), "/a%20b%3Fc/v2");
        assert_eq!(ok(&api, "/api/v2/%C3%BC%0a%ff", None), "/%C3%BC%0a%ff/v2");
        // Matched with its parameters if it can be, else without them.
        assert_eq!(ok(&api, "/api/v2/a;s=1/b", None), "/a;s=1/b/v2");
        assert_eq!(ok(&api, "/api;s=1//v2/a", None), "/a/v2");
        let word = rw("^/files/([a-z]+)$", "/store/$1.txt");
        assert_eq!(ok(&word, "/files/a;x=../y", None), "/files/a;x=../y");
        assert_eq!(ok(&word, "/files/a;x=1", None), "/store/a.txt");
        // Not in it: it goes on as it is.
        assert_eq!(ok(&api, "/other", Some("q")), "/other?q");
        assert!(api.changes("/api/v2/") && !api.changes("/other"));
        // Never what would be read as another host.
        assert_eq!(ok(&rw("^/x", ""), "/x/evil.test", None), "/evil.test");
        assert_eq!(ok(&rw("^/x/", "//"), "/x/evil.test", None), "/evil.test");
        assert_eq!(ok(&rw("^/.*", ""), "/x", None), "/");
        // Parts that make a dot segment together are refused.
        let dots = rw("^/u(.)/(.)(.*)$", "/$1$2/$3");
        assert_eq!(dots.apply("/u./.x", None), Err(NoPath::Unsafe));
        assert_eq!(ok(&dots, "/ua/bc", None), "/ab/c");
        assert_eq!(api.removed_prefix(), None);
        let grows = rw("^/(.*)$", &"/$1".repeat(300));
        let long = format!("/{}", "a".repeat(1_000));
        assert_eq!(grows.apply(&long, None), Err(NoPath::TooLong));
        assert!(grows.changes(&long));
    }

    #[test]
    fn rewrites_keep_segments_and_queries() {
        let strip = Rewrite::ReplacePrefix {
            prefix: "/api".into(),
            with: "/".into(),
        };
        assert_eq!(strip.apply("/api", None).expect("a path"), "/");
        assert_eq!(strip.apply("/api/", None).expect("a path"), "/");
        assert_eq!(
            strip.apply("/api/x/y", Some("a=1")).expect("a path"),
            "/x/y?a=1"
        );
        assert_eq!(
            strip.apply("/api//evil.com/x", None).expect("a path"),
            "/evil.com/x"
        );
        assert_eq!(strip.apply("/api///", None).expect("a path"), "/");
        assert_eq!(strip.removed_prefix(), Some("/api"));
        let internal = Rewrite::ReplacePrefix {
            prefix: "/api".into(),
            with: "/v1/".into(),
        };
        assert_eq!(internal.apply("/api/x", None).expect("a path"), "/v1/x");
        assert_eq!(internal.apply("/api", None).expect("a path"), "/v1/");
        let root = Rewrite::ReplacePrefix {
            prefix: "/".into(),
            with: "/app".into(),
        };
        assert_eq!(root.apply("/x", None).expect("a path"), "/app/x");
        assert_eq!(root.removed_prefix(), None);
        let page = Rewrite::Replace("/suspended".into());
        assert_eq!(
            page.apply("/any/thing", Some("q")).expect("a path"),
            "/suspended?q"
        );
    }

    #[test]
    fn a_prefix_is_taken_off_the_path_as_it_was_matched() {
        let strip = Rewrite::ReplacePrefix {
            prefix: "/app".into(),
            with: "/".into(),
        };
        // `;x` is a parameter of the segment `app`.
        assert_eq!(strip.apply("/app;x/y", None).expect("a path"), "/y");
        assert_eq!(strip.apply("/app;x", Some("q=1")).expect("a path"), "/?q=1");
        assert_eq!(strip.apply("/;x/app/y", None).expect("a path"), "/y");
        assert_eq!(strip.apply("//app//y", None).expect("a path"), "/y");
        // Parameters further down stay.
        assert_eq!(
            strip.apply("/app/y;z=1/w", None).expect("a path"),
            "/y;z=1/w"
        );
        let inner = Rewrite::ReplacePrefix {
            prefix: "/app".into(),
            with: "/v1".into(),
        };
        assert_eq!(inner.apply("/app;x/y", None).expect("a path"), "/v1/y");
    }

    /// A request held to a route through a front controller's name does
    /// not start with the route's prefix: the script gets the path as it
    /// came, whatever the rewrite puts in the prefix's place.
    #[test]
    fn a_front_controller_gets_the_path_as_it_came() {
        for with in ["/", "/v1"] {
            let rw = Rewrite::ReplacePrefix {
                prefix: "/private".into(),
                with: with.into(),
            };
            for path in [
                "/index.php/private/x",
                "/blog/index.php/private/x",
                "/private.php/private/x",
            ] {
                assert_eq!(
                    rw.apply(path, Some("a=1")).expect("a path"),
                    format!("{path}?a=1")
                );
            }
        }
    }

    #[test]
    fn a_script_at_any_depth_is_read_as_a_front_controller() {
        assert_eq!(front_routed("/index.php/a/b"), Some(("", "/a/b")));
        assert_eq!(front_routed("/blog/index.php/a"), Some(("/blog", "/a")));
        assert_eq!(front_routed("/a/b/X.PHP/"), Some(("/a/b", "/")));
        assert_eq!(front_routed("/a.php/b.php/c"), Some(("", "/b.php/c")));
        for none in [
            "/",
            "/index.php",
            "/blog/index.php",
            "/a.phpx/b",
            "/a/php/b",
            "/.ph/p/",
            "",
            "x.php/y",
        ] {
            assert_eq!(front_routed(none), None, "{none}");
        }
        assert_eq!(front_routed("/.php/x"), Some(("", "/x")));
    }

    #[test]
    fn a_script_in_a_directory_cannot_pass_by_a_more_specific_route() {
        let mut r = Router::default();
        r.insert("h", route("root", "/", 0));
        r.insert("h", route("blog", "/blog", 0));
        r.insert("h", route("blog-private", "/blog/private", 0));
        r.insert("h", route("private", "/private", 0));
        r.finish();
        assert_eq!(found(&r, "h", "/index.php/private/x"), Some("private"));
        // The application may sit at the root or in the directory.
        assert_eq!(
            found(&r, "h", "/blog/index.php/private/x"),
            Some("blog-private")
        );
        assert_eq!(found(&r, "h", "/shop/index.php/private/x"), Some("private"));
        assert_eq!(
            found(&r, "h", "/blog/Index.PHP/private;v=1/x"),
            Some("blog-private")
        );
        // Nothing more specific: the route of the path as written.
        assert_eq!(found(&r, "h", "/blog/index.php/posts/1"), Some("blog"));
        assert_eq!(found(&r, "h", "/blog/index.php"), Some("blog"));
        let mut only = Router::default();
        only.insert("h", route("root", "/", 0));
        only.insert("h", route("deep", "/blog/private", 0));
        only.finish();
        assert_eq!(found(&only, "h", "/blog/index.php/private"), Some("deep"));
        assert_eq!(found(&only, "h", "/index.php/private"), Some("root"));
    }

    /// A route with these rules (1: a password, 2: an address, ...).
    fn ruled(id: &str, prefix: &str, rules: &[u64]) -> Arc<CompiledRoute> {
        let mut r = route(id, prefix, 0);
        Arc::get_mut(&mut r).expect("unique").rules = rules.into();
        r
    }

    #[test]
    fn no_rule_is_passed_by_through_a_scripts_name() {
        let table = |routes: Vec<Arc<CompiledRoute>>| {
            let mut r = Router::default();
            for x in routes {
                r.insert("h", x);
            }
            r.finish();
            r
        };
        // An open file in a closed folder does not open the folder.
        let r = table(vec![
            route("site", "/", 0),
            ruled("admin", "/wp-admin", &[1]),
            route("ajax", "/wp-admin/admin-ajax.php", 0),
            route("uploads", "/wp-content/uploads", 0),
        ]);
        for (path, id) in [
            ("/wp-admin/admin-ajax.php", "ajax"),
            ("/wp-admin/admin-ajax.php/x", "ajax"),
            ("/wp-admin/index.php/admin-ajax.php", "admin"),
            ("/wp-admin/index.php/wp-content/uploads/x", "admin"),
            ("/wp-admin/index.php/", "admin"),
            ("/index.php/wp-admin/x", "admin"),
            ("/index.php/wp-content/uploads/x", "uploads"),
        ] {
            assert_eq!(found(&r, "h", path), Some(id), "{path}");
        }
        // An expression says little about how close it is; its priority
        // and its refusal count all the same.
        let mut hidden = regex("hidden", "/", "(?i)^/app/admin");
        {
            let x = Arc::get_mut(&mut hidden).expect("unique");
            x.priority = 10;
            x.action = Arc::new(Action::Respond(http::StatusCode::FORBIDDEN));
        }
        let r = table(vec![route("app", "/app", 0), hidden]);
        assert_eq!(found(&r, "h", "/app/admin/x"), Some("hidden"));
        assert_eq!(found(&r, "h", "/app/index.php/admin/x"), Some("hidden"));
        assert_eq!(found(&r, "h", "/app/index.php/shop/x"), Some("app"));
        // What the operator opened by the script's own name, or a
        // directory of a closed site, stays open.
        let r = table(vec![
            ruled("site", "/", &[1]),
            route("dav", "/remote.php", 0),
            route("shop", "/shop", 0),
            ruled("private", "/private", &[2]),
        ]);
        for (path, id) in [
            ("/remote.php/dav/files/x", Some("dav")),
            ("/shop/index.php/cart", Some("shop")),
            ("/remote.php/private/x", Some("private")),
            ("/index.php/x", Some("site")),
        ] {
            assert_eq!(found(&r, "h", path), id, "{path}");
        }
        // A rule on the script alone goes with whatever follows it.
        let mut login = ruled("login", "/login.php", &[1]);
        Arc::get_mut(&mut login).expect("unique").path_exact = true;
        let mut index = route("index", "/index.php", 0);
        Arc::get_mut(&mut index).expect("unique").path_exact = true;
        let r = table(vec![route("site", "/", 0), login, index]);
        assert_eq!(found(&r, "h", "/login.php/x"), Some("login"));
        assert_eq!(found(&r, "h", "/index.php/x"), Some("site"));
        // A route for what follows the script does not open the script.
        let mut css = regex("css", "/", r"\.css$");
        Arc::get_mut(&mut css).expect("unique").priority = 5;
        let r = table(vec![
            route("site", "/", 0),
            css.clone(),
            ruled("admin", "/admin.php", &[1]),
        ]);
        assert_eq!(found(&r, "h", "/x/y.css"), Some("css"));
        assert_eq!(found(&r, "h", "/admin.php/x"), Some("admin"));
        assert_eq!(found(&r, "h", "/admin.php/x.css"), Some("admin"));
        let r = table(vec![ruled("site", "/", &[1]), css]);
        assert_eq!(found(&r, "h", "/x/y.css"), Some("css"));
        assert_eq!(found(&r, "h", "/index.php/x.css"), Some("site"));
        // One that names it does, as the operator wrote.
        let r = table(vec![
            ruled("site", "/", &[1]),
            route("shares", "/index.php/s", 0),
            regex("news", "/", r"^/index\.php/news/[0-9]+"),
        ]);
        assert_eq!(found(&r, "h", "/index.php/s/x"), Some("shares"));
        assert_eq!(found(&r, "h", "/index.php/news/7"), Some("news"));
        assert_eq!(found(&r, "h", "/index.php/x"), Some("site"));
        // What is not served as written is not served at all.
        let r = table(vec![route("shop", "/shop", 0)]);
        assert_eq!(found(&r, "h", "/index.php/shop/x"), None);
        assert_eq!(found(&r, "h", "/shop/index.php/x"), Some("shop"));
        // A script named after a script.
        let r = table(vec![
            route("site", "/", 0),
            ruled("private", "/private", &[1]),
            ruled("login", "/login.php", &[2]),
        ]);
        for (path, id) in [
            ("/index.php/index.php/private/x", Some("private")),
            ("/a/index.php/b.php/private/x", Some("private")),
            ("/a.php/a.php/a.php/a.php/private", Some("private")),
            ("/index.php/login.php/x", Some("login")),
            ("/index.php/index.php/x", Some("site")),
            ("/a.php/a.php/a.php/a.php/a.php/x", None),
        ] {
            assert_eq!(found(&r, "h", path), id, "{path}");
        }
        // Two rules, and no route that has both: nobody is let in on one.
        let r = table(vec![
            ruled("site", "/", &[1]),
            ruled("private", "/private", &[2]),
            ruled("both", "/both", &[2, 1]),
        ]);
        assert_eq!(found(&r, "h", "/private/x"), Some("private"));
        assert_eq!(found(&r, "h", "/index.php/private/x"), None);
        assert_eq!(found(&r, "h", "/index.php/both/x"), Some("both"));
        // The root's rule does not close an application in a directory.
        let of = |app: &str, mut r: Arc<CompiledRoute>| {
            let to = Arc::get_mut(&mut r).expect("unique");
            to.action = forward(app);
            r
        };
        let r = table(vec![
            route("site", "/", 0),
            ruled("admin", "/admin", &[1]),
            of("shop", route("shop", "/shop", 0)),
            of("shop", ruled("shop-admin", "/shop/admin", &[2])),
        ]);
        assert_eq!(found(&r, "h", "/shop/index.php/admin"), Some("shop-admin"));
        assert_eq!(found(&r, "h", "/shop/index.php/x"), Some("shop"));
        assert_eq!(found(&r, "h", "/blog/index.php/admin"), Some("admin"));
        // It holds where the directory is the root's application.
        let r = table(vec![
            ruled("site", "/", &[1]),
            ruled("members", "/members", &[2]),
            route("wp", "/wp", 0),
        ]);
        assert_eq!(found(&r, "h", "/wp/index.php/x"), Some("wp"));
        assert_eq!(found(&r, "h", "/index.php/members/x"), None);
        assert_eq!(found(&r, "h", "/wp/index.php/members/x"), Some("members"));
        assert_eq!(found(&r, "h", "/blog/index.php/members/x"), None);
        // Also when the root only turns some away and says nothing else.
        let closed = |mut r: Arc<CompiledRoute>| {
            let to = Arc::get_mut(&mut r).expect("unique");
            to.action = Arc::new(Action::Respond(http::StatusCode::NOT_FOUND));
            r
        };
        let mut routes = vec![
            route("site", "/", 0),
            closed(route("config", "/config", 0)),
            of("shop", route("shop", "/shop", 0)),
        ];
        let r = table(routes.clone());
        assert_eq!(found(&r, "h", "/ocs/v1.php/config"), Some("config"));
        assert_eq!(found(&r, "h", "/shop/v1.php/config"), Some("shop"));
        // A `/` that only redirects, or goes elsewhere, is not the root's
        // application; the route for all that follows it is.
        for home in [
            Arc::new(Action::Respond(http::StatusCode::OK)),
            forward("landing"),
        ] {
            let mut to = route("home", "/", 0);
            let x = Arc::get_mut(&mut to).expect("unique");
            (x.path_exact, x.action) = (true, home);
            let mut routes = routes.clone();
            routes.push(to);
            let r = table(routes.clone());
            assert_eq!(found(&r, "h", "/ocs/v1.php/config"), Some("config"));
            assert_eq!(found(&r, "h", "/shop/v1.php/config"), Some("shop"));
            routes.push(route("wp", "/wp", 0));
            let r = table(routes);
            assert_eq!(found(&r, "h", "/wp/index.php/config"), Some("config"));
            assert_eq!(found(&r, "h", "/wp/index.php/x"), Some("wp"));
        }
        // A rule written as an expression holds as one for a prefix does.
        let r = table(vec![
            route("site", "/", 0),
            route("wp", "/wp", 0),
            route("dav", "/remote.php", 0),
            {
                let mut x = regex("members", "/", "/members(/|$)");
                Arc::get_mut(&mut x).expect("unique").rules = [1].into();
                x
            },
        ]);
        for (path, id) in [
            ("/members/x", "members"),
            ("/index.php/members/x", "members"),
            ("/wp/index.php/members/x", "members"),
            ("/wp/index.php/x", "wp"),
            ("/wp/members/x", "wp"),
            ("/remote.php/members/x", "dav"),
        ] {
            assert_eq!(found(&r, "h", path), Some(id), "{path}");
        }
        // Until the operator names the script.
        routes.push(route("ocs", "/ocs/v1.php", 0));
        let r = table(routes);
        assert_eq!(found(&r, "h", "/ocs/v1.php/config"), Some("ocs"));
        assert_eq!(found(&r, "h", "/ocs/v2.php/config"), Some("config"));
        // A script nobody opened does not run for the sake of its ending.
        let r = table(vec![regex("files", "/", r"\.(css|js)$")]);
        assert_eq!(found(&r, "h", "/x.css"), Some("files"));
        assert_eq!(found(&r, "h", "/login.php"), None);
        assert_eq!(found(&r, "h", "/login.php/x.css"), None);
        assert_eq!(found(&r, "h", "/a/login.php/b.php/x.css"), None);
    }

    #[test]
    fn an_escaped_path_is_the_path_it_stands_for() {
        for (raw, read) in [
            ("/a/b", "/a/b"),
            ("/%40fs/x", "/@fs/x"),
            ("/a%20b/%C3%A9%c3%a9", "/a b/éé"),
            ("/%2561", "/%61"),
            ("/x%0ay%7F", "/x%0Ay%7F"),
            ("/%ff%C3/%e2%82", "/%FF%C3/%E2%82"),
            ("/%/%4/%4g/%é", "/%/%4/%4g/%é"),
            ("/%3Fa=1%23", "/?a=1#"),
        ] {
            assert_eq!(read_escapes(raw), read, "{raw}");
            let (text, at) = read_escapes_at(raw);
            assert_eq!((&*text, at.len()), (read, text.len() + 1), "{raw}");
            assert!(at.is_sorted() && at.last() == Some(&raw.len()), "{raw}");
        }
        assert!(matches!(
            read_escapes("/a/b"),
            std::borrow::Cow::Borrowed(_)
        ));
        let mut r = Router::default();
        r.insert("h", route("site", "/", 0));
        r.insert("h", route("fs", "/@fs", 0));
        r.insert("h", regex("coffee", "/", "^/café/"));
        r.finish();
        for path in ["/@fs/x", "/%40fs/x", "/%40fs", "/%40fs;v=1/x"] {
            assert_eq!(found(&r, "h", path), Some("fs"), "{path}");
        }
        for path in ["/caf%C3%A9/x", "/caf%c3%a9/x", "/café/x"] {
            assert_eq!(found(&r, "h", path), Some("coffee"), "{path}");
        }
        // What is taken off is what was matched; the rest goes on as sent.
        let rw = Rewrite::ReplacePrefix {
            prefix: "/@fs".into(),
            with: "/".into(),
        };
        assert_eq!(
            rw.apply("/%40fs/a%3Fb%20c", None).expect("a path"),
            "/a%3Fb%20c"
        );
        assert_eq!(
            rw.apply("/%40fs;v=1/a%3Fb", None).expect("a path"),
            "/a%3Fb"
        );
        assert_eq!(rw.apply("/%40fs", Some("q")).expect("a path"), "/?q");
        assert_eq!(rw.apply("/%40fsx/y", None).expect("a path"), "/%40fsx/y");
    }

    proptest::proptest! {
        /// A script's name in a path never leads past a rule: the route
        /// asks for whatever the routes of the path's certain readings do.
        #[test]
        fn a_scripts_name_keeps_every_rule(
            routes in proptest::collection::vec(
                ("(/|(/[ab]{1,2}|/x\\.php){1,3})", proptest::option::of("(a\\$|\\^/a|php)"),
                    0u64..4, -1i32..2, 0u8..4), 1..7),
            dir in "(/[ab]){0,2}",
            rest in "(/x\\.php)?(/[ab]{1,2}){1,2}",
        ) {
            let mut r = Router::default();
            for (i, (prefix, expression, rules, priority, closed)) in routes.iter().enumerate() {
                let mut x = match expression {
                    Some(e) => regex(&format!("r{i}"), prefix, e),
                    None => route(&format!("r{i}"), prefix, 0),
                };
                let to = Arc::get_mut(&mut x).expect("unique");
                to.priority = *priority;
                to.rules = [1, 2].into_iter().filter(|b| rules & b != 0).collect();
                if *closed == 0 {
                    to.action = Arc::new(Action::Respond(http::StatusCode::FORBIDDEN));
                }
                r.insert("h", x);
            }
            r.finish();
            let h = http::HeaderMap::new();
            let query = Query::new(None);
            let get = |p: &str| r.find_read("h", &http::Method::GET, p, &query, &h);
            let script = format!("{dir}/x.php");
            let path = format!("{script}{rest}");
            let got = r.find("h", &http::Method::GET, &path, None, &h);
            if let Some(got) = got.filter(|r| r.action.serves()) {
                let written = get(&path).expect("served as written");
                let mut readings = vec![(script.clone(), true), (format!("{dir}{rest}"), false)];
                // All routes are one application's, but for those that
                // refuse everybody.
                let rest_at_root = get(&rest).is_some_and(|r| r.action.serves())
                    || get("/").is_some_and(|r| r.action.serves());
                if !written.names(&script) && rest_at_root {
                    proptest::prop_assert!(get(&script).is_some());
                    readings.push((rest.clone(), false));
                }
                if let Some(rest) = rest.strip_prefix("/x.php") {
                    readings.push((format!("{dir}/x.php"), true));
                    readings.push((format!("{dir}{rest}"), false));
                }
                for (reading, ran) in readings {
                    let Some(other) = get(&reading) else { continue };
                    let of_script = other
                        .path_regex
                        .as_ref()
                        .is_none_or(|x| x.is_match(&script));
                    let left = matches(other, &http::Method::GET, &path, &query, &h)
                        && (written.names(&script) || !ran && of_script);
                    proptest::prop_assert!(left || other.action.serves(), "{reading}");
                    for rule in other.rules.iter().filter(|_| !left) {
                        proptest::prop_assert!(got.rules.contains(rule), "{reading}");
                    }
                }
                proptest::prop_assert!(written.action.serves(), "as written");
                for rule in &written.rules {
                    proptest::prop_assert!(got.rules.contains(rule), "as written");
                }
            }
        }

        /// Whatever the request path, the route's prefix and what
        /// replaces it: the upstream target starts with one `/`.
        #[test]
        fn a_rewritten_target_always_starts_with_one_slash(
            path in "/[a/;.x=]{0,12}",
            prefix in "(/|(/[ax.]{1,3}){1,2})",
            with in "(/|(/[bx]{1,2}){1,2}/?)",
            query in proptest::option::of("[a=&]{0,4}"),
        ) {
            let rw = Rewrite::ReplacePrefix { prefix: prefix.into(), with: with.into() };
            let out = rw.apply(&path, query.as_deref()).expect("a path");
            proptest::prop_assert!(out.starts_with('/'), "{out}");
            proptest::prop_assert!(!out.starts_with("//"), "{out}");
            let target = out.split('?').next().unwrap_or(&out);
            proptest::prop_assert!(http::uri::PathAndQuery::try_from(out.as_str()).is_ok());
            proptest::prop_assert!(!target.is_empty());
        }
    }
}
