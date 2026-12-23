//! Host and path routing over a compiled, immutable table.
//!
//! Order (deterministic, independent of document order):
//! 1. an exact host match beats a wildcard match;
//! 2. then the higher `priority`;
//! 3. then an exact path before a prefix, then the longer path;
//! 4. then a route with methods before one without (a route that does not
//!    list the request's method is skipped), then more header conditions,
//!    then more query conditions (a route whose conditions do not all match
//!    is skipped): Gateway API's HTTPRoute precedence;
//! 5. then the route id (lexicographic): routes with overlapping method
//!    sets reach it, and it keeps the order total.

use crate::metrics::RouteMetrics;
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
    pub priority: i32,
    /// Headers that must all be present with these exact values.
    pub headers: Box<[(http::HeaderName, http::HeaderValue)]>,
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
    /// Security headers added to the route's responses; `None` when off.
    pub security: Option<Arc<crate::security_headers::Policy>>,
    /// The route's requests may be served by the flat path
    /// (`crate::http1_flat`): see [`flat_ok`].
    pub(crate) flat_ok: bool,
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
        fallback: Option<Arc<crate::snapshot::UpstreamRt>>,
        rewrite: Option<Rewrite>,
        /// The route's retry policy; `None`: the gateway's own single retry
        /// of a bodyless request that could not connect.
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
}

impl Rewrite {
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
    pub fn apply(&self, path: &str, query: Option<&str>) -> String {
        let read;
        let at_boundary = |rest: &&str| rest.is_empty() || rest.starts_with('/');
        let mut out = match self {
            Self::Replace(p) => p.to_string(),
            Self::ReplacePrefix { prefix, with } => {
                let rest = if &**prefix == "/" {
                    Some(path)
                } else {
                    match path.strip_prefix(&**prefix).filter(at_boundary) {
                        Some(rest) => Some(rest),
                        None => {
                            read = match_path(path);
                            read.strip_prefix(&**prefix).filter(at_boundary)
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
        while out.starts_with("//") {
            out.remove(0);
        }
        if !out.starts_with('/') {
            out.insert(0, '/');
        }
        if let Some(q) = query {
            out.push('?');
            out.push_str(q);
        }
        out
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
            let key = index_key(&r.path_prefix);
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
}

impl Router {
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
                    .then_with(|| b.path_exact.cmp(&a.path_exact))
                    .then_with(|| b.path_prefix.len().cmp(&a.path_prefix.len()))
                    .then_with(|| (!b.methods.is_empty()).cmp(&!a.methods.is_empty()))
                    .then_with(|| b.headers.len().cmp(&a.headers.len()))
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
        let matched = match_path(path);
        let path = &*matched;
        let found = self.find_read(host, method, path, query, headers);
        // `/index.php/private/x` is `/private/x` to an application behind
        // a PHP front controller, and `/blog/index.php/private/x` is
        // `/private/x` or `/blog/private/x`, depending on where the
        // application sits: the request is held to the route for either
        // path when it is more specific, so a rule on `/private` cannot
        // be passed by through the script's name.
        let Some((dir, inner)) = front_routed(path) else {
            return found;
        };
        let mut best = found;
        let mut hold = |candidate: &str| {
            if let Some(other) = self.find_read(host, method, candidate, query, headers)
                && best.is_none_or(|r| {
                    (other.path_exact, other.path_prefix.len())
                        > (r.path_exact, r.path_prefix.len())
                })
            {
                best = Some(other);
            }
        };
        hold(inner);
        if !dir.is_empty() {
            hold(&format!("{dir}{inner}"));
        }
        best
    }

    fn find_read(
        &self,
        host: &str,
        method: &http::Method,
        path: &str,
        query: &Query<'_>,
        headers: &http::HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        let exact_bucket = if !self.exact_small.is_empty() {
            self.exact_small
                .iter()
                .find(|(h, _)| &**h == host)
                .map(|(_, b)| b)
        } else {
            self.exact.get(host)
        };
        if let Some(r) = exact_bucket.and_then(|b| first_match(b, method, path, query, headers)) {
            return Some(r);
        }
        // Single-label wildcard: `*.example.com` covers `a.example.com`
        // but neither `example.com` nor `a.b.example.com`.
        if !self.wildcard.is_empty()
            && let Some(r) = host
                .split_once('.')
                .and_then(|(_, parent)| self.wildcard.get(parent))
                .and_then(|b| first_match(b, method, path, query, headers))
        {
            return Some(r);
        }
        first_match(&self.any, method, path, query, headers)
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
) -> Option<&'a Arc<CompiledRoute>> {
    let ok = |r: &CompiledRoute| matches(r, method, path, query, headers);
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
        && r.headers
            .iter()
            .all(|(name, value)| headers.get_all(name).iter().any(|v| v == value))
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
            priority,
            headers: Box::default(),
            query: Box::default(),
            methods: Box::default(),
            flat_ok: false,
            middlewares: None,
            action: Arc::new(Action::Forward {
                upstream: "u".into(),
                resolved: None,
                fallback: None,
                rewrite: None,
                retry: None,
                mirror: None,
            }),
            metrics: crate::metrics::Metrics::new().route("l", id),
            gate: None,
            tenant_gate: None,
            security: None,
        })
    }

    proptest::proptest! {
        /// The index of a large bucket finds what going through its routes
        /// one by one does.
        #[test]
        fn the_path_index_finds_the_same_route(
            routes in proptest::collection::vec(
                ("(/[ab;é]{0,2}){0,3}/?", proptest::bool::ANY, 0..2i32, 0..3u8), INDEX_FROM..60),
            paths in proptest::collection::vec("(/[abc;é]{0,2}){0,5}/?|\\*", 1..20),
        ) {
            let mut r = Router::default();
            for (i, (path, exact, priority, method)) in routes.iter().enumerate() {
                let path = if path.is_empty() { "/" } else { path };
                let mut one = Arc::into_inner(route(&format!("r{i}"), path, *priority)).expect("one owner");
                one.path_exact = *exact;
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
                    let fast = first_match(&r.any, &m, path, &q, &h);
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
            http::HeaderValue::from_static("1"),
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
    fn header_conditions_must_all_match_and_win_over_plain_routes() {
        let verify = Arc::new(CompiledRoute {
            headers: vec![(
                http::HeaderName::from_static("x-ployrix-verify"),
                http::HeaderValue::from_static("abc"),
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
    fn rewrites_keep_segments_and_queries() {
        let strip = Rewrite::ReplacePrefix {
            prefix: "/api".into(),
            with: "/".into(),
        };
        assert_eq!(strip.apply("/api", None), "/");
        assert_eq!(strip.apply("/api/", None), "/");
        assert_eq!(strip.apply("/api/x/y", Some("a=1")), "/x/y?a=1");
        assert_eq!(strip.apply("/api//evil.com/x", None), "/evil.com/x");
        assert_eq!(strip.apply("/api///", None), "/");
        assert_eq!(strip.removed_prefix(), Some("/api"));
        let internal = Rewrite::ReplacePrefix {
            prefix: "/api".into(),
            with: "/v1/".into(),
        };
        assert_eq!(internal.apply("/api/x", None), "/v1/x");
        assert_eq!(internal.apply("/api", None), "/v1/");
        let root = Rewrite::ReplacePrefix {
            prefix: "/".into(),
            with: "/app".into(),
        };
        assert_eq!(root.apply("/x", None), "/app/x");
        assert_eq!(root.removed_prefix(), None);
        let page = Rewrite::Replace("/suspended".into());
        assert_eq!(page.apply("/any/thing", Some("q")), "/suspended?q");
    }

    #[test]
    fn a_prefix_is_taken_off_the_path_as_it_was_matched() {
        let strip = Rewrite::ReplacePrefix {
            prefix: "/app".into(),
            with: "/".into(),
        };
        // `;x` is a parameter of the segment `app`.
        assert_eq!(strip.apply("/app;x/y", None), "/y");
        assert_eq!(strip.apply("/app;x", Some("q=1")), "/?q=1");
        assert_eq!(strip.apply("/;x/app/y", None), "/y");
        assert_eq!(strip.apply("//app//y", None), "/y");
        // Parameters further down stay.
        assert_eq!(strip.apply("/app/y;z=1/w", None), "/y;z=1/w");
        let inner = Rewrite::ReplacePrefix {
            prefix: "/app".into(),
            with: "/v1".into(),
        };
        assert_eq!(inner.apply("/app;x/y", None), "/v1/y");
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
                assert_eq!(rw.apply(path, Some("a=1")), format!("{path}?a=1"));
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

    proptest::proptest! {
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
            let out = rw.apply(&path, query.as_deref());
            proptest::prop_assert!(out.starts_with('/'), "{out}");
            proptest::prop_assert!(!out.starts_with("//"), "{out}");
            let target = out.split('?').next().unwrap_or(&out);
            proptest::prop_assert!(http::uri::PathAndQuery::try_from(out.as_str()).is_ok());
            proptest::prop_assert!(!target.is_empty());
        }
    }
}
