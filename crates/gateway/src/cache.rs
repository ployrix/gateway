//! The response cache: a memory tier, and optionally a disk tier
//! ([`disk`]) that every stored response is also written to.
//!
//! Keys hold the tenant, the route, the normalized host and the path with
//! its query, so one tenant's entries are never another's, and a
//! header-gated route (a deployment's verify route) never shares entries
//! with the public one. A response's `Vary` picks among up to four
//! variants per key. When there is no room, what was asked for only once
//! goes first, then what was used longest ago ([`Place`]).
//!
//! What is stored follows RFC 9111 for a shared cache, conservatively:
//! only `GET` answers with an explicit or configured freshness, without
//! `private`, `no-store`, `no-cache`, `Set-Cookie` or `Vary: *`, to
//! requests without `Authorization`.

use crate::client::{Body, BoxError, empty, full};
use crate::control::HostCacheStats;
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use ployrix_gateway_config::{CachePolicy, CacheSettings};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

mod disk;

const SHARDS: usize = 16;
/// Answers kept for one page: one for each coding an application chooses,
/// and for what else its answers vary by.
const MAX_VARIANTS: usize = 8;
const MAX_VARY: usize = 4;
const MAX_TAGS: usize = 64;
/// Requests whose path and query are longer are not cached.
const MAX_KEY_TARGET: usize = 2_048;
/// Tags arrive in this response header and are not sent on.
pub const TAGS_HEADER: &str = "x-cache-tags";
/// The same, under the product's name (LiteSpeed's `X-LiteSpeed-Tag`).
pub const TAGS_HEADER_ALT: &str = "x-ployrix-cache-tags";
/// Response header with which an upstream lets a visitor's page into the
/// private tier (`private, max-age=N`); never sent on to clients.
pub const PRIVATE_HEADER: &str = "x-ployrix-cache-control";
/// Per-route purge generations (slots shared by hash; a clash only drops
/// a few more fills).
const GEN_SLOTS: usize = 1_024;
/// Scans, all routes together, that may start at once per second.
const GLOBAL_PURGE_SCANS_PER_SECOND: u32 = 50;
/// Visitors with private entries per shard (16 shards: 4096 in all).
const MAX_PRIVATE_IDENTITIES_PER_SHARD: usize = 256;
/// Entries one visitor (identity) may hold in the private tier.
const MAX_PRIVATE_PER_IDENTITY: u32 = 32;
/// Cookie bytes and pairs read to tell visitors apart; more is not cached.
const MAX_IDENTITY_COOKIE_BYTES: usize = 8 * 1_024;
const MAX_IDENTITY_COOKIES: usize = 64;
/// Response header an upstream purges its own entries with.
pub const PURGE_HEADER: &str = "x-ployrix-cache-purge";
/// All lines of the purge header together; more purges the route.
const MAX_PURGE_HEADER: usize = 8 * 1_024;
/// Items of one purge (and of a merged pending one); more purges the route.
const MAX_PURGE_ITEMS: usize = 256;
/// Scans a (tenant, route) may start per second; later purges are merged.
const PURGE_SCANS_PER_SECOND: u32 = 10;
/// Routes with a rate window, and routes with a pending purge, held.
const MAX_PURGE_ROUTES: usize = 1_024;
/// How long a merged purge waits before it runs.
const PURGE_DELAY: Duration = Duration::from_millis(500);
/// How long a soft-purged page may be served while it is refreshed, at
/// least (more if `stale_while_revalidate_seconds` is larger).
const SOFT_MIN_WINDOW: Duration = Duration::from_secs(60);
/// A soft-purged page is not queued for a refresh again within this.
const SOFT_REQUEUE: Duration = Duration::from_secs(30);
/// Re-warms of one route (or tenant) are at least this far apart.
const REWARM_GAP: Duration = Duration::from_secs(60);
/// Most re-warm requests one tenant may make in [`REWARM_GAP`].
const REWARMS_PER_TENANT: u32 = 8;
/// The `User-Agent` token of the gateway's own requests.
pub const WARM_AGENT: &str = "Ployrix-Cache-Warm/1";
/// Set on the gateway's own requests, so an application can tell them.
pub const WARM_HEADER: &str = "x-ployrix-cache-warm";
/// Pages one soft purge has the gateway refresh itself.
pub const MAX_SOFT_REFRESH: usize = 64;
/// Refreshes waiting per route; the oldest are dropped past this.
pub const MAX_REFRESH_QUEUE: usize = 256;
/// Refreshes under way per route.
pub const REFRESH_CONCURRENCY: u8 = 2;
/// Groups looked at per shard when listing cached paths.
const MAX_PATH_SCAN: usize = 10_000;
/// Hosts counted one by one; later ones share the "other" bucket.
const MAX_STAT_HOSTS: usize = 4_096;
/// Longest host name counted one by one.
const MAX_STAT_HOST_LEN: usize = 253;
/// How much of a `User-Agent` is read to tell mobile from desktop.
const MAX_UA_SCAN: usize = 1_024;
/// WordPress's `wp_is_mobile()`, which decides what a theme renders:
/// case-sensitive substrings of the `User-Agent`.
const MOBILE_MARKERS: [&str; 7] = [
    "Mobile",
    "Android",
    "Silk/",
    "Kindle",
    "BlackBerry",
    "Opera Mini",
    "Opera Mobi",
];

/// Removes the internal tag headers: clients never see them.
fn strip_tags(h: &mut HeaderMap) {
    h.remove(TAGS_HEADER);
    h.remove(TAGS_HEADER_ALT);
    h.remove(PRIVATE_HEADER);
}

/// The process's secret for telling visitors apart; `None` if the system
/// has no randomness (the private tier is then off).
fn identity_key() -> Option<&'static ring::hmac::Key> {
    use ring::rand::SecureRandom;
    static KEY: std::sync::OnceLock<Option<ring::hmac::Key>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut secret = [0u8; 32];
        ring::rand::SystemRandom::new().fill(&mut secret).ok()?;
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        secret.fill(0);
        Some(key)
    })
    .as_ref()
}

/// A cookie name as PHP (and so WordPress) sees it: percent-decoded, with
/// `.`, space and `[` turned into `_`. Compared case-sensitively.
fn php_cookie_name(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len()
                && b[i + 1].is_ascii_hexdigit()
                && b[i + 2].is_ascii_hexdigit() =>
            {
                let h = |c: u8| char::from(c).to_digit(16).unwrap_or(0) as u8;
                out.push(h(b[i + 1]) * 16 + h(b[i + 2]));
                i += 3;
                continue;
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    for c in &mut out {
        if matches!(*c, b'.' | b' ' | b'[') {
            *c = b'_';
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A keyed hash of cookie pairs (sorted, so their order does not matter).
fn hash_cookies(mut pairs: Vec<&str>) -> Option<Box<str>> {
    if pairs.is_empty() {
        return None;
    }
    pairs.sort_unstable();
    let key = identity_key()?;
    let mut ctx = ring::hmac::Context::with_key(key);
    for p in pairs {
        ctx.update(p.as_bytes());
        ctx.update(b"\n");
    }
    let tag = ctx.sign();
    let mut out = String::with_capacity(32);
    for b in &tag.as_ref()[..16] {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    Some(out.into())
}

/// Drops `accept-encoding` from `Vary`: the gateway stores one identity
/// body and encodes it per client, so the upstream's variants by encoding
/// are one.
fn drop_vary_encoding(h: &mut HeaderMap) {
    if !h.contains_key(header::VARY) {
        return;
    }
    let mut keep: Vec<String> = Vec::new();
    for v in h.get_all(header::VARY) {
        let Ok(v) = v.to_str() else { return };
        keep.extend(
            v.split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case("accept-encoding"))
                .map(str::to_owned),
        );
    }
    h.remove(header::VARY);
    if !keep.is_empty()
        && let Ok(v) = HeaderValue::from_str(&keep.join(", "))
    {
        h.insert(header::VARY, v);
    }
}

/// Whether the `User-Agent` names a mobile browser.
fn is_mobile(h: &HeaderMap) -> bool {
    let Some(ua) = h.get(header::USER_AGENT) else {
        return false;
    };
    let ua = ua.as_bytes();
    let ua = &ua[..ua.len().min(MAX_UA_SCAN)];
    MOBILE_MARKERS.iter().any(|m| {
        let m = m.as_bytes();
        ua.windows(m.len()).any(|w| w == m)
    })
}
/// How long a request waits for another one fetching the same key.
const COALESCE_WAIT: Duration = Duration::from_secs(10);

/// How often a request that waits for another one's fetch looks whether
/// that one's client holds the answer up; it does when it is seen twice.
const CLIENT_LOOK: Duration = Duration::from_millis(100);

/// A route's cache rules, compiled.
#[derive(Debug)]
pub struct Policy {
    default_ttl: Duration,
    max_ttl: Duration,
    swr: Duration,
    sie: Duration,
    /// `None`: any cookie bypasses.
    cookies: Option<Box<[Box<str>]>>,
    /// Request headers that carry a caller's credential: a request with
    /// one of them is treated as one with `Authorization`.
    credential_headers: Box<[HeaderName]>,
    paths: Box<[Box<str>]>,
    query: Box<[Box<str>]>,
    /// Query names left out of the key (name, is a prefix).
    ignore: Box<[(Box<str>, bool)]>,
    vary_device: bool,
    /// The private tier is on (see [`Policy::private_eligible`]).
    private: bool,
    private_max: Duration,
    /// The route compresses: one identity body is stored per key and
    /// encoded for each client.
    pub identity: bool,
    /// Upstream URL and tag purges mark pages stale instead of removing
    /// them (see [`Cache::purge_soft`]).
    pub soft_purge: bool,
    /// What the gateway fetches itself to fill the cache.
    pub warm: Option<ployrix_gateway_config::CacheWarm>,
    /// Changes when the route's cache rule does (a new warm-up follows).
    pub sig: u64,
    /// Mark 304s answered from the cache as the gateway's own (the route
    /// has a browser cache policy).
    pub mark_not_modified: bool,
    /// The route authenticates its callers (basic auth, API keys, JWT,
    /// introspection, OIDC) and takes their credentials off the request:
    /// an answer is shared only when it says so (RFC 9111 §3.5: `public`,
    /// `s-maxage` or `must-revalidate`), never by the default TTL.
    pub authenticated: bool,
}

impl Policy {
    /// `compress`: the route's `compress` middleware is on.
    pub fn new(p: &CachePolicy, compress: bool) -> Self {
        let mut cookies: Vec<Box<str>> = Vec::new();
        let mut paths: Vec<Box<str>> = Vec::new();
        let mut query: Vec<Box<str>> = Vec::new();
        let mut ignore: Vec<(Box<str>, bool)> = Vec::new();
        let mut add_ignore = |n: &str| {
            let (name, prefix) = n.strip_suffix('*').map_or((n, false), |x| (x, true));
            ignore.push((crate::login_guard::normalize(name).into(), prefix));
        };
        if p.preset.is_some() {
            ployrix_gateway_config::TRACKING_QUERY
                .iter()
                .for_each(|n| add_ignore(n));
        }
        p.ignore_query.iter().for_each(|n| add_ignore(n));
        if let Some(preset) = p.preset {
            let (c, pa, q) = preset.rules();
            cookies.extend(c.iter().map(|s| (*s).into()));
            paths.extend(pa.iter().map(|s| (*s).into()));
            query.extend(q.iter().map(|s| (*s).into()));
        }
        let explicit = p.bypass_cookies.is_some() || p.preset.is_some();
        cookies.extend(p.bypass_cookies.iter().flatten().map(|s| s.as_str().into()));
        paths.extend(p.bypass_paths.iter().map(|s| s.as_str().into()));
        query.extend(p.bypass_query.iter().map(|s| s.as_str().into()));
        Self {
            default_ttl: Duration::from_secs(p.default_ttl_seconds.into()),
            max_ttl: Duration::from_secs(p.max_ttl_seconds.into()),
            swr: Duration::from_secs(p.stale_while_revalidate_seconds.into()),
            sie: Duration::from_secs(p.stale_if_error_seconds.into()),
            cookies: explicit.then(|| cookies.into()),
            // Validated; a name that does not parse is left out.
            credential_headers: p
                .bypass_header_names()
                .filter_map(|n| HeaderName::try_from(n).ok())
                .collect(),
            paths: paths.into(),
            query: query.into(),
            ignore: ignore.into(),
            vary_device: p.vary_device,
            private: p.private,
            private_max: Duration::from_secs(p.private_max_ttl_seconds.into()),
            identity: compress && cfg!(feature = "compression"),
            soft_purge: p.soft_purge_on(),
            warm: p.warm_plan(),
            sig: {
                use std::hash::{Hash, Hasher};
                let mut h = std::hash::DefaultHasher::new();
                format!("{p:?}{compress}").hash(&mut h);
                h.finish()
            },
            mark_not_modified: false,
            authenticated: false,
        }
    }

    /// The path and query a request is cached under: the request's, less
    /// the ignored query parameters (the upstream still gets them all).
    /// Names compare as the application sees them, like the bypass rules.
    pub fn key_target<'a>(&self, target: &'a str) -> Cow<'a, str> {
        if self.ignore.is_empty() {
            return Cow::Borrowed(target);
        }
        let Some((path, query)) = target.split_once('?') else {
            return Cow::Borrowed(target);
        };
        let mut kept = String::new();
        let mut kept_any = false;
        let mut dropped = false;
        for kv in query.split('&') {
            let name = kv.split_once('=').map_or(kv, |(k, _)| k);
            if self.ignores(name) {
                dropped = true;
                continue;
            }
            if kept_any {
                kept.push('&');
            }
            kept_any = true;
            kept.push_str(kv);
        }
        match (dropped, kept_any) {
            (false, _) => Cow::Borrowed(target),
            (true, false) => Cow::Borrowed(path),
            (true, true) => Cow::Owned(format!("{path}?{kept}")),
        }
    }

    fn ignores(&self, name: &str) -> bool {
        let name = crate::login_guard::normalize(name);
        self.ignore.iter().any(|(n, prefix)| {
            if *prefix {
                name.starts_with(&**n)
            } else {
                name == **n
            }
        })
    }

    /// The device class that is part of the key, if the route keeps
    /// mobile and desktop entries apart (`Some(true)`: mobile).
    pub fn device(&self, req: &HeaderMap) -> Option<bool> {
        self.vary_device.then(|| is_mobile(req))
    }

    /// Whether a request may be answered from (and fill) the shared cache.
    pub fn admits<B>(&self, req: &Request<B>) -> bool {
        self.classify(req) == Some(false)
    }

    /// Whether a cookie (by its decoded name) is on the bypass list.
    fn bypass_name(&self, name: &str) -> bool {
        !name.is_empty()
            && match &self.cookies {
                None => true,
                Some(list) => list.iter().any(|p| name.starts_with(&**p)),
            }
    }

    /// Who a request is, for the private tier: a keyed hash of the cookies
    /// on the bypass list (the ones that make a visitor a visitor), as
    /// sorted `name=value` pairs. Other cookies (analytics, consent) are
    /// not part of it, so they do not split a visitor's pages; any change
    /// of a listed cookie is another visitor. The cookies are not kept.
    /// `None` without such cookies, with too many, or without a secret.
    pub fn identity(&self, h: &HeaderMap) -> Option<Box<str>> {
        let mut pairs: Vec<&str> = Vec::new();
        let mut bytes = 0usize;
        for v in h.get_all(header::COOKIE) {
            for c in v.to_str().ok()?.split(';') {
                let c = c.trim();
                let name = c.split_once('=').map_or(c, |(n, _)| n);
                if !self.bypass_name(&php_cookie_name(name)) {
                    continue;
                }
                bytes += c.len() + 1;
                if bytes > MAX_IDENTITY_COOKIE_BYTES || pairs.len() >= MAX_IDENTITY_COOKIES {
                    return None;
                }
                pairs.push(c);
            }
        }
        hash_cookies(pairs)
    }

    /// The route has the private tier on.
    pub fn private_tier(&self) -> bool {
        self.private
    }

    /// Whether a request may use the private tier: the tier is on, the
    /// request is one the cache handles in every way except that a cookie
    /// of the bypass list is present (which keeps it out of the shared
    /// cache). Paths, query, method, `Authorization` and `Range` bypass
    /// as ever.
    pub fn private_eligible<B>(&self, req: &Request<B>) -> bool {
        self.private && self.classify(req) == Some(true)
    }

    /// `None`: the request never uses the cache. `Some(bypass_cookie)`:
    /// whether a cookie keeps it out of the shared cache.
    fn classify<B>(&self, req: &Request<B>) -> Option<bool> {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return None;
        }
        // Long keys are not cached: every distinct query string would
        // otherwise cost index memory (cache busting with long queries).
        if req
            .uri()
            .path_and_query()
            .is_some_and(|pq| pq.as_str().len() > MAX_KEY_TARGET)
        {
            return None;
        }
        let h = req.headers();
        if h.contains_key(header::AUTHORIZATION) || h.contains_key(header::RANGE) {
            return None;
        }
        // A credential in another header: whatever the answer says about
        // itself (or does not say, under a default TTL), it is this
        // caller's.
        if self.credential_headers.iter().any(|n| h.contains_key(n)) {
            return None;
        }
        // Compared as the application will see them: `//wp-admin` and
        // `/%77p-admin` are `/wp-admin`, `%73=1` is `s=1`.
        let mut path = crate::login_guard::normalize(req.uri().path());
        if req.uri().path().len() > 1 && req.uri().path().ends_with('/') {
            // `/files/` stays under a `/files/` prefix.
            path.push('/');
        }
        if self.paths.iter().any(|p| under(&path, p)) {
            return None;
        }
        if let Some(q) = req.uri().query()
            && q.split('&').any(|kv| {
                let name = kv.split_once('=').map_or(kv, |(k, _)| k);
                let name = crate::login_guard::normalize(name);
                self.query.iter().any(|b| **b == *name)
            })
        {
            return None;
        }
        let mut bypass_cookie = false;
        for v in h.get_all(header::COOKIE) {
            let Ok(v) = v.to_str() else { return None };
            for c in v.split(';') {
                let name = c.trim().split_once('=').map_or(c.trim(), |(n, _)| n);
                if self.bypass_name(&php_cookie_name(name)) {
                    bypass_cookie = true;
                }
            }
        }
        Some(bypass_cookie)
    }

    /// How long a private page may be served, from the upstream's
    /// `X-Ployrix-Cache-Control: private, max-age=N` (N of at least 1,
    /// capped by the route). Only `200` without `Set-Cookie` and without
    /// `Vary: *`; never stale (no revalidation window).
    pub fn private_freshness(&self, status: StatusCode, h: &HeaderMap) -> Option<Freshness> {
        if !self.private || status != StatusCode::OK || h.contains_key(header::SET_COOKIE) {
            return None;
        }
        if vary_names(h)?.len() > MAX_VARY {
            return None;
        }
        let mut private = false;
        let mut max_age: Option<u64> = None;
        for v in h.get_all(PRIVATE_HEADER) {
            for d in v.to_str().ok()?.split(',') {
                let d = d.trim();
                let (name, arg) = d.split_once('=').map_or((d, None), |(n, a)| {
                    (n.trim(), Some(a.trim().trim_matches('"')))
                });
                match name.to_ascii_lowercase().as_str() {
                    "private" => private = true,
                    "max-age" => {
                        let n = arg?.parse::<u64>().ok()?;
                        max_age = Some(max_age.map_or(n, |m| m.min(n)));
                    }
                    _ => {}
                }
            }
        }
        let secs = max_age.filter(|s| *s >= 1)?;
        private.then_some(Freshness {
            ttl: Duration::from_secs(secs).min(self.private_max),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        })
    }
}

fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| {
        rest.is_empty()
            || rest.starts_with('/')
            || prefix.ends_with('/')
            || prefix.ends_with(".php")
    })
}

/// How long a response may be served, and stale for what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    pub ttl: Duration,
    pub swr: Duration,
    pub sie: Duration,
}

/// The freshness of a response a shared cache may store; `None` if it
/// may not be stored.
pub fn storable(policy: &Policy, status: StatusCode, h: &HeaderMap) -> Option<Freshness> {
    if !matches!(
        status.as_u16(),
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 410
    ) {
        return None;
    }
    // A page that asks for the private tier is not for everyone.
    if h.contains_key(header::SET_COOKIE) || h.contains_key(PRIVATE_HEADER) {
        return None;
    }
    let vary = vary_names(h)?;
    if vary.len() > MAX_VARY {
        return None;
    }
    let mut max_age = None;
    let mut s_maxage = None;
    let mut swr = None;
    let mut sie = None;
    let mut revalidate = false;
    let mut public = false;
    for v in h.get_all(header::CACHE_CONTROL) {
        let v = v.to_str().ok()?;
        for d in v.split(',') {
            let (name, arg) = d.trim().split_once('=').map_or((d.trim(), None), |(n, a)| {
                (n.trim(), Some(a.trim().trim_matches('"')))
            });
            let secs = || {
                arg.and_then(|a| a.parse::<u64>().ok())
                    .map(Duration::from_secs)
            };
            match name.to_ascii_lowercase().as_str() {
                "no-store" | "private" | "no-cache" => return None,
                // Said twice (the application and a header rule), the
                // shortest counts; one that cannot be read is none.
                "max-age" => max_age = shortest(max_age, secs()),
                "s-maxage" => s_maxage = shortest(s_maxage, secs()),
                "stale-while-revalidate" => swr = secs(),
                "stale-if-error" => sie = secs(),
                "must-revalidate" | "proxy-revalidate" => revalidate = true,
                "public" => public = true,
                _ => {}
            }
        }
    }
    // Someone's answer: shared only when the application says it may be.
    if policy.authenticated && !(public || s_maxage.is_some() || revalidate) {
        return None;
    }
    let explicit = s_maxage.or(max_age).or_else(|| expires(h));
    let ttl = match explicit {
        Some(t) => t,
        None if policy.default_ttl > Duration::ZERO => policy.default_ttl,
        None => return None,
    }
    .min(policy.max_ttl);
    let age = h
        .get(header::AGE)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .map_or(Duration::ZERO, Duration::from_secs);
    let ttl = ttl.saturating_sub(age);
    if ttl.is_zero() {
        return None;
    }
    let week = Duration::from_secs(604_800);
    let (swr, sie) = if revalidate {
        (Duration::ZERO, Duration::ZERO)
    } else {
        (
            swr.unwrap_or(policy.swr).min(week),
            sie.unwrap_or(policy.sie).min(week),
        )
    };
    Some(Freshness { ttl, swr, sie })
}

fn shortest(before: Option<Duration>, more: Option<Duration>) -> Option<Duration> {
    let more = more.unwrap_or(Duration::ZERO);
    Some(before.map_or(more, |b| b.min(more)))
}

fn expires(h: &HeaderMap) -> Option<Duration> {
    let exp = httpdate::parse_http_date(h.get(header::EXPIRES)?.to_str().ok()?).ok()?;
    let date = h
        .get(header::DATE)
        .and_then(|v| httpdate::parse_http_date(v.to_str().ok()?).ok())
        .unwrap_or_else(std::time::SystemTime::now);
    Some(exp.duration_since(date).unwrap_or(Duration::ZERO))
}

/// The response's `Vary` names, lower-cased; `None` for `Vary: *`.
fn vary_names(h: &HeaderMap) -> Option<Vec<HeaderName>> {
    let mut out = Vec::new();
    for v in h.get_all(header::VARY) {
        for n in v.to_str().ok()?.split(',') {
            let n = n.trim();
            if n == "*" {
                return None;
            }
            if n.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(n.as_bytes()).ok()?;
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    Some(out)
}

/// A request header's value as a `Vary` match sees it. Accept-Encoding is
/// reduced to the codings an application chooses from: many lists are one.
/// (What it did choose is looked at besides: [`Entry::matches`].)
fn vary_value(req: &HeaderMap, name: &HeaderName) -> Option<Box<[u8]>> {
    #[cfg(feature = "compression")]
    if name == header::ACCEPT_ENCODING {
        return crate::compress::choice(req).map(|c| c.as_bytes().into());
    }
    let mut out = Vec::new();
    for (i, v) in req.get_all(name).iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(v.as_bytes());
    }
    (!out.is_empty()).then(|| out.into())
}

/// Whether the client can read a stored body with the headers `h`. An
/// application that says that its answers vary by Accept-Encoding may have
/// chosen a coding that another client with the same [`vary_value`] does not
/// take. (One that does not say so means its answer for everybody.)
fn readable(req: &HeaderMap, h: &HeaderMap) -> bool {
    #[cfg(feature = "compression")]
    if h.contains_key(header::CONTENT_ENCODING)
        && vary_names(h).is_some_and(|names| names.contains(&header::ACCEPT_ENCODING))
    {
        return crate::compress::takes_encoded(req, h);
    }
    let _ = (req, h);
    true
}

/// The request header values a variant was stored for.
type VaryKey = Box<[(HeaderName, Option<Box<[u8]>>)]>;

/// Whether answers that vary by the header are told apart by the sets of
/// codings they are for ([`Entry::serves`]) and not by its value. By value,
/// a client could ask for a page with one list after another and push out
/// what is kept of it for everybody else.
fn by_coding(name: &HeaderName) -> bool {
    cfg!(feature = "compression") && name == header::ACCEPT_ENCODING
}

/// A request as the variants of a page see it.
struct Asked<'a> {
    headers: &'a HeaderMap,
    /// The set of codings it takes, as a bit; made when it is asked for.
    set: std::cell::OnceCell<u8>,
}

impl<'a> Asked<'a> {
    fn by(headers: &'a HeaderMap) -> Self {
        Self {
            headers,
            set: std::cell::OnceCell::new(),
        }
    }

    fn set(&self) -> u8 {
        *self.set.get_or_init(|| {
            #[cfg(feature = "compression")]
            return 1 << crate::compress::codings(self.headers);
            #[cfg(not(feature = "compression"))]
            u8::MAX
        })
    }
}

/// The sets of codings whose clients an answer to `req` is for; all of them
/// when it does not vary by Accept-Encoding.
fn serves(req: &HeaderMap, h: &HeaderMap, vary: &VaryKey) -> u8 {
    #[cfg(feature = "compression")]
    if vary.iter().any(|(n, _)| by_coding(n)) {
        return crate::compress::answers(crate::compress::codings(req), h);
    }
    let _ = (req, h, vary);
    u8::MAX
}

/// A stored response.
#[derive(Debug)]
pub struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    vary: VaryKey,
    /// The sets of codings whose clients it is for, a bit for each; only
    /// changed under the shard's lock. Where two variants of a page are for
    /// the same set, the newer one is meant.
    serves: AtomicU8,
    stored: Instant,
    fresh: Freshness,
    tags: Box<[Box<str>]>,
    path: Box<str>,
    size: u64,
    /// Bytes of encoded bodies held for this entry; only changed under the
    /// shard's lock, and only while the entry is in its group.
    extra: AtomicU64,
    /// Set by a soft purge: the entry's age then, in whole seconds, plus
    /// one (0: not purged). A purged entry is stale at once.
    soft: AtomicU64,
    /// How long the purged entry is served stale, in milliseconds.
    soft_window_ms: AtomicU64,
    /// When (in the same units as `soft`) it was last queued for a refresh.
    queued: AtomicU64,
    /// An identity body that clients accepting a coding get encoded.
    #[cfg(feature = "compression")]
    compressible: bool,
    /// The encoded bodies, made once on first use, by coding.
    #[cfg(feature = "compression")]
    encoded: [tokio::sync::OnceCell<Bytes>; crate::compress::Coding::COUNT],
}

impl Entry {
    /// What the entry holds in the cache: its own size and encoded bodies.
    fn weight(&self) -> u64 {
        self.size + self.extra.load(Ordering::Relaxed)
    }

    fn age(&self) -> Duration {
        self.stored.elapsed()
    }

    /// Marks the entry stale for a soft purge (the first mark counts).
    /// Returns whether the page should be queued for a refresh: not if it
    /// was queued within [`SOFT_REQUEUE`].
    fn mark_soft(&self, window: Duration) -> bool {
        let at = self.age().as_secs().saturating_add(1);
        if self
            .soft
            .compare_exchange(0, at, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.soft_window_ms
                .store(window.as_millis() as u64, Ordering::Release);
        }
        let last = self.queued.load(Ordering::Acquire);
        if last != 0 && at.saturating_sub(last) < SOFT_REQUEUE.as_secs() {
            return false;
        }
        self.queued.store(at, Ordering::Release);
        true
    }

    /// How long a purged entry may be served stale.
    fn soft_window(&self) -> Duration {
        self.fresh.swr.max(Duration::from_millis(
            self.soft_window_ms.load(Ordering::Acquire),
        ))
    }

    /// Whether the application forbids using the entry once it is no longer
    /// fresh.
    fn must_revalidate(&self) -> bool {
        self.headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .any(|d| {
                d.eq_ignore_ascii_case("must-revalidate")
                    || d.eq_ignore_ascii_case("proxy-revalidate")
            })
    }

    /// Whether a soft purge marked the entry: its validators then no
    /// longer say it is current.
    pub fn is_soft(&self) -> bool {
        self.soft.load(Ordering::Acquire) != 0
    }

    /// How long ago a soft purge marked the entry.
    fn since_soft(&self) -> Option<Duration> {
        let v = self.soft.load(Ordering::Acquire);
        (v != 0).then(|| self.age().saturating_sub(Duration::from_secs(v - 1)))
    }

    fn matches(&self, asked: &Asked<'_>) -> bool {
        self.vary.iter().all(|(n, v)| {
            if by_coding(n) {
                self.serves.load(Ordering::Relaxed) & asked.set() != 0
            } else {
                vary_value(asked.headers, n).as_deref() == v.as_deref()
            }
        }) && readable(asked.headers, &self.headers)
    }

    /// Whether the two differ, at the most, by the codings they are for.
    fn varies_as(&self, other: &Self) -> bool {
        self.vary.len() == other.vary.len()
            && self
                .vary
                .iter()
                .zip(&other.vary)
                .all(|(a, b)| a.0 == b.0 && (a.1 == b.1 || by_coding(&a.0)))
    }

    fn coded_as(&self, other: &Self) -> bool {
        let coding = |e: &Self| e.headers.get(header::CONTENT_ENCODING).cloned();
        coding(self) == coding(other)
    }

    /// Whether `stale-if-error` still allows serving this entry.
    pub fn usable_if_error(&self) -> bool {
        // A purged page past its window is outdated, not merely stale.
        if self.since_soft().is_some_and(|s| s >= self.soft_window()) {
            return false;
        }
        self.age() < self.fresh.ttl + self.fresh.sie
    }

    pub fn validators(&self) -> (Option<HeaderValue>, Option<HeaderValue>) {
        (
            self.headers.get(header::ETAG).cloned(),
            self.headers.get(header::LAST_MODIFIED).cloned(),
        )
    }

    /// Whether the client's validator matches: `If-None-Match` against the
    /// stored `ETag`, or, when the request has no `If-None-Match` (which
    /// decides alone, RFC 9110 13.2.2), `If-Modified-Since` against the
    /// stored `Last-Modified`.
    fn not_modified(&self, req: &HeaderMap) -> bool {
        if self.status != StatusCode::OK {
            return false;
        }
        if let Some(inm) = req.get(header::IF_NONE_MATCH) {
            return self.headers.get(header::ETAG).is_some_and(|tag| {
                inm.to_str().is_ok_and(|v| {
                    let tag = tag.to_str().unwrap_or("");
                    let bare = tag.strip_prefix("W/").unwrap_or(tag);
                    v.split(',')
                        .map(str::trim)
                        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == bare)
                })
            });
        }
        let date = |h: &HeaderMap, n| {
            h.get(n)
                .and_then(|v: &HeaderValue| v.to_str().ok())
                .and_then(|v| httpdate::parse_http_date(v).ok())
        };
        match (
            date(req, header::IF_MODIFIED_SINCE),
            date(&self.headers, header::LAST_MODIFIED),
        ) {
            (Some(since), Some(modified)) => modified <= since,
            _ => false,
        }
    }

    /// The stored response for a client: `Age` and `X-Cache` set, `304`
    /// when the client's validator matches, no body for `HEAD`.
    pub fn respond(&self, req: &HeaderMap, head: bool, label: &'static str) -> Response<Body> {
        self.render(req, head, label, None, false)
    }

    /// Like [`Entry::respond`] for a route that compresses: a client that
    /// accepts a coding gets the body encoded (once per entry and coding,
    /// off the async threads); the others get the stored identity body.
    #[cfg(feature = "compression")]
    #[allow(clippy::too_many_arguments)]
    pub async fn respond_encoded(
        self: &Arc<Self>,
        cache: &Cache,
        key: &Arc<str>,
        req: &HeaderMap,
        head: bool,
        label: &'static str,
        compress: bool,
        coding: Option<crate::compress::Coding>,
    ) -> Response<Body> {
        if !compress || !self.compressible {
            return self.respond(req, head, label);
        }
        let Some(coding) = coding.filter(|_| !head && !self.not_modified(req)) else {
            return self.render(req, head, label, None, true);
        };
        let made = self.encoded[coding.index()]
            .get_or_try_init(|| async {
                // Saturated: this client gets the identity body.
                let Some(_permit) = cache.blocking_permit() else {
                    return Err(());
                };
                let body = self.body.clone();
                let out = tokio::task::spawn_blocking(move || {
                    crate::compress::encode_whole(coding, &body)
                })
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
                cache.account(key, self, out.len() as u64);
                Ok::<Bytes, ()>(out)
            })
            .await;
        match made {
            // Only worth sending when it is smaller.
            Ok(b) if b.len() < self.body.len() => {
                self.render(req, head, label, Some((coding.token(), b.clone())), true)
            }
            _ => self.render(req, head, label, None, true),
        }
    }

    fn render(
        &self,
        req: &HeaderMap,
        head: bool,
        label: &'static str,
        encoded: Option<(&'static str, Bytes)>,
        vary_encoding: bool,
    ) -> Response<Body> {
        let mut h = self.headers.clone();
        h.insert(header::AGE, HeaderValue::from(self.age().as_secs()));
        h.insert("x-cache", HeaderValue::from_static(label));
        #[cfg(feature = "compression")]
        if vary_encoding {
            crate::compress::vary_on_accept_encoding(&mut h);
        }
        #[cfg(not(feature = "compression"))]
        let _ = vary_encoding;
        let not_modified = self.not_modified(req);
        let body = encoded.as_ref().map_or(&self.body, |(_, b)| b);
        let mut r = if not_modified {
            let mut r = Response::new(empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            h.remove(header::CONTENT_LENGTH);
            r
        } else if head {
            Response::new(empty())
        } else {
            Response::new(full(body.clone()))
        };
        if !not_modified {
            *r.status_mut() = self.status;
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
            if let Some((token, _)) = &encoded {
                h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(token));
                h.remove(header::ACCEPT_RANGES);
                // A strong validator names exact bytes; these are others.
                if let Some(tag) = h.get(header::ETAG).and_then(|v| v.to_str().ok())
                    && !tag.starts_with("W/")
                    && let Ok(weak) = HeaderValue::try_from(format!("W/{tag}"))
                {
                    h.insert(header::ETAG, weak);
                }
            }
        }
        *r.headers_mut() = h;
        r
    }
}

/// What a lookup found.
#[derive(Debug)]
pub enum Found {
    Fresh(Arc<Entry>),
    /// Stale, but may be served while a refresh runs.
    StaleWhileRevalidate(Arc<Entry>),
    /// Stale; kept to answer if the upstream fails, or for revalidation.
    Stale(Arc<Entry>),
    Miss,
}

/// Where a group stands when room is needed: the first in order goes first.
///
/// `(false, tick)` for one that was asked for once, `(true, tick)` from its
/// second request on; `tick` grows with every use. A crawler that asks for
/// every page once thereby pushes out only what other such requests brought,
/// and not the pages everybody asks for.
type Place = (bool, u64);

/// What was asked for once keeps this part of a full cache (one in ten): it
/// needs some time to be asked for again.
const NEWCOMERS_PART: u64 = 10;

#[derive(Default)]
struct Shard {
    groups: HashMap<Arc<str>, Group>,
    /// The order in which groups go.
    order: BTreeMap<Place, Arc<str>>,
    bytes: u64,
    /// Of `bytes`, what groups asked for once hold.
    newcomers: u64,
    /// Newcomers that had to go, by the hash of their key: one that is asked
    /// for again soon is no newcomer any more. Without it nothing new could
    /// displace what was popular once. At most as many as there are groups.
    gone: HashMap<u64, u64>,
    /// The same in the order they went: hash and tick.
    gone_order: VecDeque<(u64, u64)>,
    /// Of `bytes`, what private entries hold.
    private_bytes: u64,
    /// Private groups held, by identity.
    idents: HashMap<Box<str>, u32>,
}

impl Shard {
    /// Counts `w` more bytes for `key`, whose group is `kept` or not.
    fn add(&mut self, key: &str, kept: bool, w: u64) {
        self.bytes += w;
        if !kept {
            self.newcomers += w;
        }
        if is_private(key) {
            self.private_bytes += w;
        }
    }

    fn sub(&mut self, key: &str, kept: bool, w: u64) {
        self.bytes = self.bytes.saturating_sub(w);
        if !kept {
            self.newcomers = self.newcomers.saturating_sub(w);
        }
        if is_private(key) {
            self.private_bytes = self.private_bytes.saturating_sub(w);
        }
    }

    /// Removes a group with everything accounted for it.
    fn take(&mut self, key: &str) -> Option<Group> {
        let g = self.groups.remove(key)?;
        self.order.remove(&g.place);
        self.sub(key, g.place.0, g.weight());
        if let Some(id) = ident_of(key)
            && let Some(n) = self.idents.get_mut(id)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.idents.remove(id);
            }
        }
        Some(g)
    }

    /// The group was asked for again.
    fn used(&mut self, key: &Arc<str>, tick: u64) {
        let Some(g) = self.groups.get_mut(key) else {
            return;
        };
        self.order.remove(&g.place);
        if !g.place.0 {
            self.newcomers = self.newcomers.saturating_sub(g.weight());
        }
        g.place = (true, tick);
        self.order.insert(g.place, key.clone());
    }

    /// Remembers a newcomer that had to go.
    fn remember(&mut self, hash: u64, tick: u64) {
        self.gone.insert(hash, tick);
        self.gone_order.push_back((hash, tick));
        while self.gone_order.len() > self.groups.len().max(1) {
            let Some((hash, tick)) = self.gone_order.pop_front() else {
                break;
            };
            // Unless it went once more since.
            if self.gone.get(&hash) == Some(&tick) {
                self.gone.remove(&hash);
            }
        }
    }

    /// The group that goes next. Newcomers while they hold more than their
    /// part, or when there is nothing else.
    fn first_to_go(&self, cap: u64) -> Option<Arc<str>> {
        let kept = || self.order.range((true, 0)..).next();
        let first = if self.newcomers > cap / NEWCOMERS_PART {
            self.order.first_key_value()
        } else {
            kept().or_else(|| self.order.first_key_value())
        };
        first.map(|(_, key)| key.clone())
    }

    /// Removes the first group to go of `ident`.
    fn take_oldest_of(&mut self, ident: &str) -> bool {
        let Some(key) = self
            .order
            .values()
            .find(|k| ident_of(k) == Some(ident))
            .cloned()
        else {
            return false;
        };
        self.take(&key).is_some()
    }

    /// Removes every group of the visitor whose page is the first to go.
    fn take_oldest_identity(&mut self) -> bool {
        let Some(id) = self
            .order
            .values()
            .find_map(|k| ident_of(k).map(str::to_owned))
        else {
            return false;
        };
        while self.take_oldest_of(&id) {}
        true
    }

    /// Removes private groups, the first to go first, until they hold `cap`
    /// bytes or less.
    fn trim_private(&mut self, cap: u64) {
        while self.private_bytes > cap {
            let Some(key) = self.order.values().find(|k| is_private(k)).cloned() else {
                break;
            };
            if self.take(&key).is_none() {
                break;
            }
        }
    }
}

struct Group {
    variants: Vec<Arc<Entry>>,
    place: Place,
    tenant: Arc<str>,
}

impl Group {
    fn weight(&self) -> u64 {
        self.variants.iter().map(|e| e.weight()).sum()
    }
}

/// The cache shared by every snapshot (it survives reloads).
pub struct Cache {
    shards: Box<[Mutex<Shard>]>,
    capacity: AtomicU64,
    max_object: AtomicU64,
    tick: AtomicU64,
    inflight: Mutex<HashMap<Arc<str>, Arc<Fetch>>>,
    refreshing: Mutex<std::collections::HashSet<Arc<str>>>,
    disk: arc_swap::ArcSwapOption<disk::Disk>,
    /// Bumped by purges, per (tenant, route) slot (a purge without a route
    /// bumps the tenant's): a response fetched before one is not stored.
    gens: Box<[AtomicU64]>,
    /// Scans started this second, all routes.
    global_scans: Mutex<(Instant, u32)>,
    /// Limits the threads that encode bodies and read the disk at once.
    blocking: arc_swap::ArcSwap<tokio::sync::Semaphore>,
    /// Results by (tenant, host); bounded.
    stats: RwLock<HostTable>,
    /// Hosts past the bound.
    other: Counters,
    /// Purge scans started in the current second, by (tenant, route).
    purge_rate: Mutex<HashMap<Box<str>, (Instant, u32)>>,
    /// Purges waiting to run, merged.
    pending: Mutex<PendingPurges>,
    /// Pages to refresh after a soft purge, by route.
    queues: Mutex<RefreshQueues>,
    refresh_wake: Notify,
    warm_wanted: Mutex<WarmWanted>,
    warm_wake: Notify,
    /// Limits on re-warms, by tenant and by (tenant, route, host).
    warm_rate: Mutex<WarmRate>,
    /// Re-warm requests dropped by a limit or the bound.
    warm_dropped: AtomicU64,
    rewarm_gap_ms: AtomicU64,
    refresh_timeout_ms: AtomicU64,
    warm_jitter_ms: AtomicU64,
    soft_window_ms: AtomicU64,
    /// Memory shedding: nothing new is stored while set.
    paused: AtomicBool,
}

/// A page the gateway refreshes itself after a soft purge.
#[derive(Debug)]
pub struct RefreshJob {
    pub tenant: Arc<str>,
    pub route: Arc<str>,
    pub key: Arc<str>,
    /// The request headers the page varies on, as the entry had them.
    vary: VaryKey,
}

impl RefreshJob {
    /// The host the page was requested on.
    pub fn host(&self) -> &str {
        host_of(&self.key)
    }

    /// Whether the page was requested over https (refreshed the same way).
    pub fn https(&self) -> bool {
        https_of(&self.key)
    }

    /// The path and query the page was requested with.
    pub fn target(&self) -> &str {
        path_of(&self.key)
    }

    /// The request headers of the refresh: the host, the headers the page
    /// varies on and a user agent of its device class. Never cookies or
    /// credentials: `None` if the page varies on them (a visitor's request
    /// renews it).
    pub fn headers(&self) -> Option<HeaderMap> {
        // An entry for a host spelled otherwise is renewed by its visitors.
        if self.key.contains(TOLD) {
            return None;
        }
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_str(self.host()).ok()?);
        let device = self
            .key
            .split('\u{0}')
            .nth(1)
            .and_then(|r| r.split('\u{2}').next())
            .and_then(|r| r.split_once('\u{1}'))
            .map(|(_, c)| c == "m");
        if let Some(mobile) = device {
            h.insert(
                header::USER_AGENT,
                HeaderValue::from_static(if mobile {
                    "Mozilla/5.0 (Linux; Android 14) Mobile Ployrix-Cache-Warm/1"
                } else {
                    "Mozilla/5.0 (X11; Linux x86_64) Ployrix-Cache-Warm/1"
                }),
            );
        } else {
            h.insert(header::USER_AGENT, HeaderValue::from_static(WARM_AGENT));
        }
        h.insert(WARM_HEADER, HeaderValue::from_static("1"));
        for (name, value) in &self.vary {
            if name == header::COOKIE
                || name == header::AUTHORIZATION
                || name == header::PROXY_AUTHORIZATION
            {
                return None;
            }
            if let Some(v) = value {
                h.insert(name.clone(), HeaderValue::from_bytes(v).ok()?);
            }
        }
        Some(h)
    }
}

#[derive(Default)]
struct RefreshQueues {
    jobs: HashMap<Box<str>, VecDeque<RefreshJob>>,
    active: HashMap<Box<str>, u8>,
}

#[derive(Default)]
struct WarmWanted {
    /// (tenant, route, host); a route or host of `""` means all.
    routes: HashSet<(Box<str>, Box<str>, Box<str>)>,
}

#[derive(Default)]
struct WarmRate {
    scopes: HashMap<Box<str>, Instant>,
    tenants: HashMap<Box<str>, (Instant, u32)>,
}

/// (tenant, route, host)
type PurgeScope = (Box<str>, Box<str>, Box<str>);

#[derive(Default)]
struct PendingPurges {
    /// By (tenant, route, host).
    map: HashMap<PurgeScope, PurgeItems>,
    /// (tenant, route) whose every entry goes at the next run: what a
    /// route's waiting purges become when the map is full.
    routes: std::collections::HashSet<(Box<str>, Box<str>)>,
    /// A task will run them.
    flusher: bool,
}

/// What an upstream's `x-ployrix-cache-purge` asks for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PurgeItems {
    all: bool,
    /// The item `private`: the requester's private entries.
    private: bool,
    urls: Vec<String>,
    tags: Vec<String>,
    /// URL and tag items mark pages stale instead of removing them.
    soft: bool,
}

impl PurgeItems {
    /// `None` without the header. Whatever is too large or malformed to
    /// read becomes "everything": purging more is safe.
    fn parse(h: &HeaderMap) -> Option<Self> {
        let mut lines = h.get_all(PURGE_HEADER).iter().peekable();
        lines.peek()?;
        let mut out = Self::default();
        let mut total = 0usize;
        let mut count = 0usize;
        for v in lines {
            total += v.len() + 1;
            let Ok(v) = v.to_str() else {
                return Some(Self::everything());
            };
            if total > MAX_PURGE_HEADER {
                return Some(Self::everything());
            }
            for item in v.split(',').map(str::trim).filter(|i| !i.is_empty()) {
                count += 1;
                if count > MAX_PURGE_ITEMS || item == "*" {
                    return Some(Self::everything());
                }
                if item == "private" {
                    out.private = true;
                } else if item.starts_with('/') {
                    if item.len() > 2_048 || item.bytes().any(|b| !b.is_ascii_graphic()) {
                        return Some(Self::everything());
                    }
                    out.urls.push(item.to_owned());
                } else if item.len() <= 128 {
                    // Longer tags are never stored, so none matches.
                    out.tags.push(item.to_owned());
                }
            }
        }
        Some(out)
    }

    fn everything() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    fn is_empty(&self) -> bool {
        !self.all && self.urls.is_empty() && self.tags.is_empty()
    }

    fn merge(&mut self, other: Self) {
        if self.all || other.all {
            *self = Self::everything();
            return;
        }
        self.soft &= other.soft;
        for u in other.urls {
            if !self.urls.contains(&u) {
                self.urls.push(u);
            }
        }
        for t in other.tags {
            if !self.tags.contains(&t) {
                self.tags.push(t);
            }
        }
        if self.urls.len() + self.tags.len() > MAX_PURGE_ITEMS {
            *self = Self::everything();
        }
    }
}

/// What became of a purge that could not run at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deferral {
    /// It waits for the background run (merged, or widened to its route).
    Queued,
    /// Nothing could hold it: counted and left out.
    Dropped,
    /// No runtime to run it later (never the case inside the gateway).
    NoRuntime,
}

/// What happened to a request on a cached route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Hit,
    /// A hit in the private tier.
    PrivateHit,
    Stale,
    Revalidated,
    Miss,
    Bypass,
    /// A page the gateway fetched itself to fill the cache.
    Warmed,
}

#[derive(Debug, Default)]
struct Counters {
    warmed: AtomicU64,
    hit: AtomicU64,
    private_hit: AtomicU64,
    stale: AtomicU64,
    revalidated: AtomicU64,
    miss: AtomicU64,
    bypass: AtomicU64,
}

impl Counters {
    fn bump(&self, o: Outcome) {
        let c = match o {
            Outcome::Hit => &self.hit,
            Outcome::PrivateHit => &self.private_hit,
            Outcome::Stale => &self.stale,
            Outcome::Revalidated => &self.revalidated,
            Outcome::Miss => &self.miss,
            Outcome::Bypass => &self.bypass,
            Outcome::Warmed => &self.warmed,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self, tenant: &str, host: &str) -> HostCacheStats {
        HostCacheStats {
            tenant: tenant.to_owned(),
            host: host.to_owned(),
            hit: self.hit.load(Ordering::Relaxed),
            private_hit: self.private_hit.load(Ordering::Relaxed),
            stale: self.stale.load(Ordering::Relaxed),
            revalidated: self.revalidated.load(Ordering::Relaxed),
            miss: self.miss.load(Ordering::Relaxed),
            bypass: self.bypass.load(Ordering::Relaxed),
            warmed: self.warmed.load(Ordering::Relaxed),
        }
    }
}

/// tenant → host → counters, with the number of hosts held.
#[derive(Debug, Default)]
struct HostTable {
    tenants: HashMap<Box<str>, HashMap<Box<str>, Counters>>,
    hosts: usize,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("bytes", &self.bytes())
            .field("capacity", &self.capacity.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            capacity: AtomicU64::new(0),
            max_object: AtomicU64::new(0),
            tick: AtomicU64::new(0),
            inflight: Mutex::default(),
            refreshing: Mutex::default(),
            disk: arc_swap::ArcSwapOption::empty(),
            gens: (0..GEN_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            global_scans: Mutex::new((Instant::now(), 0)),
            blocking: arc_swap::ArcSwap::from_pointee(tokio::sync::Semaphore::new(
                std::thread::available_parallelism().map_or(2, |n| n.get().max(2)),
            )),
            stats: RwLock::default(),
            other: Counters::default(),
            purge_rate: Mutex::default(),
            pending: Mutex::default(),
            queues: Mutex::default(),
            refresh_wake: Notify::new(),
            warm_wanted: Mutex::default(),
            warm_wake: Notify::new(),
            warm_rate: Mutex::default(),
            warm_dropped: AtomicU64::new(0),
            rewarm_gap_ms: AtomicU64::new(REWARM_GAP.as_millis() as u64),
            refresh_timeout_ms: AtomicU64::new(60_000),
            warm_jitter_ms: AtomicU64::new(5_000),
            soft_window_ms: AtomicU64::new(SOFT_MIN_WINDOW.as_millis() as u64),
            paused: AtomicBool::new(false),
        }
    }
}

/// A host as the key holds it: no trailing dot or port, lower case.
pub fn normalize_host(host: &str) -> String {
    let host = host.trim_end_matches('.');
    let host = match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.ends_with(':') => h,
        _ => host,
    };
    host.to_ascii_lowercase()
}

/// The primary key of a request on a route. `https` is the scheme the
/// upstream is told (X-Forwarded-Proto, see [`crate::proxy::forwarded_https`]):
/// a page rendered for http (http:// links, redirects) is never served on
/// https or the other way round. `target` is the path and query as cached
/// (see [`Policy::key_target`]); `device` the class from [`Policy::device`].
/// Both are kept apart from the route so that the host and the path read
/// back unchanged.
pub fn key(
    tenant: &str,
    route: &str,
    host: &str,
    https: bool,
    target: &str,
    device: Option<bool>,
) -> Arc<str> {
    key_of(tenant, route, host, https, target, device, None, None)
}

/// [`key`] or [`private_key`] for a request whose upstream is told another
/// host than the normalized one (`told`: `victim.test:1337`, `VICTIM.test.`,
/// a trusted proxy's X-Forwarded-Host): an entry of its own, so what such a
/// request renders never answers the plain host. The host part stays
/// normalized, so a purge by host removes these entries too.
#[allow(clippy::too_many_arguments)]
pub fn key_told(
    tenant: &str,
    route: &str,
    host: &str,
    https: bool,
    target: &str,
    device: Option<bool>,
    ident: Option<&str>,
    told: Option<&str>,
) -> Arc<str> {
    key_of(tenant, route, host, https, target, device, ident, told)
}

/// The key of a visitor's private entry (`ident` from [`identity`]): the
/// shared key with the identity after the route; nothing else shares it.
pub fn private_key(
    tenant: &str,
    route: &str,
    host: &str,
    https: bool,
    target: &str,
    device: Option<bool>,
    ident: &str,
) -> Arc<str> {
    key_of(
        tenant,
        route,
        host,
        https,
        target,
        device,
        Some(ident),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn key_of(
    tenant: &str,
    route: &str,
    host: &str,
    https: bool,
    target: &str,
    device: Option<bool>,
    ident: Option<&str>,
    told: Option<&str>,
) -> Arc<str> {
    let scheme = if https { SCHEME_HTTPS } else { "" };
    let class = match device {
        None => "",
        Some(true) => "\u{1}m",
        Some(false) => "\u{1}d",
    };
    let who = ident.map(|i| format!("\u{2}{i}")).unwrap_or_default();
    // Header values hold no control characters: the marker stays unique.
    let told = told
        .map(|t| format!("{TOLD}{}", t.replace(|c: char| c.is_control(), "")))
        .unwrap_or_default();
    format!(
        "{tenant}\u{0}{route}{scheme}{class}{told}{who}\u{0}{}\u{0}{target}",
        normalize_host(host)
    )
    .into()
}

/// Which cached responses a purge removes (those of one tenant that match
/// all of the given criteria). The memory and the disk tier apply it alike.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PurgeFilter {
    /// Only entries of this route (any device class).
    pub route: Option<String>,
    /// A normalized host (see [`PurgeFilter::new`]).
    pub host: Option<String>,
    pub path_prefix: Option<String>,
    /// Paths with an optional query. Without `?`: that path and all its
    /// query variants; with `?`: exactly that path and query. Compared
    /// with the path as cached (the request's, less ignored parameters).
    pub urls: Vec<String>,
    pub tags: Vec<String>,
}

impl PurgeFilter {
    pub fn new(
        host: Option<&str>,
        path_prefix: Option<&str>,
        urls: &[String],
        tags: &[String],
    ) -> Self {
        Self {
            route: None,
            host: host.map(normalize_host),
            path_prefix: path_prefix.map(str::to_owned),
            urls: urls.to_vec(),
            tags: tags.to_vec(),
        }
    }

    /// Limits the purge to one route's entries.
    pub fn in_route(mut self, route: &str) -> Self {
        self.route = Some(route.to_owned());
        self
    }

    /// Whether a response of `route` and `host` (as the key holds them),
    /// cached under `path` and carrying `tags`, is removed.
    pub fn hits(&self, route: &str, host: &str, path: &str, tags: &[Box<str>]) -> bool {
        self.route.as_deref().is_none_or(|r| r == route)
            && self.host.as_deref().is_none_or(|h| h == host)
            && self
                .path_prefix
                .as_deref()
                .is_none_or(|p| path.starts_with(p))
            && (self.urls.is_empty() || self.urls.iter().any(|u| url_matches(u, path)))
            && (self.tags.is_empty() || tags.iter().any(|t| self.tags.iter().any(|x| **t == **x)))
    }
}

fn url_matches(url: &str, path: &str) -> bool {
    if url.contains('?') {
        return path == url;
    }
    path.strip_prefix(url)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('?'))
}

/// `user-<digits>`: the tag of one account's pages.
fn is_user_tag(t: &str) -> bool {
    t.strip_prefix("user-")
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Marks a key of a page requested over https (after the route id).
const SCHEME_HTTPS: &str = "\u{3}s";
/// Before the host a request's upstream was told, when not the normalized one.
const TOLD: char = '\u{4}';

/// The route id in a key, without the scheme, device class and identity.
fn route_of(key: &str) -> &str {
    let r = key.split('\u{0}').nth(1).unwrap_or("");
    r.split(['\u{1}', '\u{2}', '\u{3}', TOLD])
        .next()
        .unwrap_or("")
}

/// Whether a key is of a page requested over https.
pub(crate) fn https_of(key: &str) -> bool {
    key.split('\u{0}')
        .nth(1)
        .and_then(|r| r.split('\u{2}').next())
        .is_some_and(|r| r.contains(SCHEME_HTTPS))
}

/// The visitor of a private key (see [`private_key`]).
fn ident_of(key: &str) -> Option<&str> {
    key.split('\u{0}')
        .nth(1)?
        .split_once('\u{2}')
        .map(|(_, i)| i)
}

fn is_private(key: &str) -> bool {
    ident_of(key).is_some()
}

pub(crate) fn host_of(key: &str) -> &str {
    key.split('\u{0}').nth(2).unwrap_or("")
}

fn path_of(key: &str) -> &str {
    key.splitn(4, '\u{0}').nth(3).unwrap_or("")
}

impl Cache {
    /// Stops (or resumes) storing new responses (memory shedding).
    pub fn pause_admission(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    /// Whether new responses are being refused.
    pub fn admission_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn configure(&self, s: &CacheSettings) {
        self.capacity.store(s.memory_bytes, Ordering::Relaxed);
        self.max_object.store(s.max_object_bytes, Ordering::Relaxed);
        match &s.disk {
            None => self.disk.store(None),
            Some(d) => match self.disk.load_full() {
                Some(cur) if cur.dir() == d.path => cur.set_max(d.max_bytes),
                _ => match disk::Disk::open(&d.path, d.max_bytes) {
                    Ok(disk) => {
                        let scan = disk.clone();
                        match tokio::runtime::Handle::try_current() {
                            Ok(rt) => {
                                rt.spawn_blocking(move || scan.scan());
                            }
                            Err(_) => scan.scan(),
                        }
                        self.disk.store(Some(disk));
                    }
                    Err(e) => {
                        tracing::error!(path = %d.path.display(), error = %e, "cache directory unusable; memory only");
                        self.disk.store(None);
                    }
                },
            },
        }
        self.evict_all_over();
    }

    /// Bytes in the disk tier, if there is one.
    pub fn disk_bytes(&self) -> Option<u64> {
        self.disk.load().as_ref().map(|d| d.bytes())
    }

    pub fn max_object(&self) -> u64 {
        self.max_object.load(Ordering::Relaxed)
    }

    /// A visitor's private entries share one shard (found by the identity),
    /// so that their number and a purge of them are one shard's business.
    fn shard(&self, key: &str) -> &Mutex<Shard> {
        self.shard_of(ident_of(key).unwrap_or(key))
    }

    fn shard_of(&self, basis: &str) -> &Mutex<Shard> {
        &self.shards[(hash_of(basis) as usize) % SHARDS]
    }

    fn per_shard(&self) -> u64 {
        self.capacity.load(Ordering::Relaxed) / SHARDS as u64
    }

    pub fn bytes(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.lock().map_or(0, |s| s.bytes))
            .sum()
    }

    pub fn lookup(&self, key: &Arc<str>, req: &HeaderMap) -> Found {
        self.lookup_as(key, req, true)
    }

    /// `again`: this is a request for a page that is there, which then is
    /// no newcomer any more.
    fn lookup_as(&self, key: &Arc<str>, req: &HeaderMap, again: bool) -> Found {
        let Ok(mut shard) = self.shard(key).lock() else {
            return Found::Miss;
        };
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        let shard = &mut *shard;
        let Some(group) = shard.groups.get_mut(key) else {
            return Found::Miss;
        };
        let asked = Asked::by(req);
        let found = group.variants.iter().enumerate();
        // Several, when the application has changed what its answers vary by.
        let Some((at, entry)) = found
            .filter(|(_, e)| e.matches(&asked))
            .max_by_key(|(_, e)| e.stored)
        else {
            return Found::Miss;
        };
        let entry = entry.clone();
        let age = entry.age();
        let f = entry.fresh;
        // A visitor's page is never stale-served nor revalidated with the
        // old body: past its freshness it is gone.
        if age >= f.ttl && is_private(key) {
            shard.take(key);
            return Found::Miss;
        }
        if again {
            // The one that nobody asked for longest is the first to go.
            group.variants[at..].rotate_left(1);
            shard.used(key, tick);
        }
        if age < f.ttl {
            // Marked by a soft purge while fresh: served as stale for a
            // while (the refresh runs), then revalidated on the way.
            match entry.since_soft() {
                None => Found::Fresh(entry),
                Some(s) if s < entry.soft_window() => Found::StaleWhileRevalidate(entry),
                Some(_) => Found::Stale(entry),
            }
        } else if age < f.ttl + f.swr {
            Found::StaleWhileRevalidate(entry)
        } else if age < f.ttl + f.sie.max(f.swr) + Duration::from_secs(3_600) {
            // Kept a little past its use for revalidation; dropped later.
            Found::Stale(entry)
        } else {
            Found::Miss
        }
    }

    /// Like [`Cache::lookup`], and on a memory miss reads the disk tier.
    pub async fn find(&self, key: &Arc<str>, req: &HeaderMap) -> Found {
        let found = self.lookup(key, req);
        if !matches!(found, Found::Miss) {
            return found;
        }
        // The private tier is memory only.
        if is_private(key) {
            return found;
        }
        let Some(disk) = self.disk.load_full() else {
            return found;
        };
        let Some(name) = disk.find(key, |v| {
            v.iter()
                .all(|(n, x)| vary_value(req, n).as_deref() == x.as_deref())
        }) else {
            return found;
        };
        // At most a few reads at once; the rest are plain misses.
        let Some(permit) = self.blocking_permit() else {
            return found;
        };
        let read = tokio::task::spawn_blocking(move || disk.read(&name)).await;
        drop(permit);
        let Ok(Some(mut r)) = read else {
            return found;
        };
        if !readable(req, &r.headers) {
            return found;
        }
        if !r.tags.is_empty()
            && let Ok(v) = HeaderValue::from_str(&r.tags.join(","))
        {
            r.headers.insert(TAGS_HEADER, v);
        }
        let age = r.age();
        self.insert_at(
            key, req, r.status, r.headers, r.body, r.fresh, &r.tenant, age, false, false,
        );
        // Asked for once: it stays among the newcomers.
        self.lookup_as(key, req, false)
    }

    /// Stores a response body; returns whether it was kept.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &self,
        key: &Arc<str>,
        req: &HeaderMap,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        fresh: Freshness,
        tenant: &Arc<str>,
        identity: bool,
    ) -> bool {
        self.insert_at(
            key,
            req,
            status,
            headers,
            body,
            fresh,
            tenant,
            Duration::ZERO,
            true,
            identity,
        )
    }

    /// Like [`Cache::insert`], but only if no purge reached the key's route
    /// since `generation` was read (checked under the shard's lock, so a
    /// purge cannot slip in between the check and the store). Returns what
    /// was stored.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_checked(
        &self,
        key: &Arc<str>,
        req: &HeaderMap,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        fresh: Freshness,
        tenant: &Arc<str>,
        identity: bool,
        generation: u64,
        age: Duration,
    ) -> Option<Arc<Entry>> {
        self.insert_gen(
            key,
            req,
            status,
            headers,
            body,
            fresh,
            tenant,
            age,
            true,
            identity,
            Some(generation),
        )
    }

    /// Stores a response that is `age` old, and writes it to the disk
    /// tier when `persist`.
    #[allow(clippy::too_many_arguments)]
    fn insert_at(
        &self,
        key: &Arc<str>,
        req: &HeaderMap,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        fresh: Freshness,
        tenant: &Arc<str>,
        age: Duration,
        persist: bool,
        identity: bool,
    ) -> bool {
        self.insert_gen(
            key, req, status, headers, body, fresh, tenant, age, persist, identity, None,
        )
        .is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_gen(
        &self,
        key: &Arc<str>,
        req: &HeaderMap,
        status: StatusCode,
        mut headers: HeaderMap,
        body: Bytes,
        fresh: Freshness,
        tenant: &Arc<str>,
        age: Duration,
        persist: bool,
        identity: bool,
        generation: Option<u64>,
    ) -> Option<Arc<Entry>> {
        // Under memory pressure entries already stored are still served,
        // but nothing new takes memory.
        if self.paused.load(Ordering::Relaxed) {
            return None;
        }
        let stored = Instant::now().checked_sub(age)?;
        if identity {
            drop_vary_encoding(&mut headers);
        }
        let names = vary_names(&headers)?;
        let tags: Box<[Box<str>]> = [TAGS_HEADER, TAGS_HEADER_ALT]
            .into_iter()
            .flat_map(|n| headers.get_all(n).iter())
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|t| !t.is_empty() && t.len() <= 128)
            .take(MAX_TAGS)
            .map(Into::into)
            .collect();
        strip_tags(&mut headers);
        headers.remove(header::AGE);
        headers.remove("x-cache");
        for h in [
            header::CONNECTION,
            header::TRANSFER_ENCODING,
            header::TE,
            header::TRAILER,
            header::UPGRADE,
        ] {
            headers.remove(h);
        }
        let header_bytes: usize = headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 32)
            .sum();
        let vary: VaryKey = names
            .into_iter()
            .map(|n| {
                let v = vary_value(req, &n);
                (n, v)
            })
            .collect();
        // What the entry holds for its variant: the request headers it
        // varies on count too.
        let vary_bytes: usize = vary
            .iter()
            .map(|(n, v)| n.as_str().len() + v.as_ref().map_or(0, |v| v.len()) + 16)
            .sum();
        let size = (body.len() + header_bytes + vary_bytes + key.len() + 256) as u64;
        if body.len() as u64 > self.max_object()
            || size > self.per_shard()
            || (is_private(key) && size > self.per_shard() / 4)
        {
            return None;
        }
        let path = path_of(key).into();
        let private = is_private(key);
        // A visitor's page never reaches the disk.
        let record = (persist && !private)
            .then(|| self.disk.load_full())
            .flatten()
            .map(|d| {
                (
                    d,
                    disk::Record {
                        key: key.clone(),
                        tenant: tenant.clone(),
                        vary: vary.clone(),
                        tags: tags.clone(),
                        stored_unix: disk::unix_now().saturating_sub(age.as_secs()),
                        fresh,
                        status,
                        headers: headers.clone(),
                        body: body.clone(),
                    },
                )
            });
        #[cfg(feature = "compression")]
        let compressible = crate::compress::cacheable_encoding(status, &headers, body.len());
        let asked = Asked::by(req);
        let entry = Arc::new(Entry {
            status,
            serves: AtomicU8::new(serves(req, &headers, &vary)),
            headers,
            body,
            vary,
            stored,
            fresh,
            tags,
            path,
            size,
            extra: AtomicU64::new(0),
            soft: AtomicU64::new(0),
            soft_window_ms: AtomicU64::new(0),
            queued: AtomicU64::new(0),
            #[cfg(feature = "compression")]
            compressible,
            #[cfg(feature = "compression")]
            encoded: Default::default(),
        });
        // Read before the check below: a purge that clears the disk after
        // this point makes the write drop itself.
        let mark = record.as_ref().map(|(d, _)| d.purge_mark());
        let Ok(mut shard) = self.shard(key).lock() else {
            return None;
        };
        if let Some(g) = generation
            && self.generation(tenant, route_of(key)) != g
        {
            return None;
        }
        // Read slowly, or from the disk, while a newer one was stored.
        let mut mine = entry.serves.load(Ordering::Relaxed);
        for newer in shard
            .groups
            .get(&**key)
            .iter()
            .flat_map(|g| &g.variants)
            .filter(|e| e.stored > stored && e.varies_as(&entry))
        {
            if newer.coded_as(&entry) {
                // It is for the clients of this one as well.
                newer.serves.fetch_or(mine, Ordering::Relaxed);
                return None;
            }
            mine &= !newer.serves.load(Ordering::Relaxed);
        }
        if mine & asked.set() == 0 {
            return None;
        }
        entry.serves.store(mine, Ordering::Relaxed);
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        let shard = &mut *shard;
        let new_group = !shard.groups.contains_key(&**key);
        if new_group && let Some(id) = ident_of(key) {
            // Room for one more of this visitor's pages, and for the visitor.
            while shard.idents.get(id).copied().unwrap_or(0) >= MAX_PRIVATE_PER_IDENTITY
                && shard.take_oldest_of(id)
            {}
            while !shard.idents.contains_key(id)
                && shard.idents.len() >= MAX_PRIVATE_IDENTITIES_PER_SHARD
                && shard.take_oldest_identity()
            {}
        }
        let again = new_group && shard.gone.remove(&hash_of(key)).is_some();
        let group = shard.groups.entry(key.clone()).or_insert_with(|| Group {
            variants: Vec::new(),
            place: (again, tick),
            tenant: tenant.clone(),
        });
        shard.order.remove(&group.place);
        group.place.1 = tick;
        let kept = group.place.0;
        shard.order.insert(group.place, key.clone());
        let mut freed = 0;
        group.variants.retain(|e| {
            if !e.varies_as(&entry) {
                return true;
            }
            let theirs = e.serves.load(Ordering::Relaxed);
            let left = if e.coded_as(&entry) {
                entry.serves.fetch_or(theirs, Ordering::Relaxed);
                0
            } else {
                theirs & !mine
            };
            e.serves.store(left, Ordering::Relaxed);
            if left == 0 {
                freed += e.weight();
            }
            left != 0
        });
        if group.variants.len() >= MAX_VARIANTS {
            freed += group.variants.remove(0).weight();
        }
        group.variants.push(entry.clone());
        if new_group && let Some(id) = ident_of(key) {
            *shard.idents.entry(id.into()).or_default() += 1;
        }
        shard.sub(key, kept, freed);
        shard.add(key, kept, size);
        let cap = self.per_shard();
        // At most a quarter of the cache is visitors' pages.
        shard.trim_private(cap / 4);
        evict(shard, cap);
        // Still under the lock: a purge's scan of this shard comes after.
        if let (Some((d, r)), Some(mark)) = (record, mark) {
            d.write_marked(r, mark);
        }
        Some(entry)
    }

    /// Renews an entry after the upstream answered `304 Not Modified`:
    /// the stored body with the new response's headers merged in. `None`
    /// if the merged response may no longer be stored (it is removed).
    #[allow(clippy::too_many_arguments)]
    pub fn refresh(
        &self,
        key: &Arc<str>,
        req: &HeaderMap,
        old: &Entry,
        update: &HeaderMap,
        policy: &Policy,
        tenant: &Arc<str>,
        generation: u64,
    ) -> Option<Arc<Entry>> {
        let mut headers = old.headers.clone();
        for (name, _) in update {
            if matches!(
                name.as_str(),
                "content-length"
                    | "content-encoding"
                    | "content-range"
                    | "transfer-encoding"
                    | "x-cache"
            ) {
                continue;
            }
            headers.remove(name);
            for v in update.get_all(name) {
                headers.append(name.clone(), v.clone());
            }
        }
        // The stored copy has no tag headers: the entry's tags stay unless
        // the update names others.
        if !old.tags.is_empty()
            && !headers.contains_key(TAGS_HEADER)
            && !headers.contains_key(TAGS_HEADER_ALT)
            && let Ok(v) = HeaderValue::from_str(&old.tags.join(","))
        {
            headers.insert(TAGS_HEADER, v);
        }
        if policy.identity {
            drop_vary_encoding(&mut headers);
        }
        // A private page is renewed only by an update that says so again.
        let fresh = if is_private(key) {
            policy.private_freshness(old.status, update)
        } else {
            storable(policy, old.status, &headers)
        };
        let Some(fresh) = fresh else {
            self.remove(key);
            return None;
        };
        let stored = self.insert_checked(
            key,
            req,
            old.status,
            headers,
            old.body.clone(),
            fresh,
            tenant,
            policy.identity,
            generation,
            Duration::ZERO,
        );
        stored?;
        match self.lookup(key, req) {
            Found::Fresh(e) => Some(e),
            _ => None,
        }
    }

    fn remove(&self, key: &Arc<str>) {
        if let Some(d) = self.disk.load_full() {
            d.remove_key(key);
        }
        if let Ok(mut s) = self.shard(key).lock() {
            s.take(key);
        }
    }

    fn evict_all_over(&self) {
        let cap = self.per_shard();
        for s in &*self.shards {
            if let Ok(mut s) = s.lock() {
                evict(&mut s, cap);
            }
        }
    }

    fn gen_slot(&self, tenant: &str, route: &str) -> &AtomicU64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in tenant.bytes().chain([0]).chain(route.bytes()) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        &self.gens[(h as usize) % GEN_SLOTS]
    }

    /// Changes when a purge reaches this route (or the whole tenant), see
    /// [`Pending::generation`]. Purges of other routes leave it alone.
    pub fn generation(&self, tenant: &str, route: &str) -> u64 {
        self.gen_slot(tenant, route)
            .load(Ordering::Acquire)
            .wrapping_add(self.gen_slot(tenant, "").load(Ordering::Acquire))
    }

    fn bump(&self, tenant: &str, route: Option<&str>) {
        self.gen_slot(tenant, route.unwrap_or(""))
            .fetch_add(1, Ordering::AcqRel);
    }

    /// Limits the threads encoding bodies or reading the disk at once
    /// (tests use a small number).
    pub fn set_blocking_limit(&self, n: usize) {
        self.blocking
            .store(Arc::new(tokio::sync::Semaphore::new(n)));
    }

    fn blocking_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.blocking.load_full().try_acquire_owned().ok()
    }

    /// Removes a tenant's entries that match `filter` (every one of the
    /// tenant for an empty filter). Returns how many responses went.
    pub fn purge(&self, tenant: &str, filter: &PurgeFilter) -> usize {
        let n = self.scan(tenant, filter, false).0;
        // Everything of a route (or tenant) went: the warm-up follows.
        if filter.urls.is_empty() && filter.tags.is_empty() && filter.path_prefix.is_none() {
            self.request_warm(tenant, filter.route.as_deref(), filter.host.as_deref());
        }
        n
    }

    /// Like [`Cache::purge`], but the shared entries that match stay as
    /// they are, marked stale: the next request is answered with them
    /// (`STALE`) while one fetch renews them, and the gateway refreshes
    /// up to [`MAX_SOFT_REFRESH`] of them itself. A visitor's private
    /// pages that match are removed. Returns how many responses matched.
    /// The disk copies of matching pages are removed: the refresh writes
    /// them again.
    pub fn purge_soft(&self, tenant: &str, filter: &PurgeFilter) -> usize {
        let (n, jobs) = self.scan(tenant, filter, true);
        self.queue_refresh(jobs);
        n
    }

    fn scan(&self, tenant: &str, filter: &PurgeFilter, soft: bool) -> (usize, Vec<RefreshJob>) {
        // Before removing: a fill that started earlier is then dropped.
        self.bump(tenant, filter.route.as_deref());
        // The disk holds (nearly) what memory holds: the larger count is
        // the number of responses that went.
        let on_disk = self.disk.load_full().map_or(0, |d| d.purge(tenant, filter));
        let mut removed = 0;
        let mut jobs = Vec::new();
        let window = Duration::from_millis(self.soft_window_ms.load(Ordering::Relaxed));
        for s in &*self.shards {
            let Ok(mut s) = s.lock() else { continue };
            let s = &mut *s;
            let mut changed = Vec::new();
            for (k, g) in &mut s.groups {
                if &*g.tenant != tenant {
                    continue;
                }
                let (route, host) = (route_of(k), host_of(k));
                let keep_marked = soft && !is_private(k);
                let mut freed = 0;
                let owner = g.tenant.clone();
                g.variants.retain(|e| {
                    let hit = filter.hits(route, host, &e.path, &e.tags);
                    if hit && keep_marked {
                        let queue = e.mark_soft(window);
                        removed += 1;
                        if queue && jobs.len() < MAX_SOFT_REFRESH {
                            jobs.push(RefreshJob {
                                tenant: owner.clone(),
                                route: route.into(),
                                key: k.clone(),
                                vary: e.vary.clone(),
                            });
                        }
                        return true;
                    }
                    if hit {
                        freed += e.weight();
                        removed += 1;
                    }
                    !hit
                });
                if freed > 0 || g.variants.is_empty() {
                    changed.push((k.clone(), g.place.0, freed, g.variants.is_empty()));
                }
            }
            for (k, kept, freed, empty) in changed {
                s.sub(&k, kept, freed);
                if empty {
                    s.take(&k);
                }
            }
        }
        // Private entries are memory only: the disk count never has them.
        (removed.max(on_disk), jobs)
    }

    /// Queues pages for the gateway to refresh itself, per route (at most
    /// [`MAX_REFRESH_QUEUE`] wait; the oldest are dropped).
    fn queue_refresh(&self, jobs: Vec<RefreshJob>) {
        if jobs.is_empty() {
            return;
        }
        if let Ok(mut q) = self.queues.lock() {
            for job in jobs {
                let rk: Box<str> = format!("{}\0{}", job.tenant, job.route).into();
                if !q.jobs.contains_key(&rk) && q.jobs.len() >= MAX_PURGE_ROUTES {
                    continue;
                }
                let list = q.jobs.entry(rk).or_default();
                list.push_back(job);
                while list.len() > MAX_REFRESH_QUEUE {
                    list.pop_front();
                }
            }
        }
        self.refresh_wake.notify_one();
    }

    /// The next page to refresh, from a route with fewer than
    /// [`REFRESH_CONCURRENCY`] refreshes under way; call
    /// [`Cache::refresh_done`] with the route key when it ends.
    pub fn next_refresh(&self) -> Option<(Box<str>, RefreshJob)> {
        let mut q = self.queues.lock().ok()?;
        let q = &mut *q;
        let rk = q
            .jobs
            .iter()
            .find(|(rk, l)| {
                !l.is_empty() && q.active.get(*rk).copied().unwrap_or(0) < REFRESH_CONCURRENCY
            })
            .map(|(rk, _)| rk.clone())?;
        let list = q.jobs.get_mut(&rk)?;
        let job = list.pop_front()?;
        if list.is_empty() {
            q.jobs.remove(&rk);
        }
        *q.active.entry(rk.clone()).or_default() += 1;
        Some((rk, job))
    }

    pub fn refresh_done(&self, route_key: &str) {
        if let Ok(mut q) = self.queues.lock()
            && let Some(n) = q.active.get_mut(route_key)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                q.active.remove(route_key);
            }
        }
        self.refresh_wake.notify_one();
    }

    /// Wakes when a page is queued or a refresh ends.
    pub async fn refresh_wanted(&self) {
        self.refresh_wake.notified().await;
    }

    /// Asks for the warm-up of a route's pages (of all the tenant's when
    /// `route` is `None`; of one host when `host` is given). Only after a
    /// purge of everything of that route or tenant. Limited: the same
    /// scope at most once per [`REWARM_GAP`], a tenant at most
    /// [`REWARMS_PER_TENANT`] times in it, and the table is bounded; a
    /// request past a limit is dropped and counted.
    pub fn request_warm(&self, tenant: &str, route: Option<&str>, host: Option<&str>) {
        let now = Instant::now();
        let gap = Duration::from_millis(self.rewarm_gap_ms.load(Ordering::Relaxed));
        let scope: Box<str> =
            format!("{tenant}\0{}\0{}", route.unwrap_or(""), host.unwrap_or("")).into();
        let ok = self.warm_rate.lock().is_ok_and(|mut r| {
            if r.scopes.len() >= MAX_PURGE_ROUTES {
                r.scopes.retain(|_, t| now.duration_since(*t) < gap);
            }
            if r.tenants.len() >= MAX_PURGE_ROUTES {
                r.tenants.retain(|_, (t, _)| now.duration_since(*t) < gap);
            }
            if r.scopes.len() >= MAX_PURGE_ROUTES
                || r.scopes
                    .get(&scope)
                    .is_some_and(|t| now.duration_since(*t) < gap)
            {
                return false;
            }
            if !r.tenants.contains_key(tenant) && r.tenants.len() >= MAX_PURGE_ROUTES {
                return false;
            }
            let t = r.tenants.entry(tenant.into()).or_insert((now, 0));
            if now.duration_since(t.0) >= gap {
                *t = (now, 0);
            }
            if t.1 >= REWARMS_PER_TENANT {
                return false;
            }
            t.1 += 1;
            r.scopes.insert(scope, now);
            true
        });
        let queued = ok
            && self.warm_wanted.lock().is_ok_and(|mut w| {
                if w.routes.len() >= MAX_PURGE_ROUTES {
                    return false;
                }
                w.routes.insert((
                    tenant.into(),
                    route.unwrap_or("").into(),
                    host.unwrap_or("").into(),
                ));
                true
            });
        if queued {
            self.warm_wake.notify_one();
        } else {
            self.warm_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waits for a warm-up request.
    pub async fn warm_requested(&self) {
        self.warm_wake.notified().await;
    }

    /// What was asked to be warmed since the last call: (tenant, route,
    /// host) with `""` for all routes or hosts.
    pub fn take_warm_requests(&self) -> Vec<(Box<str>, Box<str>, Box<str>)> {
        self.warm_wanted
            .lock()
            .map(|mut w| std::mem::take(&mut w.routes).into_iter().collect())
            .unwrap_or_default()
    }

    /// Re-warm requests dropped since the last call.
    pub fn take_warm_dropped(&self) -> u64 {
        self.warm_dropped.swap(0, Ordering::Relaxed)
    }

    /// The least time between two re-warms of one route (tests).
    pub fn set_rewarm_gap(&self, d: Duration) {
        self.rewarm_gap_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
    }

    /// How long one of the gateway's own refreshes may take before it is
    /// aborted and its slot released (default 60 s; tests shorten it).
    pub fn set_refresh_timeout(&self, d: Duration) {
        self.refresh_timeout_ms.store(
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub fn refresh_timeout(&self) -> Duration {
        Duration::from_millis(self.refresh_timeout_ms.load(Ordering::Relaxed))
    }

    /// The longest random delay before a warm-up run starts.
    pub fn set_warm_jitter(&self, d: Duration) {
        self.warm_jitter_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
    }

    pub fn warm_jitter(&self) -> Duration {
        Duration::from_millis(self.warm_jitter_ms.load(Ordering::Relaxed))
    }

    /// How long a soft-purged page is served stale at least (default 60 s).
    pub fn set_soft_window(&self, d: Duration) {
        self.soft_window_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
    }

    /// Removes the page stored under `key` (what a refresh found gone).
    pub fn drop_entry(&self, key: &Arc<str>) {
        self.remove(key);
    }

    /// Removes the private entries of one visitor (`ident`, see
    /// [`identity`]) on one route and host of a tenant, and nothing else.
    pub fn purge_private(&self, tenant: &str, route: &str, host: &str, ident: &str) -> usize {
        let Ok(mut s) = self.shard_of(ident).lock() else {
            return 0;
        };
        let s = &mut *s;
        if s.idents.get(ident).copied().unwrap_or(0) == 0 {
            return 0;
        }
        let keys: Vec<Arc<str>> = s
            .groups
            .iter()
            .filter(|(k, g)| {
                ident_of(k) == Some(ident)
                    && &*g.tenant == tenant
                    && route_of(k) == route
                    && host_of(k) == host
            })
            .map(|(k, _)| k.clone())
            .collect();
        let removed: usize = keys
            .iter()
            .filter_map(|k| s.take(k))
            .map(|g| g.variants.len())
            .sum();
        // Only this route, and only when something went: a visitor's
        // sign-out is not a way to drop everyone's fills.
        if removed > 0 {
            self.bump(tenant, Some(route));
        }
        removed
    }

    /// Handles `x-ployrix-cache-purge` on an upstream response of a cached
    /// route: removes the header, then purges what it names, within the
    /// route's own entries for the request's host. Runs at once unless the
    /// route already started [`PURGE_SCANS_PER_SECOND`] scans this second;
    /// then the items wait, merged, for a background run. A scan never
    /// runs on the request past that budget: when the waiting purges are
    /// at their limit, those of this route become one purge of the whole
    /// route (purging more is safe).
    #[allow(clippy::too_many_arguments)]
    pub fn upstream_purge(
        self: &Arc<Self>,
        tenant: &str,
        route: &str,
        host: &str,
        ident: Option<&str>,
        soft: bool,
        headers: &mut HeaderMap,
        metrics: &Arc<crate::metrics::Metrics>,
    ) {
        let items = PurgeItems::parse(headers);
        headers.remove(PURGE_HEADER);
        let Some(mut items) = items else { return };
        // `*`, a route purge and the private tier stay hard.
        items.soft = soft && !items.all;
        let host = normalize_host(host);
        // `private`: the requesting visitor's own private entries.
        if std::mem::take(&mut items.private)
            && let Some(id) = ident
        {
            self.purge_private(tenant, route, &host, id);
            metrics.cache_purge("upstream");
        }
        if items.is_empty() {
            return;
        }
        if self.take_scan(tenant, route) {
            self.run_items(tenant, route, &host, &items);
            metrics.cache_purge("upstream");
            return;
        }
        match self.defer(tenant, route, &host, &items, metrics) {
            Deferral::Queued => {}
            Deferral::Dropped => metrics.cache_purge("dropped"),
            Deferral::NoRuntime => {
                self.run_items(tenant, route, &host, &items);
                metrics.cache_purge("upstream");
            }
        }
    }

    /// Removes the purge header from the response of a request the
    /// gateway made itself (a refresh, a warm-up): such a response is not
    /// caused by a change of content, so it purges nothing and schedules
    /// nothing.
    pub fn ignore_purge_header(headers: &mut HeaderMap) {
        headers.remove(PURGE_HEADER);
    }

    /// Whether the route may start a scan now.
    fn take_scan(&self, tenant: &str, route: &str) -> bool {
        let now = Instant::now();
        // All routes together: past this, purges wait for the flusher.
        if let Ok(mut g) = self.global_scans.lock() {
            if now.duration_since(g.0) >= Duration::from_secs(1) {
                *g = (now, 0);
            }
            if g.1 >= GLOBAL_PURGE_SCANS_PER_SECOND {
                return false;
            }
            g.1 += 1;
        }
        let Ok(mut m) = self.purge_rate.lock() else {
            return false;
        };
        let key: Box<str> = format!("{tenant}\0{route}").into();
        if m.len() >= MAX_PURGE_ROUTES && !m.contains_key(&key) {
            m.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(1));
            // Full: later purges wait, merged, instead of scanning at once.
            if m.len() >= MAX_PURGE_ROUTES {
                return false;
            }
        }
        let e = m.entry(key).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(1) {
            *e = (now, 0);
        }
        if e.1 < PURGE_SCANS_PER_SECOND {
            e.1 += 1;
            true
        } else {
            false
        }
    }

    /// Queues the items for the flusher. The queue is bounded: with
    /// [`MAX_PURGE_ROUTES`] scopes waiting, a new one makes its route's
    /// waiting purges one purge of the whole route, which takes no place
    /// per host (the host is the part a client can choose on a wildcard
    /// route). Whole-route purges are bounded too; past that the purge is
    /// dropped and counted.
    fn defer(
        self: &Arc<Self>,
        tenant: &str,
        route: &str,
        host: &str,
        items: &PurgeItems,
        metrics: &Arc<crate::metrics::Metrics>,
    ) -> Deferral {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return Deferral::NoRuntime;
        };
        let Ok(mut p) = self.pending.lock() else {
            return Deferral::Dropped;
        };
        let whole: (Box<str>, Box<str>) = (tenant.into(), route.into());
        if p.routes.contains(&whole) {
            // The whole route goes at the next run already.
            return Deferral::Queued;
        }
        let key = (tenant.into(), route.into(), host.into());
        if !p.map.contains_key(&key) && p.map.len() >= MAX_PURGE_ROUTES {
            if p.routes.len() >= MAX_PURGE_ROUTES {
                return Deferral::Dropped;
            }
            p.map.retain(|(t, r, _), _| **t != *tenant || **r != *route);
            p.routes.insert(whole);
        } else {
            match p.map.entry(key) {
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    o.get_mut().merge(items.clone());
                }
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(items.clone());
                }
            }
        }
        if !p.flusher {
            p.flusher = true;
            let (me, metrics) = (self.clone(), metrics.clone());
            rt.spawn(async move {
                tokio::time::sleep(PURGE_DELAY).await;
                // Scans lock shards: not on an async thread.
                let _ = tokio::task::spawn_blocking(move || me.flush_pending(&metrics)).await;
            });
        }
        Deferral::Queued
    }

    fn flush_pending(&self, metrics: &crate::metrics::Metrics) {
        let (drained, routes) = match self.pending.lock() {
            Ok(mut p) => {
                p.flusher = false;
                (std::mem::take(&mut p.map), std::mem::take(&mut p.routes))
            }
            Err(_) => return,
        };
        for (tenant, route) in routes {
            self.purge(&tenant, &PurgeFilter::default().in_route(&route));
            metrics.cache_purge("deferred");
        }
        for ((tenant, route, host), items) in drained {
            self.run_items(&tenant, &route, &host, &items);
            metrics.cache_purge("deferred");
        }
    }

    /// Purges `items` among the entries of one tenant, route and host.
    fn run_items(&self, tenant: &str, route: &str, host: &str, items: &PurgeItems) -> usize {
        let filter = |urls: &[String], tags: &[String]| PurgeFilter {
            route: Some(route.to_owned()),
            host: Some(host.to_owned()),
            path_prefix: None,
            urls: urls.to_vec(),
            tags: tags.to_vec(),
        };
        if items.all {
            return self.purge(tenant, &filter(&[], &[]));
        }
        let mut n = 0;
        let mut jobs = Vec::new();
        // A visitor's `user-<id>` tag names their private pages: removed.
        let (hard, soft_tags): (Vec<String>, Vec<String>) = if items.soft {
            items.tags.iter().cloned().partition(|t| is_user_tag(t))
        } else {
            (items.tags.clone(), Vec::new())
        };
        if !hard.is_empty() {
            n += self.purge(tenant, &filter(&[], &hard));
        }
        for f in [
            (!items.urls.is_empty()).then(|| filter(&items.urls, &[])),
            (!soft_tags.is_empty()).then(|| filter(&[], &soft_tags)),
        ]
        .into_iter()
        .flatten()
        {
            if items.soft {
                let (marked, j) = self.scan(tenant, &f, true);
                n += marked;
                jobs.extend(j);
            } else {
                n += self.purge(tenant, &f);
            }
        }
        jobs.truncate(MAX_SOFT_REFRESH);
        self.queue_refresh(jobs);
        n
    }

    /// Counts the result of a request.
    pub fn count(&self, tenant: &str, host: &str, outcome: Outcome) {
        if host.len() > MAX_STAT_HOST_LEN {
            return self.other.bump(outcome);
        }
        if let Ok(t) = self.stats.read()
            && let Some(c) = t.tenants.get(tenant).and_then(|h| h.get(host))
        {
            return c.bump(outcome);
        }
        let Ok(mut t) = self.stats.write() else {
            return self.other.bump(outcome);
        };
        let t = &mut *t;
        let known = t.tenants.get(tenant).is_some_and(|h| h.contains_key(host));
        if !known && t.hosts >= MAX_STAT_HOSTS {
            return self.other.bump(outcome);
        }
        if !known {
            t.hosts += 1;
        }
        t.tenants
            .entry(tenant.into())
            .or_default()
            .entry(host.into())
            .or_default()
            .bump(outcome);
    }

    /// The counters per (tenant, host), by host; those of a tenant and/or
    /// host. Hosts past the bound are the one entry of tenant `""` and
    /// host `(other)`.
    pub fn host_stats(&self, tenant: Option<&str>, host: Option<&str>) -> Vec<HostCacheStats> {
        let host = host.map(normalize_host);
        let mut out = Vec::new();
        if let Ok(t) = self.stats.read() {
            for (tn, hosts) in &t.tenants {
                if tenant.is_some_and(|x| x != &**tn) {
                    continue;
                }
                for (h, c) in hosts {
                    if host.as_deref().is_none_or(|x| x == &**h) {
                        out.push(c.snapshot(tn, h));
                    }
                }
            }
        }
        if tenant.is_none() && host.is_none() {
            let o = self.other.snapshot("", "(other)");
            if o.hit + o.private_hit + o.stale + o.revalidated + o.miss + o.bypass + o.warmed > 0 {
                out.push(o);
            }
        }
        out.sort_by(|a, b| (&a.host, &a.tenant).cmp(&(&b.host, &b.tenant)));
        out
    }

    /// The distinct paths cached for `tenant` and `host` (a normalized or
    /// raw host), most recently used first: at most `limit`, each starting
    /// with `prefix`. The query string is dropped (it may carry tokens)
    /// and a visitor's private pages are never listed. Looks at no more
    /// than [`MAX_PATH_SCAN`] groups per shard, and holds one shard's lock
    /// at a time; call it off an async thread.
    pub fn paths(&self, tenant: &str, host: &str, prefix: &str, limit: usize) -> Vec<String> {
        let host = normalize_host(host);
        let mut owned: Vec<(Place, String)> = Vec::new();
        for s in &*self.shards {
            let Ok(s) = s.lock() else { continue };
            // The last to go first: the scan bound then drops the others.
            for ((kept, tick), key) in s.order.iter().rev().take(MAX_PATH_SCAN) {
                if is_private(key) || host_of(key) != host {
                    continue;
                }
                let Some(g) = s.groups.get(key) else { continue };
                if &*g.tenant != tenant {
                    continue;
                }
                let path = path_of(key);
                let path = path.split_once('?').map_or(path, |(p, _)| p);
                if path.starts_with(prefix) {
                    owned.push(((*kept, *tick), path.to_owned()));
                }
            }
        }
        owned.sort_by_key(|(place, _)| std::cmp::Reverse(*place));
        let mut seen = std::collections::HashSet::new();
        owned
            .into_iter()
            .filter(|(_, p)| seen.insert(p.clone()))
            .take(limit)
            .map(|(_, p)| p)
            .collect()
    }

    /// Adds the size of an encoded body to `entry`'s weight, if the entry
    /// is still in the cache (a purged or evicted one is not counted).
    #[cfg(feature = "compression")]
    fn account(&self, key: &Arc<str>, entry: &Arc<Entry>, bytes: u64) {
        let Ok(mut shard) = self.shard(key).lock() else {
            return;
        };
        let shard = &mut *shard;
        let Some(kept) = shard
            .groups
            .get(key)
            .filter(|g| g.variants.iter().any(|e| Arc::ptr_eq(e, entry)))
            .map(|g| g.place.0)
        else {
            return;
        };
        entry.extra.fetch_add(bytes, Ordering::Relaxed);
        shard.add(key, kept, bytes);
        shard.trim_private(self.per_shard() / 4);
        evict(shard, self.per_shard());
    }

    /// Starts the fetch of `key` (`Ok`: this request fetches, and waiters
    /// wake when the guard drops), or returns the one already under way.
    pub fn begin(self: &Arc<Self>, key: &Arc<str>) -> Result<FetchGuard, Arc<Fetch>> {
        let fetch = Arc::new(Fetch::new());
        let Ok(mut map) = self.inflight.lock() else {
            return Ok(FetchGuard {
                cache: None,
                key: key.clone(),
                fetch,
            });
        };
        if let Some(running) = map.get(key) {
            return Err(running.clone());
        }
        map.insert(key.clone(), fetch.clone());
        Ok(FetchGuard {
            cache: Some(self.clone()),
            key: key.clone(),
            fetch,
        })
    }

    /// Waits for another request's fetch of `key`, at most a few seconds.
    ///
    /// The answer passes through that request's client. When it is the
    /// client that holds it up, one of those who wait fetches in its place
    /// ([`Waited::Ours`]), and the others wait for that one: nobody is as slow as the
    /// slowest reader, and the upstream gets one request more and not one
    /// for everybody.
    ///
    /// One who could not store the answer (`fills` is false: a HEAD) goes
    /// its own way then, and leaves the place to the others.
    pub async fn wait(
        self: &Arc<Self>,
        key: &Arc<str>,
        mut fetch: Arc<Fetch>,
        fills: bool,
    ) -> Waited {
        let until = tokio::time::Instant::now() + COALESCE_WAIT;
        loop {
            let mut held_up = false;
            loop {
                let ended = fetch.ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                // It may have ended between joining it and enabling the
                // wake-up: then there is nothing to wait for.
                if !self.is_running(key, &fetch) {
                    break;
                }
                let look = tokio::time::Instant::now() + CLIENT_LOOK;
                if tokio::time::timeout_at(look.min(until), ended)
                    .await
                    .is_ok()
                {
                    break;
                }
                if look >= until {
                    return Waited::Alone;
                }
                let holds = fetch.with_client.load(Ordering::Acquire);
                if holds && held_up {
                    if !fills {
                        return Waited::Alone;
                    }
                    if let Some(guard) = self.take_over(key, &fetch) {
                        return Waited::Ours(guard);
                    }
                    break;
                }
                held_up = holds;
            }
            if !fetch.replaced.load(Ordering::Acquire) {
                return Waited::Over(fetch);
            }
            let next = self.inflight.lock().ok().and_then(|m| m.get(key).cloned());
            match next {
                Some(next) => fetch = next,
                None => return Waited::Over(fetch),
            }
        }
    }

    fn is_running(&self, key: &str, fetch: &Arc<Fetch>) -> bool {
        self.inflight
            .lock()
            .is_ok_and(|m| m.get(key).is_some_and(|x| Arc::ptr_eq(x, fetch)))
    }

    /// Puts a new fetch of `key` in the place of `old`, whose waiters wait
    /// for it from here. `None` when `old` is not the one under way.
    fn take_over(self: &Arc<Self>, key: &Arc<str>, old: &Arc<Fetch>) -> Option<FetchGuard> {
        let fetch = Arc::new(Fetch::new());
        {
            let mut map = self.inflight.lock().ok()?;
            let slot = map.get_mut(key).filter(|x| Arc::ptr_eq(x, old))?;
            *slot = fetch.clone();
            old.replaced.store(true, Ordering::Release);
        }
        old.ended.notify_waiters();
        Some(FetchGuard {
            cache: Some(self.clone()),
            key: key.clone(),
            fetch,
        })
    }

    /// Marks a background refresh of `key`; `false` if one is running.
    pub fn start_refresh(&self, key: &Arc<str>) -> bool {
        self.refreshing
            .lock()
            .is_ok_and(|mut s| s.insert(key.clone()))
    }

    pub fn end_refresh(&self, key: &str) {
        if let Ok(mut s) = self.refreshing.lock() {
            s.remove(key);
        }
    }
}

/// FNV-1a: stable and cheap; the key is not secret.
fn hash_of(key: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn evict(shard: &mut Shard, cap: u64) {
    while shard.bytes > cap {
        let Some(key) = shard.first_to_go(cap) else {
            break;
        };
        let Some(group) = shard.take(&key) else {
            break;
        };
        if let (false, tick) = group.place {
            shard.remember(hash_of(&key), tick);
        }
    }
}

/// A fetch that other requests for the same key wait for.
#[derive(Debug)]
pub struct Fetch {
    began: Instant,
    ended: Notify,
    /// What it put into the cache.
    stored: std::sync::OnceLock<Arc<Entry>>,
    /// A piece of the answer is with the client of the request that
    /// fetches, which has not asked for the next one.
    with_client: AtomicBool,
    /// Another fetch took its place ([`Cache::take_over`]).
    replaced: AtomicBool,
}

impl Fetch {
    fn new() -> Self {
        Self {
            began: Instant::now(),
            ended: Notify::new(),
            stored: std::sync::OnceLock::new(),
            with_client: AtomicBool::new(false),
            replaced: AtomicBool::new(false),
        }
    }

    /// Whether `entry` is this fetch's answer, and good for a request that
    /// waited for it since `since` although it is no longer fresh.
    ///
    /// It was on its way when the request came. An answer that must be
    /// revalidated has to be younger than the request.
    pub fn answers(&self, entry: &Arc<Entry>, since: Instant) -> Answers {
        if entry.is_soft() || !self.stored.get().is_some_and(|e| Arc::ptr_eq(e, entry)) {
            Answers::No
        } else if entry.must_revalidate() && self.began < since {
            Answers::TheNext
        } else {
            Answers::Yes
        }
    }
}

/// Whether what another request fetched is for one that waited for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answers {
    Yes,
    /// The answer to a request that begins now would be.
    TheNext,
    No,
}

/// How waiting for another request's fetch ended.
#[derive(Debug)]
pub enum Waited {
    /// This request fetches in its place.
    Ours(FetchGuard),
    /// It is over, with or without something stored.
    Over(Arc<Fetch>),
    /// It is not worth the wait: this request goes its own way.
    Alone,
}

/// Held by the request that fetches a key; waiters wake when it drops.
#[derive(Debug)]
pub struct FetchGuard {
    cache: Option<Arc<Cache>>,
    key: Arc<str>,
    fetch: Arc<Fetch>,
}

impl Drop for FetchGuard {
    fn drop(&mut self) {
        if let Some(c) = &self.cache
            && let Ok(mut map) = c.inflight.lock()
            && map
                .get(&self.key)
                .is_some_and(|x| Arc::ptr_eq(x, &self.fetch))
        {
            map.remove(&self.key);
        }
        self.fetch.ended.notify_waiters();
    }
}

/// Everything needed to store a response once its body has been read.
#[derive(Debug)]
pub struct Pending {
    pub cache: Arc<Cache>,
    pub key: Arc<str>,
    pub tenant: Arc<str>,
    pub req: HeaderMap,
    pub fresh: Freshness,
    pub guard: Option<FetchGuard>,
    /// [`Cache::generation`] of the route when the upstream request started.
    pub generation: u64,
    /// The route compresses (see [`Policy::identity`]).
    pub identity: bool,
}

/// Sets `X-Cache` and, when the response may be stored, copies its body
/// while it streams to the client and stores it at the end.
pub fn fill(resp: Response<Body>, pending: Option<Pending>, label: &'static str) -> Response<Body> {
    let (mut parts, body) = resp.into_parts();
    parts
        .headers
        .insert("x-cache", HeaderValue::from_static(label));
    let Some(p) = pending else {
        strip_tags(&mut parts.headers);
        return Response::from_parts(parts, body);
    };
    let stored_headers = parts.headers.clone();
    strip_tags(&mut parts.headers);
    let max = p.cache.max_object();
    let body = Body::wrap(Tee {
        inner: body,
        began: Instant::now(),
        buf: Some(BytesMut::new()),
        max,
        status: parts.status,
        headers: Some(stored_headers),
        pending: Some(p),
    });
    Response::from_parts(parts, body)
}

struct Tee {
    inner: Body,
    /// When the answer began: what is stored is as old as that.
    began: Instant,
    buf: Option<BytesMut>,
    max: u64,
    status: StatusCode,
    headers: Option<HeaderMap>,
    pending: Option<Pending>,
}

impl Tee {
    /// Tells those who wait for this answer whose turn it is.
    fn with_client(&self, on: bool) {
        if let Some(guard) = self.pending.as_ref().and_then(|p| p.guard.as_ref()) {
            guard.fetch.with_client.store(on, Ordering::Release);
        }
    }

    fn store(&mut self) {
        if let (Some(buf), Some(p), Some(h)) =
            (self.buf.take(), self.pending.take(), self.headers.take())
        {
            let stored = p.cache.insert_checked(
                &p.key,
                &p.req,
                self.status,
                h,
                buf.freeze(),
                p.fresh,
                &p.tenant,
                p.identity,
                p.generation,
                self.began.elapsed(),
            );
            // Before the guard goes, which wakes those who wait.
            if let (Some(guard), Some(entry)) = (&p.guard, stored) {
                let _ = guard.fetch.stored.set(entry);
            }
        }
    }
}

impl http_body::Body for Tee {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        this.with_client(false);
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.with_client(true);
                if let (Some(buf), Some(d)) = (this.buf.as_mut(), frame.data_ref()) {
                    if (buf.len() + d.len()) as u64 > this.max {
                        // Nothing will be stored: nobody waits for it.
                        this.buf = None;
                        this.pending = None;
                    } else {
                        buf.extend_from_slice(d);
                    }
                }
                // The server stops polling once the body says it ended.
                if this.inner.is_end_stream() {
                    this.store();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.store();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                this.buf = None;
                this.pending = None;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Reads a whole body for a background refresh, at most `max` bytes.
pub async fn collect(body: Body, max: u64) -> Option<Bytes> {
    let mut body = body;
    let mut buf = BytesMut::new();
    while let Some(f) = body.frame().await {
        let f = f.ok()?;
        if let Some(d) = f.data_ref() {
            if (buf.len() + d.len()) as u64 > max {
                return None;
            }
            buf.extend_from_slice(d);
        }
    }
    Some(buf.freeze())
}

/// Whether an upstream answer counts as a failure for `stale-if-error`.
pub fn failed(status: StatusCode) -> bool {
    matches!(status.as_u16(), 500 | 502 | 503 | 504)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::CachePreset;

    fn policy(p: CachePolicy) -> Policy {
        Policy::new(&p, false)
    }

    fn hm(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).expect("value"));
        }
        h
    }

    fn get(uri: &str, headers: &[(&'static str, &str)]) -> Request<()> {
        let mut b = Request::builder().uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).expect("request")
    }

    #[test]
    fn a_credential_in_a_header_keeps_a_request_out_of_the_shared_cache() {
        let any = policy(CachePolicy {
            default_ttl_seconds: 60,
            ..Default::default()
        });
        for name in ployrix_gateway_config::CREDENTIAL_HEADERS {
            let mut r = get("/me", &[]);
            r.headers_mut()
                .insert(HeaderName::from_static(name), HeaderValue::from_static("k"));
            assert!(!any.admits(&r), "{name}");
            assert!(!any.private_eligible(&r), "{name}");
        }
        assert!(!any.admits(&get("/me", &[("X-API-Key", "alice")])));
        assert!(any.admits(&get("/me", &[("x-request-id", "1")])));
        // A route's own list replaces the built-in names.
        let own = policy(CachePolicy {
            bypass_headers: Some(vec!["X-Tenant-Key".into()]),
            ..Default::default()
        });
        assert!(!own.admits(&get("/me", &[("x-tenant-key", "k")])));
        assert!(own.admits(&get("/me", &[("x-api-key", "k")])));
        let off = policy(CachePolicy {
            bypass_headers: Some(Vec::new()),
            ..Default::default()
        });
        assert!(off.admits(&get("/me", &[("x-api-key", "k")])));
        assert!(!off.admits(&get("/me", &[("authorization", "Bearer k")])));
    }

    #[test]
    fn admission() {
        let any = policy(CachePolicy::default());
        assert!(any.admits(&get("/a", &[])));
        assert!(
            !any.admits(&get("/a", &[("cookie", "sid=1")])),
            "any cookie bypasses"
        );
        assert!(!any.admits(&get("/a", &[("authorization", "Basic x")])));
        assert!(!any.admits(&get("/a", &[("range", "bytes=0-1")])));
        let post = Request::builder()
            .method("POST")
            .uri("/")
            .body(())
            .expect("req");
        assert!(!any.admits(&post));

        let wp = policy(CachePolicy {
            preset: Some(CachePreset::Woocommerce),
            ..Default::default()
        });
        assert!(wp.admits(&get("/blog/", &[("cookie", "_ga=1; theme=dark")])));
        assert!(!wp.admits(&get(
            "/blog/",
            &[("cookie", "_ga=1; wordpress_logged_in_abc=x")]
        )));
        assert!(!wp.admits(&get("/", &[("cookie", "woocommerce_items_in_cart=1")])));
        assert!(!wp.admits(&get("/wp-admin/edit.php", &[])));
        assert!(!wp.admits(&get("/wp-login.php", &[])));
        assert!(!wp.admits(&get("/cart/", &[])));
        assert!(wp.admits(&get("/cartography", &[])));
        assert!(!wp.admits(&get("/?s=shoes", &[])));
        assert!(!wp.admits(&get("/?wc-ajax=get_refreshed_fragments", &[])));
        assert!(wp.admits(&get("/?page=2", &[])));
        // Spellings the application resolves to a bypassed path or query.
        for target in [
            "//wp-admin/edit.php",
            "/%77p-admin/",
            "/wp-json//wc/v3",
            "/?%73=shoes",
            "/?wc%2Dajax=x",
        ] {
            assert!(!wp.admits(&get(target, &[])), "{target}");
        }
        let long = format!("/?q={}", "a".repeat(MAX_KEY_TARGET));
        assert!(!any.admits(&get(&long, &[])), "long targets are not cached");
    }

    #[test]
    fn an_authenticated_routes_answers_are_shared_only_when_they_say_so() {
        let mut p = policy(CachePolicy {
            default_ttl_seconds: 300,
            ..CachePolicy::default()
        });
        let ok = StatusCode::OK;
        assert!(
            storable(&p, ok, &hm(&[])).is_some(),
            "the default TTL applies"
        );
        p.authenticated = true;
        for refused in [
            &[][..],
            &[("cache-control", "max-age=60")],
            &[("expires", "Thu, 01 Jan 2099 00:00:00 GMT")],
        ] {
            assert_eq!(storable(&p, ok, &hm(refused)), None, "{refused:?}");
        }
        for shared in [
            "public, max-age=60",
            "s-maxage=60",
            "max-age=60, must-revalidate",
        ] {
            assert!(
                storable(&p, ok, &hm(&[("cache-control", shared)])).is_some(),
                "{shared}"
            );
        }
    }

    #[test]
    fn storability_and_freshness() {
        let p = policy(CachePolicy {
            stale_while_revalidate_seconds: 30,
            stale_if_error_seconds: 600,
            max_ttl_seconds: 3_600,
            ..Default::default()
        });
        let ok = StatusCode::OK;
        assert_eq!(storable(&p, ok, &hm(&[])), None, "no freshness, no default");
        let f = storable(&p, ok, &hm(&[("cache-control", "public, max-age=60")])).expect("fresh");
        assert_eq!(f.ttl, Duration::from_secs(60));
        assert_eq!(
            (f.swr, f.sie),
            (Duration::from_secs(30), Duration::from_secs(600))
        );
        let f = storable(
            &p,
            ok,
            &hm(&[(
                "cache-control",
                "max-age=60, s-maxage=120, stale-while-revalidate=5",
            )]),
        )
        .expect("fresh");
        assert_eq!(
            (f.ttl, f.swr),
            (Duration::from_secs(120), Duration::from_secs(5))
        );
        let f = storable(&p, ok, &hm(&[("cache-control", "max-age=999999")])).expect("fresh");
        assert_eq!(f.ttl, Duration::from_secs(3_600), "capped");
        // The application's and a header rule's: the shorter one counts.
        for (both, ttl) in [
            (["max-age=60", "public, max-age=600"], 60),
            (["max-age=600", "max-age=60"], 60),
            (["max-age=5, s-maxage=90", "s-maxage=40, max-age=600"], 40),
        ] {
            let mut h = HeaderMap::new();
            for v in both {
                h.append(header::CACHE_CONTROL, HeaderValue::from_static(v));
            }
            let f = storable(&p, ok, &h).expect("fresh");
            assert_eq!(f.ttl, Duration::from_secs(ttl), "{both:?}");
        }
        for unread in [
            "max-age=x, max-age=60",
            "max-age=60, max-age",
            "max-age=0, max-age=60",
        ] {
            assert_eq!(
                storable(&p, ok, &hm(&[("cache-control", unread)])),
                None,
                "{unread}"
            );
        }
        let f = storable(
            &p,
            ok,
            &hm(&[("cache-control", "max-age=60"), ("age", "50")]),
        )
        .expect("fresh");
        assert_eq!(f.ttl, Duration::from_secs(10));
        assert_eq!(
            storable(
                &p,
                ok,
                &hm(&[("cache-control", "max-age=60"), ("age", "60")])
            ),
            None
        );
        let f = storable(
            &p,
            ok,
            &hm(&[("cache-control", "max-age=60, must-revalidate")]),
        )
        .expect("fresh");
        assert_eq!((f.swr, f.sie), (Duration::ZERO, Duration::ZERO));
        for bad in [
            &[("cache-control", "max-age=60, private")][..],
            &[("cache-control", "no-store")],
            &[("cache-control", "max-age=60"), ("set-cookie", "a=1")],
            &[("cache-control", "max-age=60"), ("vary", "*")],
            &[("cache-control", "max-age=60"), ("vary", "a, b, c, d, e")],
        ] {
            assert_eq!(storable(&p, ok, &hm(bad)), None, "{bad:?}");
        }
        assert_eq!(
            storable(
                &p,
                StatusCode::INTERNAL_SERVER_ERROR,
                &hm(&[("cache-control", "max-age=60")])
            ),
            None
        );
        let d = policy(CachePolicy {
            default_ttl_seconds: 30,
            ..Default::default()
        });
        assert_eq!(
            storable(&d, ok, &hm(&[])).map(|f| f.ttl),
            Some(Duration::from_secs(30))
        );
        let exp = httpdate::fmt_http_date(std::time::SystemTime::now() + Duration::from_secs(100));
        let now = httpdate::fmt_http_date(std::time::SystemTime::now());
        let f = storable(&p, ok, &hm(&[("expires", &exp), ("date", &now)])).expect("fresh");
        assert!(f.ttl >= Duration::from_secs(99) && f.ttl <= Duration::from_secs(100));
    }

    #[test]
    fn keys_vary_eviction_and_purge() {
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings {
            memory_bytes: 16 * 64 * 1024,
            max_object_bytes: 16 * 1024,
            ..Default::default()
        });
        let t: Arc<str> = "t1".into();
        let k = key("t1", "r", "Example.COM:8080", false, "/a?x=1", None);
        assert_eq!(&*k, "t1\u{0}r\u{0}example.com\u{0}/a?x=1");
        assert_eq!(k, key("t1", "r", "example.com.", false, "/a?x=1", None));
        assert_ne!(k, key("t2", "r", "example.com", false, "/a?x=1", None));
        assert_ne!(k, key("t1", "verify", "example.com", false, "/a?x=1", None));
        let fresh = Freshness {
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        };
        let vary = hm(&[("vary", "x-lang"), ("x-cache-tags", "post-1, home")]);
        assert!(c.insert(
            &k,
            &hm(&[("x-lang", "en")]),
            StatusCode::OK,
            vary.clone(),
            Bytes::from_static(b"en"),
            fresh,
            &t,
            false
        ));
        assert!(c.insert(
            &k,
            &hm(&[("x-lang", "de")]),
            StatusCode::OK,
            vary,
            Bytes::from_static(b"de"),
            fresh,
            &t,
            false
        ));
        let Found::Fresh(e) = c.lookup(&k, &hm(&[("x-lang", "de")])) else {
            panic!("hit")
        };
        assert_eq!(&e.body[..], b"de");
        assert!(matches!(
            c.lookup(&k, &hm(&[("x-lang", "fr")])),
            Found::Miss
        ));
        assert!(matches!(c.lookup(&k, &hm(&[])), Found::Miss));
        let r = e.respond(&hm(&[]), false, "HIT");
        assert!(!r.headers().contains_key(TAGS_HEADER));
        assert_eq!(r.headers()["x-cache"], "HIT");

        // Purging is per tenant.
        let by_tag =
            |host: Option<&str>, tag: &str| PurgeFilter::new(host, None, &[], &[tag.to_owned()]);
        assert_eq!(c.purge("t2", &by_tag(None, "home")), 0);
        assert_eq!(c.purge("t1", &by_tag(None, "post-2")), 0);
        assert_eq!(c.purge("t1", &by_tag(Some("EXAMPLE.com"), "home")), 2);
        assert!(matches!(
            c.lookup(&k, &hm(&[("x-lang", "de")])),
            Found::Miss
        ));

        // Too large for an object: refused; many objects: oldest evicted.
        let big = Bytes::from(vec![0u8; 20 * 1024]);
        assert!(!c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            HeaderMap::new(),
            big,
            fresh,
            &t,
            false
        ));
        let body = Bytes::from(vec![0u8; 10 * 1024]);
        for i in 0..400 {
            let k = key("t1", "r", "h", false, &format!("/{i}"), None);
            c.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                HeaderMap::new(),
                body.clone(),
                fresh,
                &t,
                false,
            );
        }
        assert!(c.bytes() <= 16 * 64 * 1024, "{}", c.bytes());
        assert!(matches!(
            c.lookup(&key("t1", "r", "h", false, "/0", None), &hm(&[])),
            Found::Miss
        ));
        assert!(matches!(
            c.lookup(&key("t1", "r", "h", false, "/399", None), &hm(&[])),
            Found::Fresh(_)
        ));
    }

    /// Pages everybody asks for, and a crawler that asks for every page
    /// there is once: the popular ones stay.
    #[test]
    fn a_crawler_does_not_push_out_the_popular_pages() {
        let c = Cache::default();
        c.configure(&CacheSettings {
            memory_bytes: 16 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            ..CacheSettings::default()
        });
        let tenant: Arc<str> = "t".into();
        let body = Bytes::from(vec![b'x'; 16 * 1024]);
        // As a request does: from the cache, or fetched and stored.
        let ask = |page: &str| {
            let k: Arc<str> = key("t", "r", "h.test", false, page, None);
            let req = HeaderMap::new();
            if matches!(c.lookup(&k, &req), Found::Fresh(_)) {
                return true;
            }
            let h = HeaderMap::new();
            c.insert(
                &k,
                &req,
                StatusCode::OK,
                h,
                body.clone(),
                fresh60(),
                &tenant,
                false,
            );
            false
        };
        let popular = |i: usize| format!("/popular/{i}");
        // About half of what fits.
        for i in (0..500).chain(0..500) {
            ask(&popular(i));
        }
        let mut hits = 0;
        for i in 0..20_000 {
            ask(&format!("/crawled/{i}"));
            hits += usize::from(ask(&popular(i % 500)));
        }
        assert!(hits >= 19_800, "{hits} of 20000 popular requests");
        assert!(c.bytes() <= 16 * 1024 * 1024, "{}", c.bytes());

        // What was popular once goes when other pages are.
        for _ in 0..3 {
            for i in 0..700 {
                ask(&format!("/new/{i}"));
            }
        }
        let new = (0..700).filter(|i| ask(&format!("/new/{i}"))).count();
        assert!(new > 650, "{new} of the 700 pages popular now");

        // Every byte is accounted for: nothing is left when all is gone.
        for s in &*c.shards {
            let mut s = s.lock().expect("shard");
            let sum = |s: &Shard, all: bool| -> u64 {
                let of = |g: &&Group| all || !g.place.0;
                s.groups.values().filter(of).map(Group::weight).sum()
            };
            assert_eq!((s.bytes, s.newcomers), (sum(&s, true), sum(&s, false)));
            assert_eq!(s.order.len(), s.groups.len());
            assert!(s.gone.len() <= s.gone_order.len());
            assert!(s.gone_order.len() <= s.groups.len() + 1);
            evict(&mut s, 0);
            assert_eq!((s.bytes, s.newcomers, s.order.len()), (0, 0, 0));
        }
    }

    #[test]
    fn conditional_hits() {
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/", None);
        let fresh = Freshness {
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        };
        c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            hm(&[("etag", "\"v1\"")]),
            Bytes::from_static(b"body"),
            fresh,
            &t,
            false,
        );
        let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
            panic!("hit")
        };
        assert_eq!(
            e.respond(&hm(&[("if-none-match", "W/\"v1\"")]), false, "HIT")
                .status(),
            StatusCode::NOT_MODIFIED
        );
        let r = e.respond(&hm(&[("if-none-match", "\"v0\"")]), true, "HIT");
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["content-length"], "4");
    }

    fn fresh60() -> Freshness {
        Freshness {
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    }

    #[test]
    fn ignored_query_parameters_leave_only_the_key() {
        let p = policy(CachePolicy {
            ignore_query: vec!["utm_*".into(), "fbclid".into(), "%67clid".into()],
            ..Default::default()
        });
        let t = |x| p.key_target(x).into_owned();
        assert_eq!(t("/a"), "/a");
        assert_eq!(t("/a?id=1"), "/a?id=1");
        assert_eq!(t("/a?utm_source=x"), "/a", "no '?' when all are dropped");
        assert_eq!(t("/a?utm_source=x&utm_medium=y&fbclid=z"), "/a");
        assert_eq!(t("/a?b=2&utm_source=x&a=1"), "/a?b=2&a=1", "order is kept");
        assert_eq!(
            t("/a?%75tm_source=x&id=1"),
            "/a?id=1",
            "decoded like bypass"
        );
        assert_eq!(t("/a?gclid=1&id=1"), "/a?id=1");
        assert_eq!(t("/a?fbclid&id=1"), "/a?id=1", "a bare name");
        assert_eq!(
            t("/a?xutm_source=1"),
            "/a?xutm_source=1",
            "prefix, not substring"
        );
        assert_eq!(t("/a?fbclid2=1"), "/a?fbclid2=1", "exact names are exact");
        assert_eq!(
            t("/a?id=1&&x=2"),
            "/a?id=1&&x=2",
            "untouched when nothing drops"
        );
        // Parameters that differ outside the list stay different.
        assert_ne!(t("/a?id=1&utm_source=x"), t("/a?id=2&utm_source=x"));
        // The presets bring the tracking list.
        let wp = policy(CachePolicy {
            preset: Some(CachePreset::Wordpress),
            ..Default::default()
        });
        for n in ployrix_gateway_config::TRACKING_QUERY {
            let name = n.replace('*', "campaign");
            assert_eq!(wp.key_target(&format!("/?{name}=1&p=2")), "/?p=2", "{n}");
        }
        // A policy without the list changes nothing.
        assert_eq!(
            policy(CachePolicy::default()).key_target("/a?utm_x=1"),
            "/a?utm_x=1"
        );
        // Bypass rules still judge the original request.
        assert!(!wp.admits(&get("/?s=shoes&utm_source=x", &[])));
    }

    #[test]
    fn device_classes_are_told_apart() {
        let on = policy(CachePolicy {
            vary_device: true,
            ..Default::default()
        });
        let ua = |v: &str| hm(&[("user-agent", v)]);
        // The markers of WordPress's wp_is_mobile(), case-sensitive.
        for mobile in [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148",
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) Safari",
            "Mozilla/5.0 (Linux; U; Android 4.0.3; en-us; KFTT Build/IML74K) Silk/3.68",
            "Mozilla/5.0 (X11; U; Linux armv7l like Android; en-us) Kindle/3.0",
            "BlackBerry9700/5.0.0.351",
            "Opera/9.80 (J2ME/MIDP; Opera Mini/9.80)",
            "Opera/9.80 (Android; Opera Mobi/ADR-1111)",
            "SOMETHING Mobile",
        ] {
            assert_eq!(on.device(&ua(mobile)), Some(true), "{mobile}");
        }
        for desktop in [
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0",
            "",
            "something mobile",
            "Mozilla/5.0 (iPod touch)",
            "Mozilla/5.0 (Windows Phone 10.0)",
            "Mozilla/5.0 Silk",
        ] {
            assert_eq!(on.device(&ua(desktop)), Some(false), "{desktop}");
        }
        assert_eq!(on.device(&hm(&[])), Some(false), "no User-Agent: desktop");
        assert_eq!(
            policy(CachePolicy::default()).device(&ua("iPhone")),
            None,
            "off by default"
        );
        let m = key("t", "r", "h", false, "/a?x=1", Some(true));
        let d = key("t", "r", "h", false, "/a?x=1", Some(false));
        assert_ne!(m, d);
        assert_ne!(m, key("t", "r", "h", false, "/a?x=1", None));
        for k in [&m, &d] {
            assert_eq!(host_of(k), "h");
            assert_eq!(path_of(k), "/a?x=1");
        }
    }

    #[test]
    fn both_tag_headers_name_tags_and_neither_is_served() {
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        for (name, header) in [("a", TAGS_HEADER), ("b", TAGS_HEADER_ALT)] {
            let k = key("t", "r", "h", false, &format!("/{name}"), None);
            assert!(c.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                hm(&[(header, "post-9, home")]),
                Bytes::from_static(b"x"),
                fresh60(),
                &t,
                false
            ));
            let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
                panic!("hit")
            };
            assert!(!e.headers.contains_key(TAGS_HEADER));
            assert!(!e.headers.contains_key(TAGS_HEADER_ALT));
            let r = e.respond(&hm(&[]), false, "HIT");
            assert!(!r.headers().contains_key(TAGS_HEADER));
            assert!(!r.headers().contains_key(TAGS_HEADER_ALT));
        }
        let by_tag = PurgeFilter::new(None, None, &[], &["post-9".into()]);
        assert_eq!(c.purge("t", &by_tag), 2);
        // A response with both headers carries the union.
        let k = key("t", "r", "h", false, "/c", None);
        let mut both = hm(&[(TAGS_HEADER, "one")]);
        both.append(TAGS_HEADER_ALT, HeaderValue::from_static("two"));
        c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            both,
            Bytes::new(),
            fresh60(),
            &t,
            false,
        );
        assert_eq!(
            c.purge("t", &PurgeFilter::new(None, None, &[], &["two".into()])),
            1
        );
    }

    #[test]
    fn purge_filters_apply_one_rule() {
        let tags: Vec<Box<str>> = vec!["a".into()];
        let f = |host: Option<&str>, prefix: Option<&str>, urls: &[&str], tags_: &[&str]| {
            PurgeFilter::new(
                host,
                prefix,
                &urls.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                &tags_.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            )
        };
        assert!(f(None, None, &[], &[]).hits("r", "h", "/x?y", &[]));
        assert!(f(Some("H.test:80"), None, &[], &[]).hits("r", "h.test", "/", &[]));
        assert!(!f(Some("h.test"), None, &[], &[]).hits("r", "o.test", "/", &[]));
        // A URL without a query covers its query variants, not other paths.
        let u = f(None, None, &["/a"], &[]);
        assert!(u.hits("r", "h", "/a", &[]));
        assert!(u.hits("r", "h", "/a?x=1", &[]));
        assert!(!u.hits("r", "h", "/ab", &[]));
        assert!(!u.hits("r", "h", "/a/b", &[]));
        // With a query: exactly that.
        let q = f(None, None, &["/a?x=1"], &[]);
        assert!(q.hits("r", "h", "/a?x=1", &[]));
        assert!(!q.hits("r", "h", "/a", &[]));
        assert!(!q.hits("r", "h", "/a?x=1&y=2", &[]));
        assert!(!q.hits("r", "h", "/a?x=2", &[]));
        // Criteria combine.
        assert!(!f(None, Some("/a"), &[], &["b"]).hits("r", "h", "/a", &tags));
        assert!(f(None, Some("/a"), &[], &["a"]).hits("r", "h", "/a", &tags));
        assert!(!f(None, None, &["/a"], &["b"]).hits("r", "h", "/a", &tags));
    }

    #[test]
    fn purging_by_url_removes_the_variants_of_that_url_only() {
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        for target in ["/a", "/a?x=1", "/a?x=2", "/ab", "/b"] {
            let k = key("t", "r", "h.test", false, target, None);
            c.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::new(),
                fresh60(),
                &t,
                false,
            );
        }
        let hit = |target: &str| {
            matches!(
                c.lookup(&key("t", "r", "h.test", false, target, None), &hm(&[])),
                Found::Fresh(_)
            )
        };
        let urls = |u: &[&str]| {
            PurgeFilter::new(
                Some("h.test"),
                None,
                &u.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                &[],
            )
        };
        assert_eq!(c.purge("t", &urls(&["/a?x=2"])), 1);
        assert!(hit("/a") && hit("/a?x=1") && !hit("/a?x=2"));
        assert_eq!(c.purge("t", &urls(&["/a"])), 2);
        assert!(!hit("/a") && !hit("/a?x=1") && hit("/ab") && hit("/b"));
        // Another host's entry of the same path stays.
        let other = key("t", "r", "o.test", false, "/b", None);
        c.insert(
            &other,
            &hm(&[]),
            StatusCode::OK,
            HeaderMap::new(),
            Bytes::new(),
            fresh60(),
            &t,
            false,
        );
        assert_eq!(c.purge("t", &urls(&["/b"])), 1);
        assert!(matches!(c.lookup(&other, &hm(&[])), Found::Fresh(_)));
        assert!(c.bytes() > 0);
    }

    #[test]
    fn host_counters_are_bounded() {
        let c = Cache::default();
        c.count("t", "a.test", Outcome::Hit);
        c.count("t", "a.test", Outcome::Hit);
        c.count("t", "a.test", Outcome::Miss);
        c.count("u", "a.test", Outcome::Bypass);
        c.count("t", "b.test", Outcome::Stale);
        c.count("t", "b.test", Outcome::Revalidated);
        let all = c.host_stats(None, None);
        assert_eq!(
            all.iter()
                .map(|h| (h.host.as_str(), h.tenant.as_str(), h.hit, h.miss, h.bypass))
                .collect::<Vec<_>>(),
            [
                ("a.test", "t", 2, 1, 0),
                ("a.test", "u", 0, 0, 1),
                ("b.test", "t", 0, 0, 0)
            ]
        );
        assert_eq!((all[2].stale, all[2].revalidated), (1, 1));
        assert_eq!(c.host_stats(Some("u"), None).len(), 1);
        assert_eq!(c.host_stats(None, Some("B.test")).len(), 1);
        for i in 0..MAX_STAT_HOSTS + 100 {
            c.count("t", &format!("h{i}.test"), Outcome::Hit);
        }
        c.count("t", &"x".repeat(MAX_STAT_HOST_LEN + 1), Outcome::Hit);
        let all = c.host_stats(None, None);
        assert_eq!(
            all.len(),
            MAX_STAT_HOSTS + 1,
            "the bound, plus the other bucket"
        );
        let other = all.iter().find(|h| h.host == "(other)").expect("other");
        // 4093 hosts fit beside the first three; 103 and the long name did not.
        assert_eq!(other.hit, 104);
        assert!(
            c.host_stats(Some("t"), None)
                .iter()
                .all(|h| h.host != "(other)")
        );
    }

    #[test]
    fn vary_on_encoding_is_dropped_for_identity_entries() {
        let mut h = hm(&[
            ("vary", "Accept-Encoding, X-Lang"),
            ("vary", "accept-encoding"),
        ]);
        drop_vary_encoding(&mut h);
        assert_eq!(h["vary"], "X-Lang");
        let mut h = hm(&[("vary", "Accept-Encoding")]);
        drop_vary_encoding(&mut h);
        assert!(!h.contains_key("vary"));
        let mut h = hm(&[]);
        drop_vary_encoding(&mut h);
        assert!(h.is_empty());
    }

    #[cfg(feature = "compression")]
    fn html(n: usize) -> Bytes {
        Bytes::from("<p>hello hello hello</p>\n".repeat(n))
    }

    #[cfg(feature = "compression")]
    fn compressible_headers() -> HeaderMap {
        hm(&[
            ("content-type", "text/html"),
            ("etag", "\"v1\""),
            ("accept-ranges", "bytes"),
        ])
    }

    /// A cached page answers conditional requests itself: `If-None-Match`
    /// against its ETag, and `If-Modified-Since` against its Last-Modified
    /// when no `If-None-Match` is sent (which then decides alone).
    #[test]
    fn a_cached_page_answers_conditional_requests() {
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/c", None);
        assert!(c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            hm(&[
                ("content-type", "text/css"),
                ("etag", "\"v1\""),
                ("last-modified", "Sun, 13 Dec 2026 10:00:00 GMT"),
            ]),
            Bytes::from_static(b"body{}"),
            fresh60(),
            &t,
            false
        ));
        let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
            panic!("hit")
        };
        let status = |h: &[(&'static str, &str)]| e.respond(&hm(h), false, "HIT").status();
        assert_eq!(status(&[]), StatusCode::OK);
        assert_eq!(
            status(&[("if-none-match", "\"v1\"")]),
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(status(&[("if-none-match", "\"v0\"")]), StatusCode::OK);
        let since = |d: &str| status(&[("if-modified-since", d)]);
        assert_eq!(
            since("Sun, 13 Dec 2026 10:00:00 GMT"),
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(
            since("Mon, 14 Dec 2026 10:00:00 GMT"),
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(since("Sat, 12 Dec 2026 10:00:00 GMT"), StatusCode::OK);
        assert_eq!(since("not a date"), StatusCode::OK);
        // If-None-Match decides alone.
        assert_eq!(
            status(&[
                ("if-none-match", "\"v0\""),
                ("if-modified-since", "Mon, 14 Dec 2026 10:00:00 GMT"),
            ]),
            StatusCode::OK
        );
        // A 304 keeps the validators and the type, without a length.
        let r = e.respond(&hm(&[("if-none-match", "\"v1\"")]), false, "HIT");
        assert_eq!(r.headers()["etag"], "\"v1\"");
        assert!(r.headers().contains_key("last-modified"));
        assert!(!r.headers().contains_key("content-length"));
    }

    /// The encoded body is made once, served with the right headers, counted
    /// in the shard and gone with the entry.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn an_entry_is_encoded_once_and_counted() {
        use crate::compress::Coding;
        use std::io::Read;
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/p", None);
        let body = html(200);
        assert!(c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            compressible_headers(),
            body.clone(),
            fresh60(),
            &t,
            true
        ));
        let before = c.bytes();
        let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
            panic!("hit")
        };
        // Identity clients get the stored bytes, with Vary.
        let r = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, None)
            .await;
        assert!(!r.headers().contains_key("content-encoding"));
        assert_eq!(r.headers()["vary"], "accept-encoding");
        assert_eq!(
            r.headers()["content-length"],
            body.len().to_string().as_str()
        );
        assert_eq!(c.bytes(), before, "nothing encoded yet");
        // A route without compression never encodes.
        let r = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", false, Some(Coding::Gzip))
            .await;
        assert!(!r.headers().contains_key("content-encoding"));

        let r = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert_eq!(r.headers()["content-encoding"], "gzip");
        assert_eq!(r.headers()["vary"], "accept-encoding");
        assert_eq!(r.headers()["etag"], "W/\"v1\"");
        assert!(!r.headers().contains_key("accept-ranges"));
        let (parts, b) = r.into_parts();
        let bytes = http_body_util::BodyExt::collect(b)
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(
            parts.headers["content-length"],
            bytes.len().to_string().as_str()
        );
        assert!(bytes.len() < body.len());
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_end(&mut out)
            .expect("gzip");
        assert_eq!(out, body);
        let after = c.bytes();
        assert_eq!(
            after,
            before + bytes.len() as u64,
            "the encoded body is counted"
        );
        // Again: memoized, not counted twice.
        let _ = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert_eq!(c.bytes(), after);
        // Conditional requests match the strong or the weak form.
        for inm in ["\"v1\"", "W/\"v1\""] {
            let r = e
                .respond_encoded(
                    &c,
                    &k,
                    &hm(&[("if-none-match", inm)]),
                    false,
                    "HIT",
                    true,
                    Some(Coding::Gzip),
                )
                .await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED, "{inm}");
        }
        // HEAD gets no encoded body; small bodies are never encoded.
        let r = e
            .respond_encoded(&c, &k, &hm(&[]), true, "HIT", true, Some(Coding::Gzip))
            .await;
        assert!(!r.headers().contains_key("content-encoding"));
        let small = key("t", "r", "h", false, "/s", None);
        c.insert(
            &small,
            &hm(&[]),
            StatusCode::OK,
            compressible_headers(),
            html(2),
            fresh60(),
            &t,
            true,
        );
        let Found::Fresh(se) = c.lookup(&small, &hm(&[])) else {
            panic!("hit")
        };
        let r = se
            .respond_encoded(&c, &small, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert!(!r.headers().contains_key("content-encoding"));
        // Removal subtracts the whole weight, encoded bodies included.
        let other_host = PurgeFilter::new(Some("other"), None, &["/p".into()], &[]);
        assert_eq!(c.purge("t", &other_host), 0);
        assert_eq!(
            c.purge("t", &PurgeFilter::new(Some("h"), None, &["/p".into()], &[])),
            1
        );
        assert_eq!(c.purge("t", &PurgeFilter::default()), 1, "the small one");
        assert_eq!(c.bytes(), 0);
    }

    /// A purged or replaced entry that is encoded afterwards leaks no bytes.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn encoding_an_entry_that_is_gone_is_not_counted() {
        use crate::compress::Coding;
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/p", None);
        c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            compressible_headers(),
            html(200),
            fresh60(),
            &t,
            true,
        );
        let Found::Fresh(old) = c.lookup(&k, &hm(&[])) else {
            panic!("hit")
        };
        // Replaced by a new response for the key.
        c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            compressible_headers(),
            html(300),
            fresh60(),
            &t,
            true,
        );
        let before = c.bytes();
        let r = old
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert_eq!(r.headers()["content-encoding"], "gzip", "still served");
        assert_eq!(c.bytes(), before, "but not counted");
        assert_eq!(c.purge("t", &PurgeFilter::default()), 1);
        assert_eq!(c.bytes(), 0);
        // Purged, then encoded.
        c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            compressible_headers(),
            html(200),
            fresh60(),
            &t,
            true,
        );
        let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
            panic!("hit")
        };
        c.purge("t", &PurgeFilter::default());
        let _ = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert_eq!(c.bytes(), 0);
    }

    #[test]
    fn upstream_purge_headers_are_read_with_bounds() {
        let parse = |lines: &[&str]| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append(PURGE_HEADER, HeaderValue::from_str(l).expect("value"));
            }
            PurgeItems::parse(&h)
        };
        assert_eq!(parse(&[]), None);
        let p = parse(&["post-1, /a?x=1 ,,home", "/b"]).expect("items");
        assert_eq!(
            (p.all, p.urls, p.tags),
            (
                false,
                vec!["/a?x=1".to_owned(), "/b".to_owned()],
                vec!["post-1".to_owned(), "home".to_owned()]
            )
        );
        assert!(parse(&["a, *"]).expect("items").all);
        assert!(parse(&[&"x".repeat(MAX_PURGE_HEADER)]).expect("items").all);
        assert!(
            parse(&[&"a,".repeat(MAX_PURGE_ITEMS + 1)])
                .expect("items")
                .all
        );
        assert!(!parse(&[&"a,".repeat(MAX_PURGE_ITEMS)]).expect("items").all);
        assert!(
            parse(&["/a b"]).expect("items").all,
            "unreadable URL: everything"
        );
        assert!(
            parse(&[&format!("/{}", "a".repeat(2_048))])
                .expect("items")
                .all
        );
        assert!(parse(&[""]).expect("items").is_empty());
        // Merging is a union; past the bound it is everything.
        let mut m = PurgeItems::default();
        m.merge(parse(&["a,/x"]).expect("items"));
        m.merge(parse(&["a,b,/x,/y"]).expect("items"));
        assert_eq!((m.urls.len(), m.tags.len()), (2, 2));
        let many: Vec<String> = (0..MAX_PURGE_ITEMS).map(|i| format!("t{i}")).collect();
        m.merge(parse(&[&many.join(",")]).expect("items"));
        assert!(m.all);
    }

    #[test]
    fn a_route_filter_ignores_the_device_class_and_other_routes() {
        let m = key("t", "shop", "h", false, "/a", Some(true));
        let d = key("t", "shop", "h", false, "/a", Some(false));
        let n = key("t", "shop", "h", false, "/a", None);
        let other = key("t", "shop#m", "h", false, "/a", None);
        for k in [&m, &d, &n] {
            assert_eq!(route_of(k), "shop");
        }
        assert_eq!(
            route_of(&other),
            "shop#m",
            "a route id is not a device class"
        );
        let f = PurgeFilter::new(Some("h"), None, &[], &[]).in_route("shop");
        assert!(f.hits(route_of(&m), "h", "/a", &[]));
        assert!(!f.hits(route_of(&other), "h", "/a", &[]));
        assert!(!f.hits("shop2", "h", "/a", &[]));
    }

    #[test]
    fn a_visitor_is_their_bypass_cookies_in_any_order() {
        // Without a list every cookie counts.
        let all = policy(CachePolicy::default());
        let id = |p: &Policy, c: &str| p.identity(&hm(&[("cookie", c)]));
        let a = id(&all, "a=1; b=2").expect("id");
        assert_eq!(a.len(), 32);
        assert_eq!(Some(a.clone()), id(&all, "b=2;a=1"));
        assert_eq!(Some(a.clone()), id(&all, "  b=2 ;; a=1  "));
        for other in [
            "a=1; b=3",
            "a=1",
            "a=1; b=2; c=3",
            "a=1; b=2; b=2",
            "a=1b=2",
        ] {
            assert_ne!(Some(a.clone()), id(&all, other), "{other}");
        }
        assert!(all.identity(&hm(&[])).is_none());
        assert!(id(&all, "").is_none() && id(&all, " ; ").is_none());
        // Bounded: too many cookies, or too many bytes, are nobody.
        let many: Vec<String> = (0..65).map(|i| format!("c{i}=1")).collect();
        assert!(id(&all, &many.join("; ")).is_none());
        assert!(id(&all, &format!("a={}", "x".repeat(9_000))).is_none());
        // Cookie headers of one request are one set.
        let mut two = HeaderMap::new();
        two.append(header::COOKIE, HeaderValue::from_static("a=1"));
        two.append(header::COOKIE, HeaderValue::from_static("b=2"));
        assert_eq!(all.identity(&two), Some(a));
        // With a list only its cookies make the visitor: analytics and
        // consent cookies neither split their pages nor make them one.
        let wp = policy(CachePolicy {
            preset: Some(CachePreset::Woocommerce),
            ..CachePolicy::default()
        });
        let base = id(&wp, "wordpress_logged_in_x=1").expect("id");
        assert_eq!(
            Some(base.clone()),
            id(&wp, "wordpress_logged_in_x=1; _ga=GA1.2; theme=dark")
        );
        assert_eq!(
            Some(base.clone()),
            id(&wp, "_ga=9; wordpress_logged_in_x=1")
        );
        assert_ne!(Some(base.clone()), id(&wp, "wordpress_logged_in_x=2"));
        assert_ne!(
            Some(base.clone()),
            id(&wp, "wordpress_logged_in_x=1; woocommerce_items_in_cart=1")
        );
        assert!(id(&wp, "_ga=1; theme=dark").is_none());
    }

    #[test]
    fn cookie_names_are_read_as_php_reads_them() {
        assert_eq!(
            php_cookie_name("wordpress%5Flogged_in_x"),
            "wordpress_logged_in_x"
        );
        assert_eq!(
            php_cookie_name("wordpress.logged_in_x"),
            "wordpress_logged_in_x"
        );
        assert_eq!(
            php_cookie_name("wordpress logged_in_x"),
            "wordpress_logged_in_x"
        );
        assert_eq!(
            php_cookie_name("wordpress+logged_in_x"),
            "wordpress_logged_in_x"
        );
        assert_eq!(
            php_cookie_name("wordpress[logged_in_x"),
            "wordpress_logged_in_x"
        );
        assert_eq!(
            php_cookie_name("%77ordpress_logged_in_x"),
            "wordpress_logged_in_x"
        );
        assert_eq!(php_cookie_name("%zz%4"), "%zz%4");
        // Case matters, as in PHP.
        assert_eq!(
            php_cookie_name("WordPress_Logged_In_x"),
            "WordPress_Logged_In_x"
        );
        let p = policy(CachePolicy {
            preset: Some(CachePreset::Wordpress),
            ..CachePolicy::default()
        });
        for c in [
            "wordpress%5Flogged_in_x=1",
            "wordpress.logged_in_x=1",
            "wordpress%2Elogged_in_x=1",
            "%77ordpress_sec_x=1",
        ] {
            assert!(!p.admits(&get("/p", &[("cookie", c)])), "{c}");
        }
        assert!(p.admits(&get("/p", &[("cookie", "Wordpress_logged_in_x=1")])));
    }

    #[test]
    fn private_keys_read_back_like_shared_ones() {
        let shared = key("t", "r", "H.test", false, "/a?x=1", Some(true));
        let own = private_key("t", "r", "H.test", false, "/a?x=1", Some(true), "abc");
        assert_ne!(shared, own);
        assert_ne!(
            own,
            private_key("t", "r", "H.test", false, "/a?x=1", Some(true), "abd")
        );
        assert_ne!(
            own,
            private_key("t", "r", "H.test", false, "/a?x=1", Some(false), "abc")
        );
        for k in [&shared, &own] {
            assert_eq!(route_of(k), "r");
            assert_eq!(host_of(k), "h.test");
            assert_eq!(path_of(k), "/a?x=1");
        }
        assert_eq!((ident_of(&shared), ident_of(&own)), (None, Some("abc")));
        assert!(is_private(&own) && !is_private(&shared));
        // A route filter finds private entries of the route.
        assert!(
            PurgeFilter::default()
                .in_route("r")
                .hits(route_of(&own), "h.test", "/a", &[])
        );
    }

    #[test]
    fn private_freshness_needs_the_header_and_a_clean_200() {
        let p = policy(CachePolicy {
            private: true,
            private_max_ttl_seconds: 120,
            ..CachePolicy::default()
        });
        let ok = |pairs: &[(&'static str, &str)]| p.private_freshness(StatusCode::OK, &hm(pairs));
        let ctl = ("x-ployrix-cache-control", "private, max-age=60");
        let f = ok(&[ctl]).expect("fresh");
        assert_eq!(
            (f.ttl, f.swr, f.sie),
            (Duration::from_secs(60), Duration::ZERO, Duration::ZERO)
        );
        // Capped by the route; the page's own cache headers do not matter.
        assert_eq!(
            ok(&[
                ("x-ployrix-cache-control", "private, max-age=9000"),
                ("cache-control", "no-store")
            ])
            .map(|f| f.ttl),
            Some(Duration::from_secs(120))
        );
        for bad in [
            vec![],
            vec![("x-ployrix-cache-control", "max-age=60")],
            vec![("x-ployrix-cache-control", "private")],
            vec![("x-ployrix-cache-control", "private, max-age=0")],
            vec![("x-ployrix-cache-control", "private, max-age=x")],
            vec![("x-ployrix-cache-control", "public, max-age=60")],
            vec![ctl, ("set-cookie", "a=b")],
            vec![ctl, ("vary", "*")],
        ] {
            assert_eq!(ok(&bad), None, "{bad:?}");
        }
        assert_eq!(
            p.private_freshness(StatusCode::NOT_FOUND, &hm(&[ctl])),
            None
        );
        assert_eq!(
            p.private_freshness(StatusCode::MOVED_PERMANENTLY, &hm(&[ctl])),
            None
        );
        // Off: nothing is private, header or not.
        let off = policy(CachePolicy::default());
        assert_eq!(off.private_freshness(StatusCode::OK, &hm(&[ctl])), None);
    }

    #[test]
    fn only_requests_kept_out_by_a_cookie_are_private_candidates() {
        let p = policy(CachePolicy {
            preset: Some(CachePreset::Woocommerce),
            private: true,
            ..CachePolicy::default()
        });
        let logged = ("cookie", "wordpress_logged_in_x=1");
        assert!(p.private_eligible(&get("/p", &[logged])) && !p.admits(&get("/p", &[logged])));
        // Not kept out by a cookie: shared, not private.
        assert!(p.admits(&get("/p", &[])) && !p.private_eligible(&get("/p", &[])));
        assert!(p.admits(&get("/p", &[("cookie", "theme=dark")])));
        assert!(!p.private_eligible(&get("/p", &[("cookie", "theme=dark")])));
        // Paths, query, credentials, ranges and methods are never private.
        for (uri, extra) in [
            ("/cart/", None),
            ("//wp-admin", None),
            ("/%77p-admin", None),
            ("/wp-login.php", None),
            ("/wp-json/x", None),
            ("/p?add-to-cart=1", None),
            ("/p", Some(("authorization", "x"))),
            ("/p", Some(("range", "bytes=0-1"))),
        ] {
            let mut h = vec![logged];
            h.extend(extra);
            assert!(!p.private_eligible(&get(uri, &h)), "{uri}");
        }
        let mut post = get("/p", &[logged]);
        *post.method_mut() = Method::POST;
        assert!(!p.private_eligible(&post));
        // The tier off: never.
        let off = policy(CachePolicy {
            preset: Some(CachePreset::Woocommerce),
            ..CachePolicy::default()
        });
        assert!(!off.private_eligible(&get("/p", &[logged])));
    }

    #[test]
    fn a_visitors_pages_are_counted_found_and_capped_per_identity() {
        let cache = Cache::default();
        cache.configure(&CacheSettings {
            memory_bytes: 8 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            disk: None,
        });
        let tenant: Arc<str> = "t".into();
        let fresh = fresh60();
        let put = |ident: &str, path: &str| {
            let k = private_key("t", "r", "h", false, path, None, ident);
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
            assert!(cache.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                h,
                Bytes::from_static(b"x"),
                fresh,
                &tenant,
                false
            ));
            k
        };
        let held = |ident: &str, path: &str| {
            let k = private_key("t", "r", "h", false, path, None, ident);
            matches!(cache.lookup(&k, &hm(&[])), Found::Fresh(_))
        };
        for i in 0..40 {
            put("me", &format!("/{i}"));
        }
        put("you", "/0");
        assert!((0..8).all(|i| !held("me", &format!("/{i}"))));
        assert!((8..40).all(|i| held("me", &format!("/{i}"))));
        assert!(held("you", "/0"));
        // A purge of one visitor leaves the other, and the bytes add up.
        assert_eq!(cache.purge_private("t", "r", "h", "me"), 32);
        assert!(held("you", "/0") && !held("me", "/20"));
        assert_eq!(cache.purge_private("t", "other", "h", "you"), 0);
        assert_eq!(cache.purge_private("t2", "r", "h", "you"), 0);
        assert_eq!(cache.purge_private("t", "r", "h", "you"), 1);
        assert_eq!(cache.bytes(), 0);
    }

    #[test]
    fn listed_paths_are_shared_unique_scoped_and_without_queries() {
        let cache = Cache::default();
        cache.configure(&CacheSettings {
            memory_bytes: 8 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            disk: None,
        });
        let fresh = fresh60();
        let put = |tenant: &str, host: &str, target: &str, ident: Option<&str>| {
            let k = match ident {
                Some(i) => private_key(tenant, "r", host, false, target, None, i),
                None => key(tenant, "r", host, false, target, None),
            };
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
            let t: Arc<str> = tenant.into();
            assert!(cache.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                h,
                Bytes::from_static(b"x"),
                fresh,
                &t,
                false
            ));
        };
        put("t", "h.test", "/a?token=secret", None);
        put("t", "h.test", "/a?other=1", None);
        put("t", "h.test", "/blog/one", None);
        put("t", "h.test", "/blog/two", None);
        put("t", "h.test", "/me", Some("visitor"));
        put("t", "other.test", "/elsewhere", None);
        put("t2", "h.test", "/theirs", None);
        // Most recently stored first; a path once; no query; no private page.
        assert_eq!(
            cache.paths("t", "H.test:443", "/", 20),
            ["/blog/two", "/blog/one", "/a"]
        );
        assert_eq!(
            cache.paths("t", "h.test", "/blog/", 20),
            ["/blog/two", "/blog/one"]
        );
        assert_eq!(
            cache.paths("t", "h.test", "/", 2),
            ["/blog/two", "/blog/one"]
        );
        assert!(cache.paths("t", "h.test", "/me", 20).is_empty());
        assert!(cache.paths("t", "h.test", "/theirs", 20).is_empty());
        assert_eq!(cache.paths("t2", "h.test", "/", 20), ["/theirs"]);
        assert!(cache.paths("nobody", "h.test", "/", 20).is_empty());
        assert!(cache.paths("t", "unknown.test", "/", 20).is_empty());
    }

    #[test]
    fn a_response_asking_for_the_private_tier_is_never_shared() {
        let p = policy(CachePolicy::default());
        let ok = hm(&[("cache-control", "max-age=60")]);
        assert!(storable(&p, StatusCode::OK, &ok).is_some());
        let asking = hm(&[
            ("cache-control", "max-age=60"),
            ("x-ployrix-cache-control", "private, max-age=60"),
        ]);
        assert_eq!(storable(&p, StatusCode::OK, &asking), None);
    }

    #[test]
    fn purges_bump_the_generation_of_their_route_only() {
        let c = Cache::default();
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let (a0, b0, o0) = (
            c.generation("t", "a"),
            c.generation("t", "b"),
            c.generation("other", "a"),
        );
        let route = |r: &str| PurgeFilter::default().in_route(r);
        for _ in 0..5 {
            c.purge("t", &route("a"));
        }
        assert_ne!(c.generation("t", "a"), a0);
        assert_eq!(
            (c.generation("t", "b"), c.generation("other", "a")),
            (b0, o0)
        );
        // A purge of the whole tenant reaches all its routes, not others'.
        let a1 = c.generation("t", "a");
        c.purge("t", &PurgeFilter::default());
        assert_ne!(c.generation("t", "a"), a1);
        assert_ne!(c.generation("t", "b"), b0);
        assert_eq!(c.generation("other", "a"), o0);
        // A visitor's sign-out bumps its route only, and only if it removed.
        let before = c.generation("t", "b");
        assert_eq!(c.purge_private("t", "b", "h", "nobody"), 0);
        assert_eq!(c.generation("t", "b"), before);
        let k = private_key("t", "b", "h", false, "/x", None, "me");
        assert!(c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            hm(&[]),
            Bytes::from_static(b"x"),
            fresh60(),
            &t,
            false
        ));
        let other_gen = c.generation("t", "a");
        assert_eq!(c.purge_private("t", "b", "h", "me"), 1);
        assert_ne!(c.generation("t", "b"), before);
        assert_eq!(c.generation("t", "a"), other_gen);
    }

    #[test]
    fn a_fill_that_began_before_a_purge_of_its_route_is_not_stored() {
        let c = Cache::default();
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/p", None);
        let put = |epoch: u64| {
            c.insert_checked(
                &k,
                &hm(&[]),
                StatusCode::OK,
                hm(&[]),
                Bytes::from_static(b"x"),
                fresh60(),
                &t,
                false,
                epoch,
                Duration::ZERO,
            )
        };
        let g = c.generation("t", "r");
        c.purge("t", &PurgeFilter::default().in_route("other"));
        assert!(put(g).is_some(), "another route's purge does not matter");
        let g = c.generation("t", "r");
        c.purge("t", &PurgeFilter::default().in_route("r"));
        assert!(put(g).is_none());
        assert!(matches!(c.lookup(&k, &hm(&[])), Found::Miss));
    }

    #[test]
    fn scans_are_bounded_per_route_per_map_and_overall() {
        let c = Cache::default();
        // Per route.
        let took = (0..20).filter(|_| c.take_scan("t", "r")).count();
        assert_eq!(took, PURGE_SCANS_PER_SECOND as usize);
        // A full map of routes: new ones wait.
        let c = Cache::default();
        {
            let mut m = c.purge_rate.lock().expect("lock");
            for i in 0..MAX_PURGE_ROUTES {
                m.insert(format!("t\0r{i}").into(), (Instant::now(), 1));
            }
        }
        assert!(!c.take_scan("t", "new"), "full map: deferred");
        assert!(c.take_scan("t", "r1"), "a known route still scans");
        // All routes together.
        let c = Cache::default();
        let took = (0..200)
            .filter(|i| c.take_scan("t", &format!("r{i}")))
            .count();
        assert_eq!(took, GLOBAL_PURGE_SCANS_PER_SECOND as usize);
    }

    /// A response that asks for a purge of `tag` on `host`.
    fn ask_purge(c: &Arc<Cache>, route: &str, host: &str, m: &Arc<crate::metrics::Metrics>) {
        let mut h = hm(&[("x-ployrix-cache-purge", "post-1")]);
        c.upstream_purge("t", route, host, None, false, &mut h, m);
        assert!(!h.contains_key(PURGE_HEADER));
    }

    #[tokio::test]
    async fn a_full_purge_queue_widens_to_the_route_and_never_scans_on_the_request() {
        let c = Arc::new(small_cache());
        let m = Arc::new(crate::metrics::Metrics::new());
        let other: Arc<str> = key("t", "r", "other.test", false, "/kept-until-the-run", None);
        put(&c, &other, "");
        // The route's budget for this second is spent.
        while c.take_scan("t", "r") {}
        // Hosts of a wildcard route, chosen by clients, fill the queue.
        for i in 0..MAX_PURGE_ROUTES {
            ask_purge(&c, "r", &format!("h{i}.test"), &m);
        }
        let scans = c.generation("t", "r");
        assert_eq!(c.pending.lock().unwrap().map.len(), MAX_PURGE_ROUTES);
        for i in 0..50 {
            ask_purge(&c, "r", &format!("late{i}.test"), &m);
        }
        assert_eq!(
            c.generation("t", "r"),
            scans,
            "no scan ran on the request path"
        );
        {
            let p = c.pending.lock().unwrap();
            assert!(p.map.is_empty(), "the route's waiting purges were merged");
            assert_eq!(p.routes.len(), 1);
        }
        assert!(matches!(c.lookup(&other, &hm(&[])), Found::Fresh(_)));
        // The background run purges the whole route.
        c.flush_pending(&m);
        assert!(matches!(c.lookup(&other, &hm(&[])), Found::Miss));
        assert!(c.pending.lock().unwrap().routes.is_empty());
    }

    #[tokio::test]
    async fn a_purge_nothing_can_hold_is_dropped_not_run() {
        let c = Arc::new(small_cache());
        let m = Arc::new(crate::metrics::Metrics::new());
        while c.take_scan("t", "r") {}
        {
            let mut p = c.pending.lock().unwrap();
            // Another run is due already.
            p.flusher = true;
            for i in 0..MAX_PURGE_ROUTES {
                p.map.insert(
                    ("t".into(), format!("r{i}").into(), "h".into()),
                    PurgeItems::everything(),
                );
                p.routes.insert(("t".into(), format!("w{i}").into()));
            }
        }
        let scans = c.generation("t", "r");
        ask_purge(&c, "r", "h.test", &m);
        assert_eq!(c.generation("t", "r"), scans, "no scan ran");
        let p = c.pending.lock().unwrap();
        assert_eq!(
            (p.map.len(), p.routes.len()),
            (MAX_PURGE_ROUTES, MAX_PURGE_ROUTES),
            "the queue did not grow"
        );
    }

    #[test]
    fn a_private_page_is_gone_when_its_freshness_ends() {
        let c = Cache::default();
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let short = Freshness {
            ttl: Duration::from_millis(30),
            swr: Duration::from_secs(30),
            sie: Duration::from_secs(30),
        };
        let own = private_key("t", "r", "h", false, "/p", None, "me");
        let shared = key("t", "r", "h", false, "/p", None);
        for k in [&own, &shared] {
            assert!(c.insert(
                k,
                &hm(&[]),
                StatusCode::OK,
                hm(&[("etag", "\"e\"")]),
                Bytes::from_static(b"x"),
                short,
                &t,
                false
            ));
        }
        assert!(matches!(c.lookup(&own, &hm(&[])), Found::Fresh(_)));
        std::thread::sleep(Duration::from_millis(60));
        // The shared page may be served stale; the visitor's never is, nor
        // kept for revalidation.
        assert!(matches!(
            c.lookup(&shared, &hm(&[])),
            Found::StaleWhileRevalidate(_)
        ));
        assert!(matches!(c.lookup(&own, &hm(&[])), Found::Miss));
        let before = c.bytes();
        assert!(matches!(c.lookup(&own, &hm(&[])), Found::Miss));
        assert_eq!(c.bytes(), before);
        c.purge("t", &PurgeFilter::default());
        assert_eq!(c.bytes(), 0);
    }

    #[test]
    fn the_request_headers_a_variant_varies_on_are_counted() {
        let c = Cache::default();
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let bytes = |lang: &str| {
            let c = Cache::default();
            c.configure(&CacheSettings::default());
            let k = key("t", "r", "h", false, "/p", None);
            let h = hm(&[("vary", "accept-language")]);
            c.insert(
                &k,
                &hm(&[("accept-language", lang)]),
                StatusCode::OK,
                h,
                Bytes::from_static(b"x"),
                fresh60(),
                &t,
                false,
            );
            c.bytes()
        };
        assert!(bytes(&"x".repeat(1_000)) >= bytes("x") + 900);
    }

    #[test]
    fn visitors_per_shard_and_pages_per_visitor_are_bounded() {
        let c = Cache::default();
        c.configure(&CacheSettings {
            memory_bytes: 64 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            disk: None,
        });
        let t: Arc<str> = "t".into();
        let put = |id: &str| {
            let k = private_key("t", "r", "h", false, "/p", None, id);
            c.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                hm(&[]),
                Bytes::from_static(b"x"),
                fresh60(),
                &t,
                false,
            );
            k
        };
        let keys: Vec<_> = (0..5_000).map(|i| put(&format!("id{i:05}"))).collect();
        let held = keys
            .iter()
            .filter(|k| matches!(c.lookup(k, &hm(&[])), Found::Fresh(_)))
            .count();
        assert!(held <= MAX_PRIVATE_IDENTITIES_PER_SHARD * SHARDS, "{held}");
        assert!(held >= MAX_PRIVATE_IDENTITIES_PER_SHARD, "{held}");
        // The newest visitor is held; the oldest went.
        assert!(matches!(c.lookup(&keys[4_999], &hm(&[])), Found::Fresh(_)));
        assert!(matches!(c.lookup(&keys[0], &hm(&[])), Found::Miss));
    }

    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn encoding_is_skipped_when_the_blocking_threads_are_taken() {
        use crate::compress::Coding;
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        c.set_blocking_limit(1);
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/p", None);
        assert!(c.insert(
            &k,
            &hm(&[]),
            StatusCode::OK,
            compressible_headers(),
            html(200),
            fresh60(),
            &t,
            true
        ));
        let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
            panic!("hit")
        };
        let held = c.blocking_permit().expect("one permit");
        let r = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert!(
            !r.headers().contains_key("content-encoding"),
            "identity while busy"
        );
        drop(held);
        let r = e
            .respond_encoded(&c, &k, &hm(&[]), false, "HIT", true, Some(Coding::Gzip))
            .await;
        assert_eq!(r.headers()["content-encoding"], "gzip");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_disk_read_is_a_miss_when_the_blocking_threads_are_taken() {
        let dir = std::env::temp_dir().join(format!("ployrix-gw-blocking-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let settings = CacheSettings {
            memory_bytes: 16 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            disk: Some(ployrix_gateway_config::DiskCache {
                path: dir.clone(),
                max_bytes: 16 * 1024 * 1024,
            }),
        };
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/p", None);
        {
            let c = Cache::default();
            c.configure(&settings);
            assert!(c.insert(
                &k,
                &hm(&[]),
                StatusCode::OK,
                hm(&[]),
                Bytes::from_static(b"on disk"),
                fresh60(),
                &t,
                false
            ));
            // The record is on disk when its file is complete: no `.tmp`
            // is left.
            let on_disk = || {
                let names: Vec<_> = std::fs::read_dir(&dir)
                    .map(|d| d.flatten().map(|e| e.file_name()).collect())
                    .unwrap_or_default();
                names.iter().any(|n| n.to_string_lossy().ends_with(".c"))
                    && !names.iter().any(|n| n.to_string_lossy().ends_with(".tmp"))
            };
            for _ in 0..500 {
                if on_disk() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(on_disk(), "the record was written");
        }
        let c = Cache::default();
        c.configure(&settings);
        // The index is complete when the scan has inserted the record
        // (it does so under one lock).
        for _ in 0..500 {
            if c.disk_bytes().unwrap_or(0) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(c.disk_bytes().unwrap_or(0) > 0, "the record was indexed");
        c.set_blocking_limit(1);
        let held = c.blocking_permit().expect("one permit");
        assert!(matches!(c.find(&k, &hm(&[])).await, Found::Miss));
        drop(held);
        assert!(matches!(c.find(&k, &hm(&[])).await, Found::Fresh(_)));
        let wanted_again = || {
            let shard = c.shard(&k).lock().expect("shard");
            shard.groups.get(&k).expect("in memory").place.0
        };
        assert!(!wanted_again(), "one request, one read from the disk");
        assert!(matches!(c.find(&k, &hm(&[])).await, Found::Fresh(_)));
        assert!(wanted_again());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A slow reader's page is as old as its answer, and never takes the
    /// place of a newer one.
    #[tokio::test]
    async fn an_answer_read_slowly_is_stored_with_its_age_or_not_at_all() {
        use http_body_util::BodyExt;
        let c = Arc::new(Cache::default());
        c.configure(&CacheSettings::default());
        let t: Arc<str> = "t".into();
        let k = key("t", "r", "h", false, "/p", None);
        let begun = |guard, text: &'static str| {
            let pending = Pending {
                cache: c.clone(),
                key: k.clone(),
                tenant: t.clone(),
                req: hm(&[]),
                fresh: fresh60(),
                guard,
                generation: c.generation(&t, "r"),
                identity: false,
            };
            let body = crate::client::full(text);
            fill(Response::new(body), Some(pending), "MISS").into_body()
        };
        let stored = || match c.lookup(&k, &hm(&[])) {
            Found::Fresh(e) => Some((e.body.clone(), e.age())),
            _ => None,
        };
        let pause = Duration::from_millis(60);

        // Another one took over. What the first got is there as soon as it
        // has it: were it thrown away, a page that is asked for all the
        // time would never be stored.
        let guard = c.begin(&k).expect("the first");
        let first = guard.fetch.clone();
        let slow = begun(Some(guard), "first");
        let second = c.take_over(&k, &first).expect("in its place");
        tokio::time::sleep(pause).await;
        let quick = begun(Some(second), "second");
        slow.collect().await.expect("body");
        assert_eq!(stored().expect("stored").0, "first");
        tokio::time::sleep(pause).await;
        let third = begun(None, "third");
        third.collect().await.expect("body");
        assert_eq!(stored().expect("stored").0, "third");
        // The second began before the third: too late.
        quick.collect().await.expect("body");
        assert_eq!(stored().expect("stored").0, "third");

        c.remove(&k);
        let slow = begun(None, "alone");
        tokio::time::sleep(pause).await;
        slow.collect().await.expect("body");
        let (body, age) = stored().expect("stored");
        assert!(body == "alone" && age >= pause, "{age:?}");
    }

    /// Who cannot store the answer does not take the place of the one who
    /// fetches it.
    #[tokio::test]
    async fn a_head_request_never_takes_a_fetch_over() {
        let c = Arc::new(Cache::default());
        let k = key("t", "r", "h", false, "/p", None);
        let guard = c.begin(&k).expect("the first");
        let fetch = guard.fetch.clone();
        fetch.with_client.store(true, Ordering::Release);
        let head = c.wait(&k, fetch.clone(), false);
        let head = tokio::time::timeout(CLIENT_LOOK * 20, head).await;
        assert!(matches!(
            head.expect("does not wait for a slow reader"),
            Waited::Alone
        ));
        assert!(c.is_running(&k, &fetch), "the place is untouched");
        assert!(matches!(c.wait(&k, fetch, true).await, Waited::Ours(_)));
    }

    fn small_cache() -> Cache {
        let c = Cache::default();
        c.configure(&CacheSettings {
            memory_bytes: 8 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            disk: None,
        });
        c
    }

    fn put(c: &Cache, key: &Arc<str>, tags: &str) {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        if !tags.is_empty() {
            h.insert(TAGS_HEADER, HeaderValue::from_str(tags).expect("tags"));
        }
        assert!(c.insert(
            key,
            &hm(&[]),
            StatusCode::OK,
            h,
            Bytes::from_static(b"x"),
            fresh60(),
            &"t".into(),
            false
        ));
    }

    /// Stores an answer that is `age` seconds old; whether it was kept.
    fn answered(
        c: &Cache,
        asked: &[(&'static str, &str)],
        h: HeaderMap,
        body: &str,
        age: u64,
    ) -> bool {
        c.insert_at(
            &key("t", "r", "h", false, "/p", None),
            &hm(asked),
            StatusCode::OK,
            h,
            Bytes::copy_from_slice(body.as_bytes()),
            fresh60(),
            &"t".into(),
            Duration::from_secs(age),
            true,
            false,
        )
    }

    /// What a client gets of the page [`answered`] stores.
    fn found(c: &Cache, asked: &[(&'static str, &str)]) -> Option<String> {
        match c.lookup(&key("t", "r", "h", false, "/p", None), &hm(asked)) {
            Found::Fresh(e) => Some(String::from_utf8_lossy(&e.body).into_owned()),
            _ => None,
        }
    }

    #[cfg(feature = "compression")]
    fn coded(coding: &str) -> HeaderMap {
        let mut h = hm(&[("vary", "Accept-Encoding")]);
        if !coding.is_empty() {
            h.insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_str(coding).expect("value"),
            );
        }
        h
    }

    /// What the application chose for one client it chooses for those who
    /// take less as well, not for those who take more.
    #[cfg(feature = "compression")]
    #[test]
    fn an_answer_is_for_all_who_would_have_been_given_it() {
        let all = [("accept-encoding", "gzip, br, zstd")];
        let two = [("accept-encoding", "gzip, br")];
        let gzip = [("accept-encoding", "gzip")];
        let c = small_cache();
        assert!(answered(&c, &two, coded("br"), "br", 0));
        assert_eq!(found(&c, &two).as_deref(), Some("br"));
        assert_eq!(
            found(&c, &[("accept-encoding", "br")]).as_deref(),
            Some("br")
        );
        for other in [&all[..], &gzip, &[]] {
            assert_eq!(found(&c, other), None, "{other:?}");
        }
        // The same coding for one who takes more: one answer for both.
        assert!(answered(&c, &all, coded("br"), "br 2", 0));
        for one in [&all[..], &two] {
            assert_eq!(found(&c, one).as_deref(), Some("br 2"), "{one:?}");
        }
        // And back: the newer one is for all who had the older.
        assert!(answered(&c, &two, coded("br"), "br 3", 0));
        assert_eq!(found(&c, &all).as_deref(), Some("br 3"));
        // Another coding takes over whom it is for, and nobody else.
        assert!(answered(&c, &two, coded("gzip"), "gz", 0));
        for one in [&two[..], &gzip] {
            assert_eq!(found(&c, one).as_deref(), Some("gz"), "{one:?}");
        }
        assert_eq!(found(&c, &all).as_deref(), Some("br 3"));
        // Uncompressed for one who takes everything: for everybody.
        assert!(answered(&c, &all, coded(""), "plain", 0));
        for one in [&all[..], &two, &gzip, &[]] {
            assert_eq!(found(&c, one).as_deref(), Some("plain"), "{one:?}");
        }
        let one = c.shard(&key("t", "r", "h", false, "/p", None)).lock();
        let one = one.expect("lock");
        assert_eq!(
            one.groups.values().map(|g| g.variants.len()).sum::<usize>(),
            1
        );
        let weight = |g: &Group| g.variants.iter().map(|e| e.weight()).sum::<u64>();
        assert_eq!(one.bytes, one.groups.values().map(weight).sum::<u64>());
    }

    /// One that was read slowly, or from the disk.
    #[cfg(feature = "compression")]
    #[test]
    fn an_older_answer_takes_nobody_from_a_newer() {
        let all = [("accept-encoding", "gzip, br, zstd")];
        let two = [("accept-encoding", "gzip, br")];
        let gzip = [("accept-encoding", "gzip")];
        let c = small_cache();
        assert!(answered(&c, &two, coded("br"), "new", 0));
        assert!(!answered(&c, &two, coded("gzip"), "old", 9));
        assert_eq!(found(&c, &two).as_deref(), Some("new"));
        // The same coding for others: the newer one is for them as well.
        assert!(!answered(&c, &all, coded("br"), "old", 9));
        assert_eq!(found(&c, &all).as_deref(), Some("new"));
        // Another: for those only who have no newer one.
        let c = small_cache();
        assert!(answered(&c, &two, coded("br"), "new", 0));
        assert!(answered(&c, &all, coded("gzip"), "old", 9));
        for one in [&all[..], &gzip] {
            assert_eq!(found(&c, one).as_deref(), Some("old"), "{one:?}");
        }
        assert_eq!(found(&c, &two).as_deref(), Some("new"));
    }

    /// A client can name anything in a header that answers vary by: what
    /// others ask for goes last.
    #[test]
    fn what_is_asked_for_outlives_what_is_not() {
        let c = small_cache();
        let vary = || hm(&[("vary", "X-Lang")]);
        assert!(answered(&c, &[("x-lang", "en")], vary(), "en", 0));
        for n in 0..100 {
            let lang = format!("x{n}");
            assert!(answered(&c, &[("x-lang", &lang)], vary(), &lang, 0));
            assert_eq!(found(&c, &[("x-lang", "en")]).as_deref(), Some("en"), "{n}");
        }
        assert_eq!(found(&c, &[("x-lang", "x0")]), None);
        assert_eq!(found(&c, &[("x-lang", "x99")]).as_deref(), Some("x99"));
        // An application that begins to vary: the newer answer is meant.
        let c = small_cache();
        assert!(answered(&c, &[], hm(&[]), "for all", 5));
        assert!(answered(&c, &[("x-lang", "en")], vary(), "en", 0));
        for _ in 0..3 {
            assert_eq!(found(&c, &[("x-lang", "de")]).as_deref(), Some("for all"));
            assert_eq!(found(&c, &[("x-lang", "en")]).as_deref(), Some("en"));
        }
    }

    #[test]
    fn paused_admission_stores_nothing_new() {
        let c = small_cache();
        let kept = key("t", "r", "h", false, "/kept", None);
        put(&c, &kept, "");
        c.pause_admission(true);
        assert!(c.admission_paused());
        let new = key("t", "r", "h", false, "/new", None);
        let stored = c.insert(
            &new,
            &hm(&[]),
            StatusCode::OK,
            HeaderMap::new(),
            Bytes::from_static(b"x"),
            fresh60(),
            &"t".into(),
            false,
        );
        assert!(!stored, "stored under memory pressure");
        c.pause_admission(false);
        put(&c, &new, "");
    }

    #[test]
    fn a_soft_purge_marks_shared_pages_and_removes_private_ones() {
        let c = small_cache();
        let shared = key("t", "r", "h", false, "/a", None);
        let mine = private_key("t", "r", "h", false, "/a", None, "me");
        let other = key("t", "r", "h", false, "/b", None);
        put(&c, &shared, "post-1");
        put(&c, &mine, "post-1");
        put(&c, &other, "post-2");
        let before = c.generation("t", "r");
        let (n, jobs) = c.scan("t", &filter_tag("post-1"), true);
        assert_eq!(n, 2);
        assert_ne!(
            before,
            c.generation("t", "r"),
            "fills in flight are dropped"
        );
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            (&*jobs[0].key, jobs[0].host(), jobs[0].target()),
            (&*shared, "h", "/a")
        );
        // The shared page is still there, stale; the visitor's is gone.
        assert!(matches!(
            c.lookup(&shared, &hm(&[])),
            Found::StaleWhileRevalidate(e) if e.is_soft()
        ));
        assert!(matches!(c.lookup(&mine, &hm(&[])), Found::Miss));
        assert!(matches!(c.lookup(&other, &hm(&[])), Found::Fresh(_)));
        // A hard purge of the same removes it.
        assert_eq!(c.purge("t", &filter_tag("post-1")), 1);
        assert!(matches!(c.lookup(&shared, &hm(&[])), Found::Miss));
    }

    fn filter_tag(t: &str) -> PurgeFilter {
        PurgeFilter {
            tags: vec![t.to_owned()],
            ..PurgeFilter::default()
        }
    }

    #[test]
    fn a_page_stored_again_is_fresh() {
        let c = small_cache();
        let k = key("t", "r", "h", false, "/a", None);
        put(&c, &k, "");
        c.purge_soft("t", &PurgeFilter::default());
        assert!(matches!(
            c.lookup(&k, &hm(&[])),
            Found::StaleWhileRevalidate(_)
        ));
        put(&c, &k, "");
        assert!(matches!(c.lookup(&k, &hm(&[])), Found::Fresh(e) if !e.is_soft()));
    }

    #[test]
    fn user_tags_everything_and_the_private_item_are_never_soft() {
        let c = small_cache();
        let items = |s: &str| {
            let mut h = HeaderMap::new();
            h.insert(PURGE_HEADER, HeaderValue::from_str(s).expect("v"));
            PurgeItems::parse(&h).expect("items")
        };
        assert!(is_user_tag("user-12") && !is_user_tag("user-") && !is_user_tag("user-1a"));
        assert!(!is_user_tag("post-12") && !is_user_tag("xuser-1"));
        // Soft only when every merged request was.
        let mut a = items("/a");
        a.soft = true;
        let mut b = items("/b");
        b.soft = true;
        a.merge(b);
        assert!(a.soft);
        a.merge(items("/c"));
        assert!(!a.soft);
        let mut a = items("/a");
        a.soft = true;
        a.merge(items("*"));
        assert!(a.all && !a.soft);
        // `user-7` removes the page that carries it; `post-1` marks.
        let u = key("t", "r", "h", false, "/u", None);
        let p = key("t", "r", "h", false, "/p", None);
        put(&c, &u, "user-7");
        put(&c, &p, "post-1");
        let mut i = items("user-7,post-1");
        i.soft = true;
        c.run_items("t", "r", "h", &i);
        assert!(matches!(c.lookup(&u, &hm(&[])), Found::Miss));
        assert!(matches!(
            c.lookup(&p, &hm(&[])),
            Found::StaleWhileRevalidate(_)
        ));
    }

    #[test]
    fn refresh_queues_are_bounded_and_run_two_at_a_time_per_route() {
        let c = small_cache();
        for i in 0..320 {
            put(&c, &key("t", "r", "h", false, &format!("/{i}"), None), "");
        }
        put(&c, &key("t", "q", "h", false, "/x", None), "");
        // 64 per purge, 5 purges of other pages: 320 queued, 256 kept (a
        // page already queued is not queued again).
        for round in 0..5 {
            let urls: Vec<String> = (round * 64..(round + 1) * 64)
                .map(|i| format!("/{i}"))
                .collect();
            let f = PurgeFilter::new(Some("h"), None, &urls, &[]).in_route("r");
            let (_, jobs) = c.scan("t", &f, true);
            assert_eq!(jobs.len(), MAX_SOFT_REFRESH);
            // The same pages again: not queued again.
            assert!(c.scan("t", &f, true).1.is_empty());
            c.queue_refresh(jobs);
        }
        let (_, other) = c.scan(
            "t",
            &PurgeFilter {
                route: Some("q".into()),
                ..PurgeFilter::default()
            },
            true,
        );
        c.queue_refresh(other);
        // Two per route at a time; another route is not held up.
        let a = c.next_refresh().expect("one");
        let b = c.next_refresh().expect("two");
        let q = c.next_refresh().expect("the other route");
        assert!(
            c.next_refresh().is_none(),
            "two running on r, q's queue is empty"
        );
        assert_eq!(&*q.1.route, if &*a.1.route == "r" { "q" } else { "r" });
        c.refresh_done(&a.0);
        c.refresh_done(&b.0);
        c.refresh_done(&q.0);
        let mut n = 3;
        while let Some((rk, _)) = c.next_refresh() {
            n += 1;
            c.refresh_done(&rk);
        }
        assert_eq!(n, 256 + 1, "the oldest were dropped past 256");
    }

    #[test]
    fn warm_requests_are_collected_limited_and_never_widen() {
        let c = small_cache();
        c.set_rewarm_gap(Duration::from_secs(3_600));
        c.request_warm("t", Some("r"), None);
        // The same scope again within the gap: dropped, and counted.
        c.request_warm("t", Some("r"), None);
        c.request_warm("t", Some("r"), Some("h"));
        c.request_warm("t2", None, None);
        let mut got = c.take_warm_requests();
        got.sort();
        assert_eq!(got.len(), 3);
        assert!(c.take_warm_requests().is_empty());
        assert_eq!(c.take_warm_dropped(), 1);
        // One tenant's requests are limited; others are not affected.
        for i in 0..REWARMS_PER_TENANT * 2 {
            c.request_warm("busy", Some(&format!("r{i}")), None);
        }
        assert_eq!(c.take_warm_requests().len(), REWARMS_PER_TENANT as usize);
        assert_eq!(c.take_warm_dropped(), u64::from(REWARMS_PER_TENANT));
        c.request_warm("other", Some("r"), None);
        assert_eq!(c.take_warm_requests().len(), 1);
        // A purge of a route or tenant asks for it; one of urls does not.
        c.purge(
            "t3",
            &PurgeFilter {
                route: Some("r".into()),
                host: Some("h".into()),
                ..PurgeFilter::default()
            },
        );
        c.purge_soft("t4", &PurgeFilter::default());
        c.purge("t5", &filter_tag("x"));
        assert_eq!(
            c.take_warm_requests(),
            [("t3".into(), "r".into(), "h".into())]
        );
    }

    #[test]
    fn a_soft_entry_is_queued_again_only_after_a_pause_and_stops_serving_after_its_window() {
        let c = small_cache();
        c.set_soft_window(Duration::from_millis(1));
        let k = key("t", "r", "h", false, "/a", None);
        put(&c, &k, "");
        let all = PurgeFilter::default();
        assert_eq!(c.scan("t", &all, true).1.len(), 1);
        assert!(
            c.scan("t", &all, true).1.is_empty(),
            "not queued again so soon"
        );
        let e = match c.lookup(&k, &hm(&[])) {
            Found::StaleWhileRevalidate(e) | Found::Stale(e) => e,
            _ => panic!("marked"),
        };
        // Past its window it is no longer served, not even on an error.
        std::thread::sleep(Duration::from_millis(40));
        assert!(e.is_soft());
        assert!(
            !e.usable_if_error(),
            "an outdated page is not a fallback for an error"
        );
        assert!(matches!(c.lookup(&k, &hm(&[])), Found::Stale(_)));
    }

    #[test]
    fn a_queued_refresh_does_not_keep_the_page_in_memory() {
        let c = small_cache();
        let k = key("t", "r", "h", false, "/a", None);
        put(&c, &k, "");
        let Found::Fresh(e) = c.lookup(&k, &hm(&[])) else {
            panic!("stored")
        };
        let weak = Arc::downgrade(&e);
        drop(e);
        assert_eq!(c.purge_soft("t", &PurgeFilter::default()), 1);
        // The job waits, the page is removed (a hard purge, say).
        c.purge("t", &PurgeFilter::default());
        assert!(weak.upgrade().is_none(), "the job holds no page");
        let (_, job) = c.next_refresh().expect("queued");
        assert_eq!(job.target(), "/a");
    }

    #[test]
    fn the_scheme_is_part_of_the_key_and_reads_back() {
        let plain = key("t", "r", "H.test", false, "/a?x=1", Some(true));
        let secure = key("t", "r", "H.test", true, "/a?x=1", Some(true));
        assert_ne!(plain, secure);
        for k in [&plain, &secure] {
            assert_eq!(route_of(k), "r");
            assert_eq!(host_of(k), "h.test");
            assert_eq!(path_of(k), "/a?x=1");
        }
        assert!(!https_of(&plain) && https_of(&secure));
        let own = private_key("t", "r", "h", true, "/a", None, "me");
        assert!(https_of(&own));
        assert_eq!((route_of(&own), ident_of(&own)), ("r", Some("me")));
        assert_ne!(own, private_key("t", "r", "h", false, "/a", None, "me"));
    }
}
