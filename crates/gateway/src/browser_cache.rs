//! Browser cache policies (route `middlewares.browser_cache`): the
//! `Cache-Control` and `Expires` static assets get when their response has
//! no policy of its own.
//!
//! Compiled once per snapshot; a route without a policy has no
//! [`Policy`] and pays nothing on its requests. With one, the request is
//! looked at once before it is handled ([`Policy::ask`], no allocation) and
//! the response once after ([`Policy::apply`]: one `Expires` date
//! formatted when a policy is set).
//!
//! The rules that keep a long lifetime off a dynamic response (cache
//! deception) are all here:
//!
//! - only `GET` and `HEAD`, only 200 and 206, and 304 only when the
//!   gateway made it itself (a file it serves or a page from its cache,
//!   marked with [`GatewayMade`]): an upstream's 304 is passed on as it is;
//! - the path's extension and the response's `Content-Type` must name the
//!   same class: `/account.php/x.css` answered with HTML, or `/me/avatar`
//!   answered with an image, is left alone;
//! - a response that sets a cookie, or varies by cookie or authorization,
//!   is left alone; a request with credentials, on a route that
//!   authenticates, with a cookie the policy lists, or answered from the
//!   private tier of the response cache gets `private`, never `public`;
//! - a response with its own policy keeps it, unless the route asks for
//!   `override`, and even then `no-store` and `private` stay.

use crate::client::Body;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use ployrix_gateway_config::{AssetClass, BrowserCache, BrowserCacheMode};
use std::time::{Duration, SystemTime};

/// The debug header (`debug_header: true`).
pub const DEBUG_HEADER: HeaderName = HeaderName::from_static("x-ployrix-browser-cache");

/// Marks a 304 the gateway made itself (a file's, or a cached page's), as
/// opposed to an upstream's, which is passed on untouched.
#[derive(Debug, Clone, Copy)]
pub struct GatewayMade;

/// A route's compiled policy.
#[derive(Debug)]
pub struct Policy {
    /// `Cache-Control` for unversioned assets per class ([`AssetClass::ALL`]
    /// order): `[public, private]`; `None`: the class's unversioned assets
    /// are left alone.
    unversioned: [Option<[HeaderValue; 2]>; 6],
    unversioned_ttl: [u32; 6],
    /// Per class: whether versioned assets of it are covered.
    covered: [bool; 6],
    versioned: [HeaderValue; 2],
    versioned_ttl: u32,
    version_query: Box<[Box<str>]>,
    paths: Box<[Box<str>]>,
    exclude_paths: Box<[Box<str>]>,
    bypass_query: Box<[Box<str>]>,
    private_cookies: Box<[Box<str>]>,
    overrides: bool,
    debug: bool,
    /// The route authenticates its visitors: every answer is theirs.
    route_private: bool,
}

/// What [`Policy::ask`] found in a request.
#[derive(Debug, Clone, Copy)]
pub struct Ask {
    asset: Option<Asset>,
}

#[derive(Debug, Clone, Copy)]
struct Asset {
    class: AssetClass,
    /// The extension is `map` (only source maps may be JSON).
    map: bool,
    versioned: bool,
    private: bool,
}

/// What the policy did with a response (the debug header's value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Versioned: `immutable` with the long lifetime.
    Immutable,
    /// Unversioned: the class's lifetime.
    Ttl,
    /// The response's own policy was kept.
    Upstream,
    /// Not an asset the policy covers.
    Bypass,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Immutable => "immutable",
            Self::Ttl => "ttl",
            Self::Upstream => "upstream",
            Self::Bypass => "bypass",
        }
    }
}

fn value(private: bool, ttl: u32, immutable: bool) -> HeaderValue {
    let scope = if private { "private" } else { "public" };
    let v = if immutable {
        format!("{scope}, max-age={ttl}, immutable")
    } else {
        format!("{scope}, max-age={ttl}")
    };
    HeaderValue::try_from(v).expect("ASCII digits and letters")
}

fn boxed(list: Vec<String>) -> Box<[Box<str>]> {
    list.into_iter().map(String::into_boxed_str).collect()
}

impl Policy {
    /// `route_private`: the route authenticates (basic auth or API
    /// authentication). `b` must have passed validation.
    pub fn new(b: &BrowserCache, route_private: bool) -> Self {
        let r = b.resolve();
        let mut unversioned = [const { None }; 6];
        let mut unversioned_ttl = [0; 6];
        let mut covered = [false; 6];
        for (i, ttl) in r.class_ttl.iter().enumerate() {
            covered[i] = ttl.is_some();
            if let Some(t) = ttl.filter(|t| *t > 0) {
                unversioned[i] = Some([value(false, t, false), value(true, t, false)]);
                unversioned_ttl[i] = t;
            }
        }
        let vt = r.versioned_ttl_seconds;
        Self {
            unversioned,
            unversioned_ttl,
            covered,
            versioned: [value(false, vt, true), value(true, vt, true)],
            versioned_ttl: vt,
            version_query: boxed(r.version_query),
            paths: boxed(r.paths),
            exclude_paths: boxed(r.exclude_paths),
            bypass_query: boxed(r.bypass_query),
            private_cookies: boxed(r.private_cookies),
            overrides: r.mode == BrowserCacheMode::Override,
            debug: r.debug_header,
            route_private,
        }
    }

    /// Reads what the response step needs from the request, before the
    /// request is handled (credentials may be removed on the way).
    pub fn ask<B>(&self, req: &Request<B>) -> Ask {
        Ask {
            asset: self.asset(req),
        }
    }

    fn asset<B>(&self, req: &Request<B>) -> Option<Asset> {
        if req.method() != Method::GET && req.method() != Method::HEAD {
            return None;
        }
        let path = req.uri().path();
        // Compared as routes read the path (slashes merged, `;params`
        // dropped): `//static/private/a.css` and `/static;x/private/a.css`
        // are under `/static/private` to the origin that answers them.
        // Borrowed, without allocating, for a path that has neither.
        let merged = crate::router::match_path(path);
        let read = crate::router::read_escapes(&merged);
        if !self.paths.is_empty() && !self.paths.iter().any(|p| under(&read, p)) {
            return None;
        }
        if self.exclude_paths.iter().any(|p| under(&read, p)) {
            return None;
        }
        let query = req.uri().query().unwrap_or("");
        if !self.bypass_query.is_empty()
            && params(query).any(|(n, _)| self.bypass_query.iter().any(|b| **b == *n))
        {
            return None;
        }
        let name = path.rsplit('/').next().unwrap_or("");
        let (stem, ext) = name.rsplit_once('.')?;
        let class = AssetClass::of_extension(ext)?;
        if !self.covered[index(class)] {
            return None;
        }
        let versioned = hashed_name(stem)
            || (!self.version_query.is_empty()
                && params(query).any(|(n, v)| {
                    self.version_query.iter().any(|q| **q == *n) && version_value(v)
                }));
        let h = req.headers();
        let private = self.route_private
            || h.contains_key(header::AUTHORIZATION)
            || h.contains_key(header::PROXY_AUTHORIZATION)
            || (!self.private_cookies.is_empty() && self.listed_cookie(h));
        Some(Asset {
            class,
            map: ext.eq_ignore_ascii_case("map"),
            versioned,
            private,
        })
    }

    fn listed_cookie(&self, h: &HeaderMap) -> bool {
        h.get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .map(|pair| pair.split('=').next().unwrap_or("").trim())
            .any(|name| self.private_cookies.iter().any(|p| name.starts_with(&**p)))
    }

    /// Sets the response's `Cache-Control` and `Expires` when the rules
    /// allow, and the debug header when asked for.
    pub fn apply(&self, ask: Ask, resp: &mut Response<Body>) {
        let verdict = self.decide(ask, resp);
        if self.debug {
            resp.headers_mut()
                .insert(DEBUG_HEADER, HeaderValue::from_static(verdict.as_str()));
        }
    }

    fn decide(&self, ask: Ask, resp: &mut Response<Body>) -> Verdict {
        let Some(a) = ask.asset else {
            return Verdict::Bypass;
        };
        let ours = resp.extensions().get::<GatewayMade>().is_some();
        let status = resp.status();
        let not_modified = status == StatusCode::NOT_MODIFIED;
        if !(status == StatusCode::OK
            || status == StatusCode::PARTIAL_CONTENT
            || (not_modified && ours))
        {
            return Verdict::Bypass;
        }
        let h = resp.headers();
        if h.contains_key(header::SET_COOKIE) || varies_by_person(h) {
            return Verdict::Bypass;
        }
        let ext = if a.map { "map" } else { "" };
        match h.get(header::CONTENT_TYPE).map(HeaderValue::to_str) {
            Some(Ok(ct)) if a.class.admits_media_type(ct, ext) => {}
            // A 304 carries no body; the gateway's own files leave the
            // type out (it is the extension's, which agreed).
            None if not_modified => {}
            _ => return Verdict::Bypass,
        }
        let private = a.private
            || h.get("x-cache")
                .is_some_and(|v| v.as_bytes() == b"HIT-PRIVATE");
        if own_policy(h) && (!self.overrides || keeps_own(h)) {
            return Verdict::Upstream;
        }
        let i = index(a.class);
        let (cc, ttl, verdict) = if a.versioned {
            (
                &self.versioned[usize::from(private)],
                self.versioned_ttl,
                Verdict::Immutable,
            )
        } else {
            match &self.unversioned[i] {
                Some(v) => (
                    &v[usize::from(private)],
                    self.unversioned_ttl[i],
                    Verdict::Ttl,
                ),
                None => return Verdict::Bypass,
            }
        };
        let base = h
            .get(header::DATE)
            .and_then(|d| d.to_str().ok())
            .and_then(|d| httpdate::parse_http_date(d).ok())
            .unwrap_or_else(SystemTime::now);
        let expires = httpdate::fmt_http_date(base + Duration::from_secs(ttl.into()));
        let h = resp.headers_mut();
        h.insert(header::CACHE_CONTROL, cc.clone());
        if let Ok(v) = HeaderValue::try_from(expires) {
            h.insert(header::EXPIRES, v);
        }
        verdict
    }
}

const fn index(c: AssetClass) -> usize {
    match c {
        AssetClass::Css => 0,
        AssetClass::Js => 1,
        AssetClass::Font => 2,
        AssetClass::Image => 3,
        AssetClass::Media => 4,
        AssetClass::Other => 5,
    }
}

/// `path` is `prefix` or below it on a segment boundary.
fn under(path: &str, prefix: &str) -> bool {
    prefix == "/"
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The query's `name=value` pairs, raw (not decoded: an encoded name is
/// not the name).
fn params(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
}

/// A version query value: 1 to 64 of `A-Z a-z 0-9 . _ -`.
fn version_value(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether the response has a caching policy of its own.
fn own_policy(h: &HeaderMap) -> bool {
    h.contains_key(header::CACHE_CONTROL)
        || h.contains_key(header::EXPIRES)
        || h.contains_key(header::PRAGMA)
}

/// `no-store` or `private` in the response's own `Cache-Control`: kept even
/// by `override`.
fn keeps_own(h: &HeaderMap) -> bool {
    h.get_all(header::CACHE_CONTROL).iter().any(|v| {
        // Not readable: assume the strictest.
        let Ok(v) = v.to_str() else { return true };
        v.split(',').any(|d| {
            let name = d.split('=').next().unwrap_or("").trim();
            name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("private")
        })
    })
}

/// `Vary` naming the cookie, the credentials or anything (`*`): the
/// response is someone's own.
fn varies_by_person(h: &HeaderMap) -> bool {
    h.get_all(header::VARY).iter().any(|v| {
        let Ok(v) = v.to_str() else { return true };
        v.split(',').map(str::trim).any(|n| {
            n == "*" || n.eq_ignore_ascii_case("cookie") || n.eq_ignore_ascii_case("authorization")
        })
    })
}

/// Whether a file name (without its last extension) carries a content
/// hash: one of its `.`- or `-`-separated parts is
///
/// - 8 to 64 hexadecimal digits with at least one digit and one letter
///   (`app.3f2a9c1b.js`, `chunk-0a1b2c3d4e5f.js`), or
/// - 8 to 64 of `A-Z a-z 0-9 _` with at least one digit, one upper and one
///   lower case letter, and no three letters of the same case in a row
///   (`index-BxY7k2Qa.js`; not `Roboto400`, `OpenSans700Bold`, `IMG2024x`:
///   words and acronyms have such runs).
///
/// Dates and counters (`20240101`, `IMG_1234`) have no letter or a word in
/// them and do not count; a hash this misses only gets the shorter
/// lifetime.
pub fn hashed_name(stem: &str) -> bool {
    stem.split(['.', '-']).any(|t| hex_hash(t) || mixed_hash(t))
}

fn hex_hash(t: &str) -> bool {
    (8..=64).contains(&t.len())
        && t.bytes().all(|b| b.is_ascii_hexdigit())
        && t.bytes().any(|b| b.is_ascii_digit())
        && t.bytes().any(|b| b.is_ascii_alphabetic())
}

fn mixed_hash(t: &str) -> bool {
    if !(8..=64).contains(&t.len())
        || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !t.bytes().any(|b| b.is_ascii_digit())
        || !t.bytes().any(|b| b.is_ascii_uppercase())
        || !t.bytes().any(|b| b.is_ascii_lowercase())
    {
        return false;
    }
    let mut run = 0u8;
    let mut upper = false;
    for b in t.bytes() {
        if b.is_ascii_alphabetic() {
            let up = b.is_ascii_uppercase();
            run = if run > 0 && up == upper { run + 1 } else { 1 };
            upper = up;
            if run >= 3 {
                return false;
            }
        } else {
            run = 0;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::empty;
    use ployrix_gateway_config::BrowserCachePreset;

    fn policy(json: serde_json::Value) -> Policy {
        let b: BrowserCache = serde_json::from_value(json).expect("policy");
        Policy::new(&b, false)
    }

    fn req(path: &str, headers: &[(&str, &str)]) -> Request<()> {
        let mut b = Request::get(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).expect("request")
    }

    fn resp(status: u16, headers: &[(&str, &str)]) -> Response<Body> {
        let mut r = Response::new(empty());
        *r.status_mut() = StatusCode::from_u16(status).expect("status");
        for (k, v) in headers {
            r.headers_mut().append(
                HeaderName::try_from(*k).expect("name"),
                HeaderValue::try_from(*v).expect("value"),
            );
        }
        r
    }

    /// The `Cache-Control` the policy leaves on a response.
    fn run(
        p: &Policy,
        rq: &Request<()>,
        mut r: Response<Body>,
    ) -> (Option<String>, Response<Body>) {
        let a = p.ask(rq);
        p.apply(a, &mut r);
        let cc = r
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|v| v.to_str().expect("ascii").to_owned());
        (cc, r)
    }

    fn cc(
        p: &Policy,
        path: &str,
        rh: &[(&str, &str)],
        status: u16,
        h: &[(&str, &str)],
    ) -> Option<String> {
        run(p, &req(path, rh), resp(status, h)).0
    }

    #[test]
    fn classes_need_extension_and_media_type_to_agree() {
        let p = policy(serde_json::json!({"preset": "static"}));
        let ok = |path: &str, ct: &str| cc(&p, path, &[], 200, &[("content-type", ct)]);
        let month = Some("public, max-age=2592000".to_owned());
        assert_eq!(ok("/a/style.css", "text/css; charset=utf-8"), month);
        assert_eq!(ok("/a/app.js", "text/javascript"), month);
        assert_eq!(ok("/a/app.mjs", "application/javascript"), month);
        assert_eq!(ok("/f/x.woff2", "font/woff2"), month);
        assert_eq!(ok("/f/x.ttf", "application/x-font-ttf"), month);
        assert_eq!(ok("/i/x.PNG", "image/png"), month);
        assert_eq!(ok("/i/x.svg", "image/svg+xml"), month);
        assert_eq!(ok("/i/x.avif", "image/avif"), month);
        assert_eq!(ok("/favicon.ico", "image/x-icon"), month);
        assert_eq!(ok("/v/clip.mp4", "video/mp4"), month);
        assert_eq!(ok("/app.wasm", "application/wasm"), month);
        assert_eq!(ok("/app.js.map", "application/json"), month);
        // Disagreement: cache deception and personal images.
        assert_eq!(ok("/account.php/x.css", "text/html; charset=utf-8"), None);
        assert_eq!(ok("/profile/x.png", "text/html"), None);
        assert_eq!(ok("/me/avatar", "image/png"), None);
        assert_eq!(ok("/api/data.json", "application/json"), None);
        assert_eq!(ok("/x.css", "application/json"), None);
        assert_eq!(ok("/index.html", "text/html"), None);
        assert_eq!(ok("/doc.pdf", "application/pdf"), None);
        assert_eq!(ok("/x.css;jsessionid=1", "text/css"), None);
        // No type at all on a 200: not trusted.
        assert_eq!(cc(&p, "/x.css", &[], 200, &[]), None);
    }

    #[test]
    fn versioned_names_and_queries() {
        for yes in [
            "app.3f2a9c1b",
            "main.0a1b2c3d4e5f6789",
            "chunk-0a1b2c3d",
            "index-BxY7k2Qa",
            "vendor.C3dG8hBf",
            "550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert!(hashed_name(yes), "{yes}");
        }
        for no in [
            "style.min",
            "jquery-migrate.min",
            "block-library",
            "Roboto400",
            "OpenSans700Bold",
            "IMG_20240101",
            "20240101",
            "deadbeef",
            "abc123",
            "photo-2024-01-01",
            "wp-emoji-release.min",
            "fa-solid-900",
            "Mono22Xy",
            "v2Logo2x",
        ] {
            assert!(!hashed_name(no), "{no}");
        }
        let css = &[("content-type", "text/css")];
        let year = Some("public, max-age=31536000, immutable".to_owned());
        let p = policy(serde_json::json!({}));
        assert_eq!(cc(&p, "/a/app.3f2a9c1b.css", &[], 200, css), year);
        // A version query counts only when the policy names it.
        assert_eq!(
            cc(&p, "/s.css?ver=6.4.2", &[], 200, css),
            Some("public, max-age=2592000".into())
        );
        let p = policy(serde_json::json!({"version_query": ["ver"]}));
        assert_eq!(cc(&p, "/s.css?ver=6.4.2", &[], 200, css), year);
        assert_eq!(cc(&p, "/s.css?a=1&ver=abc-1_2", &[], 200, css), year);
        // Empty, too long or odd values are not versions.
        for q in ["ver=", "ver", "ver=%3Cx%3E", "Ver=1", "xver=1"] {
            assert_eq!(
                cc(&p, &format!("/s.css?{q}"), &[], 200, css),
                Some("public, max-age=2592000".into()),
                "{q}"
            );
        }
        let long = format!("/s.css?ver={}", "1".repeat(65));
        assert_eq!(
            cc(&p, &long, &[], 200, css),
            Some("public, max-age=2592000".into())
        );
    }

    #[test]
    fn expires_follows_max_age_from_the_date() {
        let p = policy(serde_json::json!({"preset": "static"}));
        let (_, r) = run(
            &p,
            &req("/s.css", &[]),
            resp(
                200,
                &[
                    ("content-type", "text/css"),
                    ("date", "Sun, 13 Dec 2026 10:00:00 GMT"),
                ],
            ),
        );
        assert_eq!(
            r.headers()[header::EXPIRES],
            "Tue, 12 Jan 2027 10:00:00 GMT"
        );
        let (_, r) = run(
            &p,
            &req("/s.3f2a9c1b.css", &[]),
            resp(
                200,
                &[
                    ("content-type", "text/css"),
                    ("date", "Sun, 13 Dec 2026 10:00:00 GMT"),
                ],
            ),
        );
        assert_eq!(
            r.headers()[header::EXPIRES],
            "Mon, 13 Dec 2027 10:00:00 GMT"
        );
        // Without a Date: from now, within a few seconds.
        let (_, r) = run(
            &p,
            &req("/s.css", &[]),
            resp(200, &[("content-type", "text/css")]),
        );
        let exp =
            httpdate::parse_http_date(r.headers()[header::EXPIRES].to_str().unwrap()).unwrap();
        let want = SystemTime::now() + Duration::from_secs(2_592_000);
        let diff = want.duration_since(exp).unwrap_or_else(|e| e.duration());
        assert!(diff < Duration::from_secs(5), "{diff:?}");
    }

    #[test]
    fn an_own_policy_is_never_weakened_by_default() {
        let p = policy(serde_json::json!({"preset": "static"}));
        for own in [
            ("cache-control", "private, max-age=60"),
            ("cache-control", "no-store"),
            ("cache-control", "no-cache"),
            ("cache-control", "max-age=0"),
            ("cache-control", "s-maxage=10"),
            ("cache-control", "public, max-age=60"),
            ("expires", "Thu, 01 Jan 1970 00:00:00 GMT"),
            ("pragma", "no-cache"),
        ] {
            let (cc, r) = run(
                &p,
                &req("/s.css", &[]),
                resp(200, &[("content-type", "text/css"), own]),
            );
            if own.0 == "cache-control" {
                assert_eq!(cc.as_deref(), Some(own.1));
            } else {
                assert_eq!(cc, None, "{own:?}");
                assert_eq!(r.headers()[own.0], own.1);
            }
            assert!(own.0 == "expires" || !r.headers().contains_key(header::EXPIRES));
        }
    }

    #[test]
    fn override_replaces_but_keeps_no_store_and_private() {
        let p = policy(serde_json::json!({"preset": "static", "mode": "override"}));
        let css = |own: &str| {
            cc(
                &p,
                "/s.css",
                &[],
                200,
                &[("content-type", "text/css"), ("cache-control", own)],
            )
        };
        assert_eq!(css("max-age=0").as_deref(), Some("public, max-age=2592000"));
        assert_eq!(css("no-cache").as_deref(), Some("public, max-age=2592000"));
        assert_eq!(css("no-store").as_deref(), Some("no-store"));
        assert_eq!(
            css("max-age=5, Private").as_deref(),
            Some("max-age=5, Private")
        );
        assert_eq!(css("private=\"x\"").as_deref(), Some("private=\"x\""));
    }

    #[test]
    fn personal_responses_and_requests_are_never_public() {
        let p = policy(serde_json::json!({"preset": "static", "mode": "override"}));
        let css = [("content-type", "text/css")];
        // A response that sets a cookie or varies by person: left alone.
        for extra in [
            ("set-cookie", "s=1"),
            ("vary", "Cookie"),
            ("vary", "accept-encoding, Authorization"),
            ("vary", "*"),
        ] {
            assert_eq!(
                cc(&p, "/s.css", &[], 200, &[css[0], extra]),
                None,
                "{extra:?}"
            );
        }
        // Credentials on the request: private.
        let private = Some("private, max-age=2592000".to_owned());
        assert_eq!(
            cc(&p, "/s.css", &[("authorization", "Bearer x")], 200, &css),
            private
        );
        assert_eq!(
            cc(
                &p,
                "/s.css",
                &[("proxy-authorization", "Basic x")],
                200,
                &css
            ),
            private
        );
        // The private tier of the response cache.
        assert_eq!(
            cc(
                &p,
                "/s.css",
                &[],
                200,
                &[css[0], ("x-cache", "HIT-PRIVATE")]
            ),
            private
        );
        // A route that authenticates.
        let b: BrowserCache = serde_json::from_value(serde_json::json!({})).unwrap();
        let auth = Policy::new(&b, true);
        assert_eq!(cc(&auth, "/s.css", &[], 200, &css), private);
        // A listed cookie (prefix) marks the visitor; others do not.
        let p = policy(serde_json::json!({"private_cookies": ["session_"]}));
        assert_eq!(
            cc(&p, "/s.css", &[("cookie", "a=1; session_x=2")], 200, &css),
            private
        );
        assert_eq!(
            cc(&p, "/s.css", &[("cookie", "theme=dark")], 200, &css).as_deref(),
            Some("public, max-age=2592000")
        );
    }

    #[test]
    fn statuses_methods_and_304s() {
        let p = policy(serde_json::json!({"preset": "static"}));
        let css = [("content-type", "text/css")];
        for s in [201, 204, 301, 302, 404, 500] {
            assert_eq!(cc(&p, "/s.css", &[], s, &css), None, "{s}");
        }
        assert!(cc(&p, "/s.css", &[], 206, &css).is_some());
        // An upstream 304 is passed on as it is.
        let (cc304, r) = run(&p, &req("/s.css", &[]), resp(304, &[("etag", "\"1\"")]));
        assert_eq!(cc304, None);
        assert!(!r.headers().contains_key(header::EXPIRES));
        // The gateway's own 304 gets what its 200 got.
        let mut own = resp(304, &[("etag", "\"1\"")]);
        own.extensions_mut().insert(GatewayMade);
        assert_eq!(
            run(&p, &req("/s.css", &[]), own).0.as_deref(),
            Some("public, max-age=2592000")
        );
        // ...unless its type disagrees (a cached page at an asset path).
        let mut own = resp(304, &[("content-type", "text/html")]);
        own.extensions_mut().insert(GatewayMade);
        assert_eq!(run(&p, &req("/s.css", &[]), own).0, None);
        let post = Request::post("/s.css").body(()).unwrap();
        assert_eq!(run(&p, &post, resp(200, &css)).0, None);
    }

    #[test]
    fn classes_ttls_and_scope() {
        let p = policy(serde_json::json!({
            "classes": ["font", "css"],
            "ttl_seconds": 600,
            "class_ttl_seconds": {"font": 86400},
            "paths": ["/static"],
            "exclude_paths": ["/static/private"],
            "bypass_query": ["nocache"]
        }));
        let font = [("content-type", "font/woff2")];
        let css = [("content-type", "text/css")];
        assert_eq!(
            cc(&p, "/static/a.woff2", &[], 200, &font).as_deref(),
            Some("public, max-age=86400")
        );
        assert_eq!(
            cc(&p, "/static/a.css", &[], 200, &css).as_deref(),
            Some("public, max-age=600")
        );
        assert_eq!(
            cc(
                &p,
                "/static/a.js",
                &[],
                200,
                &[("content-type", "text/javascript")]
            ),
            None
        );
        assert_eq!(cc(&p, "/staticx/a.css", &[], 200, &css), None);
        assert_eq!(cc(&p, "/a.css", &[], 200, &css), None);
        assert_eq!(cc(&p, "/static/private/a.css", &[], 200, &css), None);
        // Other spellings of an excluded path are excluded too, and a
        // spelling of a covered one is covered.
        for spelled in [
            "/static//private/a.css",
            "/static/private//a.css",
            "/static;v=1/private/a.css",
            "/static/private;x/a.css",
            "/static/;/private/a.css",
        ] {
            assert_eq!(cc(&p, spelled, &[], 200, &css), None, "{spelled}");
        }
        assert_eq!(
            cc(&p, "/static//a.css", &[], 200, &css).as_deref(),
            Some("public, max-age=600")
        );
        assert_eq!(cc(&p, "/x;/static/a.css", &[], 200, &css), None);
        assert_eq!(cc(&p, "/static/a.css?nocache=1", &[], 200, &css), None);
        // TTL 0: unversioned left alone, versioned still covered.
        let p = policy(serde_json::json!({"ttl_seconds": 0}));
        assert_eq!(cc(&p, "/a.css", &[], 200, &css), None);
        assert!(cc(&p, "/a.3f2a9c1b.css", &[], 200, &css).is_some());
    }

    #[test]
    fn wordpress_preset() {
        let p = policy(serde_json::json!({"preset": "wordpress"}));
        assert_eq!(BrowserCachePreset::Wordpress.rules().2, ["ver"]);
        let css = [("content-type", "text/css")];
        let year = Some("public, max-age=31536000, immutable".to_owned());
        assert_eq!(
            cc(
                &p,
                "/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2",
                &[],
                200,
                &css
            ),
            year
        );
        assert_eq!(
            cc(
                &p,
                "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
                &[],
                200,
                &[("content-type", "application/javascript")]
            ),
            Some("public, max-age=31536000, immutable".to_owned())
        );
        assert_eq!(
            cc(
                &p,
                "/wp-content/uploads/2024/01/photo.jpg",
                &[],
                200,
                &[("content-type", "image/jpeg")]
            )
            .as_deref(),
            Some("public, max-age=2592000")
        );
        // Never: HTML, admin, login, REST, previews, other paths.
        assert_eq!(
            cc(&p, "/", &[], 200, &[("content-type", "text/html")]),
            None
        );
        assert_eq!(cc(&p, "/wp-admin/css/x.css?ver=1", &[], 200, &css), None);
        assert_eq!(
            cc(
                &p,
                "/wp-login.php",
                &[],
                200,
                &[("content-type", "text/html")]
            ),
            None
        );
        assert_eq!(
            cc(
                &p,
                "/wp-json/wp/v2/posts",
                &[],
                200,
                &[("content-type", "application/json")]
            ),
            None
        );
        assert_eq!(
            cc(
                &p,
                "/wp-content/themes/t/style.css?preview=true",
                &[],
                200,
                &css
            ),
            None
        );
        assert_eq!(cc(&p, "/theme/style.css?ver=1", &[], 200, &css), None);
        // Signed in: private.
        assert_eq!(
            cc(
                &p,
                "/wp-includes/x.css?ver=1",
                &[("cookie", "wordpress_logged_in_abc=1")],
                200,
                &css
            )
            .as_deref(),
            Some("private, max-age=31536000, immutable")
        );
    }

    #[test]
    fn the_debug_header_says_what_happened() {
        let p = policy(serde_json::json!({"debug_header": true}));
        let d = |path: &str, h: &[(&str, &str)]| {
            run(&p, &req(path, &[]), resp(200, h)).1.headers()[DEBUG_HEADER]
                .to_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(d("/a.css", &[("content-type", "text/css")]), "ttl");
        assert_eq!(
            d("/a.3f2a9c1b.css", &[("content-type", "text/css")]),
            "immutable"
        );
        assert_eq!(
            d(
                "/a.css",
                &[("content-type", "text/css"), ("cache-control", "no-cache")]
            ),
            "upstream"
        );
        assert_eq!(d("/", &[("content-type", "text/html")]), "bypass");
        let quiet = policy(serde_json::json!({}));
        let (_, r) = run(
            &quiet,
            &req("/a.css", &[]),
            resp(200, &[("content-type", "text/css")]),
        );
        assert!(!r.headers().contains_key(DEBUG_HEADER));
    }
}
