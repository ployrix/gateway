//! Error pages: what a client sees when the gateway answers a request
//! itself (no route, upstream down, too many requests ...), and a route's
//! own pages (the `errors` middleware).
//!
//! The gateway's own error responses are made by [`crate::proxy::status`],
//! which marks them with [`GatewayError`]. Just before a response leaves
//! [`crate::proxy::handle`], [`finish`] gives a marked response its body
//! for the client: HTML for a browser, a small JSON object for an API
//! client, the plain text line otherwise. A route with `errors` pages
//! answers HTML clients with its page for the code (exact code, then the
//! class, then the built-in page).
//!
//! Nothing here reads files or allocates per request beyond the answer
//! itself: templates are split once, when the configuration is applied.
//! What a page shows is the status, a fixed sentence, the client's own host
//! name and a random request id; never an upstream address, an error
//! message or a path.

use crate::client::{Body, full};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Response, StatusCode};
use ployrix_gateway_config::bounds::{
    MAX_ERROR_PAGE_BYTES, MAX_ERROR_PAGES_PER_ROUTE_BYTES, MAX_ERROR_PAGES_TOTAL_BYTES,
};
use ployrix_gateway_config::{ErrorPages, GatewayConfig, error_page_key, error_status_range};
use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Marks a response the gateway made itself (see [`crate::proxy::status`])
/// or one whose upstream body was dropped by `intercept_upstream`: its body
/// is replaced by [`finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayError {
    /// No route matched the request (the built-in page says so; no
    /// tenant's page is ever used for it).
    pub no_route: bool,
    /// Why, for people who watch requests ([`crate::recent`]); never shown
    /// to the visitor.
    pub why: Option<&'static str>,
}

/// The route's pages, carried on its responses to [`finish`].
#[derive(Debug, Clone)]
pub struct RouteErrorPages(pub Arc<RoutePages>);

/// Whether `r` is a marked error response.
pub fn is_marked<B>(r: &Response<B>) -> bool {
    r.extensions().get::<GatewayError>().is_some()
}

/// What the client asked for, captured before the request is consumed.
/// Cheap: header values are reference counted, nothing is parsed until an
/// error is answered.
#[derive(Debug, Default)]
pub struct Ask {
    pub head: bool,
    pub accept: Option<HeaderValue>,
    pub authority: Option<http::uri::Authority>,
    pub host: Option<HeaderValue>,
}

impl Ask {
    pub fn of<B>(req: &http::Request<B>) -> Self {
        Self::of_checked(req).0
    }

    /// Captures [`Ask`] and reports whether the request carries more than one
    /// `Host` header in a single lookup.
    pub(crate) fn of_checked<B>(req: &http::Request<B>) -> (Self, bool) {
        let mut hosts = req.headers().get_all(header::HOST).iter();
        let first = hosts.next().cloned();
        let multi_host = first.is_some() && hosts.next().is_some();
        (
            Self {
                head: req.method() == http::Method::HEAD,
                accept: req.headers().get(header::ACCEPT).cloned(),
                authority: req.uri().authority().cloned(),
                host: first,
            },
            multi_host,
        )
    }

    /// The host the client named, normalized (or `None` when it named an
    /// invalid one: then the page shows none).
    pub(crate) fn host(&self) -> Option<String> {
        if let Some(a) = &self.authority {
            return crate::host::normalize(a.as_str()).ok();
        }
        crate::host::normalize(self.host.as_ref()?.to_str().ok()?).ok()
    }
}

/// The form of the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Json,
    Text,
}

/// Picks the format from `Accept`: HTML or JSON when the client names one
/// of them explicitly (the higher quality wins, HTML on a tie), plain text
/// otherwise (`*/*`, no header: what curl and most tools send).
pub fn negotiate(accept: Option<&HeaderValue>) -> Format {
    let Some(v) = accept.and_then(|v| v.to_str().ok()) else {
        return Format::Text;
    };
    let (mut html, mut json) = (0u16, 0u16);
    for item in v.split(',').take(32) {
        let mut parts = item.split(';');
        let media = parts.next().unwrap_or("").trim();
        let mut q = 1000u16;
        for p in parts {
            if let Some(val) = p
                .trim()
                .strip_prefix("q=")
                .or_else(|| p.trim().strip_prefix("Q="))
            {
                q = parse_q(val.trim());
            }
        }
        if media.eq_ignore_ascii_case("text/html")
            || media.eq_ignore_ascii_case("application/xhtml+xml")
        {
            html = html.max(q);
        } else if media.eq_ignore_ascii_case("application/json")
            || media.eq_ignore_ascii_case("application/problem+json")
        {
            json = json.max(q);
        }
    }
    match (html, json) {
        (0, 0) => Format::Text,
        (h, j) if h >= j => Format::Html,
        _ => Format::Json,
    }
}

/// A quality value in thousandths; anything malformed counts as 0.
fn parse_q(s: &str) -> u16 {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    match int {
        "1" => 1000,
        "0" if frac.len() <= 3 && frac.bytes().all(|b| b.is_ascii_digit()) => {
            let mut n: u16 = 0;
            for i in 0..3 {
                n = n * 10 + frac.as_bytes().get(i).map_or(0, |b| u16::from(b - b'0'));
            }
            n
        }
        _ => 0,
    }
}

/// Escapes text for HTML element content and quoted attributes.
pub fn escape_html(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

/// A short random id for one error answer (12 hex digits), shown on the
/// page and logged with the error so an operator can find it.
pub fn request_id() -> String {
    use ring::rand::SecureRandom as _;
    let mut b = [0u8; 6];
    // The system generator does not fail in practice; a fixed id would
    // only make support matching ambiguous, never unsafe.
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    let mut s = String::with_capacity(12);
    for x in b {
        s.push(char::from(b"0123456789abcdef"[usize::from(x >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(x & 15)]));
    }
    s
}

/// Gives a marked response its body for this client; any other response
/// passes unchanged. Returns the request id of a rendered error.
pub fn finish(resp: Response<Body>, ask: &Ask, branding: bool) -> (Response<Body>, Option<String>) {
    let Some(mark) = resp.extensions().get::<GatewayError>().copied() else {
        return (resp, None);
    };
    let (mut parts, _dropped) = resp.into_parts();
    let code = parts.status;
    let pages = if mark.no_route {
        None
    } else {
        parts
            .extensions
            .get::<RouteErrorPages>()
            .map(|p| p.0.clone())
    };
    let id = request_id();
    let format = negotiate(ask.accept.as_ref());
    clear_body_headers(&mut parts.headers, code);
    let h = &mut parts.headers;
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let body = match format {
        Format::Text => {
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            Bytes::from(format!("{} {}\n", code.as_u16(), reason(code)))
        }
        Format::Json => {
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            // Reason phrases and ids are plain ASCII without quotes.
            Bytes::from(format!(
                "{{\"status\":{},\"error\":\"{}\",\"request_id\":\"{id}\"}}",
                code.as_u16(),
                reason(code)
            ))
        }
        Format::Html => {
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            let host = ask.host();
            match pages.as_deref().and_then(|p| p.page(code.as_u16())) {
                Some(t) => {
                    // The route's own page: the route owner's content on
                    // the route's own host, like the app's pages.
                    Bytes::from(t.render(code, &id, host.as_deref()))
                }
                None => {
                    h.insert(
                        header::CONTENT_SECURITY_POLICY,
                        HeaderValue::from_static(builtin_csp()),
                    );
                    Bytes::from(builtin_html(
                        code,
                        mark.no_route,
                        host.as_deref(),
                        &id,
                        branding,
                    ))
                }
            }
        }
    };
    let body = if ask.head { Bytes::new() } else { body };
    // HEAD: no body, and no length that would describe one.
    if !ask.head {
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    }
    (Response::from_parts(parts, full(body)), Some(id))
}

/// Headers that describe the body being replaced.
fn clear_body_headers(h: &mut HeaderMap, code: StatusCode) {
    for name in [
        header::CONTENT_TYPE,
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
        header::TRANSFER_ENCODING,
        header::ETAG,
        header::LAST_MODIFIED,
        header::ACCEPT_RANGES,
        header::CONTENT_DISPOSITION,
        header::CONTENT_LANGUAGE,
        header::CONTENT_LOCATION,
    ] {
        h.remove(name);
    }
    // 416 says which range exists; nothing else keeps one.
    if code != StatusCode::RANGE_NOT_SATISFIABLE {
        h.remove(header::CONTENT_RANGE);
    }
    // The page does not vary by encoding any more; keep other Vary names.
    if let Some(v) = h.get(header::VARY).and_then(|v| v.to_str().ok()) {
        let rest: Vec<&str> = v
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("accept-encoding"))
            .collect();
        if rest.is_empty() {
            h.remove(header::VARY);
        } else if let Ok(v) = HeaderValue::try_from(rest.join(", ")) {
            h.insert(header::VARY, v);
        }
    }
}

/// Upstream headers an intercepted response keeps: what the status itself
/// needs to mean the same (when to retry, how to authenticate, which
/// methods exist). Cookies, caching, CORS, links and anything the
/// application chose stay with the dropped response.
const KEPT_ON_INTERCEPT: [header::HeaderName; 3] =
    [header::RETRY_AFTER, header::WWW_AUTHENTICATE, header::ALLOW];

/// Replaces an upstream response by a marked error when the route
/// intercepts its status. Never for `HEAD`, protocol switches or `304`;
/// the response has not started reaching the client (this runs before the
/// gateway returns it). The upstream body is dropped: hyper then closes
/// that upstream connection rather than reuse it half read.
pub fn intercept(resp: Response<Body>, pages: Option<&RoutePages>, head: bool) -> Response<Body> {
    let Some(p) = pages.filter(|p| p.intercept) else {
        return resp;
    };
    let code = resp.status();
    if head
        || code == StatusCode::SWITCHING_PROTOCOLS
        || code == StatusCode::NOT_MODIFIED
        || is_marked(&resp)
        || !p.intercepts(code.as_u16())
    {
        return resp;
    }
    let mut out = crate::proxy::status(code);
    for name in KEPT_ON_INTERCEPT {
        for v in resp.headers().get_all(&name) {
            out.headers_mut().append(&name, v.clone());
        }
    }
    *out.version_mut() = resp.version();
    drop(resp);
    out
}

// ----- the built-in page -------------------------------------------------

/// The page's stylesheet; allowed by hash in the page's CSP.
const CSS: &str = concat!(
    ":root{color-scheme:light dark;--bg:#fafafa;--fg:#18181b;--mute:#71717a;--line:#e4e4e7;--acc:#ea580c;--slab:#3f3f46}",
    "@media (prefers-color-scheme:dark){:root{--bg:#0a0a0b;--fg:#f4f4f5;--mute:#a1a1aa;--line:#27272a;--acc:#fb923c;--slab:#52525b}}",
    "*{box-sizing:border-box;margin:0;padding:0}",
    "body{min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--fg);",
    "font:15px/1.55 ui-sans-serif,system-ui,-apple-system,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif;",
    "-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}",
    "main{flex:1;width:100%;max-width:540px;margin:0 auto;padding:clamp(40px,14vh,140px) 24px 32px}",
    ".tag{display:inline-flex;align-items:center;gap:8px;font:500 12px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;",
    "color:var(--mute);letter-spacing:.04em;text-transform:uppercase}",
    ".tag:before{content:\"\";width:7px;height:7px;border-radius:50%;background:var(--acc)}",
    ".code{font-weight:600;font-size:clamp(64px,20vw,112px);line-height:1;letter-spacing:-.045em;",
    "margin:20px 0 24px;font-variant-numeric:tabular-nums}",
    "h1{font-size:21px;line-height:1.35;font-weight:600;letter-spacing:-.01em}",
    ".msg{margin-top:8px;color:var(--mute);max-width:46ch}",
    "dl{margin-top:36px;border-top:1px solid var(--line);font-size:13px}",
    "dl div{display:flex;justify-content:space-between;gap:16px;padding:11px 0;border-bottom:1px solid var(--line)}",
    "dt{color:var(--mute);flex:none}",
    "dd{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;text-align:right;overflow-wrap:anywhere;min-width:0}",
    "footer{padding:24px 24px 28px;text-align:center;font-size:12px;color:var(--mute)}",
    "footer a{display:inline-flex;align-items:center;gap:8px;color:inherit;text-decoration:none;padding:4px 6px;border-radius:6px}",
    "footer a:hover,footer a:focus-visible{color:var(--fg)}",
    "footer a:focus-visible{outline:2px solid var(--acc);outline-offset:2px}",
    "footer b{font-weight:500;color:var(--fg)}",
    "svg{display:block}.s{fill:var(--slab)}.r{fill:var(--acc)}.d{fill:#fdba74}",
);

/// The Ployrix mark, drawn flat: three stacked servers wrapped by the
/// orange band (the panel's raster logo, simplified for 18 px).
const LOGO: &str = concat!(
    "<svg width=\"18\" height=\"18\" viewBox=\"0 0 32 32\" aria-hidden=\"true\">",
    "<path class=\"r\" d=\"M8 3h16a6 6 0 0 1 6 6v14a6 6 0 0 1-6 6h-2v-4h2a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2H8z\"/>",
    "<rect class=\"s\" x=\"2\" y=\"9\" width=\"19\" height=\"6\" rx=\"1.8\"/>",
    "<rect class=\"s\" x=\"2\" y=\"16\" width=\"19\" height=\"6\" rx=\"1.8\"/>",
    "<rect class=\"s\" x=\"2\" y=\"23\" width=\"19\" height=\"6\" rx=\"1.8\"/>",
    "<circle class=\"d\" cx=\"14.5\" cy=\"12\" r=\"1.1\"/><circle class=\"d\" cx=\"17.5\" cy=\"12\" r=\"1.1\"/>",
    "<circle class=\"d\" cx=\"14.5\" cy=\"19\" r=\"1.1\"/><circle class=\"d\" cx=\"17.5\" cy=\"19\" r=\"1.1\"/>",
    "<circle class=\"d\" cx=\"14.5\" cy=\"26\" r=\"1.1\"/><circle class=\"d\" cx=\"17.5\" cy=\"26\" r=\"1.1\"/>",
    "</svg>"
);

/// Where the footer link points.
pub const PRODUCT_URL: &str = "https://ployrix.com";

/// The built-in page's CSP: nothing loads, nothing runs; only the
/// stylesheet above (by its hash).
pub fn builtin_csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        use base64_engine::encode;
        let d = ring::digest::digest(&ring::digest::SHA256, CSS.as_bytes());
        format!(
            "default-src 'none'; style-src 'sha256-{}'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            encode(d.as_ref())
        )
    })
}

/// Standard base64 for the CSP hash, without a dependency (the `base64`
/// crate is optional in this build).
mod base64_engine {
    pub fn encode(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
        for c in b.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    s.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    s.push('=');
                }
            }
        }
        s
    }
}

/// The reason phrase of `code` (ASCII, no quotes).
fn reason(code: StatusCode) -> &'static str {
    code.canonical_reason().unwrap_or("Error")
}

/// A short title and one sentence for a code.
fn words(code: StatusCode, no_route: bool) -> (&'static str, &'static str) {
    if no_route {
        return (
            "No site here",
            "No site is configured at this address. Check the address, or ask the site's owner to finish setting it up.",
        );
    }
    match code.as_u16() {
        400 => (
            "This request could not be read",
            "The browser sent a request this site cannot understand. Check the address and try again.",
        ),
        401 => (
            "Sign-in required",
            "This page is protected. Sign in with the right credentials to open it.",
        ),
        403 => (
            "Access denied",
            "You are not allowed to open this page from where you are.",
        ),
        404 => (
            "Page not found",
            "The page you asked for does not exist on this site.",
        ),
        405 => (
            "Method not allowed",
            "This page does not accept that kind of request.",
        ),
        408 => (
            "The request took too long",
            "The request did not arrive in time. Try again.",
        ),
        413 => (
            "The request is too large",
            "The data sent is larger than this site accepts.",
        ),
        414 => (
            "The address is too long",
            "The address is longer than this site accepts.",
        ),
        416 => (
            "Range not available",
            "The part of the file asked for does not exist.",
        ),
        421 => (
            "Wrong connection",
            "This connection was opened for another site. Reload the page.",
        ),
        429 => (
            "Too many requests",
            "Too many requests came from your address. Wait a moment and try again.",
        ),
        431 => (
            "The request headers are too large",
            "The browser sent more header data than this site accepts. Clearing this site's cookies may help.",
        ),
        500 => (
            "Something went wrong",
            "The site hit an unexpected problem. Try again in a moment.",
        ),
        501 => (
            "Not available here",
            "This server cannot handle this kind of site.",
        ),
        502 => (
            "The site's server is not answering",
            "The gateway could not get a valid answer from the server behind this site. Try again in a moment.",
        ),
        503 => (
            "The site is unavailable",
            "No server for this site is available right now. Try again shortly.",
        ),
        504 => (
            "The site's server took too long",
            "The server behind this site did not answer in time. Try again in a moment.",
        ),
        c if c >= 500 => (
            "Something went wrong",
            "The site could not complete the request. Try again in a moment.",
        ),
        _ => (
            "The request could not be completed",
            "Check the address and try again.",
        ),
    }
}

/// The built-in page for `code`. Every variable part is escaped; the rest
/// are constants.
pub fn builtin_html(
    code: StatusCode,
    no_route: bool,
    host: Option<&str>,
    id: &str,
    branding: bool,
) -> String {
    let (title, sentence) = words(code, no_route);
    let n = code.as_u16();
    let mut s = String::with_capacity(4096 + CSS.len());
    s.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    s.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    s.push_str("<meta name=\"robots\" content=\"noindex\"><title>");
    s.push_str(&format!("{n} \u{b7} "));
    escape_html(title, &mut s);
    s.push_str("</title><style>");
    s.push_str(CSS);
    s.push_str("</style></head><body><main><p class=\"tag\">Error ");
    s.push_str(&n.to_string());
    s.push_str(" \u{b7} ");
    escape_html(reason(code), &mut s);
    s.push_str("</p><p class=\"code\" aria-hidden=\"true\">");
    s.push_str(&n.to_string());
    s.push_str("</p><h1>");
    escape_html(title, &mut s);
    s.push_str("</h1><p class=\"msg\">");
    escape_html(sentence, &mut s);
    s.push_str("</p><dl>");
    if let Some(h) = host.filter(|h| !h.is_empty()) {
        s.push_str("<div><dt>Host</dt><dd>");
        escape_html(h, &mut s);
        s.push_str("</dd></div>");
    }
    s.push_str("<div><dt>Request ID</dt><dd>");
    escape_html(id, &mut s);
    s.push_str("</dd></div></dl></main>");
    if branding {
        s.push_str("<footer><a href=\"");
        s.push_str(PRODUCT_URL);
        s.push_str("\" rel=\"noopener\">");
        s.push_str(LOGO);
        s.push_str("<span>Served by <b>Ployrix Gateway</b></span></a></footer>");
    }
    s.push_str("</body></html>");
    s
}

// ----- a route's pages ---------------------------------------------------

/// One piece of a page template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(Box<str>),
    Status,
    Reason,
    RequestId,
    Host,
}

/// A page with its placeholders found once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    segs: Box<[Seg]>,
    len: usize,
}

impl Template {
    pub fn parse(src: &str) -> Self {
        let mut segs = Vec::new();
        let mut rest = src;
        let mut lit = String::new();
        while let Some(i) = rest.find("{{") {
            lit.push_str(&rest[..i]);
            let after = &rest[i..];
            let found = [
                ("{{status}}", Seg::Status),
                ("{{reason}}", Seg::Reason),
                ("{{request_id}}", Seg::RequestId),
                ("{{host}}", Seg::Host),
            ]
            .into_iter()
            .find(|(p, _)| after.starts_with(p));
            match found {
                Some((p, seg)) => {
                    if !lit.is_empty() {
                        segs.push(Seg::Lit(std::mem::take(&mut lit).into()));
                    }
                    segs.push(seg);
                    rest = &after[p.len()..];
                }
                None => {
                    lit.push_str("{{");
                    rest = &after[2..];
                }
            }
        }
        lit.push_str(rest);
        if !lit.is_empty() {
            segs.push(Seg::Lit(lit.into()));
        }
        Self {
            segs: segs.into(),
            len: src.len(),
        }
    }

    /// The page with escaped values in place of the placeholders.
    pub fn render(&self, code: StatusCode, id: &str, host: Option<&str>) -> String {
        let mut s = String::with_capacity(self.len + 64);
        for seg in &self.segs {
            match seg {
                Seg::Lit(t) => s.push_str(t),
                Seg::Status => s.push_str(&code.as_u16().to_string()),
                Seg::Reason => escape_html(reason(code), &mut s),
                Seg::RequestId => escape_html(id, &mut s),
                Seg::Host => escape_html(host.unwrap_or(""), &mut s),
            }
        }
        s
    }
}

/// A route's compiled `errors` middleware.
#[derive(Debug, Default)]
pub struct RoutePages {
    exact: HashMap<u16, Template>,
    class4: Option<Template>,
    class5: Option<Template>,
    status: Box<[RangeInclusive<u16>]>,
    pub intercept: bool,
}

impl RoutePages {
    /// From the validated spec and the files read from its `dir` (key →
    /// page, see [`load_dir`]).
    pub fn new(
        spec: &ErrorPages,
        files: Option<&BTreeMap<String, String>>,
    ) -> Result<Self, String> {
        let mut p = Self {
            status: spec
                .status
                .iter()
                .map(|s| error_status_range(s).ok_or_else(|| format!("bad status entry '{s}'")))
                .collect::<Result<_, _>>()?,
            intercept: spec.intercept_upstream,
            ..Self::default()
        };
        for (key, page) in spec.pages.iter().chain(files.into_iter().flatten()) {
            let t = Template::parse(page);
            match key.as_str() {
                "4xx" => p.class4 = Some(t),
                "5xx" => p.class5 = Some(t),
                k => {
                    let c = error_page_key(k).ok_or_else(|| format!("bad page key '{k}'"))?;
                    p.exact.insert(*c.start(), t);
                }
            }
        }
        Ok(p)
    }

    /// The page for `code`: exact, then its class.
    pub fn page(&self, code: u16) -> Option<&Template> {
        self.exact.get(&code).or(match code {
            400..=499 => self.class4.as_ref(),
            500..=599 => self.class5.as_ref(),
            _ => None,
        })
    }

    pub fn intercepts(&self, code: u16) -> bool {
        self.status.iter().any(|r| r.contains(&code))
    }
}

// ----- `dir`: files read when a configuration is applied -----------------

/// Pages read from every route's `errors.dir`, by route id. Errors name
/// the route and its path in the document.
pub fn load_dirs(
    cfg: &GatewayConfig,
) -> Result<HashMap<String, Arc<BTreeMap<String, String>>>, ployrix_gateway_config::ConfigError> {
    let mut out = HashMap::new();
    let mut total: usize = cfg
        .routes
        .iter()
        .filter_map(|r| r.middlewares.errors.as_ref())
        .map(|e| e.pages.values().map(String::len).sum::<usize>())
        .sum();
    for (i, r) in cfg.routes.iter().enumerate() {
        let Some(e) = &r.middlewares.errors else {
            continue;
        };
        let Some(dir) = &e.dir else { continue };
        let at = format!("routes[{i}].middlewares.errors.dir");
        let fail = |m: String| ployrix_gateway_config::ConfigError {
            path: at.clone(),
            message: format!("route '{}': {m}", r.id),
        };
        let inline: usize = e.pages.values().map(String::len).sum();
        let files =
            load_dir(dir, MAX_ERROR_PAGES_PER_ROUTE_BYTES.saturating_sub(inline)).map_err(fail)?;
        if let Some(k) = files.keys().find(|k| e.pages.contains_key(*k)) {
            return Err(fail(format!(
                "page '{k}' is both inline and in the directory; keep one"
            )));
        }
        total += files.values().map(String::len).sum::<usize>();
        if total > MAX_ERROR_PAGES_TOTAL_BYTES {
            return Err(fail(format!(
                "error pages of all routes exceed {MAX_ERROR_PAGES_TOTAL_BYTES} bytes"
            )));
        }
        out.insert(r.id.clone(), Arc::new(files));
    }
    Ok(out)
}

/// At most this many directory entries are looked at.
const MAX_DIR_ENTRIES: usize = 4_096;

/// Reads `<key>.html` files (`404.html`, `5xx.html`) from `dir`: each a
/// regular file (not a link), UTF-8, at most [`MAX_ERROR_PAGE_BYTES`], all
/// together at most `budget` bytes. Other names are ignored. The
/// directory itself must not be a link either: a tenant who can write
/// its parent must not be able to point it elsewhere. Storage that does not
/// answer is not waited for longer than [`crate::waiting::PATIENCE`].
pub fn load_dir(dir: &Path, budget: usize) -> Result<BTreeMap<String, String>, String> {
    crate::waiting::within(dir, move |dir| load_dir_here(dir, budget))
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
}

fn load_dir_here(dir: &Path, budget: usize) -> Result<BTreeMap<String, String>, String> {
    use std::io::Read as _;
    let md = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    if !md.is_dir() {
        return Err(format!(
            "{} is not a directory (links are refused)",
            dir.display()
        ));
    }
    let mut out = BTreeMap::new();
    let mut used = 0usize;
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    for (n, entry) in entries.enumerate() {
        if n >= MAX_DIR_ENTRIES {
            return Err(format!(
                "more than {MAX_DIR_ENTRIES} entries in {}",
                dir.display()
            ));
        }
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        let name = entry.file_name();
        let Some(key) = name.to_str().and_then(|n| n.strip_suffix(".html")) else {
            continue;
        };
        if error_page_key(key).is_none() {
            continue;
        }
        // Not followed: a link is refused, not read.
        let seen = entry
            .metadata()
            .map_err(|e| format!("cannot read {key}.html: {e}"))?;
        if !seen.file_type().is_file() {
            return Err(format!("{key}.html is a link or not a regular file"));
        }
        if seen.len() > MAX_ERROR_PAGE_BYTES as u64 {
            return Err(format!(
                "{key}.html is larger than {MAX_ERROR_PAGE_BYTES} bytes"
            ));
        }
        let path = entry.path();
        let f = std::fs::File::open(&path).map_err(|e| format!("cannot open {key}.html: {e}"))?;
        let got = f
            .metadata()
            .map_err(|e| format!("cannot read {key}.html: {e}"))?;
        // The file opened is the one checked (not swapped for a link in
        // between).
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (got.dev(), got.ino()) != (seen.dev(), seen.ino()) || !got.is_file() {
                return Err(format!("{key}.html changed while it was read"));
            }
        }
        #[cfg(not(unix))]
        if !got.is_file() {
            return Err(format!("{key}.html is not a regular file"));
        }
        let mut buf = Vec::new();
        f.take(MAX_ERROR_PAGE_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {key}.html: {e}"))?;
        if buf.len() > MAX_ERROR_PAGE_BYTES {
            return Err(format!(
                "{key}.html is larger than {MAX_ERROR_PAGE_BYTES} bytes"
            ));
        }
        if buf.is_empty() {
            return Err(format!("{key}.html is empty"));
        }
        used += buf.len();
        if used > budget {
            return Err(format!(
                "the route's error pages exceed {MAX_ERROR_PAGES_PER_ROUTE_BYTES} bytes"
            ));
        }
        let text = String::from_utf8(buf).map_err(|_| format!("{key}.html is not UTF-8"))?;
        out.insert(key.to_owned(), text);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;

    fn ask(accept: Option<&'static str>, head: bool, host: &'static str) -> Ask {
        Ask {
            head,
            accept: accept.map(HeaderValue::from_static),
            authority: None,
            host: Some(HeaderValue::from_static(host)),
        }
    }

    async fn body(r: Response<Body>) -> String {
        let b = r.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8(b.to_vec()).expect("utf-8")
    }

    #[test]
    fn negotiation_prefers_what_the_client_names() {
        let n = |s: &'static str| negotiate(Some(&HeaderValue::from_static(s)));
        assert_eq!(negotiate(None), Format::Text);
        assert_eq!(n("*/*"), Format::Text);
        assert_eq!(
            n("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            Format::Html
        );
        assert_eq!(n("application/json"), Format::Json);
        assert_eq!(n("application/json, text/html;q=0.5"), Format::Json);
        assert_eq!(n("text/html;q=0.5, application/json;q=0.5"), Format::Html);
        assert_eq!(n("text/html;q=0"), Format::Text);
        assert_eq!(n("text/plain"), Format::Text);
    }

    #[tokio::test]
    async fn unmarked_responses_pass_untouched() {
        let r = Response::new(full("app"));
        let (r, id) = finish(r, &ask(Some("text/html"), false, "a.test"), true);
        assert!(id.is_none());
        assert_eq!(body(r).await, "app");
    }

    #[tokio::test]
    async fn html_json_text_and_head() {
        let a = ask(Some("text/html"), false, "a.test");
        let (r, id) = finish(crate::proxy::status(StatusCode::BAD_GATEWAY), &a, true);
        let id = id.expect("id");
        assert_eq!(id.len(), 12);
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        let h = r.headers().clone();
        assert_eq!(h["content-type"], "text/html; charset=utf-8");
        assert_eq!(h["cache-control"], "no-store");
        assert_eq!(h["x-content-type-options"], "nosniff");
        let csp = h["content-security-policy"].to_str().expect("csp");
        assert!(
            csp.starts_with("default-src 'none'; style-src 'sha256-"),
            "{csp}"
        );
        let html = body(r).await;
        assert!(html.contains("The site&#39;s server is not answering"));
        assert!(html.contains(&id));
        assert!(html.contains("a.test"));
        assert!(html.contains("Served by <b>Ployrix Gateway</b>"));
        assert!(html.len() <= 8 * 1024, "{} bytes", html.len());
        assert!(!html.contains("<script"));

        let (r, id) = finish(
            crate::proxy::status(StatusCode::SERVICE_UNAVAILABLE),
            &ask(Some("application/json"), false, "a.test"),
            true,
        );
        assert_eq!(r.headers()["content-type"], "application/json");
        let v: serde_json::Value = serde_json::from_str(&body(r).await).expect("json");
        assert_eq!(v["status"], 503);
        assert_eq!(v["error"], "Service Unavailable");
        assert_eq!(v["request_id"], id.expect("id").as_str());

        let (r, _) = finish(
            crate::proxy::status(StatusCode::GATEWAY_TIMEOUT),
            &ask(None, false, "a.test"),
            true,
        );
        assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
        assert_eq!(body(r).await, "504 Gateway Timeout\n");

        let (r, _) = finish(
            crate::proxy::status(StatusCode::BAD_GATEWAY),
            &ask(Some("text/html"), true, "a.test"),
            true,
        );
        assert!(!r.headers().contains_key("content-length"));
        assert_eq!(body(r).await, "");
    }

    #[test]
    fn the_csp_hash_matches_the_stylesheet() {
        let d = ring::digest::digest(&ring::digest::SHA256, CSS.as_bytes());
        let want = format!("'sha256-{}'", base64_engine::encode(d.as_ref()));
        assert!(builtin_csp().contains(&want));
        assert_eq!(base64_engine::encode(b"ab"), "YWI=");
        assert_eq!(base64_engine::encode(b"abc"), "YWJj");
        assert_eq!(base64_engine::encode(b"a"), "YQ==");
    }

    #[test]
    fn branding_off_removes_the_logo_and_link() {
        let on = builtin_html(StatusCode::NOT_FOUND, true, Some("x.test"), "abc", true);
        let off = builtin_html(StatusCode::NOT_FOUND, true, Some("x.test"), "abc", false);
        assert!(on.contains(PRODUCT_URL) && on.contains("<svg"));
        assert!(!off.contains(PRODUCT_URL));
        assert!(!off.contains("<svg"));
        assert!(!off.contains("Ployrix"));
        assert!(off.contains("No site is configured at this address"));
    }

    #[test]
    fn values_are_escaped_in_both_pages() {
        let evil = "<script>alert(1)</script>\"'&";
        let html = builtin_html(StatusCode::BAD_GATEWAY, false, Some(evil), evil, true);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;"));
        let t =
            Template::parse("<p>{{host}} {{request_id}} {{status}} {{reason}} {{other}} {{</p>");
        let out = t.render(StatusCode::NOT_FOUND, evil, Some(evil));
        assert!(!out.contains("<script>"));
        assert!(out.contains("404 Not Found {{other}} {{</p>"));
    }

    #[test]
    fn route_pages_go_exact_then_class() {
        let spec = ErrorPages {
            status: vec!["500-599".into(), "404".into()],
            pages: [("502", "exact"), ("5xx", "class")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            dir: None,
            intercept_upstream: true,
        };
        let files: BTreeMap<String, String> = [("4xx".to_owned(), "four".to_owned())].into();
        let p = RoutePages::new(&spec, Some(&files)).expect("compiles");
        let page = |c| {
            p.page(c)
                .map(|t| t.render(StatusCode::from_u16(c).expect("code"), "i", None))
        };
        assert_eq!(page(502).as_deref(), Some("exact"));
        assert_eq!(page(503).as_deref(), Some("class"));
        assert_eq!(page(410).as_deref(), Some("four"));
        assert!(p.intercepts(404) && p.intercepts(599) && !p.intercepts(403));
        let none = RoutePages::new(
            &ErrorPages {
                pages: [("404".to_owned(), "x".to_owned())].into(),
                ..ErrorPages::default()
            },
            None,
        )
        .expect("compiles");
        assert!(none.page(500).is_none());
    }

    #[test]
    fn intercept_keeps_only_safe_headers_and_skips_head_and_304() {
        let pages = RoutePages::new(
            &ErrorPages {
                status: vec!["400-599".into()],
                intercept_upstream: true,
                ..ErrorPages::default()
            },
            None,
        )
        .expect("compiles");
        let app = |code: u16| {
            let mut r = Response::new(full("secret body"));
            *r.status_mut() = StatusCode::from_u16(code).expect("code");
            let h = r.headers_mut();
            h.insert(header::SET_COOKIE, HeaderValue::from_static("s=1"));
            h.insert("x-app-internal", HeaderValue::from_static("10.0.0.5"));
            h.insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
            r
        };
        let r = intercept(app(503), Some(&pages), false);
        assert!(is_marked(&r));
        assert!(!r.headers().contains_key(header::SET_COOKIE));
        assert!(!r.headers().contains_key("x-app-internal"));
        assert_eq!(r.headers()[header::RETRY_AFTER], "30");
        assert!(!is_marked(&intercept(app(503), Some(&pages), true)), "HEAD");
        assert!(!is_marked(&intercept(app(304), Some(&pages), false)));
        assert!(!is_marked(&intercept(app(101), Some(&pages), false)));
        assert!(!is_marked(&intercept(app(200), Some(&pages), false)));
        let off = RoutePages {
            intercept: false,
            ..RoutePages::new(
                &ErrorPages {
                    status: vec!["400-599".into()],
                    intercept_upstream: true,
                    ..ErrorPages::default()
                },
                None,
            )
            .expect("compiles")
        };
        assert!(!is_marked(&intercept(app(503), Some(&off), false)));
        assert!(!is_marked(&intercept(app(503), None, false)));
    }

    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "gw-errpages-{tag}-{}-{}",
                std::process::id(),
                request_id()
            ));
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dir_pages_are_read_with_limits() {
        let d = Scratch::new("ok");
        std::fs::write(d.0.join("404.html"), "<h1>{{status}}</h1>").expect("write");
        std::fs::write(d.0.join("5xx.html"), "five").expect("write");
        std::fs::write(d.0.join("style.css"), "ignored").expect("write");
        std::fs::write(d.0.join("399.html"), "ignored").expect("write");
        let got = load_dir(&d.0, MAX_ERROR_PAGES_PER_ROUTE_BYTES).expect("loads");
        assert_eq!(got.keys().collect::<Vec<_>>(), ["404", "5xx"]);

        std::fs::write(d.0.join("500.html"), vec![b'a'; MAX_ERROR_PAGE_BYTES + 1]).expect("w");
        let e = load_dir(&d.0, MAX_ERROR_PAGES_PER_ROUTE_BYTES).expect_err("too big");
        assert!(e.contains("500.html is larger"), "{e}");
        std::fs::write(d.0.join("500.html"), vec![b'a'; MAX_ERROR_PAGE_BYTES]).expect("w");
        assert!(
            load_dir(&d.0, MAX_ERROR_PAGE_BYTES).is_err(),
            "route budget"
        );
        std::fs::write(d.0.join("500.html"), [0xff, 0xfe]).expect("w");
        assert!(
            load_dir(&d.0, MAX_ERROR_PAGES_PER_ROUTE_BYTES)
                .expect_err("utf-8")
                .contains("UTF-8")
        );
    }

    #[cfg(unix)]
    #[test]
    fn links_are_refused() {
        let d = Scratch::new("link");
        let outside = Scratch::new("outside");
        std::fs::write(outside.0.join("secret.html"), "secret").expect("write");
        std::os::unix::fs::symlink(outside.0.join("secret.html"), d.0.join("404.html"))
            .expect("link");
        let e = load_dir(&d.0, MAX_ERROR_PAGES_PER_ROUTE_BYTES).expect_err("link file");
        assert!(e.contains("404.html is a link"), "{e}");
        let linked_dir = d.0.join("dirlink");
        std::os::unix::fs::symlink(&outside.0, &linked_dir).expect("link");
        assert!(
            load_dir(&linked_dir, MAX_ERROR_PAGES_PER_ROUTE_BYTES).is_err(),
            "linked dir"
        );
        std::fs::create_dir(d.0.join("sub")).expect("mkdir");
        std::fs::remove_file(d.0.join("404.html")).expect("rm");
        std::fs::create_dir(d.0.join("503.html")).expect("mkdir");
        assert!(
            load_dir(&d.0, MAX_ERROR_PAGES_PER_ROUTE_BYTES)
                .expect_err("dir")
                .contains("503.html")
        );
    }
}
