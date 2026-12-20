//! Previews of a route's error pages for the panel.
//!
//! The panel's own Content-Security-Policy (`style-src 'self'`) applies to a
//! `srcdoc` frame, so a page's inline styles would not show there. A preview
//! is instead stored here (filled in as the gateway fills a page, with the
//! same escaping) and served from its own address with a policy of its own,
//! which the page's author's CSS needs and nothing else (see
//! [`CONTENT_SECURITY_POLICY`]).
//!
//! Nothing is kept for long or in bulk: a preview lives [`TTL`], a page is
//! at most [`MAX_PAGE_BYTES`], a session holds at most
//! [`MAX_PER_SESSION`] of them (the oldest goes first) and the whole store
//! [`MAX_TOTAL`]. Only the session that made a preview can read it.

use ployrix_gateway_config::bounds::MAX_ERROR_PAGE_BYTES;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a preview can be read.
pub const TTL: Duration = Duration::from_secs(120);
/// The largest page accepted (the gateway's own limit for one page).
pub const MAX_PAGE_BYTES: usize = MAX_ERROR_PAGE_BYTES;
/// The largest filled page: placeholders can make a page longer (a host name
/// is up to 253 bytes where `{{host}}` took 8).
pub const MAX_FILLED_BYTES: usize = 4 * MAX_PAGE_BYTES;
/// Previews one session keeps; a new one beyond it replaces the oldest.
pub const MAX_PER_SESSION: usize = 8;
/// Previews of all sessions together.
pub const MAX_TOTAL: usize = 256;

/// What the preview's response says about itself: no scripts, no network,
/// no navigation (`sandbox` without any `allow-`), inline styles and `data:`
/// images only, and framing by the panel's own origin only.
pub const CONTENT_SECURITY_POLICY: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

struct Entry {
    id: String,
    /// The session that made it (a hash, never the cookie).
    owner: String,
    html: String,
    expires: Instant,
}

/// The previews held right now.
#[derive(Default)]
pub struct Previews {
    inner: Mutex<VecDeque<Entry>>,
}

/// Never prints the pages.
impl std::fmt::Debug for Previews {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Previews").finish_non_exhaustive()
    }
}

/// Why a preview was not made.
#[derive(Debug, PartialEq, Eq)]
pub enum PreviewError {
    Invalid(String),
    NoRandomness,
}

impl Previews {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Entry>> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Stores the filled page for `owner`; returns its id. `ttl` is [`TTL`]
    /// outside tests.
    pub fn put(
        &self,
        owner: &str,
        html: String,
        now: Instant,
        ttl: Duration,
    ) -> Result<String, PreviewError> {
        let id = ployrix_security::random_token().map_err(|_| PreviewError::NoRandomness)?;
        let mut q = self.lock();
        q.retain(|e| e.expires > now);
        // The oldest of this session goes when it holds its share.
        let mut mine = q.iter().filter(|e| e.owner == owner).count();
        while mine >= MAX_PER_SESSION {
            if let Some(at) = q.iter().position(|e| e.owner == owner) {
                q.remove(at);
            }
            mine -= 1;
        }
        while q.len() >= MAX_TOTAL {
            q.pop_front();
        }
        q.push_back(Entry {
            id: id.clone(),
            owner: owner.to_owned(),
            html,
            expires: now + ttl,
        });
        Ok(id)
    }

    /// The page, if `owner` made it and it has not expired.
    pub fn get(&self, owner: &str, id: &str, now: Instant) -> Option<String> {
        let mut q = self.lock();
        q.retain(|e| e.expires > now);
        q.iter()
            .find(|e| e.id == id && e.owner == owner)
            .map(|e| e.html.clone())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

/// A short random request id, like the gateway's (12 hex digits).
pub fn request_id() -> String {
    let mut b = [0u8; 6];
    // A fixed id would only make the sample look the same twice.
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

/// Escapes text for HTML element content and quoted attributes (the same
/// five characters as the gateway).
fn escape_html(s: &str, out: &mut String) {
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

/// The host a sample may name: a DNS name, lowercase.
pub fn host_of(raw: Option<&str>) -> Result<String, PreviewError> {
    let h = raw.unwrap_or("").trim().to_ascii_lowercase();
    if h.len() > 253
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(PreviewError::Invalid(
            "host: a DNS name (letters, digits, '.' and '-', at most 253 characters)".into(),
        ));
    }
    Ok(h)
}

/// The page with `{{status}}`, `{{reason}}`, `{{request_id}}` and `{{host}}`
/// replaced as the gateway does (`error_page::Template`): a left-to-right
/// scan, unknown `{{` kept as written, values escaped and never scanned
/// again.
pub fn fill(html: &str, status: u16, host: &str, request_id: &str) -> Result<String, PreviewError> {
    if html.len() > MAX_PAGE_BYTES {
        return Err(PreviewError::Invalid(format!(
            "html: {} bytes exceed the {MAX_PAGE_BYTES} byte limit of one page",
            html.len()
        )));
    }
    let code = http::StatusCode::from_u16(status)
        .ok()
        .filter(|c| (400..=599).contains(&c.as_u16()))
        .ok_or_else(|| PreviewError::Invalid("status: a code within 400-599".into()))?;
    let reason = code.canonical_reason().unwrap_or("Error");
    let mut out = String::with_capacity(html.len() + 64);
    let mut rest = html;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let found = [
            ("{{status}}", 0),
            ("{{reason}}", 1),
            ("{{request_id}}", 2),
            ("{{host}}", 3),
        ]
        .into_iter()
        .find(|(p, _)| after.starts_with(p));
        match found {
            Some((p, which)) => {
                match which {
                    0 => out.push_str(&code.as_u16().to_string()),
                    1 => escape_html(reason, &mut out),
                    2 => escape_html(request_id, &mut out),
                    _ => escape_html(host, &mut out),
                }
                rest = &after[p.len()..];
            }
            None => {
                out.push_str("{{");
                rest = &after[2..];
            }
        }
        if out.len() > MAX_FILLED_BYTES {
            return Err(PreviewError::Invalid(format!(
                "html: the page is over {MAX_FILLED_BYTES} bytes once its placeholders are filled"
            )));
        }
    }
    out.push_str(rest);
    if out.len() > MAX_FILLED_BYTES {
        return Err(PreviewError::Invalid(format!(
            "html: the page is over {MAX_FILLED_BYTES} bytes once its placeholders are filled"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_filled_and_escaped_like_the_gateway_does() {
        let page =
            "<h1>{{status}} {{reason}}</h1><p>{{request_id}} on {{host}} {{nope}} {{ {{host</p>";
        let mine = fill(page, 404, "ex.com", "a1b2").unwrap();
        // The gateway's own template, the same page.
        let t = ployrix_gateway::error_page::Template::parse(page);
        let theirs = t.render(http::StatusCode::NOT_FOUND, "a1b2", Some("ex.com"));
        assert_eq!(mine, theirs);
        assert!(mine.contains("{{nope}}"), "{mine}");
        // Values are escaped, and what they produce is not scanned again.
        let evil = fill("{{request_id}}|{{host}}", 500, "a.b", "<b>{{host}}\"'&").unwrap();
        assert_eq!(evil, "&lt;b&gt;{{host}}&quot;&#39;&amp;|a.b");
        assert_eq!(
            fill("{{reason}}", 429, "", "x").unwrap(),
            "Too Many Requests"
        );
    }

    #[test]
    fn status_host_and_size_are_bounded() {
        for s in [0, 200, 399, 600, 65535] {
            assert!(fill("x", s, "", "i").is_err(), "{s}");
        }
        assert!(fill("x", 400, "", "i").is_ok());
        assert!(fill("x", 599, "", "i").is_ok());
        assert!(fill(&"x".repeat(MAX_PAGE_BYTES), 500, "", "i").is_ok());
        let e = fill(&"x".repeat(MAX_PAGE_BYTES + 1), 500, "", "i").unwrap_err();
        assert!(matches!(e, PreviewError::Invalid(m) if m.contains("byte limit")));
        // Placeholders cannot blow a page up without bound.
        let host = "h".repeat(253);
        let e = fill(&"{{host}}".repeat(MAX_PAGE_BYTES / 8), 500, &host, "i").unwrap_err();
        assert!(matches!(e, PreviewError::Invalid(m) if m.contains("once its placeholders")));
        assert_eq!(host_of(Some(" Ex.COM ")).unwrap(), "ex.com");
        assert_eq!(host_of(None).unwrap(), "");
        for bad in ["a b", "a/b", "<x>", "h\u{e9}", &"a".repeat(254)] {
            assert!(host_of(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_preview_is_read_by_its_session_only_and_expires() {
        let p = Previews::default();
        let t0 = Instant::now();
        let id = p.put("s1", "<p>a</p>".into(), t0, TTL).unwrap();
        assert_eq!(id.len(), 64);
        assert_eq!(p.get("s1", &id, t0).as_deref(), Some("<p>a</p>"));
        assert_eq!(p.get("s2", &id, t0), None, "another session");
        assert_eq!(p.get("s1", "nope", t0), None);
        assert!(
            p.get("s1", &id, t0 + TTL - Duration::from_secs(1))
                .is_some()
        );
        assert_eq!(p.get("s1", &id, t0 + TTL), None, "expired");
        assert_eq!(p.len(), 0, "expired entries are dropped");
    }

    #[test]
    fn a_session_keeps_a_few_previews_and_the_oldest_goes_first() {
        let p = Previews::default();
        let t0 = Instant::now();
        let other = p.put("s2", "other".into(), t0, TTL).unwrap();
        let ids: Vec<_> = (0..MAX_PER_SESSION + 3)
            .map(|i| p.put("s1", format!("page {i}"), t0, TTL).unwrap())
            .collect();
        assert_eq!(p.len(), MAX_PER_SESSION + 1);
        for id in &ids[..3] {
            assert_eq!(p.get("s1", id, t0), None, "the oldest are gone");
        }
        assert_eq!(p.get("s1", &ids[3], t0).as_deref(), Some("page 3"));
        assert_eq!(p.get("s1", &ids[10], t0).as_deref(), Some("page 10"));
        assert!(
            p.get("s2", &other, t0).is_some(),
            "other sessions are untouched"
        );
    }

    #[test]
    fn the_whole_store_is_bounded_too() {
        let p = Previews::default();
        let t0 = Instant::now();
        let first = p.put("s0", "first".into(), t0, TTL).unwrap();
        for i in 1..MAX_TOTAL + 10 {
            p.put(&format!("s{i}"), "x".into(), t0, TTL).unwrap();
        }
        assert_eq!(p.len(), MAX_TOTAL);
        assert_eq!(p.get("s0", &first, t0), None, "the oldest overall went");
    }
}
