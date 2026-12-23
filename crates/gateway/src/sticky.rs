//! A visitor's target by cookie (`upstreams[].sticky`, ADR G0017).
//!
//! The cookie holds a hash of the target it stands for and nothing else, so
//! no state is kept and every node reads every other's. It is a wish: a
//! target that may get no request is not asked because of it.

use crate::balancer::Endpoint;
use http::{HeaderMap, HeaderValue, header};

type Token = [u8; 16];

/// A compiled `sticky`.
#[derive(Debug)]
pub struct Sticky {
    name: Box<str>,
    /// Behind the cookie's value, without `Secure`.
    attributes: Box<str>,
    /// Per endpoint, in the balancer's order.
    tokens: Box<[Token]>,
}

/// The `Set-Cookie` of an answer on its way out. No header yet, so that the
/// response cache can neither keep it nor refuse the answer because of it.
#[derive(Debug, Clone)]
pub(crate) struct NewCookie(HeaderValue);

/// What the request said, read before its headers are handed on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asked {
    /// The endpoint its cookie names.
    pub(crate) target: Option<usize>,
    https: bool,
}

/// The value of the request's first cookie of this name.
pub(crate) fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    h.get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .find_map(|pair| {
            pair.trim_ascii()
                .strip_prefix(name.as_bytes())?
                .strip_prefix(b"=")
        })
}

fn token(upstream: &str, target: &str) -> Token {
    let mut c = ring::digest::Context::new(&ring::digest::SHA256);
    c.update(upstream.as_bytes());
    c.update(b"\0");
    c.update(target.as_bytes());
    let hash = c.finish();
    let mut out = [0; 16];
    for (pair, b) in out.as_chunks_mut::<2>().0.iter_mut().zip(hash.as_ref()) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        *pair = [HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]];
    }
    out
}

impl Sticky {
    pub fn new(c: &ployrix_gateway_config::Sticky, upstream: &str, endpoints: &[Endpoint]) -> Self {
        let name = c.cookie.clone().unwrap_or_else(|| {
            let t = token(upstream, "");
            format!("gw_{}", String::from_utf8_lossy(&t[..8]))
        });
        let age = c
            .max_age_seconds
            .map(|a| format!("; Max-Age={a}"))
            .unwrap_or_default();
        Self {
            name: name.into(),
            attributes: format!("; Path=/; HttpOnly; SameSite=Lax{age}").into(),
            // By address, also for a named target: a container that came
            // back at another one has lost its visitors' sessions.
            tokens: endpoints
                .iter()
                .map(|e| token(upstream, &e.address.to_string()))
                .collect(),
        }
    }

    pub(crate) fn ask(&self, h: &HeaderMap, https: bool) -> Asked {
        let value = cookie(h, &self.name);
        Asked {
            target: value.and_then(|v| self.tokens.iter().position(|t| t == v)),
            https,
        }
    }

    /// The cookie for an answer of endpoint `by`, if the visitor does not
    /// have it already. A target that fails is not worth staying on.
    pub(crate) fn cookie(
        &self,
        asked: Asked,
        by: usize,
        status: http::StatusCode,
    ) -> Option<NewCookie> {
        if asked.target == Some(by) || status.is_server_error() {
            return None;
        }
        let value = std::str::from_utf8(self.tokens.get(by)?).ok()?;
        let secure = if asked.https { "; Secure" } else { "" };
        HeaderValue::try_from(format!("{}={value}{}{secure}", self.name, self.attributes))
            .ok()
            .map(NewCookie)
    }
}

/// Puts a new cookie on the finished answer. Not on one that shared caches
/// may keep: they would hand it, and with it the target, to everybody.
pub(crate) fn finish(resp: &mut http::Response<crate::client::Body>) {
    let Some(NewCookie(v)) = resp.extensions_mut().remove::<NewCookie>() else {
        return;
    };
    let shared = resp
        .headers()
        .get_all(header::CACHE_CONTROL)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|d| {
            d.eq_ignore_ascii_case(b"public")
                || d.get(..9)
                    .is_some_and(|n| n.eq_ignore_ascii_case(b"s-maxage="))
        });
    if !shared {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}
