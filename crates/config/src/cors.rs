//! `middlewares.cors`: which websites' scripts may read a route's
//! answers (Cross-Origin Resource Sharing). See ADR G0015.

use crate::{ConfigError, GatewayConfig, MiddlewareKind, Middlewares};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_CORS_ORIGINS: usize = 64;
pub const MAX_CORS_METHODS: usize = 16;
pub const MAX_CORS_HEADERS: usize = 64;
/// The longest any browser keeps a preflight answer (Firefox).
pub const MAX_CORS_AGE_SECONDS: u32 = 86_400;

/// The route's CORS policy. The gateway answers preflight requests itself
/// and writes the `Access-Control-*` headers of every answer; the
/// application's own are replaced. It tells browsers what other websites
/// may read and is no access control: requests are not refused by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Cors {
    /// Websites allowed: an origin (`https://app.example.com`), every
    /// subdomain (`https://*.example.com`, any depth, not `example.com`
    /// itself), or `*` alone for any website.
    pub allow_origins: Vec<String>,
    /// Methods allowed besides what browsers always send; `*` allows any.
    #[serde(default = "default_methods")]
    pub allow_methods: Vec<String>,
    /// Request headers allowed, such as `Content-Type` and
    /// `Authorization`. `*` allows any but `Authorization`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_headers: Vec<String>,
    /// Response headers scripts may read besides the basic ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose_headers: Vec<String>,
    /// Requests may carry cookies and other credentials. Not with `*`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_credentials: bool,
    /// How long browsers may keep a preflight answer (0-86400, default
    /// 600).
    #[serde(default = "default_max_age")]
    pub max_age_seconds: u32,
}

impl Cors {
    /// What is wrong with the policy by itself.
    pub fn problems(&self) -> Vec<ConfigError> {
        let mut v = crate::Validator::default();
        v.cors(
            "",
            &Middlewares {
                cors: Some(Box::new(self.clone())),
                ..Middlewares::default()
            },
        );
        v.errors
    }
}

fn default_methods() -> Vec<String> {
    ["GET", "HEAD", "POST"].map(str::to_owned).to_vec()
}
fn default_max_age() -> u32 {
    600
}

/// One entry of `allow_origins`, in the form browsers send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsOrigin {
    Any,
    Exact(String),
    /// `https://*.example.com:8443`: what comes before and after the
    /// subdomain (`https://`, `.example.com:8443`).
    Subdomains {
        before: String,
        after: String,
    },
}

impl CorsOrigin {
    pub fn parse(s: &str) -> Result<Self, String> {
        const SHAPE: &str = "must be an origin as browsers send it, such as https://app.example.com, https://*.example.com or http://localhost:3000";
        if s == "*" {
            return Ok(Self::Any);
        }
        if s == "null" {
            return Err("'null' is what any sandboxed page sends, so it allows every website; name the real origins".into());
        }
        let s = s.to_ascii_lowercase();
        let (scheme, rest) = s.split_once("://").ok_or(SHAPE)?;
        let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_lowercase())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
        if !scheme_ok || s.len() > 300 {
            return Err(SHAPE.into());
        }
        if rest.ends_with('/') && rest.matches('/').count() == 1 {
            return Err("an origin has no trailing '/'".into());
        }
        let web = matches!(scheme, "http" | "https");
        let v6 = web && rest.starts_with('[');
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !v6 || h.ends_with(']') => (h, Some(p)),
            _ => (rest, None),
        };
        if let Some(p) = port {
            let n: u16 = p
                .parse()
                .ok()
                .filter(|n: &u16| *n > 0 && n.to_string() == p)
                .ok_or(SHAPE)?;
            if (scheme, n) == ("https", 443) || (scheme, n) == ("http", 80) {
                return Err(format!("browsers leave out the default port: drop ':{p}'"));
            }
        }
        if v6 {
            let ip: std::net::Ipv6Addr = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .and_then(|h| h.parse().ok())
                .ok_or(SHAPE)?;
            let port = port.map(|p| format!(":{p}")).unwrap_or_default();
            return Ok(Self::Exact(format!("{scheme}://[{ip}]{port}")));
        }
        let wild = host.strip_prefix("*.");
        let labels: Vec<&str> = wild.unwrap_or(host).split('.').collect();
        // `_` is not a DNS host name, but browsers accept it (and Android
        // and extension origins use it).
        let labels_ok = labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        });
        if !labels_ok {
            return Err(SHAPE.into());
        }
        if wild.is_none() {
            return Ok(Self::Exact(s));
        }
        if !web || labels.len() < 2 {
            return Err(
                "a wildcard needs http or https and a domain of at least two names (https://*.example.com)"
                    .into(),
            );
        }
        if labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("an IP address has no subdomains".into());
        }
        Ok(Self::Subdomains {
            before: format!("{scheme}://"),
            after: rest[1..].to_owned(),
        })
    }

    /// Whether a request's `Origin` is this one.
    pub fn matches(&self, origin: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(e) => e == origin,
            Self::Subdomains { before, after } => origin
                .strip_prefix(before.as_str())
                .and_then(|o| o.strip_suffix(after.as_str()))
                .is_some_and(|sub| {
                    // Nothing but a host name, so no other origin can be
                    // spelled to end the same way.
                    !sub.is_empty()
                        && sub.split('.').all(|l| {
                            !l.is_empty()
                                && l.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                        })
                }),
        }
    }

    /// Plain HTTP to another machine: anyone on the way can be that site.
    fn is_open_http(&self) -> bool {
        let rest = match self {
            Self::Any => return false,
            Self::Exact(e) => e.as_str(),
            Self::Subdomains { before, .. } => return before == "http://",
        };
        rest.strip_prefix("http://").is_some_and(|h| {
            let host = h.rsplit_once(':').map_or(h, |(h, _)| h);
            !(host == "localhost"
                || host.ends_with(".localhost")
                || h.starts_with("[::1]")
                || host
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|ip| ip.is_loopback()))
        })
    }
}

impl crate::Validator {
    pub(crate) fn cors(&mut self, p: &str, m: &Middlewares) {
        let Some(c) = &m.cors else { return };
        let q = format!("{p}.cors");
        if c.allow_origins.is_empty() {
            self.err(
                format!("{q}.allow_origins"),
                "needs at least one origin, or \"*\" for any website",
            );
        }
        for (what, n, max) in [
            ("allow_origins", c.allow_origins.len(), MAX_CORS_ORIGINS),
            ("allow_methods", c.allow_methods.len(), MAX_CORS_METHODS),
            ("allow_headers", c.allow_headers.len(), MAX_CORS_HEADERS),
            ("expose_headers", c.expose_headers.len(), MAX_CORS_HEADERS),
        ] {
            if n > max {
                self.err(format!("{q}.{what}"), format!("more than {max} entries"));
            }
        }
        let mut seen = BTreeSet::new();
        for (i, o) in c.allow_origins.iter().enumerate() {
            let at = format!("{q}.allow_origins[{i}]");
            match CorsOrigin::parse(o) {
                Err(why) => self.err(at, why),
                Ok(CorsOrigin::Any) if c.allow_origins.len() > 1 => {
                    self.err(at, "'*' allows every website; list it alone");
                }
                Ok(CorsOrigin::Any) if c.allow_credentials => self.err(
                    at,
                    "'*' cannot be used with allow_credentials: every website could act as the signed-in visitor; name the origins",
                ),
                Ok(_) => {
                    if !seen.insert(o.to_ascii_lowercase()) {
                        self.err(at, "listed twice");
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        for (i, x) in c.allow_methods.iter().enumerate() {
            let at = format!("{q}.allow_methods[{i}]");
            if x == "*" && c.allow_credentials {
                self.err(
                    at,
                    "browsers do not read '*' as any method when credentials are allowed; name the methods",
                );
            } else if x == "*" {
                seen.insert(x);
            } else if x.is_empty() || x.len() > 32 || !x.bytes().all(|b| b.is_ascii_uppercase()) {
                self.err(at, "must be a method in upper case, such as PUT");
            } else if matches!(x.as_str(), "CONNECT" | "TRACE") {
                self.err(at, format!("{x} is never allowed"));
            } else if !seen.insert(x) {
                self.err(at, "listed twice");
            }
        }
        for (what, list) in [
            ("allow_headers", &c.allow_headers),
            ("expose_headers", &c.expose_headers),
        ] {
            let mut seen = BTreeSet::new();
            for (i, h) in list.iter().enumerate() {
                let at = format!("{q}.{what}[{i}]");
                if h == "*" && c.allow_credentials {
                    self.err(
                        at,
                        "browsers do not read '*' as any header when credentials are allowed; name the headers",
                    );
                } else if h != "*" && !crate::api_gateway::header_name_ok(h) {
                    self.err(at, "must be an HTTP header name");
                } else if !seen.insert(h.to_ascii_lowercase()) {
                    self.err(at, "listed twice");
                }
            }
        }
        if c.max_age_seconds > MAX_CORS_AGE_SECONDS {
            self.err(
                format!("{q}.max_age_seconds"),
                format!("must be between 0 and {MAX_CORS_AGE_SECONDS}"),
            );
        }
        for name in m.response_headers.keys() {
            let of = crate::ruled_header(name).to_ascii_lowercase();
            if of.starts_with("access-control-") {
                self.err(
                    format!("{p}.response_headers.{name}"),
                    "cors writes the Access-Control headers of this route; set it there",
                );
            }
        }
    }
}

/// Policies that let credentials go to a site read over plain HTTP.
pub(crate) fn warnings(c: &GatewayConfig) -> impl Iterator<Item = ConfigError> + '_ {
    c.routes.iter().enumerate().filter_map(|(i, r)| {
        let m = &r.middlewares;
        let c = m
            .cors
            .as_ref()
            .filter(|c| c.allow_credentials && m.runs(MiddlewareKind::Cors))?;
        let (j, o) = c
            .allow_origins
            .iter()
            .enumerate()
            .find(|(_, o)| CorsOrigin::parse(o).is_ok_and(|o| o.is_open_http()))?;
        Some(ConfigError {
            path: format!("routes[{i}].middlewares.cors.allow_origins[{j}]"),
            message: format!(
                "{o} is plain HTTP: anyone on a visitor's network can pose as it and read this route's answers with the visitor's cookies; use https"
            ),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> CorsOrigin {
        CorsOrigin::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn origins_are_what_browsers_send() {
        for (entry, yes, no) in [
            (
                "https://App.example.com",
                vec!["https://app.example.com"],
                vec![
                    "http://app.example.com",
                    "https://app.example.com:8443",
                    "https://app.example.com.evil.test",
                    "https://xapp.example.com",
                    "null",
                    "",
                ],
            ),
            (
                "https://*.example.com",
                vec!["https://a.example.com", "https://a.b.example.com"],
                vec![
                    "https://example.com",
                    "https://.example.com",
                    "https://evilexample.com",
                    "http://a.example.com",
                    "https://a.example.com:8443",
                    "https://evil.test/.example.com",
                    "https://evil.test#.example.com",
                    "https://evil.test:1.example.com",
                    "https://user@.example.com",
                    "https://a..example.com",
                ],
            ),
            (
                "http://*.lab.test:8080",
                vec!["http://a.lab.test:8080"],
                vec!["http://a.lab.test", "http://a.lab.test:80801"],
            ),
            (
                "http://[::1]:3000",
                vec!["http://[::1]:3000"],
                vec!["http://[::1]"],
            ),
            ("http://[0:0::1]", vec!["http://[::1]"], vec![]),
            (
                "capacitor://localhost",
                vec!["capacitor://localhost"],
                vec![],
            ),
        ] {
            let o = ok(entry);
            for y in yes {
                assert!(o.matches(y), "{entry} takes {y}");
            }
            for n in no {
                assert!(!o.matches(n), "{entry} refuses {n}");
            }
        }
        for bad in [
            "",
            "null",
            "example.com",
            "https://",
            "https://a.test/",
            "https://a.test/x",
            "https://a.test:443",
            "http://a.test:80",
            "https://a.test:0",
            "https://a.test:099999",
            "https://*",
            "https://*.com",
            "https://a.*.test",
            "https://*a.test",
            "https://u@a.test",
            "https://a.test?x",
            "https://a b.test",
            "https://ü.test",
            "https://a..test",
            "https://*.0.0.1",
            "capacitor://*.a.test",
            "1x://a.test",
            "https://[::1",
            "https://[nope]",
        ] {
            assert!(CorsOrigin::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plain_http_is_told_from_this_machine() {
        for (o, open) in [
            ("http://a.test", true),
            ("http://a.test:81", true),
            ("http://*.a.test", true),
            ("http://localhost.evil.test", true),
            ("http://localhost:3000", false),
            ("http://app.localhost", false),
            ("http://127.0.0.1:5173", false),
            ("http://[::1]:5173", false),
            ("https://a.test", false),
        ] {
            assert_eq!(ok(o).is_open_http(), open, "{o}");
        }
    }
}
