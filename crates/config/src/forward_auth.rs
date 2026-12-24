//! `middlewares.forward_auth`: an external sign-in service (Authelia,
//! Authentik, oauth2-proxy, ...) decides about every request of a route.
//! See ADR G0014.

use crate::{GatewayConfig, Middlewares, RouteAction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Most headers taken over from the service's answer.
pub const MAX_FORWARD_AUTH_HEADERS: usize = 32;

/// Asks a sign-in service about each request before it goes on. A 2xx
/// answer lets it on; a redirect or a 4xx goes to the visitor as it is;
/// anything else, no answer included, refuses the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ForwardAuth {
    /// The service: an upstream of the route's tenant.
    pub upstream: String,
    /// The path (and query) asked, such as `/api/authz/forward-auth`
    /// (Authelia) or `/outpost.goauthentik.io/auth/traefik` (Authentik).
    pub path: String,
    /// Headers of a 2xx answer set on the request that goes on, such as
    /// `Remote-User`. The client's own copies are always removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_headers: Vec<String>,
    /// Longest wait for the service's answer (100-30000, default 5000).
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    /// Most questions at once for the route (1-4096, default 256); a
    /// request over it gets 503.
    #[serde(default = "default_in_flight")]
    pub max_in_flight: u32,
}

fn default_timeout() -> u64 {
    5_000
}
fn default_in_flight() -> u32 {
    256
}

/// Request headers the gateway or the protocol owns: never taken over
/// from an answer.
const NOT_IDENTITY_HEADERS: [&str; 6] = [
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "proxy-authenticate",
    "expect",
    "content-type",
];

pub(crate) fn owned_by_the_gateway(folded: &str) -> bool {
    crate::RESERVED_HEADERS.contains(&folded)
        || NOT_IDENTITY_HEADERS.contains(&folded)
        || folded.starts_with("x-ployrix-")
        || matches!(folded, "x-real-ip" | "forwarded")
        || [
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-server",
        ]
        .contains(&folded)
}

impl crate::Validator {
    /// The settings that need no other part of the document.
    pub(crate) fn forward_auth_settings(&mut self, p: &str, m: &Middlewares) {
        let Some(f) = &m.forward_auth else { return };
        let q = format!("{p}.forward_auth");
        if !f.path.starts_with('/')
            || f.path.len() > 1_024
            || f.path.contains(['#', '\\'])
            || !f.path.bytes().all(|b| b.is_ascii_graphic())
        {
            self.err(
                format!("{q}.path"),
                "must start with '/', printable ASCII without spaces, '#' or '\\', at most 1024 bytes",
            );
        }
        if f.response_headers.len() > MAX_FORWARD_AUTH_HEADERS {
            self.err(
                format!("{q}.response_headers"),
                format!("more than {MAX_FORWARD_AUTH_HEADERS} headers"),
            );
        }
        let mut seen = BTreeSet::new();
        for (i, h) in f.response_headers.iter().enumerate() {
            // Compared as an application may read them: case ignored and
            // `_` as `-`.
            let folded = h.to_ascii_lowercase().replace('_', "-");
            let at = format!("{q}.response_headers[{i}]");
            if !crate::api_gateway::header_name_ok(h) {
                self.err(at, "must be an HTTP header name");
            } else if owned_by_the_gateway(&folded) {
                self.err(at, format!("'{h}' cannot be taken from the answer"));
            } else if !seen.insert(folded) {
                self.err(at, "listed twice (case is ignored and '_' is read as '-')");
            }
        }
        if !(100..=30_000).contains(&f.timeout_ms) {
            self.err(format!("{q}.timeout_ms"), "must be between 100 and 30000");
        }
        if !(1..=4_096).contains(&f.max_in_flight) {
            self.err(format!("{q}.max_in_flight"), "must be between 1 and 4096");
        }
        if !m.basic_auth.is_empty() || m.api_auth() {
            self.err(
                &q,
                "forward_auth, basic_auth and API credentials each authenticate the request; choose one",
            );
        }
        if m.cache.is_some() {
            self.err(
                format!("{p}.cache"),
                "a cached response would be served to every visitor; not with forward_auth",
            );
        }
    }

    /// The service each route names.
    pub(crate) fn forward_auth_upstreams(&mut self, c: &GatewayConfig) {
        let upstreams = c.upstreams_by_id();
        for (i, r) in c.routes.iter().enumerate() {
            let Some(f) = &r.middlewares.forward_auth else {
                continue;
            };
            let at = format!("routes[{i}].middlewares.forward_auth.upstream");
            match upstreams.get(f.upstream.as_str()) {
                None => self.err(at, format!("unknown upstream '{}'", f.upstream)),
                Some(u) if u.tenant != r.tenant => self.err(
                    at,
                    format!("upstream '{}' belongs to another tenant", f.upstream),
                ),
                Some(_) => {}
            }
        }
    }
}

/// Routes that forward to the service that guards them.
pub(crate) fn warnings(c: &GatewayConfig) -> impl Iterator<Item = crate::ConfigError> + '_ {
    c.routes.iter().enumerate().filter_map(|(i, r)| {
        let f = r.middlewares.forward_auth.as_ref()?;
        let RouteAction::Forward { upstream, .. } = &r.action else {
            return None;
        };
        (*upstream == f.upstream).then(|| crate::ConfigError {
            path: format!("routes[{i}].middlewares.forward_auth"),
            message: "the route forwards to the service that guards it: if this is its login page, nobody can sign in; give the login page a route without forward_auth".into(),
        })
    })
}

#[cfg(test)]
mod tests {
    use crate::GatewayConfig;
    use serde_json::{Value, json};

    fn doc(middlewares: Value) -> GatewayConfig {
        serde_json::from_value(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:80", "protocol": "http"}],
            "upstreams": [
                {"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:81"}]},
                {"id": "auth", "tenant": "t", "targets": [{"address": "127.0.0.1:82"}]},
                {"id": "theirs", "tenant": "o", "targets": [{"address": "127.0.0.1:83"}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                        "middlewares": middlewares,
                        "action": {"type": "forward", "upstream": "app"}}]
        }))
        .expect("parses")
    }

    fn with(more: Value) -> GatewayConfig {
        let mut f = json!({"upstream": "auth", "path": "/check"});
        if let (Some(a), Some(b)) = (f.as_object_mut(), more.as_object()) {
            a.extend(b.clone());
        }
        doc(json!({"forward_auth": f}))
    }

    fn refused(c: &GatewayConfig, path: &str) {
        let e = c.validate().expect_err(path);
        assert!(e.0.iter().any(|x| x.path.ends_with(path)), "{path}: {e:?}");
    }

    #[test]
    fn a_service_of_the_tenant_is_accepted() {
        let c =
            with(json!({"response_headers": ["Remote-User", "Authorization", "X-Forwarded-User"]}));
        c.validate().expect("valid");
        assert!(c.warnings().is_empty());
    }

    #[test]
    fn what_could_weaken_it_is_refused() {
        refused(&with(json!({"upstream": "nope"})), "forward_auth.upstream");
        refused(
            &with(json!({"upstream": "theirs"})),
            "forward_auth.upstream",
        );
        for path in ["check", "/a b", "/a#b", "/\u{e9}", ""] {
            refused(&with(json!({"path": path})), "forward_auth.path");
        }
        for h in [
            "Cookie",
            "Host",
            "X_Forwarded_For",
            "X-Real-IP",
            "Connection",
            "a b",
            "",
        ] {
            refused(
                &with(json!({"response_headers": [h]})),
                "response_headers[0]",
            );
        }
        refused(
            &with(json!({"response_headers": ["Remote-User", "remote_user"]})),
            "response_headers[1]",
        );
        refused(&with(json!({"timeout_ms": 99})), "timeout_ms");
        refused(&with(json!({"max_in_flight": 0})), "max_in_flight");
        let f = json!({"upstream": "auth", "path": "/check"});
        refused(
            &doc(json!({"forward_auth": f, "basic_auth": [{"username": "u", "hash": "h"}]})),
            "middlewares.forward_auth",
        );
        refused(
            &doc(json!({"forward_auth": f, "cache": {}})),
            "middlewares.cache",
        );
    }

    #[test]
    fn a_login_page_behind_its_own_check_is_warned_about() {
        let c = with(json!({"upstream": "app"}));
        c.validate().expect("valid");
        assert!(c.warnings()[0].path.ends_with("forward_auth"));
    }
}
