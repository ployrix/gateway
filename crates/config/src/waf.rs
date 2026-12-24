//! The WAF hop (the `waf` module, ADR G0009): the top-level `waf` section
//! (where the WAF is, the default fail mode, the site header) and the
//! per-route `waf` policy.
//!
//! The gateway does no inspection. When a snapshot is compiled,
//! [`GatewayConfig::with_waf_hops`] turns every route with a policy into
//! primitives the gateway already has: an upstream for the WAF with a health
//! check on its health port, a `fallback` to the route's own upstream when
//! the route fails open (detection, or `fail_mode: open`), and request
//! headers that set the site header to the route's id after removing any
//! client value of it, in every spelling. Routes without a policy, and
//! every document while the module is disabled, compile exactly as before.
//! The WAF's own configuration (Coraza directives from the policies) is
//! loaded by the admin process, never by the gateway.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use ployrix_gateway_waf::policy::{WafFailMode, WafPolicy, WafRuleExclusion};
pub use ployrix_gateway_waf::render::SITE_HEADER;
pub use ployrix_gateway_waf::{WafCollection, WafMode, WafProfile, WafTarget};

use crate::{
    GatewayConfig, HealthCheck, ModuleId, RouteAction, TargetAddress, Upstream, UpstreamProtocol,
};

/// Default port of the WAF's health listener.
pub const DEFAULT_HEALTH_PORT: u16 = ployrix_gateway_waf::image::HEALTH_PORT;

fn default_health_port() -> u16 {
    DEFAULT_HEALTH_PORT
}

fn default_site_header() -> String {
    SITE_HEADER.to_owned()
}

fn is_default_health_port(p: &u16) -> bool {
    *p == DEFAULT_HEALTH_PORT
}

fn is_default_site_header(h: &String) -> bool {
    h == SITE_HEADER
}

/// Where the WAF is and how protected routes reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WafEndpoint {
    /// The WAF's sites listener: `ip:port` or `name:port` (a container
    /// name, resolved like target names). Never a Unix socket.
    pub address: TargetAddress,
    /// Port of its health listener on the same address.
    #[serde(
        default = "default_health_port",
        skip_serializing_if = "is_default_health_port"
    )]
    pub health_port: u16,
    /// What a blocking route does while the WAF is down, unless the route
    /// says otherwise: `closed` answers 503, `open` sends requests to the
    /// application uninspected. Detection always fails open.
    #[serde(default, skip_serializing_if = "WafFailMode::is_default")]
    pub fail_mode: WafFailMode,
    /// The header that names the route to the WAF. Set by the gateway after
    /// removing any client value (and every `_` spelling of it).
    #[serde(
        default = "default_site_header",
        skip_serializing_if = "is_default_site_header"
    )]
    pub site_header: String,
    /// How often the gateway checks the WAF's health port. The WAF counts
    /// as down after three failed checks in a row, and as up again after
    /// two passed ones.
    #[serde(
        default = "default_check_interval_ms",
        skip_serializing_if = "is_default_check_interval"
    )]
    pub check_interval_ms: u64,
}

fn default_check_interval_ms() -> u64 {
    CHECK_INTERVAL_MS
}

fn is_default_check_interval(v: &u64) -> bool {
    *v == CHECK_INTERVAL_MS
}

/// Bounds of `check_interval_ms`.
pub const MIN_CHECK_INTERVAL_MS: u64 = 500;
pub const MAX_CHECK_INTERVAL_MS: u64 = 60_000;

/// Health checks of the WAF: one slow probe under load must not flip
/// fail-open routes to the application, nor one lucky probe of a WAF that
/// is falling over flip them back (an attacker who can slow the WAF can
/// otherwise make it flap). The timeout is half the interval, at least
/// [`CHECK_TIMEOUT_FLOOR_MS`] and at most [`CHECK_TIMEOUT_MS`].
const CHECK_INTERVAL_MS: u64 = 5_000;
const CHECK_TIMEOUT_MS: u64 = 1_000;
pub const CHECK_TIMEOUT_FLOOR_MS: u64 = 500;
pub const CHECK_UNHEALTHY: u32 = 3;
pub const CHECK_HEALTHY: u32 = 2;

/// The health check timeout for `interval_ms` (never above the interval,
/// which the minimum interval keeps at or above the floor).
pub fn check_timeout_ms(interval_ms: u64) -> u64 {
    (interval_ms / 2)
        .clamp(CHECK_TIMEOUT_FLOOR_MS, CHECK_TIMEOUT_MS)
        .min(interval_ms)
}

/// The upstream id of the hop for `upstream`. `~` is not allowed in
/// document ids, so it can never name an upstream of the document.
pub fn hop_upstream_id(upstream: &str, fails_open: bool) -> String {
    if fails_open {
        format!("{upstream}~waf-open")
    } else {
        format!("{upstream}~waf")
    }
}

/// The upstream an id of [`hop_upstream_id`] was made for.
pub fn behind_hop(id: &str) -> Option<&str> {
    id.strip_suffix("~waf-open")
        .or_else(|| id.strip_suffix("~waf"))
}

impl GatewayConfig {
    /// The routes whose requests go through the WAF: a policy with the mode
    /// on, while the module is enabled and the document says where the WAF
    /// is.
    pub fn waf_routes(&self) -> impl Iterator<Item = (usize, &crate::Route, &WafPolicy)> {
        let active = self.waf.is_some() && self.module_enabled(ModuleId::Waf);
        self.routes
            .iter()
            .enumerate()
            .filter(move |_| active)
            .filter_map(|(i, r)| r.waf.as_ref().filter(|p| p.is_on()).map(|p| (i, r, p)))
    }

    /// The document as the gateway compiles it: borrowed unchanged when no
    /// route goes through the WAF, otherwise with the hop's upstreams added
    /// and protected routes pointed at them (see the module docs). Expects
    /// a validated document.
    pub fn with_waf_hops(&self) -> Cow<'_, GatewayConfig> {
        let Some(hop) = &self.waf else {
            return Cow::Borrowed(self);
        };
        if self.waf_routes().next().is_none() {
            return Cow::Borrowed(self);
        }
        let header = hop.site_header.to_ascii_lowercase();
        let mut doc = self.clone();
        let mut added: BTreeMap<String, Upstream> = BTreeMap::new();
        let upstreams = self.upstreams_by_id();
        for r in &mut doc.routes {
            let Some(policy) = r.waf.as_ref().filter(|p| p.is_on()) else {
                continue;
            };
            let RouteAction::Forward { upstream, .. } = &mut r.action else {
                continue;
            };
            let Some(app) = upstreams.get(upstream.as_str()) else {
                continue;
            };
            let open = policy.fails_open(hop.fail_mode);
            let id = hop_upstream_id(upstream, open);
            added.entry(id.clone()).or_insert_with(|| Upstream {
                id: id.clone(),
                tenant: app.tenant.clone(),
                targets: vec![crate::Target {
                    address: hop.address.clone(),
                    weight: 1,
                }],
                balancing: Default::default(),
                hash_by: Default::default(),
                sticky: None,
                health_check: Some(HealthCheck {
                    path: "/".into(),
                    host: None,
                    port: Some(hop.health_port),
                    interval_ms: hop.check_interval_ms,
                    timeout_ms: check_timeout_ms(hop.check_interval_ms),
                    healthy_threshold: CHECK_HEALTHY,
                    unhealthy_threshold: CHECK_UNHEALTHY,
                    expect_status: None,
                    expect_body: None,
                }),
                passive_health: None,
                // The WAF waits for the application's answer.
                timeouts: app.timeouts.clone(),
                protocol: UpstreamProtocol::Http1,
                tls: None,
                fallback: open.then(|| app.id.clone()),
                // The application's limit is its own; the hop is shared.
                limits: None,
            });
            *upstream = id;
            // Set by the gateway: a client's value, under any spelling an
            // upstream could fold into the real name, never gets through.
            let h = &mut r.middlewares.request_headers;
            h.retain(|k, _| !site_header_spelling(k, &header));
            for spelling in ployrix_gateway_waf::render::underscore_spellings(&header) {
                h.insert(spelling, String::new());
            }
            h.insert(header.clone(), r.id.clone());
        }
        doc.upstreams.extend(added.into_values());
        Cow::Owned(doc)
    }
}

/// Whether `name` is `header` once `_` is read as `-` (case ignored).
fn site_header_spelling(name: &str, header: &str) -> bool {
    ployrix_gateway_waf::render::is_site_header_spelling(name, header)
}

/// [`crate::Middlewares::identity_headers`] of every route: a site header
/// of the same name would overwrite them.
fn identity_headers(c: &GatewayConfig) -> Vec<String> {
    c.routes
        .iter()
        .flat_map(|r| r.middlewares.identity_headers())
        .map(str::to_owned)
        .collect()
}

impl crate::Validator {
    pub(crate) fn waf(&mut self, c: &GatewayConfig) {
        if let Some(w) = &c.waf {
            match &w.address {
                TargetAddress::Unix(_) => self.err(
                    "waf.address",
                    "must be ip:port or name:port: the WAF proxies on to the applications itself",
                ),
                TargetAddress::Https(_) => self.err(
                    "waf.address",
                    "must be ip:port or name:port: the WAF is asked without TLS",
                ),
                a if a.port() == Some(0) => self.err("waf.address", "port must not be 0"),
                _ => {}
            }
            if w.health_port == 0 {
                self.err("waf.health_port", "must not be 0");
            }
            if !(MIN_CHECK_INTERVAL_MS..=MAX_CHECK_INTERVAL_MS).contains(&w.check_interval_ms) {
                self.err(
                    "waf.check_interval_ms",
                    format!("must be {MIN_CHECK_INTERVAL_MS} to {MAX_CHECK_INTERVAL_MS}"),
                );
            }
            if let Err(m) = ployrix_gateway_waf::render::validate_site_header(&w.site_header) {
                self.err("waf.site_header", m);
            } else if crate::RESERVED_HEADERS.contains(&w.site_header.to_ascii_lowercase().as_str())
            {
                self.err("waf.site_header", "is reserved");
            } else if identity_headers(c)
                .iter()
                .any(|h| site_header_spelling(h, &w.site_header))
            {
                self.err(
                    "waf.site_header",
                    "is a header a route's API authentication sets or reads",
                );
            }
        }
        let header = c.waf.as_ref().map_or_else(
            || SITE_HEADER.to_ascii_lowercase(),
            |w| w.site_header.to_ascii_lowercase(),
        );
        let upstreams = c.upstreams_by_id();
        for (i, r) in c.routes.iter().enumerate() {
            let Some(policy) = &r.waf else { continue };
            let p = format!("routes[{i}].waf");
            for (field, m) in policy.problems() {
                self.err(format!("{p}.{field}"), m);
            }
            if !policy.is_on() {
                continue;
            }
            let Some(hop) = &c.waf else {
                self.err(
                    p.clone(),
                    "needs the top-level waf section (where the WAF listens)",
                );
                continue;
            };
            let RouteAction::Forward { upstream, .. } = &r.action else {
                self.err(
                    p.clone(),
                    "only forward routes can go through the WAF (it proxies to the route's upstream)",
                );
                continue;
            };
            if let Some(k) = r
                .middlewares
                .request_headers
                .keys()
                .find(|k| site_header_spelling(crate::ruled_header(k), &header))
            {
                self.err(
                    format!("routes[{i}].middlewares.request_headers.{k}"),
                    "the gateway sets the WAF's site header on this route itself",
                );
            }
            let Some(u) = upstreams.get(upstream.as_str()) else {
                // Reported with the action.
                continue;
            };
            if u.protocol == UpstreamProtocol::H2c {
                self.err(
                    p.clone(),
                    format!("upstream '{upstream}' uses h2c, which the WAF does not proxy"),
                );
            }
            if u.targets
                .iter()
                .any(|t| matches!(t.address, TargetAddress::Unix(_)))
            {
                self.err(
                    p.clone(),
                    format!(
                        "upstream '{upstream}' has a Unix socket target, which the WAF cannot reach"
                    ),
                );
            }
            if u.is_https() {
                self.err(
                    p.clone(),
                    format!(
                        "upstream '{upstream}' has https:// targets, which the WAF does not proxy"
                    ),
                );
            }
            if policy.fails_open(hop.fail_mode) && u.fallback.is_some() {
                self.err(
                    p.clone(),
                    format!(
                        "fails open to upstream '{upstream}', which has a fallback itself; remove that fallback or fail closed"
                    ),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(extra: serde_json::Value) -> serde_json::Value {
        let mut d = serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.5:80"}]}],
            "routes": [
                {"id": "shop", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"],
                 "middlewares": {"request_headers": {"x-keep": "1"}},
                 "action": {"type": "forward", "upstream": "app"},
                 "waf": {"mode": "block"}},
                {"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.test"],
                 "action": {"type": "forward", "upstream": "app"}}
            ],
            "waf": {"address": "127.0.0.1:18080"}
        });
        if let (Some(d), Some(e)) = (d.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                d.insert(k.clone(), v.clone());
            }
        }
        d
    }

    fn parse(v: serde_json::Value) -> Result<GatewayConfig, crate::ParseError> {
        GatewayConfig::from_json(&serde_json::to_vec(&v).unwrap())
    }

    fn errors(v: serde_json::Value) -> Vec<String> {
        match parse(v) {
            Ok(_) => Vec::new(),
            Err(crate::ParseError::Invalid(e)) => {
                e.0.into_iter()
                    .map(|e| format!("{}: {}", e.path, e.message))
                    .collect()
            }
            Err(e) => vec![e.to_string()],
        }
    }

    #[test]
    fn a_route_behind_the_waf_is_never_mirrored() {
        let mut d = doc(serde_json::json!({}));
        d["upstreams"].as_array_mut().unwrap().push(
            serde_json::json!({"id": "canary", "tenant": "t", "targets": [{"address": "10.0.0.6:80"}]}),
        );
        d["routes"][0]["mirror"] = serde_json::json!({"upstream": "canary", "percent": 10});
        let e = errors(d.clone());
        assert!(
            e.iter()
                .any(|e| e.contains("routes[0].mirror") && e.contains("skip its inspection")),
            "{e:?}"
        );
        // Without the WAF the same mirror is fine.
        d["routes"][0].as_object_mut().unwrap().remove("waf");
        assert!(errors(d).is_empty());
    }

    #[test]
    fn a_protected_route_compiles_into_the_hop() {
        let c = parse(doc(serde_json::json!({}))).unwrap();
        let Cow::Owned(h) = c.with_waf_hops() else {
            panic!("a protected route changes the compiled document")
        };
        let hop = h.upstreams.iter().find(|u| u.id == "app~waf").unwrap();
        assert_eq!(hop.targets[0].address.to_string(), "127.0.0.1:18080");
        assert_eq!(hop.tenant, "t");
        assert_eq!(hop.fallback, None, "block fails closed: 503");
        let check = hop.health_check.as_ref().unwrap();
        assert_eq!(check.port, Some(8081));
        assert_eq!(check.unhealthy_threshold, 3);
        assert_eq!(check.healthy_threshold, 2, "one lucky probe is not enough");
        assert_eq!(check.timeout_ms, 1_000);
        let shop = &h.routes[0];
        assert!(
            matches!(&shop.action, RouteAction::Forward { upstream, .. } if upstream == "app~waf")
        );
        let rh = &shop.middlewares.request_headers;
        assert_eq!(rh["x-ployrix-waf-site"], "shop");
        assert_eq!(rh["x-keep"], "1");
        assert_eq!(
            rh["x_ployrix_waf_site"], "",
            "underscore spellings are removed"
        );
        assert_eq!(rh.len(), 1 + 1 + 7);
        // The unprotected route is untouched.
        assert_eq!(h.routes[1], c.routes[1]);
        assert_eq!(h.upstreams[0], c.upstreams[0]);
    }

    #[test]
    fn detection_and_fail_open_fall_back_to_the_application() {
        for (route, top) in [
            (
                serde_json::json!({"mode": "detect"}),
                serde_json::json!({"address": "127.0.0.1:18080"}),
            ),
            (
                serde_json::json!({"mode": "block", "fail_mode": "open"}),
                serde_json::json!({"address": "127.0.0.1:18080"}),
            ),
            (
                serde_json::json!({"mode": "block"}),
                serde_json::json!({"address": "127.0.0.1:18080", "fail_mode": "open"}),
            ),
        ] {
            let mut d = doc(serde_json::json!({"waf": top}));
            d["routes"][0]["waf"] = route.clone();
            let c = parse(d).unwrap();
            let h = c.with_waf_hops();
            let hop = h.upstreams.iter().find(|u| u.id == "app~waf-open").unwrap();
            assert_eq!(hop.fallback.as_deref(), Some("app"), "{route}");
        }
        // A route may fail closed against an open default.
        let mut d =
            doc(serde_json::json!({"waf": {"address": "127.0.0.1:18080", "fail_mode": "open"}}));
        d["routes"][0]["waf"] = serde_json::json!({"mode": "block", "fail_mode": "closed"});
        let c = parse(d).unwrap();
        assert!(
            c.with_waf_hops()
                .upstreams
                .iter()
                .any(|u| u.id == "app~waf" && u.fallback.is_none())
        );
    }

    #[test]
    fn nothing_changes_without_an_active_policy() {
        let mut d = doc(serde_json::json!({}));
        d["routes"][0]["waf"] = serde_json::json!({"mode": "off"});
        let c = parse(d).unwrap();
        assert!(matches!(c.with_waf_hops(), Cow::Borrowed(_)));
        let mut d = doc(serde_json::json!({}));
        d.as_object_mut().unwrap().remove("waf");
        d["routes"][0].as_object_mut().unwrap().remove("waf");
        let c = parse(d).unwrap();
        assert!(matches!(c.with_waf_hops(), Cow::Borrowed(_)));
        assert!(c.waf_routes().next().is_none());
    }

    #[test]
    fn a_spoofable_header_on_the_route_is_refused() {
        for name in [
            "X-Ployrix-Waf-Site",
            "x_ployrix_waf_site",
            "x-ployrix_waf-site",
        ] {
            let mut d = doc(serde_json::json!({}));
            d["routes"][0]["middlewares"]["request_headers"][name] = "other".into();
            let e = errors(d);
            assert!(
                e.iter().any(|e| e.contains("sets the WAF's site header")),
                "{name}: {e:?}"
            );
        }
    }

    #[test]
    fn clear_errors() {
        let cases = [
            (
                serde_json::json!({"waf": {"address": "unix:/run/waf.sock"}}),
                "waf.address",
            ),
            (
                serde_json::json!({"waf": {"address": "127.0.0.1:18080", "health_port": 0}}),
                "waf.health_port",
            ),
            (
                serde_json::json!({"waf": {"address": "127.0.0.1:18080", "check_interval_ms": 10}}),
                "waf.check_interval_ms",
            ),
            (
                serde_json::json!({"waf": {"address": "127.0.0.1:18080", "site_header": "Host"}}),
                "waf.site_header",
            ),
            (
                serde_json::json!({"waf": {"address": "127.0.0.1:18080", "site_header": "x-a b"}}),
                "waf.site_header",
            ),
            (
                serde_json::json!({"waf": null}),
                "needs the top-level waf section",
            ),
            (
                serde_json::json!({"modules": {"waf": {"enabled": false}}}),
                "waf is disabled but the configuration uses it",
            ),
            (
                serde_json::json!({"modules": {"load_balancing": {"enabled": false}}}),
                "waf",
            ),
        ];
        for (extra, want) in cases {
            let mut d = doc(extra.clone());
            if d["waf"].is_null() {
                d.as_object_mut().unwrap().remove("waf");
            }
            let e = errors(d);
            assert!(e.iter().any(|e| e.contains(want)), "{extra}: {e:?}");
        }
        let mut d = doc(serde_json::json!({}));
        d["routes"][0]["action"] = serde_json::json!({"type": "respond", "status": 204});
        assert!(errors(d).iter().any(|e| e.contains("only forward routes")));
        let mut d = doc(serde_json::json!({}));
        d["upstreams"][0]["protocol"] = "h2c".into();
        assert!(errors(d).iter().any(|e| e.contains("h2c")));
        let mut d = doc(serde_json::json!({}));
        d["upstreams"][0]["targets"][0]["address"] = "unix:/run/app.sock".into();
        assert!(errors(d).iter().any(|e| e.contains("Unix socket target")));
        let mut d = doc(serde_json::json!({}));
        d["routes"][0]["waf"] = serde_json::json!({"mode": "detect"});
        d["upstreams"][0]["fallback"] = "spare".into();
        d["upstreams"].as_array_mut().unwrap().push(
            serde_json::json!({"id": "spare", "tenant": "t", "targets": [{"address": "10.0.0.6:80"}]}),
        );
        assert!(
            errors(d)
                .iter()
                .any(|e| e.contains("has a fallback itself"))
        );
        let mut d = doc(serde_json::json!({}));
        d["routes"][0]["waf"] = serde_json::json!({"mode": "block", "paranoia": 7,
            "exclusions": [{"rule_id": 942100, "target": {"collection": "args", "name": "a\"b"}}]});
        let e = errors(d);
        assert!(
            e.iter().any(|e| e.starts_with("routes[0].waf.paranoia")),
            "{e:?}"
        );
        assert!(
            e.iter()
                .any(|e| e.starts_with("routes[0].waf.exclusions[0]")),
            "{e:?}"
        );
        assert!(errors(doc(serde_json::json!({}))).is_empty());
    }

    #[test]
    fn health_checks_have_hysteresis_and_a_timeout_floor() {
        assert_eq!(check_timeout_ms(500), 500);
        assert_eq!(check_timeout_ms(1_000), 500);
        assert_eq!(check_timeout_ms(1_600), 800);
        assert_eq!(check_timeout_ms(5_000), 1_000);
        assert_eq!(check_timeout_ms(60_000), 1_000);
        for interval in [MIN_CHECK_INTERVAL_MS, 700, 5_000, MAX_CHECK_INTERVAL_MS] {
            let t = check_timeout_ms(interval);
            assert!(
                (CHECK_TIMEOUT_FLOOR_MS..=interval).contains(&t),
                "{interval}: {t}"
            );
        }
        let c = parse(doc(
            serde_json::json!({"waf": {"address": "127.0.0.1:18080", "check_interval_ms": 500}}),
        ))
        .unwrap();
        let h = c.with_waf_hops();
        let check = h.upstreams.iter().find(|u| u.id == "app~waf").unwrap();
        let check = check.health_check.as_ref().unwrap();
        assert_eq!((check.timeout_ms, check.healthy_threshold), (500, 2));
        for too_fast in [100, 499] {
            let e = errors(doc(
                serde_json::json!({"waf": {"address": "127.0.0.1:18080", "check_interval_ms": too_fast}}),
            ));
            assert!(
                e.iter().any(|e| e.contains("waf.check_interval_ms")),
                "{e:?}"
            );
        }
    }

    #[test]
    fn forwarding_and_identity_headers_are_no_site_header() {
        for h in [
            "X-Forwarded-For",
            "x-forwarded-proto",
            "X-Forwarded-Host",
            "X-Real-IP",
        ] {
            let e = errors(doc(
                serde_json::json!({"waf": {"address": "127.0.0.1:18080", "site_header": h}}),
            ));
            assert!(
                e.iter().any(|e| e.contains("waf.site_header")),
                "{h}: {e:?}"
            );
        }
        // A consumer header the document's API authentication sets.
        let mut d = doc(
            serde_json::json!({"waf": {"address": "127.0.0.1:18080", "site_header": "X-Tenant-User"}}),
        );
        d["routes"][1]["middlewares"] =
            serde_json::json!({"api_key": {"consumer_header": "x-tenant_user"}});
        let e = errors(d.clone());
        assert!(
            e.iter()
                .any(|e| e.contains("waf.site_header") && e.contains("API authentication")),
            "{e:?}"
        );
        for field in ["name_header", "fingerprint_header"] {
            let mut d = d.clone();
            d["routes"][1]["middlewares"] = serde_json::json!({"client_certificate": {
                "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", field: "X-Tenant-User"}});
            let e = errors(d);
            assert!(
                e.iter()
                    .any(|e| e.contains("waf.site_header") && e.contains("API authentication")),
                "{field}: {e:?}"
            );
        }
        d["waf"]["site_header"] = "X-Edge-Site".into();
        assert!(
            !errors(d).iter().any(|e| e.contains("waf.site_header")),
            "another name is fine"
        );
    }

    #[test]
    fn waf_routes_and_users() {
        let c = parse(doc(serde_json::json!({}))).unwrap();
        assert_eq!(c.waf_routes().map(|(i, _, _)| i).collect::<Vec<_>>(), [0]);
        let users = c.module_users(ModuleId::Waf);
        assert_eq!(users.len(), 2, "{users:?}");
        let named = parse(doc(serde_json::json!({"waf": {"address": "waf:8080"}}))).unwrap();
        assert!(named.target_names().contains(&("waf", 8080)));
        assert!(
            named
                .module_users(ModuleId::ServiceDiscovery)
                .iter()
                .any(|u| u.path == "waf.address")
        );
    }
}
