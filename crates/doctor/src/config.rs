//! Checks of a gateway document on its own (offline): settings that are
//! valid but unsafe, contradictory or fragile.

use crate::finding::{Finding, Severity};
use crate::host::HostFacts;
use ployrix_gateway_config::{
    GatewayConfig, Limits, ListenerProtocol, MiddlewareKind, PathRewrite, Protection, RouteAction,
    UpstreamTimeouts,
};
use serde_json::json;
use std::collections::BTreeSet;

/// Parses and validates a document. A document that does not parse or
/// validate is a `CFG-001` finding and nothing else can be checked.
pub fn parse(bytes: &[u8], subject: &str) -> Result<GatewayConfig, Box<Finding>> {
    GatewayConfig::from_json(bytes).map_err(|e| {
        Box::new(Finding::new(
            "CFG-001",
            Severity::Critical,
            subject,
            "the document is refused by the gateway",
        )
        .evidence(e.to_string())
        .expected("a document that `ployrix-gateway --check-config` accepts")
        .explain("The gateway keeps serving its last good document and refuses this one; nothing in it takes effect.")
        .fix("Correct the fields named in the evidence (CONFIGURATION.md describes each one), then check again."))
    })
}

/// Every document check.
pub fn check(cfg: &GatewayConfig, subject: &str, facts: &HostFacts) -> Vec<Finding> {
    let mut out = vec![
        Finding::new(
            "CFG-001",
            Severity::Passed,
            subject,
            "the document is valid",
        )
        .expected("a valid document"),
    ];
    out.extend(warnings(cfg, subject));
    out.push(protection(cfg, subject));
    out.push(security_headers(cfg, subject));
    out.extend(hsts_on_apex(cfg));
    out.extend(shared_client_address(cfg, subject, facts));
    out.push(client_timeouts(cfg, subject));
    out.extend(upstream_timeouts(cfg));
    out.extend(health_checking(cfg));
    out.push(http_beside_https(cfg, subject));
    out
}

fn warnings(cfg: &GatewayConfig, subject: &str) -> Vec<Finding> {
    let w = cfg.warnings();
    if w.is_empty() {
        return vec![Finding::new(
            "CFG-002",
            Severity::Passed,
            subject,
            "no setting the gateway warns about",
        )];
    }
    w.into_iter()
        .map(|e| {
            Finding::new(
                "CFG-002",
                Severity::Warning,
                &e.path,
                "the gateway warns about this setting",
            )
            .evidence(&e.message)
            .expected("no warnings when the document is applied")
            .explain("Valid, but probably not what was meant; the gateway logs it at every apply.")
            .fix(&e.message)
        })
        .collect()
}

/// Listeners other than loopback: reachable from outside the host.
fn public_listeners(cfg: &GatewayConfig) -> Vec<&str> {
    cfg.listeners
        .iter()
        .filter(|l| !l.address.ip().is_loopback())
        .map(|l| l.name.as_str())
        .collect()
}

fn protection(cfg: &GatewayConfig, subject: &str) -> Finding {
    let public = public_listeners(cfg);
    let l = &cfg.limits;
    if public.is_empty() || l.protection != Protection::Off {
        return Finding::new(
            "CFG-003",
            Severity::Passed,
            subject,
            if public.is_empty() {
                "no public listener"
            } else {
                "overload protection is on"
            },
        );
    }
    let explicit = l.effective_max_connections() > 0
        || l.max_in_flight_per_tenant.is_some_and(|n| n > 0)
        || cfg.routes.iter().any(|r| r.limits.is_some());
    let mut f = Finding::new(
        "CFG-003",
        if explicit {
            Severity::Recommendation
        } else {
            Severity::Warning
        },
        "limits.protection",
        "overload protection is off on public listeners",
    )
    .evidence(format!(
        "limits.protection is off; public listeners: {}{}",
        public.join(", "),
        if explicit {
            "; some limits are set by hand"
        } else {
            "; no total connection, tenant or route limit"
        }
    ))
    .expected("limits.protection: standard (or adaptive) on a gateway reachable from the internet")
    .explain("Without the profile one busy site or one flood can take every connection and request slot of the gateway; the profile's limits sit well above one host's normal load and only bind under overload.")
    .fix("Set limits.protection to \"standard\" (CONFIGURATION.md, \"Protection profiles\").")
    .risk("A host that really serves more than 50,000 connections or 2,048 requests in flight on one route must raise those limits explicitly.");
    f = f.change("/limits/protection", json!("standard"));
    f
}

/// Routes that answer on an HTTPS listener with content of their own.
fn https_content_routes(cfg: &GatewayConfig) -> Vec<&ployrix_gateway_config::Route> {
    let https: BTreeSet<&str> = cfg
        .listeners
        .iter()
        .filter(|l| l.protocol == ListenerProtocol::Https)
        .map(|l| l.name.as_str())
        .collect();
    cfg.routes
        .iter()
        .filter(|r| r.listeners.iter().any(|l| https.contains(l.as_str())))
        .filter(|r| {
            !matches!(
                r.action,
                RouteAction::RedirectHttps { .. }
                    | RouteAction::Redirect { .. }
                    | RouteAction::Respond { .. }
            )
        })
        .collect()
}

fn security_headers(cfg: &GatewayConfig, subject: &str) -> Finding {
    let bare: Vec<&str> = if cfg.security_headers.is_some() {
        Vec::new()
    } else {
        https_content_routes(cfg)
            .into_iter()
            .filter(|r| r.middlewares.security_headers.is_none())
            .map(|r| r.id.as_str())
            .collect()
    };
    if bare.is_empty() {
        return Finding::new(
            "CFG-004",
            Severity::Passed,
            subject,
            "HTTPS routes have a security header policy",
        );
    }
    Finding::new(
        "CFG-004",
        Severity::Recommendation,
        "security_headers",
        "HTTPS routes send no security headers",
    )
    .evidence(format!(
        "no document default and no route policy on: {}",
        list(&bare)
    ))
    .expected("security_headers: {\"profile\": \"standard\"} as the document default")
    .explain("Without HSTS a visitor's first request can be downgraded to HTTP; without nosniff and a framing policy browsers guess content types and let other sites frame the pages.")
    .fix("Set the document's security_headers to the standard profile; routes that need something else set their own middlewares.security_headers.")
    .risk("HSTS (one year) makes browsers refuse plain HTTP for these names; X-Frame-Options SAMEORIGIN stops other sites from framing the pages. Headers the application sends itself are never replaced.")
    .change("/security_headers", json!({"profile": "standard"}))
}

/// Two-label suffixes under which a three-label name is still an apex
/// (a small, common subset of the public suffix list).
const SECOND_LEVEL: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "com.br",
    "com.tr", "net.tr", "org.tr", "co.nz", "co.za", "com.cn", "com.mx", "co.in", "com.ar",
];

/// Whether `host` looks like a registrable domain (`example.com`,
/// `example.co.uk`) rather than a subdomain.
pub fn is_apex(host: &str) -> bool {
    if host.starts_with("*.") || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let labels = host.split('.').count();
    match labels {
        2 => true,
        3 => SECOND_LEVEL
            .iter()
            .any(|s| host.ends_with(&format!(".{s}"))),
        _ => false,
    }
}

fn hsts_on_apex(cfg: &GatewayConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    for r in https_content_routes(cfg) {
        let Some(policy) = r
            .middlewares
            .security_headers
            .as_ref()
            .or(cfg.security_headers.as_ref())
        else {
            continue;
        };
        let Some(hsts) = policy.resolve().hsts else {
            continue;
        };
        if !hsts.contains("includeSubDomains") {
            continue;
        }
        let apexes: Vec<&str> = r
            .hosts
            .iter()
            .map(String::as_str)
            .filter(|h| is_apex(h))
            .collect();
        if apexes.is_empty() {
            continue;
        }
        out.push(
            Finding::new(
                "CFG-005",
                Severity::Warning,
                format!("route {}", r.id),
                "HSTS with includeSubDomains on an apex name",
            )
            .evidence(format!("Strict-Transport-Security: {hsts} for {}", list(&apexes)))
            .expected("includeSubDomains only when every subdomain serves HTTPS")
            .explain("A browser that visits the apex once refuses plain HTTP for every subdomain for the whole max-age, including internal or vendor-hosted names without a certificate; it cannot be taken back early.")
            .fix("Use the standard profile on the apex (no includeSubDomains), or custom with hsts_include_subdomains false, unless every subdomain is known to serve HTTPS.")
            .heuristic(),
        );
    }
    if out.is_empty() {
        out.push(Finding::new(
            "CFG-005",
            Severity::Passed,
            "security_headers",
            "no includeSubDomains on apex names",
        ));
    }
    out
}

fn shared_client_address(cfg: &GatewayConfig, subject: &str, facts: &HostFacts) -> Vec<Finding> {
    let l = &cfg.limits;
    let per_client = l.max_connections_per_client > 0 || l.effective_max_requests_per_client() > 0;
    match &facts.shared_client_address {
        None => Vec::new(),
        Some(None) => vec![Finding::new(
            "CFG-006",
            Severity::Passed,
            subject,
            "clients reach the gateway with their own addresses",
        )],
        Some(Some(_)) if !per_client => vec![Finding::new(
            "CFG-006",
            Severity::Passed,
            subject,
            "no per-client limit while clients share an address",
        )],
        Some(Some(reason)) => {
            let mut f = Finding::new(
                "CFG-006",
                Severity::Warning,
                "limits.max_connections_per_client",
                "per-client limits while every client arrives from one address",
            )
            .evidence(format!(
                "{reason}; max_connections_per_client {}, max_requests_per_client {}",
                l.max_connections_per_client,
                l.effective_max_requests_per_client()
            ))
            .expected("per-client limits only where the gateway sees real client addresses")
            .explain("Docker's proxy hands the gateway its own address for every client, so the per-client limit is shared by all visitors and a busy site starts refusing everyone.")
            .fix("Set limits.max_connections_per_client to 0 (and max_requests_per_client to 0), or publish the ports so client addresses are kept (iptables on, rootful Docker, or host networking).");
            if l.max_connections_per_client > 0 {
                f = f.change("/limits/max_connections_per_client", json!(0));
            }
            if l.effective_max_requests_per_client() > 0 {
                f = f.change("/limits/max_requests_per_client", json!(0));
            }
            vec![f]
        }
    }
}

fn client_timeouts(cfg: &GatewayConfig, subject: &str) -> Finding {
    let l = &cfg.limits;
    let d = Limits::default();
    let fields = [
        (
            "idle_connection_timeout_ms",
            l.idle_connection_timeout_ms,
            d.idle_connection_timeout_ms,
        ),
        (
            "client_write_timeout_ms",
            l.client_write_timeout_ms,
            d.client_write_timeout_ms,
        ),
        (
            "tunnel_idle_timeout_ms",
            l.tunnel_idle_timeout_ms,
            d.tunnel_idle_timeout_ms,
        ),
        (
            "request_body_idle_timeout_ms",
            l.request_body_idle_timeout_ms,
            d.request_body_idle_timeout_ms,
        ),
        (
            "request_body_timeout_ms",
            l.request_body_timeout_ms,
            d.request_body_timeout_ms,
        ),
    ];
    let off: Vec<(&str, u64)> = fields
        .iter()
        .filter(|(_, v, dflt)| *v == 0 && *dflt != 0)
        .map(|(n, _, dflt)| (*n, *dflt))
        .collect();
    if off.is_empty() {
        return Finding::new(
            "CFG-007",
            Severity::Passed,
            subject,
            "client-side timeouts are on",
        );
    }
    let names: Vec<&str> = off.iter().map(|(n, _)| *n).collect();
    let mut f = Finding::new(
        "CFG-007",
        Severity::Warning,
        "limits",
        "client-side timeouts are switched off",
    )
    .evidence(format!("0 (off): {}", names.join(", ")))
    .expected("every client-side timeout on (the defaults)")
    .explain("Each one bounds how long a client can hold a connection slot without making progress; with it off, idle or deliberately slow clients accumulate until the connection limit is reached.")
    .fix("Put the defaults back (CONFIGURATION.md, \"limits\").")
    .risk("Clients that legitimately stay silent longer than the default (long polls without heartbeats) are cut; raise the value instead of switching it off.");
    for (n, dflt) in off {
        f = f.change(format!("/limits/{n}"), json!(dflt));
    }
    f
}

fn upstream_timeouts(cfg: &GatewayConfig) -> Vec<Finding> {
    let d = UpstreamTimeouts::default();
    let mut out = Vec::new();
    for (i, u) in cfg.upstreams.iter().enumerate() {
        let t = &u.timeouts;
        let subject = format!("upstream {}", u.id);
        if t.response_body_idle_ms == 0 {
            out.push(
                Finding::new("CFG-008", Severity::Warning, &subject, "the response body idle timeout is off")
                    .evidence("timeouts.response_body_idle_ms is 0")
                    .expected(format!("{} ms (the default) or another bound", d.response_body_idle_ms))
                    .explain("A target that stops sending in the middle of a body holds the client's connection and the upstream connection forever.")
                    .fix("Set timeouts.response_body_idle_ms back to the default.")
                    .risk("Event streams that send nothing for five minutes are cut; send heartbeats or raise the value.")
                    .change(format!("/upstreams/{i}/timeouts/response_body_idle_ms"), json!(d.response_body_idle_ms)),
            );
        } else if t.response_header_ms > 300_000 {
            out.push(
                Finding::new("CFG-008", Severity::Recommendation, &subject, "a very long response header timeout")
                    .evidence(format!("timeouts.response_header_ms is {} ms", t.response_header_ms))
                    .expected("at most 300000 ms unless the application needs it")
                    .explain("Requests to a target that hangs hold their slot for the whole timeout; under load they fill the upstream's and the route's limits.")
                    .fix("Lower timeouts.response_header_ms to what the slowest real request needs, or set timeouts.total_ms."),
            );
        } else {
            out.push(Finding::new(
                "CFG-008",
                Severity::Passed,
                &subject,
                "upstream timeouts are bounded",
            ));
        }
    }
    out
}

fn health_checking(cfg: &GatewayConfig) -> Vec<Finding> {
    cfg.upstreams
        .iter()
        .filter(|u| u.targets.len() > 1)
        .map(|u| {
            let subject = format!("upstream {}", u.id);
            if u.health_check.is_some() || u.passive_health.is_some() {
                Finding::new("CFG-009", Severity::Passed, &subject, "targets are health-checked")
            } else {
                Finding::new("CFG-009", Severity::Passed, &subject, "targets that fail are skipped (built in)")
                    .evidence(format!("{} targets, no health_check and no passive_health", u.targets.len()))
                    .explain("A target whose requests fail five times in a row is skipped for 30 s, then tried again; never the last one. A health_check also notices a target that starts but cannot serve yet, before a visitor does.")
            }
        })
        .collect()
}

fn http_beside_https(cfg: &GatewayConfig, subject: &str) -> Finding {
    let https_hosts: BTreeSet<&str> = https_content_routes(cfg)
        .into_iter()
        .flat_map(|r| r.hosts.iter().map(String::as_str))
        .filter(|h| *h != "*")
        .collect();
    let http: BTreeSet<&str> = cfg
        .listeners
        .iter()
        .filter(|l| l.protocol == ListenerProtocol::Http && !l.address.ip().is_loopback())
        .map(|l| l.name.as_str())
        .collect();
    let mut plain: Vec<String> = Vec::new();
    for r in &cfg.routes {
        if !r.listeners.iter().any(|l| http.contains(l.as_str()))
            || matches!(
                r.action,
                RouteAction::RedirectHttps { .. }
                    | RouteAction::Redirect { .. }
                    | RouteAction::Respond { .. }
            )
            || redirects_to_https(r)
        {
            continue;
        }
        for h in &r.hosts {
            if https_hosts.contains(h.as_str()) {
                plain.push(format!("{h} (route {})", r.id));
            }
        }
    }
    if plain.is_empty() {
        return Finding::new(
            "CFG-010",
            Severity::Passed,
            subject,
            "names served over HTTPS are not served in plain HTTP",
        );
    }
    let plain: Vec<&str> = plain.iter().map(String::as_str).collect();
    Finding::new(
        "CFG-010",
        Severity::Recommendation,
        "routes",
        "names served over HTTPS also answer in plain HTTP",
    )
    .evidence(format!("plain HTTP content for: {}", list(&plain)))
    .expected("a redirect_https route on the HTTP listener for names that have HTTPS")
    .explain("Visitors who type the name or follow an old http:// link stay on an unencrypted connection; cookies and pages travel in clear.")
    .fix("Give the HTTP listener a redirect_https route for these names (ACME HTTP-01 challenges are answered before routing, so they keep working).")
}

/// Whether every request the route answers is a redirect to an HTTPS
/// origin (its `redirect` middleware with an `https://` target and a
/// redirect status): such a route serves no content in plain HTTP, whatever
/// its action (`domain add` gives the alias name a forward action behind
/// that middleware).
fn redirects_to_https(r: &ployrix_gateway_config::Route) -> bool {
    let runs = r.middlewares.runs(MiddlewareKind::Redirect);
    r.middlewares.redirect.as_ref().is_some_and(|d| {
        // (Of one that looks for something in the path, the action answers
        // the paths that do not have it.)
        let all = !matches!(d.path, Some(PathRewrite::ReplaceRegex { .. }));
        runs && all
            && d.to
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
            && matches!(d.code(), 301 | 302 | 307 | 308)
    })
}

/// At most eight items, then a count of the rest.
pub fn list(items: &[&str]) -> String {
    const MAX: usize = 8;
    let mut s = items
        .iter()
        .take(MAX)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > MAX {
        s.push_str(&format!(" and {} more", items.len() - MAX));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    pub fn doc(v: Value) -> GatewayConfig {
        GatewayConfig::from_json(v.to_string().as_bytes()).expect("valid test document")
    }

    fn base() -> Value {
        json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}
            ],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:8080"}]}],
            "routes": [
                {"id": "redirect", "tenant": "t", "listeners": ["web"], "hosts": ["app.example.com"],
                 "action": {"type": "redirect_https"}},
                {"id": "app", "tenant": "t", "listeners": ["tls"], "hosts": ["app.example.com"],
                 "action": {"type": "forward", "upstream": "u"}}
            ],
            "certificates": [{"name": "main", "hosts": ["app.example.com", "example.com"],
                              "cert_path": "/etc/ployrix-gateway/main.pem",
                              "key_path": "/etc/ployrix-gateway/main.key"}],
            "limits": {"protection": "standard"},
            "security_headers": {"profile": "standard"}
        })
    }

    fn by(out: &[Finding], id: &str) -> Vec<Finding> {
        out.iter().filter(|f| f.id == id).cloned().collect()
    }

    fn worst(out: &[Finding], id: &str) -> Severity {
        by(out, id)
            .iter()
            .map(|f| f.severity)
            .min()
            .unwrap_or_else(|| panic!("{id} not reported"))
    }

    fn run(v: Value) -> Vec<Finding> {
        check(&doc(v), "test.json", &HostFacts::default())
    }

    #[test]
    fn the_good_document_passes_every_check() {
        let out = run(base());
        for f in &out {
            assert_eq!(f.severity, Severity::Passed, "{f:?}");
        }
        for id in [
            "CFG-001", "CFG-002", "CFG-003", "CFG-004", "CFG-005", "CFG-007", "CFG-008", "CFG-010",
        ] {
            assert!(!by(&out, id).is_empty(), "{id} ran");
        }
    }

    #[test]
    fn cfg_001_an_invalid_document_is_critical() {
        let f = parse(
            br#"{"version": 1, "listeners": [{"name": "x"}]}"#,
            "bad.json",
        )
        .expect_err("refused");
        assert_eq!((f.id, f.severity), ("CFG-001", Severity::Critical));
        assert!(!f.evidence.is_empty());
        assert!(parse(base().to_string().as_bytes(), "good.json").is_ok());
    }

    #[test]
    fn cfg_002_gateway_warnings_are_reported() {
        let mut v = base();
        v["api_gateway"] = json!({"introspection_providers": [{"id": "as",
            "introspection_url": "https://as.example.com/introspect", "client_id": "gw",
            "client_secret_file": "/etc/ployrix/as.secret", "audiences": ["orders"]}]});
        v["routes"][1]["middlewares"] = json!({"introspection": {"provider": "as"},
            "security_headers": {"profile": "standard"}});
        let out = run(v);
        assert_eq!(worst(&out, "CFG-002"), Severity::Warning);
    }

    #[test]
    fn cfg_003_protection_off_on_a_public_listener() {
        let mut v = base();
        v["limits"] = json!({});
        let out = run(v.clone());
        let f = &by(&out, "CFG-003")[0];
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.changes[0].pointer, "/limits/protection");
        // Loopback only: nothing to protect from the internet.
        v["listeners"] = json!([{"name": "web", "address": "127.0.0.1:80", "protocol": "http"},
                                {"name": "tls", "address": "127.0.0.1:443", "protocol": "https"}]);
        assert_eq!(worst(&run(v), "CFG-003"), Severity::Passed);
    }

    #[test]
    fn cfg_004_https_routes_without_security_headers() {
        let mut v = base();
        v.as_object_mut()
            .expect("object")
            .remove("security_headers");
        let out = run(v.clone());
        let f = &by(&out, "CFG-004")[0];
        assert_eq!(f.severity, Severity::Recommendation);
        assert!(f.evidence.contains("app"), "{}", f.evidence);
        v["routes"][1]["middlewares"] = json!({"security_headers": {"profile": "standard"}});
        assert_eq!(worst(&run(v), "CFG-004"), Severity::Passed);
    }

    #[test]
    fn cfg_005_hsts_include_subdomains_on_an_apex() {
        let mut v = base();
        v["security_headers"] = json!({"profile": "strict"});
        v["routes"][1]["hosts"] = json!(["example.com"]);
        v["routes"][0]["hosts"] = json!(["example.com"]);
        let f = &by(&run(v.clone()), "CFG-005")[0];
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.basis, crate::finding::Basis::Heuristic);
        // A subdomain under strict is fine.
        v["routes"][1]["hosts"] = json!(["app.example.com"]);
        assert_eq!(worst(&run(v), "CFG-005"), Severity::Passed);
        assert!(is_apex("example.co.uk"));
        assert!(!is_apex("www.example.co.uk"));
        assert!(!is_apex("*.example.com"));
    }

    #[test]
    fn cfg_006_per_client_limit_behind_a_shared_address() {
        let shared = HostFacts {
            shared_client_address: Some(Some("rootless Docker".into())),
            ..HostFacts::default()
        };
        let out = check(&doc(base()), "t", &shared);
        let f = &by(&out, "CFG-006")[0];
        assert_eq!(f.severity, Severity::Warning);
        assert!(
            f.changes
                .iter()
                .any(|c| c.pointer == "/limits/max_connections_per_client")
        );
        let mut v = base();
        v["limits"] = json!({"protection": "standard", "max_connections_per_client": 0,
                             "max_requests_per_client": 0});
        assert_eq!(
            worst(&check(&doc(v), "t", &shared), "CFG-006"),
            Severity::Passed
        );
        let own = HostFacts {
            shared_client_address: Some(None),
            ..HostFacts::default()
        };
        assert_eq!(
            worst(&check(&doc(base()), "t", &own), "CFG-006"),
            Severity::Passed
        );
    }

    #[test]
    fn cfg_007_client_timeouts_switched_off() {
        let mut v = base();
        v["limits"] = json!({"protection": "standard", "idle_connection_timeout_ms": 0,
                             "client_write_timeout_ms": 0});
        let f = &by(&run(v), "CFG-007")[0];
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.changes.len(), 2);
        assert!(
            f.changes
                .iter()
                .any(|c| c.pointer == "/limits/idle_connection_timeout_ms"
                    && c.value == json!(Limits::default().idle_connection_timeout_ms))
        );
    }

    #[test]
    fn cfg_008_upstream_timeouts() {
        let mut v = base();
        v["upstreams"][0]["timeouts"] = json!({"response_body_idle_ms": 0});
        let f = &by(&run(v.clone()), "CFG-008")[0];
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(
            f.changes[0].pointer,
            "/upstreams/0/timeouts/response_body_idle_ms"
        );
        v["upstreams"][0]["timeouts"] = json!({"response_header_ms": 900_000});
        assert_eq!(worst(&run(v), "CFG-008"), Severity::Recommendation);
    }

    #[test]
    fn cfg_009_several_targets_without_health_checking() {
        let mut v = base();
        v["upstreams"][0]["targets"] =
            json!([{"address": "127.0.0.1:8080"}, {"address": "127.0.0.1:8081"}]);
        // The gateway skips a failing one by itself.
        let f = &by(&run(v.clone()), "CFG-009")[0];
        assert_eq!(f.severity, Severity::Passed);
        assert!(!f.auto_fix && f.title.contains("built in"), "{}", f.title);
        v["upstreams"][0]["passive_health"] = json!({});
        let f = &by(&run(v), "CFG-009")[0];
        assert_eq!(f.severity, Severity::Passed);
        assert!(f.title.contains("health-checked"), "{}", f.title);
    }

    #[test]
    fn cfg_010_plain_http_content_for_an_https_name() {
        let mut v = base();
        v["routes"][0]["action"] = json!({"type": "forward", "upstream": "u"});
        let f = &by(&run(v), "CFG-010")[0];
        assert_eq!(f.severity, Severity::Recommendation);
        assert!(f.evidence.contains("app.example.com"));
    }

    /// The routes `domain add` writes for `www.example.com` with HTTPS:
    /// the alias `example.com` answers on both listeners with a forward
    /// action behind a redirect to `https://www.example.com`, so it serves
    /// nothing in plain HTTP.
    #[test]
    fn cfg_010_an_alias_that_redirects_to_https_is_not_plain_content() {
        let mut v = base();
        v["routes"] = json!([
            {"id": "domain-www-example-com", "tenant": "t", "listeners": ["tls"],
             "hosts": ["www.example.com"], "action": {"type": "forward", "upstream": "u"}},
            {"id": "domain-www-example-com-to-https", "tenant": "t", "listeners": ["web"],
             "hosts": ["www.example.com"], "action": {"type": "redirect_https", "status": 308}},
            {"id": "domain-www-example-com-alias", "tenant": "t", "listeners": ["web", "tls"],
             "hosts": ["example.com"],
             "middlewares": {"redirect": {"to": "https://www.example.com", "permanent": true, "status": 308}},
             "action": {"type": "forward", "upstream": "u"}}
        ]);
        v["certificates"][0]["hosts"] = json!(["www.example.com", "example.com"]);
        assert_eq!(worst(&run(v.clone()), "CFG-010"), Severity::Passed);
        // Any redirect status counts; a target in plain HTTP does not.
        for (to, status, want) in [
            ("https://www.example.com", 301, Severity::Passed),
            ("https://www.example.com", 302, Severity::Passed),
            ("https://www.example.com", 307, Severity::Passed),
            ("http://www.example.com", 308, Severity::Recommendation),
        ] {
            v["routes"][2]["middlewares"]["redirect"] =
                json!({"to": to, "permanent": matches!(status, 301 | 308), "status": status});
            let out = run(v.clone());
            assert_eq!(worst(&out, "CFG-010"), want, "{to} {status}");
            if want == Severity::Recommendation {
                assert!(
                    by(&out, "CFG-010")[0]
                        .evidence
                        .contains("example.com (route domain-www-example-com-alias)")
                );
            }
        }
        // Nor does one for some paths alone: the action answers the others.
        v["routes"][2]["middlewares"] = json!({"redirect": {"to": "https://www.example.com",
            "path": {"type": "replace_regex", "regex": "^/old/(.*)$", "with": "/$1"}}});
        assert_eq!(worst(&run(v.clone()), "CFG-010"), Severity::Recommendation);
        // Nor does one that is turned off.
        v["routes"][2]["middlewares"] =
            json!({"redirect": {"to": "https://www.example.com"}, "disabled": ["redirect"]});
        assert_eq!(worst(&run(v), "CFG-010"), Severity::Recommendation);
    }
}
