//! Build one candidate from a freshly validated document. The caller
//! supplies an identity, never a JSON pointer, replacement or report.

use crate::{Finding, Severity, config, fix, host::HostFacts};
use ployrix_gateway_config::{GatewayConfig, ListenerProtocol, Middlewares, Route, RouteAction};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Recompute the selected fix. Only the plan may go in a response:
/// the returned document can contain secrets. The caller must enforce
/// version and confirmation checks before using the candidate.
pub fn prepare(doc: &Value, id: &str, subject: &str) -> Result<(fix::Plan, Value), String> {
    let bytes = serde_json::to_vec(doc).map_err(|_| "Cannot read the gateway document")?;
    let cfg = GatewayConfig::from_json(&bytes).map_err(|_| "Invalid gateway document")?;
    let findings = match id {
        "CFG-003" | "CFG-004" | "CFG-007" | "CFG-008" => {
            config::check(&cfg, "live document", &HostFacts::default())
        }
        "CFG-011" | "CFG-012" | "CFG-013" => check(&cfg),
        _ => return Err("No panel fix for this check".into()),
    };
    let mut matching = findings
        .iter()
        .filter(|f| f.id == id && f.subject == subject && f.auto_fix);
    let finding = matching
        .next()
        .ok_or("Fix no longer available for this subject")?;
    if matching.next().is_some() {
        return Err("Ambiguous finding".into());
    }
    let plan = fix::plan(doc, std::slice::from_ref(finding));
    if !plan.valid || plan.edits.is_empty() {
        return Err("The proposed change failed validation".into());
    }
    let mut candidate = doc.clone();
    for edit in &plan.edits {
        fix::set(&mut candidate, &edit.pointer, edit.after.clone())?;
    }
    Ok((plan, candidate))
}

/// Only suggest asset policies on public file routes. Never opt a
/// dynamic application into compression or shared caching by inference.
pub fn check(cfg: &GatewayConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    let public: BTreeSet<_> = cfg
        .listeners
        .iter()
        .filter(|l| !l.address.ip().is_loopback())
        .map(|l| &l.name)
        .collect();
    for (i, route) in cfg.routes.iter().enumerate() {
        let RouteAction::Static(site) = &route.action else {
            continue;
        };
        let m = &route.middlewares;
        let allowed = Middlewares {
            compress: m.compress,
            browser_cache: m.browser_cache.clone(),
            security_headers: m.security_headers.clone(),
            ..Default::default()
        };
        if *m != allowed
            || !route.headers.is_empty()
            || !route.query.is_empty()
            || !route.listeners.iter().any(|n| public.contains(n))
        {
            continue;
        }
        let subject = format!("route {}", route.id);
        if site.cache_control.is_none() && m.browser_cache.is_none() {
            out.push(Finding::new("CFG-011", Severity::Recommendation, &subject, "static assets have no browser cache policy")
                .evidence("Neither cache_control nor browser_cache is set on this static route.")
                .expected("A cache lifetime for public assets")
                .explain("Repeat visits can reuse unchanged assets without downloading them again.")
                .fix("Enable the static browser cache preset, keeping any existing response policy.")
                .risk("Public assets may remain cached after updates. Version filenames when content changes.")
                .change(format!("/routes/{i}/middlewares/browser_cache"), json!({"preset":"static","mode":"keep"})));
        }
        if !m.compress {
            out.push(
                Finding::new(
                    "CFG-012",
                    Severity::Recommendation,
                    &subject,
                    "static response compression is off",
                )
                .evidence("This static file route has compress disabled.")
                .expected("Compression for eligible text files")
                .explain("Compression reduces the bytes transferred to clients that support it.")
                .fix("Enable compression on this static route.")
                .risk("Compression uses CPU. Check capacity under peak load.")
                .change(format!("/routes/{i}/middlewares/compress"), json!(true)),
            );
        }
    }
    redirects(cfg, &mut out);
    out
}

// Only redirect a dedicated, unmodified proxy to its exact HTTPS peer.
// Multiple TLS routes on the host could route some requests elsewhere.
fn redirects(cfg: &GatewayConfig, out: &mut Vec<Finding>) {
    let mut http = BTreeMap::new();
    let mut https = BTreeMap::new();
    for l in &cfg.listeners {
        if l.address.ip().is_loopback() || !l.trusted_proxies.is_empty() {
            continue;
        }
        match (l.protocol, l.address.port()) {
            (ListenerProtocol::Http, 80) => http.insert(&l.name, l.address.ip()),
            (ListenerProtocol::Https, 443) => https.insert(&l.name, l.address.ip()),
            _ => continue,
        };
    }
    if http.is_empty() || https.is_empty() {
        return;
    }
    let certs: BTreeSet<_> = cfg
        .certificates
        .iter()
        .flat_map(|c| &c.hosts)
        .chain(
            cfg.acme
                .iter()
                .flat_map(|a| &a.certificates)
                .flat_map(|c| &c.hosts),
        )
        .collect();
    let mut peers = BTreeMap::new();
    for route in &cfg.routes {
        for listener in &route.listeners {
            if let Some(ip) = https.get(listener) {
                for host in &route.hosts {
                    peers
                        .entry((ip, host))
                        .and_modify(|p| *p = None)
                        .or_insert(Some(route));
                }
            }
        }
    }
    for (i, r) in cfg.routes.iter().enumerate() {
        let ([listener], [host]) = (&r.listeners[..], &r.hosts[..]) else {
            continue;
        };
        let Some(ip) = http.get(listener) else {
            continue;
        };
        let Some(Some(peer)) = peers.get(&(ip, host)) else {
            continue;
        };
        if host.contains('*')
            || !certs.contains(host)
            || !plain_proxy(r)
            || !plain_proxy(peer)
            || r.tenant != peer.tenant
            || r.action != peer.action
        {
            continue;
        }
        out.push(Finding::new("CFG-013", Severity::Recommendation, format!("route {}",r.id), "HTTP forwards to the same application as HTTPS")
            .evidence(format!("{host} serves the same upstream on ports 80 and 443."))
            .expected("HTTP redirects visitors to HTTPS")
            .explain("A direct HTTP request otherwise continues in clear text.")
            .fix("Replace this HTTP route's forward action with a temporary HTTPS redirect (307).")
            .risk("Check the live certificate and external ports first. Some clients do not follow redirects or replay request bodies.")
            .change(format!("/routes/{i}/action"), json!({"type":"redirect_https","status":307})));
    }
}

fn plain_proxy(r: &Route) -> bool {
    matches!(r.action, RouteAction::Forward { rewrite: None, .. })
        && r.listeners.len() == 1
        && r.path_prefix == "/"
        && !r.path_exact
        && r.path_regex.is_none()
        && r.methods.is_empty()
        && r.headers.is_empty()
        && r.query.is_empty()
        && r.middlewares.is_empty()
        && r.waf.is_none()
        && r.limits.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({
            "version": 1,
            "listeners": [
                {"name":"web","address":"0.0.0.0:80","protocol":"http"},
                {"name":"tls","address":"0.0.0.0:443","protocol":"https"}
            ],
            "upstreams":[{"id":"u","tenant":"t","targets":[{"address":"127.0.0.1:8080"}],
                "timeouts":{"response_body_idle_ms":0}}],
            "routes":[
                {"id":"plain","tenant":"t","listeners":["web"],"hosts":["app.example.com"],"action":{"type":"forward","upstream":"u"}},
                {"id":"secure","tenant":"t","listeners":["tls"],"hosts":["app.example.com"],"action":{"type":"forward","upstream":"u"}},
                {"id":"files","tenant":"t","listeners":["web"],"hosts":["files.example.com"],"action":{"type":"static","root":"/srv/files"}}
            ],
            "certificates":[{"name":"main","hosts":["app.example.com"],"cert_path":"/etc/test.pem","key_path":"/etc/test.key"}]
        })
    }

    #[test]
    fn only_the_selected_fix_is_applied_and_only_once() {
        let original = doc();
        let mut candidate = original.clone();
        for (id, subject, pointer, value) in [
            (
                "CFG-003",
                "limits.protection",
                "/limits/protection",
                json!("standard"),
            ),
            (
                "CFG-004",
                "security_headers",
                "/security_headers",
                json!({"profile":"standard"}),
            ),
            (
                "CFG-008",
                "upstream u",
                "/upstreams/0/timeouts/response_body_idle_ms",
                json!(300_000),
            ),
            (
                "CFG-011",
                "route files",
                "/routes/2/middlewares/browser_cache",
                json!({"preset":"static","mode":"keep"}),
            ),
            (
                "CFG-012",
                "route files",
                "/routes/2/middlewares/compress",
                json!(true),
            ),
            (
                "CFG-013",
                "route plain",
                "/routes/0/action",
                json!({"type":"redirect_https","status":307}),
            ),
        ] {
            let (plan, next) = prepare(&candidate, id, subject).expect("current fix");
            assert!(plan.valid);
            assert_eq!(plan.edits.len(), 1);
            let edit = &plan.edits[0];
            assert_eq!(edit.pointer, pointer);
            assert_eq!(edit.before.as_ref(), candidate.pointer(pointer));
            assert_eq!(next.pointer(pointer), Some(&value));
            assert!(prepare(&next, id, subject).is_err());
            candidate = next;
        }
        assert_eq!(candidate["routes"][1], original["routes"][1]);
        assert_eq!(original, doc());
    }

    #[test]
    fn refuses_unsupported_or_mismatched_selectors() {
        for (id, subject) in [
            ("CFG-012", "route plain"),
            ("CFG-011", "route secure"),
            ("CFG-003", "/limits/protection"),
            ("CFG-006", "limits.max_connections_per_client"),
            ("CFG-008", "upstream missing"),
            ("CFG-013", "route secure"),
            ("/routes/0/action", "route plain"),
        ] {
            assert!(prepare(&doc(), id, subject).is_err());
        }
        assert!(prepare(&json!({"version":999}), "CFG-003", "limits.protection").is_err());
    }

    #[test]
    fn never_redirect_partial_mixed_or_protected_routes() {
        for (pointer, value) in [
            ("/routes/0/listeners", json!(["web", "tls"])),
            ("/routes/1/path_prefix", json!("/partial")),
            (
                "/routes/0/middlewares",
                json!({"ip_allowlist":["127.0.0.1"]}),
            ),
            ("/listeners/1/address", json!("0.0.0.0:8443")),
            ("/listeners/1/address", json!("127.0.0.1:443")),
            ("/certificates/0/hosts", json!(["other.example.com"])),
        ] {
            let mut d = doc();
            fix::set(&mut d, pointer, value).expect("path");
            if pointer == "/routes/0/listeners" {
                d["routes"].as_array_mut().expect("routes").remove(1);
            }
            let cfg = GatewayConfig::from_json(d.to_string().as_bytes()).expect("valid document");
            assert!(!check(&cfg).iter().any(|f| f.id == "CFG-013"), "{pointer}");
        }
    }

    #[test]
    fn never_override_cache_control_or_opt_in_private_files() {
        let mut d = doc();
        d["routes"][2]["action"]["cache_control"] = json!("no-store");
        assert!(prepare(&d, "CFG-011", "route files").is_err());
        d["routes"][2]["middlewares"] = json!({"ip_allowlist":["127.0.0.1"]});
        assert!(prepare(&d, "CFG-012", "route files").is_err());
    }
}
