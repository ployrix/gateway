//! Checks of a running gateway, from what its admin API answers on the
//! read-only endpoints `GET /status` and `GET /providers` (the caller
//! fetches them; this module only reads the JSON).

use crate::finding::{Finding, Severity};
use ployrix_gateway_config::{GatewayConfig, TargetAddress};
use serde_json::Value;
use std::collections::BTreeSet;

/// What the admin API answered, or why it could not be asked.
#[derive(Debug, Clone, Default)]
pub struct LiveData {
    /// `GET /status`.
    pub status: Option<Value>,
    /// `GET /providers`.
    pub providers: Option<Value>,
    /// Why the admin API could not be read (no secret: the token is never
    /// part of an error).
    pub error: Option<String>,
    /// Where the admin API is, for the findings' subject.
    pub endpoint: String,
}

/// A 5xx share above this, over at least [`MIN_RESPONSES`] answers, is
/// reported.
pub const ERROR_RATE: f64 = 0.05;
pub const MIN_RESPONSES: u64 = 100;

/// Every check on a running gateway. `cfg` is its live document, when it
/// could be read.
pub fn check(live: &LiveData, cfg: Option<&GatewayConfig>, now: i64) -> Vec<Finding> {
    let subject = format!("admin API {}", live.endpoint);
    let Some(status) = &live.status else {
        return vec![
            Finding::new("LIVE-001", Severity::Critical, &subject, "the admin API cannot be read")
                .evidence(live.error.as_deref().unwrap_or("no answer"))
                .expected("GET /status answers 200 with the admin token")
                .explain("Doctor (and the panel) see nothing of the running gateway; it may be down, listening elsewhere, or the token may be wrong.")
                .fix("Check that ployrix-gateway runs (`systemctl status ployrix-gateway`), its --admin address, and the token file passed with --gateway-token-file."),
        ];
    };
    let mut out = vec![Finding::new(
        "LIVE-001",
        Severity::Passed,
        &subject,
        "the admin API answers",
    )];
    out.push(rejected(status));
    if let Some(cfg) = cfg {
        out.push(listeners(status, cfg));
        out.extend(unresolved(status, cfg));
    }
    out.extend(acme(status, now));
    out.extend(cert_problems(status));
    out.extend(upstreams(status));
    if let Some(p) = &live.providers {
        out.extend(providers(p));
    }
    out.extend(cache(status));
    out
}

fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("-")
}

fn rejected(status: &Value) -> Finding {
    let r = &status["last_rejected"];
    if r.is_null() {
        return Finding::new(
            "LIVE-002",
            Severity::Passed,
            "configuration",
            "no document refused since start",
        );
    }
    let errors: Vec<String> = arr(&r["errors"])
        .iter()
        .take(3)
        .map(|e| format!("{}: {}", s(e, "path"), s(e, "message")))
        .collect();
    Finding::new("LIVE-002", Severity::Warning, "configuration", "the last document sent to the gateway was refused")
        .evidence(format!(
            "refused at {} (revision {}): {}",
            r["at_unix"].as_u64().unwrap_or(0),
            s(r, "revision"),
            errors.join("; ")
        ))
        .expected("every applied document accepted")
        .explain("The gateway still serves the document before it; the change that was meant to go live did not.")
        .fix("Correct the fields named and apply again (the panel's history shows the refused version).")
}

fn listeners(status: &Value, cfg: &GatewayConfig) -> Finding {
    let bound: BTreeSet<&str> = arr(&status["listeners"])
        .iter()
        .filter_map(|l| l["name"].as_str())
        .collect();
    let missing: Vec<String> = cfg
        .listeners
        .iter()
        .filter(|l| !bound.contains(l.name.as_str()))
        .map(|l| format!("{} ({})", l.name, l.address))
        .collect();
    if missing.is_empty() {
        return Finding::new(
            "LIVE-003",
            Severity::Passed,
            "listeners",
            "every listener is bound",
        );
    }
    let m: Vec<&str> = missing.iter().map(String::as_str).collect();
    Finding::new("LIVE-003", Severity::Critical, "listeners", "listeners of the document are not bound")
        .evidence(format!("not listening: {}", crate::config::list(&m)))
        .expected("every listener of the live document in GET /status")
        .explain("Traffic for these addresses is not served; the address is usually taken by another program or needs a privilege the gateway lacks.")
        .fix("See the gateway's log for the bind error; free the port (`ss -ltnp`) or give the service CAP_NET_BIND_SERVICE for ports below 1024.")
}

fn unresolved(status: &Value, cfg: &GatewayConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    for u in &cfg.upstreams {
        let names: BTreeSet<String> = u
            .targets
            .iter()
            .filter_map(|t| match &t.address {
                TargetAddress::Name { host, port } => Some(format!("{host}:{port}")),
                _ => None,
            })
            .collect();
        if names.is_empty() {
            continue;
        }
        let live = arr(&status["upstreams"])
            .iter()
            .find(|x| x["id"] == u.id.as_str());
        let resolved: BTreeSet<String> = live
            .map(|x| arr(&x["targets"]))
            .unwrap_or(&[])
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
        let missing: Vec<&str> = names
            .iter()
            .filter(|n| !resolved.contains(*n))
            .map(String::as_str)
            .collect();
        let subject = format!("upstream {}", u.id);
        if missing.is_empty() {
            out.push(Finding::new(
                "UPS-002",
                Severity::Passed,
                &subject,
                "target names resolve",
            ));
            continue;
        }
        let all = missing.len() == names.len() && u.targets.len() == names.len();
        out.push(
            Finding::new("UPS-002", if all { Severity::Critical } else { Severity::Warning }, &subject, "target names do not resolve for the gateway")
                .evidence(format!("no address for: {}", crate::config::list(&missing)))
                .expected("every target name resolving to at least one address")
                .explain(if all {
                    "The upstream has no target at all; its routes answer 503."
                } else {
                    "Part of the upstream's capacity is missing."
                })
                .fix("Check the name (a container name needs the gateway on the same Docker network) and the resolver the gateway uses."),
        );
    }
    out
}

fn acme(status: &Value, now: i64) -> Vec<Finding> {
    arr(&status["acme"])
        .iter()
        .map(|a| {
            let subject = format!("acme {}", s(a, "name"));
            match s(a, "state") {
                "failing" => Finding::new("ACME-001", Severity::Critical, &subject, "certificate renewal is failing")
                    .evidence(format!(
                        "hosts {}; last error: {}; next attempt {}",
                        arr(&a["hosts"]).iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
                        s(a, "last_error"),
                        a["next_attempt_unix"].as_u64().unwrap_or(0)
                    ))
                    .expected("state valid")
                    .explain("The certificate is not obtained or renewed; when the current one expires the names fail over HTTPS.")
                    .fix("Make sure the names resolve to this gateway and port 80 reaches it (HTTP-01), or that the DNS hook works (DNS-01); the error says which step failed."),
                "pending" => Finding::new("ACME-001", Severity::Warning, &subject, "the certificate has not been obtained yet")
                    .evidence(format!("state pending; next attempt {}", a["next_attempt_unix"].as_u64().unwrap_or(0)))
                    .expected("state valid within minutes of the first apply")
                    .explain("Until it is obtained the names are served with the default certificate (or not at all over HTTPS).")
                    .fix("Wait for the next attempt; if it stays pending, see the gateway's log."),
                "reorder_pending" => Finding::new("ACME-001", Severity::Warning, &subject, "the certificate was issued by another ACME directory")
                    .evidence(format!("issued by {}; state reorder_pending", s(a, "issued_by")))
                    .expected("a certificate from the configured acme.directory_url")
                    .explain("acme.directory_url changed (for example from staging to production). The previous certificate is served until the new one is issued.")
                    .fix("Wait for the order; if it fails, the state turns failing with the CA's error."),
                _ => match a["not_after_unix"].as_i64() {
                    Some(na) => crate::certs::expiry("ACME-001", &subject, na, now),
                    None => Finding::new("ACME-001", Severity::Passed, &subject, "certificate valid"),
                },
            }
        })
        .collect()
}

fn cert_problems(status: &Value) -> Vec<Finding> {
    arr(&status["certificate_problems"])
        .iter()
        .map(|p| {
            Finding::new("TLS-007", Severity::Warning, format!("certificate {}", s(p, "name")), "changed certificate files were refused")
                .evidence(format!("{} (at {})", s(p, "error"), p["at_unix"].as_u64().unwrap_or(0)))
                .expected("replaced certificate files that load")
                .explain("The gateway keeps serving the previous certificate, which may be about to expire.")
                .fix("Replace the certificate and key with a matching, complete pair; the gateway retries at every watch interval.")
        })
        .collect()
}

fn upstreams(status: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    for u in arr(&status["upstreams"]) {
        let subject = format!("upstream {}", s(u, "id"));
        let targets = arr(&u["targets"]);
        if !targets.is_empty() {
            let down: Vec<&str> = targets
                .iter()
                .filter(|t| t["healthy"] != true)
                .map(|t| t["address"].as_str().unwrap_or("-"))
                .collect();
            out.push(if down.is_empty() {
                Finding::new("UPS-001", Severity::Passed, &subject, format!("{} target(s) healthy", targets.len()))
            } else {
                let all = down.len() == targets.len();
                Finding::new("UPS-001", if all { Severity::Critical } else { Severity::Warning }, &subject,
                    if all { "no healthy target" } else { "some targets are down" })
                    .evidence(format!("{} of {} down: {}", down.len(), targets.len(), crate::config::list(&down)))
                    .expected("every target healthy")
                    .explain(if all {
                        "Requests for this upstream fail with 502/503 (or go to its fallback)."
                    } else {
                        "The remaining targets carry the whole load."
                    })
                    .fix("Check the target processes and the health check path; GET /upstreams/<id> shows the gateway's view.")
            });
        }
        for t in targets {
            let r = &t["responses"];
            let n = |k: &str| r[k].as_u64().unwrap_or(0);
            let total = n("1xx") + n("2xx") + n("3xx") + n("4xx") + n("5xx");
            if total < MIN_RESPONSES {
                continue;
            }
            let rate = n("5xx") as f64 / total as f64;
            let addr = t["address"].as_str().unwrap_or("-");
            out.push(if rate > ERROR_RATE {
                Finding::new("UPS-003", Severity::Warning, format!("{subject} target {addr}"), "many server errors")
                    .evidence(format!("{} of {total} answers were 5xx ({:.1} %) since the target joined", n("5xx"), rate * 100.0))
                    .expected(format!("under {:.0} % 5xx", ERROR_RATE * 100.0))
                    .explain("The application behind this target fails a noticeable share of requests (counted since it joined the configuration, so an old incident also shows).")
                    .fix("Look at the application's own logs for the failing requests; the access log names them.")
            } else {
                Finding::new("UPS-003", Severity::Passed, format!("{subject} target {addr}"), format!("{:.1} % 5xx", rate * 100.0))
            });
        }
    }
    out
}

fn providers(p: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(d) = p.get("docker") else {
        return out;
    };
    let subject = format!("provider {}", s(d, "endpoint"));
    out.push(if d["connected"] == true {
        Finding::new("PRV-001", Severity::Passed, &subject, "connected")
    } else {
        Finding::new("PRV-001", Severity::Critical, &subject, "the Docker provider is not connected")
            .evidence(format!("last error: {}", s(d, "last_error")))
            .expected("connected: true")
            .explain("Container routes are frozen at their last good state; new or moved containers are not picked up.")
            .fix("Check the Docker endpoint (socket path or socket proxy) and that the gateway's user may read it.")
    });
    let refused: Vec<String> = arr(&d["containers"])
        .iter()
        .filter(|c| c["state"] == "refused")
        .map(|c| format!("{} ({})", s(c, "container"), s(c, "reason")))
        .collect();
    out.push(if refused.is_empty() {
        Finding::new(
            "PRV-002",
            Severity::Passed,
            &subject,
            "no labelled container refused",
        )
    } else {
        let r: Vec<&str> = refused.iter().map(String::as_str).collect();
        Finding::new(
            "PRV-002",
            Severity::Warning,
            &subject,
            "labelled containers are refused",
        )
        .evidence(crate::config::list(&r))
        .expected("every container labelled ployrix.gateway.enable=true routed")
        .explain("These containers are not reachable through the gateway.")
        .fix("Correct the labels named in each reason (DOCKER.md lists every label).")
    });
    out
}

fn cache(status: &Value) -> Vec<Finding> {
    let c = &status["cache"];
    if c.is_null() {
        return Vec::new();
    }
    let mut low = Vec::new();
    for h in arr(&c["hosts"]) {
        let n = |k: &str| h[k].as_u64().unwrap_or(0);
        let hits = n("hit") + n("private_hit") + n("stale") + n("revalidated");
        let total = hits + n("miss") + n("bypass");
        if total >= 1_000 && (hits as f64) < 0.1 * total as f64 {
            low.push(format!("{} ({hits} of {total})", s(h, "host")));
        }
    }
    if low.is_empty() {
        return vec![Finding::new(
            "CACHE-001",
            Severity::Passed,
            "response cache",
            "no host with a low hit ratio",
        )];
    }
    let l: Vec<&str> = low.iter().map(String::as_str).collect();
    vec![Finding::new("CACHE-001", Severity::Recommendation, "response cache", "hosts with under 10 % cache hits")
        .evidence(crate::config::list(&l))
        .expected("a hit ratio that justifies the cache, or no cache for the host")
        .explain("Most requests miss or bypass the cache: responses are not cacheable (Set-Cookie, private, no freshness) or a cookie makes visitors bypass it.")
        .fix("Check the application's Cache-Control and the route's bypass rules (a preset for WordPress and others), or switch the cache off for the route.")]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sev(out: &[Finding], id: &str) -> Severity {
        out.iter()
            .filter(|f| f.id == id)
            .map(|f| f.severity)
            .min()
            .expect(id)
    }

    fn cfg() -> GatewayConfig {
        GatewayConfig::from_json(
            json!({"version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:80", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "app:8080"}]}]})
            .to_string()
            .as_bytes(),
        )
        .expect("doc")
    }

    fn good() -> Value {
        json!({"generation": 3, "last_rejected": null,
               "listeners": [{"name": "web", "address": "127.0.0.1:80"}],
               "upstreams": [{"id": "u", "targets": [{"address": "10.0.0.2:8080", "name": "app:8080",
                   "healthy": true, "responses": {"1xx": 0, "2xx": 990, "3xx": 0, "4xx": 5, "5xx": 5}}]}],
               "acme": [{"name": "site", "hosts": ["a.example.com"], "state": "valid", "not_after_unix": 4_000_000_000_i64}],
               "cache": {"memory_bytes": 10, "hosts": [{"tenant": "t", "host": "a", "hit": 900, "private_hit": 0, "stale": 0, "revalidated": 0, "miss": 100, "bypass": 0, "warmed": 0}]}})
    }

    fn run(status: Value, providers: Option<Value>) -> Vec<Finding> {
        check(
            &LiveData {
                status: Some(status),
                providers,
                error: None,
                endpoint: "127.0.0.1:9901".into(),
            },
            Some(&cfg()),
            1_700_000_000,
        )
    }

    #[test]
    fn a_healthy_gateway_passes() {
        let out = run(
            good(),
            Some(
                json!({"docker": {"endpoint": "unix:///var/run/docker.sock", "connected": true, "containers": []}}),
            ),
        );
        for f in &out {
            assert_eq!(f.severity, Severity::Passed, "{f:?}");
        }
    }

    #[test]
    fn live_001_unreachable_admin_api() {
        let out = check(
            &LiveData {
                error: Some("connection refused".into()),
                ..LiveData::default()
            },
            None,
            0,
        );
        assert_eq!(sev(&out, "LIVE-001"), Severity::Critical);
    }

    #[test]
    fn live_002_refused_document() {
        let mut s = good();
        s["last_rejected"] = json!({"at_unix": 1, "revision": "r9", "errors": [{"path": "routes[0]", "message": "bad"}]});
        assert_eq!(sev(&run(s, None), "LIVE-002"), Severity::Warning);
    }

    #[test]
    fn live_003_listener_not_bound() {
        let mut s = good();
        s["listeners"] = json!([]);
        assert_eq!(sev(&run(s, None), "LIVE-003"), Severity::Critical);
    }

    #[test]
    fn acme_001_failing_pending_reorder_and_expiring() {
        let mut s = good();
        s["acme"][0]["state"] = json!("failing");
        s["acme"][0]["last_error"] = json!("challenge refused");
        assert_eq!(sev(&run(s.clone(), None), "ACME-001"), Severity::Critical);
        s["acme"][0]["state"] = json!("pending");
        assert_eq!(sev(&run(s.clone(), None), "ACME-001"), Severity::Warning);
        s["acme"][0]["state"] = json!("reorder_pending");
        s["acme"][0]["issued_by"] = json!("https://acme-staging-v02.api.letsencrypt.org/directory");
        assert_eq!(sev(&run(s.clone(), None), "ACME-001"), Severity::Warning);
        s["acme"][0]["state"] = json!("valid");
        s["acme"][0]["not_after_unix"] = json!(1_700_000_000 + 10 * 86_400);
        assert_eq!(sev(&run(s, None), "ACME-001"), Severity::Warning);
    }

    #[test]
    fn tls_007_refused_certificate_files() {
        let mut s = good();
        s["certificate_problems"] =
            json!([{"name": "main", "error": "key does not match", "at_unix": 5}]);
        assert_eq!(sev(&run(s, None), "TLS-007"), Severity::Warning);
    }

    #[test]
    fn ups_001_unhealthy_targets() {
        let mut s = good();
        s["upstreams"][0]["targets"][0]["healthy"] = json!(false);
        assert_eq!(sev(&run(s.clone(), None), "UPS-001"), Severity::Critical);
        let t = s["upstreams"][0]["targets"][0].clone();
        let mut up = t.clone();
        up["healthy"] = json!(true);
        s["upstreams"][0]["targets"] = json!([t, up]);
        assert_eq!(sev(&run(s, None), "UPS-001"), Severity::Warning);
    }

    #[test]
    fn ups_002_unresolved_names() {
        let mut s = good();
        s["upstreams"][0]["targets"] = json!([]);
        assert_eq!(sev(&run(s, None), "UPS-002"), Severity::Critical);
    }

    #[test]
    fn ups_003_error_rate() {
        let mut s = good();
        s["upstreams"][0]["targets"][0]["responses"]["5xx"] = json!(200);
        assert_eq!(sev(&run(s, None), "UPS-003"), Severity::Warning);
    }

    #[test]
    fn prv_001_and_002_docker_provider() {
        let p = json!({"docker": {"endpoint": "unix:///var/run/docker.sock", "connected": false, "last_error": "permission denied",
            "containers": [{"container": "web", "id": "abc", "state": "refused", "reason": "unknown label"}]}});
        let out = run(good(), Some(p));
        assert_eq!(sev(&out, "PRV-001"), Severity::Critical);
        assert_eq!(sev(&out, "PRV-002"), Severity::Warning);
    }

    #[test]
    fn cache_001_low_hit_ratio() {
        let mut s = good();
        s["cache"]["hosts"][0]["hit"] = json!(10);
        s["cache"]["hosts"][0]["miss"] = json!(2000);
        assert_eq!(sev(&run(s, None), "CACHE-001"), Severity::Recommendation);
    }
}
