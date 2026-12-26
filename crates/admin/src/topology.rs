//! How traffic flows (the terminal's Topology screen and `topology` on the
//! command line), drawn as a tree from the same
//! two reads the panel's Topology view uses (`GET /config` for the
//! structure, `GET /gateway/status` for target health):
//!
//! listener → host → route (path, methods, header names, priority) →
//! middlewares → upstream (healthy count) → targets (health).
//!
//! Without the gateway's status the structure is still drawn, without
//! health. Header values are never shown, only names.

use crate::client::sanitize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// How a line is coloured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Muted,
    Ok,
    Warn,
    Bad,
}

/// One line of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub depth: usize,
    pub text: String,
    pub tone: Tone,
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn text(v: &Value) -> String {
    v.as_str().map_or_else(String::new, sanitize)
}

/// Whether a certificate name pattern covers a host (exact or one-label
/// wildcard), as the panel decides it.
pub fn covers(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    let Some(base) = pattern.strip_prefix("*.") else {
        return false;
    };
    host.split_once('.')
        .is_some_and(|(first, rest)| !first.is_empty() && rest == base)
}

struct Upstream {
    /// Each target with its state ([`target_health`]); `None` when the
    /// gateway did not report it.
    targets: Vec<(String, Option<&'static str>)>,
    /// The upstream that takes the traffic while no target of this one may.
    fallback: Option<String>,
}

impl Upstream {
    fn count(&self, state: &str) -> usize {
        self.targets.iter().filter(|t| t.1 == Some(state)).count()
    }
}

/// A target's state as the gateway's status reports it: `healthy`,
/// `unhealthy`, `failing` (requests failed; held out by the passive
/// breaker) or `unchecked` (its upstream has no health check). A gateway
/// from before `health` existed has only `healthy`.
pub fn target_health(t: &Value) -> Option<&'static str> {
    match (t["health"].as_str(), t["healthy"].as_bool()) {
        (Some("healthy"), _) => Some("healthy"),
        (Some("unhealthy"), _) => Some("unhealthy"),
        (Some("failing"), _) => Some("failing"),
        (Some("unchecked"), _) => Some("unchecked"),
        (_, Some(true)) => Some("healthy"),
        (_, Some(false)) => Some("unhealthy"),
        _ => None,
    }
}

/// `"2 healthy, 1 unchecked"`: targets by state, states with none left
/// out, for the places that sum target health up.
pub fn health_counts<'a>(states: impl Iterator<Item = Option<&'a str>>) -> String {
    let mut n = [0usize; 5];
    for s in states {
        n[match s {
            Some("healthy") => 0,
            Some("unchecked") => 1,
            Some("failing") => 2,
            Some("unhealthy") => 3,
            _ => 4,
        }] += 1;
    }
    let words = [
        "healthy",
        "unchecked",
        "failing",
        "unhealthy",
        "not reported",
    ];
    let parts: Vec<String> = n
        .iter()
        .zip(words)
        .filter(|(n, _)| **n > 0)
        .map(|(n, w)| format!("{n} {w}"))
        .collect();
    if parts.is_empty() {
        "no targets".into()
    } else {
        parts.join(", ")
    }
}

/// Where the `redirect` of a route sends every request, and with which
/// status. One that looks for something in the path is only for the paths
/// that have it: the route's action answers the others.
pub fn away(route: &Value) -> Option<(&str, u64)> {
    let middlewares = &route["middlewares"];
    let redirect = &middlewares["redirect"];
    let to = redirect["to"].as_str()?;
    if redirect["path"]["type"] == "replace_regex" {
        return None;
    }
    if arr(&middlewares["disabled"]).any(|name| name == "redirect") {
        return None;
    }
    let usual = if redirect["permanent"] == true {
        301
    } else {
        302
    };
    Some((to, redirect["status"].as_u64().unwrap_or(usual)))
}

/// The paths a route answers: what they begin with, and what more they have
/// to be.
pub fn shown_path(route: &Value) -> String {
    let prefix = sanitize(route["path_prefix"].as_str().unwrap_or("/"));
    match route["path_regex"].as_str() {
        Some(x) => format!("{prefix} ~ {}", sanitize(x)),
        None if route["path_exact"] == true => format!("{prefix} (exact)"),
        None => prefix,
    }
}

/// The middlewares a route sets, by name; switched-off ones marked.
fn middlewares(r: &Value) -> Vec<String> {
    let off: HashSet<&str> = arr(&r["middlewares"]["disabled"])
        .filter_map(Value::as_str)
        .collect();
    r["middlewares"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, x)| {
            k.as_str() != "disabled"
                && k.as_str() != "order"
                && match x {
                    Value::Null | Value::Bool(false) => false,
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(o) => !o.is_empty(),
                    _ => true,
                }
        })
        .map(|(k, _)| {
            if off.contains(k.as_str()) {
                format!("{} (off)", sanitize(k))
            } else {
                sanitize(k)
            }
        })
        .collect()
}

fn upstream_lines(
    out: &mut Vec<Line>,
    depth: usize,
    id: &str,
    all: &BTreeMap<String, Upstream>,
    live: bool,
) {
    let states = |u: &Upstream| format!("  {}", health_counts(u.targets.iter().map(|t| t.1)));
    let Some(u) = all.get(id) else {
        out.push(Line {
            depth,
            text: format!("upstream {} (not in the configuration)", sanitize(id)),
            tone: Tone::Bad,
        });
        return;
    };
    let n = u.targets.len();
    let (count, tone) = if !live {
        (String::new(), Tone::Plain)
    } else {
        let h = u.count("healthy");
        let bad = u.count("unhealthy") + u.count("failing");
        (
            states(u),
            if n > 0 && h == n {
                Tone::Ok
            } else if bad == 0 {
                // Unchecked or not reported: nothing is known to be wrong.
                Tone::Muted
            } else if bad == n {
                Tone::Bad
            } else {
                Tone::Warn
            },
        )
    };
    out.push(Line {
        depth,
        text: format!("upstream {}{count}", sanitize(id)),
        tone,
    });
    for (address, healthy) in &u.targets {
        let (mark, tone) = match healthy {
            Some("healthy") => ("✓ ", Tone::Ok),
            Some("unchecked") => ("· ", Tone::Muted),
            Some(_) => ("✕ ", Tone::Bad),
            None if live => ("? ", Tone::Muted),
            None => ("", Tone::Muted),
        };
        out.push(Line {
            depth: depth + 1,
            text: format!(
                "{mark}{}{}",
                sanitize(address),
                match healthy {
                    Some("unhealthy") => "  unhealthy",
                    Some("failing") => "  failing (requests to it failed)",
                    Some("unchecked") => "  unchecked (no health check)",
                    None if live => "  not reported",
                    _ => "",
                }
            ),
            tone,
        });
    }
    if let Some(spare) = &u.fallback {
        let count = all.get(spare).filter(|_| live).map(states);
        out.push(Line {
            depth: depth + 1,
            text: format!(
                "if all are down: upstream {}{}",
                sanitize(spare),
                count.unwrap_or_default()
            ),
            tone: Tone::Muted,
        });
    }
}

/// What the screen shows above the tree: whether target health is shown.
pub fn note(v: &Value) -> String {
    let status = &v["status"];
    if status["upstreams"].is_array() {
        "How traffic flows, with live target health (✓ healthy, ✕ unhealthy or failing, · unchecked). Header values are never shown.".into()
    } else {
        format!(
            "How traffic flows. Target health is not shown: {}",
            match status["error"].as_str() {
                Some(e) => sanitize(e),
                None => "the gateway did not answer.".into(),
            }
        )
    }
}

/// The tree from the screen's answer: `{"config": {version, document},
/// "status": gateway status or {"error": …}}`.
pub fn lines(v: &Value) -> Vec<Line> {
    let doc = &v["config"]["document"];
    let status = &v["status"];
    let live = status["upstreams"].is_array();
    let mut out = Vec::new();
    if !doc.is_object() {
        out.push(Line {
            depth: 0,
            text: match v["config"]["error"].as_str() {
                Some(e) => format!("The configuration could not be read: {}", sanitize(e)),
                None => "No configuration is applied yet.".into(),
            },
            tone: Tone::Bad,
        });
        return out;
    }
    let health: HashMap<&str, HashMap<&str, &'static str>> = arr(&status["upstreams"])
        .filter_map(|u| {
            let t = arr(&u["targets"])
                .filter_map(|t| Some((t["address"].as_str()?, target_health(t)?)))
                .collect();
            Some((u["id"].as_str()?, t))
        })
        .collect();
    let mut upstreams: BTreeMap<String, Upstream> = BTreeMap::new();
    for u in arr(&doc["upstreams"]) {
        let Some(id) = u["id"].as_str() else { continue };
        let h = health.get(id);
        let targets = arr(&u["targets"])
            .filter_map(|t| t["address"].as_str())
            .map(|a| (a.to_owned(), h.and_then(|h| h.get(a).copied())))
            .collect();
        let fallback = u["fallback"].as_str().map(str::to_owned);
        upstreams.insert(id.to_owned(), Upstream { targets, fallback });
    }
    let cert_names: Vec<&str> = arr(&doc["certificates"])
        .chain(arr(&doc["acme"]["certificates"]))
        .flat_map(|c| arr(&c["hosts"]))
        .filter_map(Value::as_str)
        .collect();
    let mut used: HashSet<String> = HashSet::new();
    for l in arr(&doc["listeners"]) {
        let name = l["name"].as_str().unwrap_or_default();
        let https = l["protocol"] == "https";
        out.push(Line {
            depth: 0,
            text: format!(
                "listener {} ({}) {}",
                sanitize(name),
                text(&l["protocol"]),
                text(&l["address"])
            ),
            tone: Tone::Plain,
        });
        let mut by_host: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
        for r in arr(&doc["routes"]) {
            if !arr(&r["listeners"]).any(|x| x.as_str() == Some(name)) {
                continue;
            }
            for h in arr(&r["hosts"]).filter_map(Value::as_str) {
                by_host.entry(h.to_owned()).or_default().push(r);
            }
        }
        // `*` last, as the panel shows it.
        let mut hosts: Vec<(String, Vec<&Value>)> = by_host.into_iter().collect();
        hosts.sort_by(|a, b| match (a.0 == "*", b.0 == "*") {
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            _ => a.0.cmp(&b.0),
        });
        let tcp: Vec<&Value> = arr(&doc["tcp_routes"])
            .filter(|t| arr(&t["listeners"]).any(|x| x.as_str() == Some(name)))
            .collect();
        let udp = arr(&doc["udp_routes"])
            .filter(|t| arr(&t["listeners"]).any(|x| x.as_str() == Some(name)));
        let udp: Vec<&Value> = udp.collect();
        if hosts.is_empty() && tcp.is_empty() && udp.is_empty() {
            out.push(Line {
                depth: 1,
                text: "no routes on this listener".into(),
                tone: Tone::Muted,
            });
        }
        for (host, mut routes) in hosts {
            let no_cert = https && host != "*" && !cert_names.iter().any(|n| covers(n, &host));
            out.push(Line {
                depth: 1,
                text: format!(
                    "{}{}",
                    if host == "*" {
                        "* (any host)".to_owned()
                    } else {
                        sanitize(&host)
                    },
                    if no_cert {
                        "  ! no certificate names it"
                    } else {
                        ""
                    }
                ),
                tone: if no_cert { Tone::Warn } else { Tone::Plain },
            });
            // Longest path first: the order a reader expects the router to
            // try them.
            let path = |r: &Value| r["path_prefix"].as_str().unwrap_or("/").to_owned();
            routes.sort_by(|a, b| {
                path(b)
                    .len()
                    .cmp(&path(a).len())
                    .then_with(|| text(&a["id"]).cmp(&text(&b["id"])))
            });
            for r in routes {
                let mut needs = Vec::new();
                let methods: Vec<String> = arr(&r["methods"]).map(text).collect();
                if !methods.is_empty() {
                    needs.push(methods.join("/"));
                }
                let headers: Vec<String> = arr(&r["headers"]).map(|h| text(&h["name"])).collect();
                if !headers.is_empty() {
                    needs.push(format!("header {}", headers.join(", ")));
                }
                let query: Vec<String> = arr(&r["query"]).map(|h| text(&h["name"])).collect();
                if !query.is_empty() {
                    needs.push(format!("query {}", query.join(", ")));
                }
                if let Some(p) = r["priority"].as_i64().filter(|p| *p != 0) {
                    needs.push(format!("priority {p}"));
                }
                let a = &r["action"];
                let kind = text(&a["type"]);
                let away = away(r);
                out.push(Line {
                    depth: 2,
                    text: format!(
                        "{}{}  → {}  (route {})",
                        shown_path(r),
                        if needs.is_empty() {
                            String::new()
                        } else {
                            format!("  {}", needs.join(" · "))
                        },
                        match (away, kind.as_str()) {
                            (Some((to, status)), _) => {
                                format!("redirect {status} {}/…", sanitize(to))
                            }
                            (None, "forward") => "forward".to_owned(),
                            (None, "static" | "php") => format!("{kind} {}", text(&a["root"])),
                            (None, "respond" | "redirect_https") => match a["status"].as_u64() {
                                Some(s) => format!("{kind} {s}"),
                                None => kind.clone(),
                            },
                            (None, "redirect") => format!(
                                "redirect {} {}",
                                a["status"].as_u64().unwrap_or(302),
                                text(&a["to"])
                            ),
                            (None, "") => "?".into(),
                            (None, _) => kind.clone(),
                        },
                        text(&r["id"])
                    ),
                    tone: Tone::Plain,
                });
                let mw = middlewares(r);
                let waf = r["waf"]["mode"].as_str().filter(|m| *m != "off");
                if !mw.is_empty() || waf.is_some() {
                    let mut all = mw;
                    if let Some(m) = waf {
                        all.push(format!("waf {}", sanitize(m)));
                    }
                    out.push(Line {
                        depth: 3,
                        text: format!("middlewares: {}", all.join(", ")),
                        tone: Tone::Muted,
                    });
                }
                if kind == "forward"
                    && let Some(id) = a["upstream"].as_str()
                {
                    used.insert(id.to_owned());
                    if away.is_none() {
                        upstream_lines(&mut out, 3, id, &upstreams, live);
                    }
                }
                if let Some(a) = r["middlewares"]["forward_auth"]["upstream"].as_str() {
                    used.insert(a.to_owned());
                    out.push(Line {
                        depth: 3,
                        text: format!("asks upstream {} about each request", sanitize(a)),
                        tone: Tone::Muted,
                    });
                }
                if let Some(m) = r["mirror"]["upstream"].as_str() {
                    used.insert(m.to_owned());
                    out.push(Line {
                        depth: 3,
                        text: format!(
                            "mirror {}% to upstream {}",
                            r["mirror"]["percent"].as_u64().unwrap_or(0),
                            sanitize(m)
                        ),
                        tone: Tone::Muted,
                    });
                }
            }
        }
        for t in tcp {
            let sni: Vec<String> = arr(&t["sni"]).map(text).collect();
            let ends = t["tls"].is_object();
            let mut names = arr(&t["sni"]).filter_map(Value::as_str);
            let bare = ends && names.any(|h| !cert_names.iter().any(|n| covers(n, h)));
            out.push(Line {
                depth: 1,
                text: format!(
                    "TLS name {}  (TCP route {}{}){}",
                    if sni.is_empty() {
                        "catch-all".to_owned()
                    } else {
                        sni.join(", ")
                    },
                    text(&t["id"]),
                    if ends { ", TLS ends here" } else { "" },
                    if bare {
                        "  ! no certificate names it"
                    } else {
                        ""
                    }
                ),
                tone: if bare { Tone::Warn } else { Tone::Plain },
            });
            let id = t["upstream"].as_str().unwrap_or_default();
            used.insert(id.to_owned());
            upstream_lines(&mut out, 2, id, &upstreams, live);
        }
        for r in udp {
            out.push(Line {
                depth: 1,
                text: format!("every datagram  (UDP route {})", text(&r["id"])),
                tone: Tone::Plain,
            });
            let id = r["upstream"].as_str().unwrap_or_default();
            used.insert(id.to_owned());
            upstream_lines(&mut out, 2, id, &upstreams, live);
        }
    }
    // What stands in for one that is used is used as well.
    let spares = used.iter().filter_map(|id| upstreams.get(id));
    let spares: Vec<String> = spares.filter_map(|u| u.fallback.clone()).collect();
    used.extend(spares);
    let unused: Vec<&String> = upstreams.keys().filter(|k| !used.contains(*k)).collect();
    if !unused.is_empty() {
        out.push(Line {
            depth: 0,
            text: "upstreams no route uses".into(),
            tone: Tone::Plain,
        });
        for id in unused {
            upstream_lines(&mut out, 1, id, &upstreams, live);
        }
    }
    out
}

/// A line as drawn: indented with tree guides.
pub fn indented(l: &Line) -> String {
    if l.depth == 0 {
        return l.text.clone();
    }
    format!("{}└ {}", "  ".repeat(l.depth - 1), l.text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answer(status: Value) -> Value {
        json!({
            "config": {"version": 3, "document": {
                "listeners": [
                    {"name": "web", "protocol": "http", "address": "0.0.0.0:80"},
                    {"name": "tls", "protocol": "https", "address": "0.0.0.0:443"},
                    {"name": "spare", "protocol": "http", "address": "0.0.0.0:8080"}],
                "upstreams": [
                    {"id": "app", "targets": [{"address": "10.0.0.1:80"}, {"address": "10.0.0.2:80"}]},
                    {"id": "old", "targets": [{"address": "10.0.0.9:80"}]}],
                "certificates": [{"name": "c", "hosts": ["*.example.com"]}],
                "routes": [
                    {"id": "root", "hosts": ["shop.example.com", "other.test"], "path_prefix": "/",
                     "listeners": ["web", "tls"], "action": {"type": "forward", "upstream": "app"},
                     "middlewares": {"compress": true, "rate_limit": {"average": 5, "burst": 10}},
                     "waf": {"mode": "block"}},
                    {"id": "api", "hosts": ["shop.example.com"], "path_prefix": "/api",
                     "methods": ["GET", "POST"], "priority": 5,
                     "headers": [{"name": "x-canary", "value": "secret-value"}],
                     "listeners": ["web"], "action": {"type": "static", "root": "/srv/www"}}]
            }},
            "status": status
        })
    }

    #[test]
    fn hosts_routes_middlewares_upstreams_and_target_health() {
        let l = lines(&answer(json!({"upstreams": [{"id": "app", "targets": [
            {"address": "10.0.0.1:80", "healthy": true},
            {"address": "10.0.0.2:80", "healthy": false}]}]})));
        let all: Vec<String> = l.iter().map(indented).collect();
        let text = all.join("\n");
        assert!(note(&answer(json!({"upstreams": []}))).contains("live target health"));
        assert!(text.starts_with("listener web (http) 0.0.0.0:80"));
        // Longest path first under the host; methods, header names and
        // priority; never a header value.
        let shop = all
            .iter()
            .position(|x| x.ends_with("shop.example.com"))
            .unwrap();
        let api = shop + 1;
        assert!(all[api].contains("(route api)"), "{text}");
        assert!(all[api + 1..].iter().any(|x| x.contains("(route root)")));
        assert!(all[api].contains("GET/POST · header x-canary · priority 5"));
        assert!(all[api].contains("→ static /srv/www"));
        assert!(!text.contains("secret-value"));
        assert!(text.contains("middlewares: compress, rate_limit, waf block"));
        let up = l
            .iter()
            .find(|x| x.text.starts_with("upstream app"))
            .unwrap();
        assert_eq!(up.text, "upstream app  1 healthy, 1 unhealthy");
        assert_eq!(up.tone, Tone::Warn);
        assert!(
            l.iter()
                .any(|x| x.text == "✕ 10.0.0.2:80  unhealthy" && x.tone == Tone::Bad)
        );
        assert!(
            l.iter()
                .any(|x| x.text == "✓ 10.0.0.1:80" && x.tone == Tone::Ok)
        );
        // HTTPS: a host no certificate names is flagged; a covered one not.
        assert!(text.contains("other.test  ! no certificate names it"));
        assert!(!text.contains("shop.example.com  !"));
        assert!(text.contains("no routes on this listener"));
        // Upstreams no route uses come last.
        let unused = all
            .iter()
            .position(|x| x == "upstreams no route uses")
            .unwrap();
        assert!(all[unused + 1].contains("upstream old  1 not reported"));
    }

    /// It takes the traffic while the other one is down.
    #[test]
    fn a_fallback_is_in_use() {
        let mut v = answer(json!({"upstreams": [
            {"id": "app", "targets": [{"address": "10.0.0.1:80", "healthy": false}]},
            {"id": "spare", "targets": [{"address": "10.0.0.3:80", "healthy": true}]}]}));
        v["config"]["document"]["upstreams"] = json!([
            {"id": "app", "fallback": "spare", "targets": [{"address": "10.0.0.1:80"}]},
            {"id": "spare", "targets": [{"address": "10.0.0.3:80"}]},
            {"id": "old", "fallback": "older", "targets": [{"address": "10.0.0.8:80"}]},
            {"id": "older", "targets": [{"address": "10.0.0.9:80"}]}]);
        let all: Vec<String> = lines(&v).iter().map(indented).collect();
        let text = all.join("\n");
        let (tree, unused) = text.split_once("upstreams no route uses").unwrap();
        assert!(!unused.contains("spare"), "{text}");
        // What stands in for one that nothing uses is not used either.
        assert!(
            unused.contains("upstream old  ") && unused.contains("upstream older  "),
            "{text}"
        );
        assert!(
            tree.contains(
                "✕ 10.0.0.1:80  unhealthy\n      └ if all are down: upstream spare  1 healthy"
            ),
            "{text}"
        );
    }

    #[test]
    fn targets_without_a_health_check_are_unchecked_not_healthy() {
        let l = lines(&answer(json!({"upstreams": [{"id": "app", "targets": [
            {"address": "10.0.0.1:80", "healthy": true, "health": "unchecked"},
            {"address": "10.0.0.2:80", "healthy": true, "health": "healthy"}]}]})));
        let up = l
            .iter()
            .find(|x| x.text.starts_with("upstream app"))
            .expect("upstream");
        assert_eq!(up.text, "upstream app  1 healthy, 1 unchecked");
        assert_eq!(up.tone, Tone::Muted);
        assert!(
            l.iter()
                .any(|x| x.text == "· 10.0.0.1:80  unchecked (no health check)")
        );
    }

    #[test]
    fn without_the_gateway_the_structure_is_drawn_without_health() {
        let l = lines(&answer(json!({"error": "gateway unreachable"})));
        assert!(
            note(&answer(json!({"error": "gateway unreachable"}))).contains("gateway unreachable")
        );
        let up = l
            .iter()
            .find(|x| x.text.starts_with("upstream app"))
            .unwrap();
        assert_eq!(up.text, "upstream app");
        assert!(l.iter().any(|x| x.text == "10.0.0.1:80"));
        assert!(
            !l.iter()
                .any(|x| x.text.contains('✕') || x.text.contains('✓'))
        );
        let none = lines(&json!({"config": {"error": "forbidden"}, "status": {}}));
        assert!(
            none.iter()
                .any(|x| x.tone == Tone::Bad && x.text.contains("forbidden"))
        );
    }

    /// The routes of a name that leads to another, as the domain wizard
    /// makes them: nothing reaches the upstream behind such a redirect.
    #[test]
    fn a_route_that_only_redirects_says_where_to() {
        let mut v = answer(json!({}));
        let doc = &mut v["config"]["document"];
        doc["routes"] = json!([
            {"id": "alias", "hosts": ["www.example.com"], "listeners": ["web"],
             "middlewares": {"redirect": {"to": "https://example.com", "permanent": true, "status": 308}},
             "action": {"type": "forward", "upstream": "app"}}]);
        let text = |v: &Value| lines(v).iter().map(indented).collect::<Vec<_>>().join("\n");
        let all = text(&v);
        assert!(
            all.contains("/  → redirect 308 https://example.com/…  (route alias)"),
            "{all}"
        );
        assert!(!all.contains("upstream app"), "{all}");
        // Turned off, the action answers.
        let route = &mut v["config"]["document"]["routes"][0];
        route["middlewares"]["disabled"] = json!(["redirect"]);
        assert_eq!(away(route), None);
        let all = text(&v);
        assert!(all.contains("forward  (route alias)"), "{all}");
        assert!(all.contains("upstream app"), "{all}");
        for (redirect, status) in [
            (json!({"to": "https://a.test"}), 302),
            (json!({"to": "https://a.test", "permanent": true}), 301),
            (json!({"to": "https://a.test", "status": 307}), 307),
        ] {
            let route = json!({"middlewares": {"redirect": redirect}});
            assert_eq!(away(&route), Some(("https://a.test", status)));
        }
        // One for some paths alone leaves the others to the action.
        let some = json!({"middlewares": {"redirect": {"to": "https://a.test",
            "path": {"type": "replace_regex", "regex": "^/old/", "with": "/new/"}}}});
        assert_eq!(away(&some), None);
    }

    #[test]
    fn certificate_patterns() {
        assert!(covers("a.example", "a.example"));
        assert!(covers("*.example", "a.example"));
        assert!(!covers("*.example", "a.b.example"));
        assert!(!covers("*.example", "example"));
    }

    #[test]
    fn control_characters_from_the_api_are_removed() {
        let mut v = answer(json!({}));
        v["config"]["document"]["routes"][0]["id"] = json!("evil\u{1b}[2J");
        assert!(!lines(&v).iter().any(|l| l.text.contains('\u{1b}')));
    }
}
