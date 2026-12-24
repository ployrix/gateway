//! Route Inspector: the gateway's own answer (`POST /explain` on its
//! control API, the live routers' lookup) with context from the running
//! document: what the chosen route does, and the other routes for the same
//! host on each listener with their conditions, so an operator sees why
//! one won. The choice itself is never computed here.

use serde_json::{Value, json};

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// Whether a route host pattern covers `host` (normalized): exact, `*`,
/// or a single-label wildcard as the gateway reads it.
fn host_covers(pattern: &str, host: &str) -> bool {
    pattern == "*"
        || pattern == host
        || pattern
            .strip_prefix("*.")
            .is_some_and(|parent| host.split_once('.').is_some_and(|(_, p)| p == parent))
}

/// What a route needs besides its host, and what it does: header values
/// are left out (they can be shared secrets such as a verification token).
fn route_view(r: &Value) -> Value {
    let action = &r["action"];
    let target = match action["type"].as_str() {
        Some("forward") => action["upstream"].clone(),
        Some("static" | "php") => action["root"].clone(),
        Some("respond") => action["status"].clone(),
        // The URL is the document's own; the status a redirect sends is
        // its default (302) when left out.
        Some("redirect") => action["to"].clone(),
        _ => Value::Null,
    };
    let middlewares: Vec<&String> = r["middlewares"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| *k != "order" && *k != "disabled")
                .filter(|(_, v)| match v {
                    Value::Null | Value::Bool(false) => false,
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(o) => !o.is_empty(),
                    _ => true,
                })
                .map(|(k, _)| k)
                .collect()
        })
        .unwrap_or_default();
    json!({
        "id": r["id"],
        "tenant": r["tenant"],
        "hosts": r["hosts"],
        "path_prefix": r.get("path_prefix").cloned().unwrap_or(json!("/")),
        "path_exact": r["path_exact"].as_bool().unwrap_or(false),
        "path_regex": r["path_regex"],
        "methods": r.get("methods").cloned().unwrap_or(json!([])),
        "header_names": arr(&r["headers"]).filter_map(|h| h["name"].as_str()).collect::<Vec<_>>(),
        "query_names": arr(&r["query"]).filter_map(|h| h["name"].as_str()).collect::<Vec<_>>(),
        "priority": r["priority"].as_i64().unwrap_or(0),
        "action": action["type"],
        "target": target,
        "middlewares": middlewares,
        "disabled": r["middlewares"]["disabled"].as_array().cloned().unwrap_or_default(),
        // What the gateway runs, in its order (the gateway's phase model).
        "pipeline": serde_json::from_value::<ployrix_gateway_config::Route>(r.clone())
            .ok()
            .map(|route| route.pipeline()),
        "retry": r.get("retry").filter(|v| !v.is_null()).map(|t| json!({
            "attempts": t["attempts"].as_u64().unwrap_or(2),
            "statuses": t.get("statuses").cloned().unwrap_or(json!([])),
            "on_timeout": t["on_timeout"].as_bool().unwrap_or(false),
        })),
        "mirror": r.get("mirror").filter(|v| !v.is_null()).map(|m| json!({
            "upstream": m["upstream"],
            "percent": m["percent"],
        })),
    })
}

/// The gateway's answer with, per listener, the chosen route's view and
/// the routes that share the host (`candidates`, chosen one flagged).
pub fn enrich(answer: &Value, doc: &Value) -> Value {
    let host = answer["host"].as_str().unwrap_or_default();
    let mut out = answer.clone();
    // Without indexing into what is no object: that would end the panel.
    if let Some(listeners) = out.get_mut("listeners").and_then(Value::as_array_mut) {
        for l in listeners.iter_mut().filter(|l| l.is_object()) {
            let name = l["listener"].as_str().unwrap_or_default().to_owned();
            let chosen = l["route"].as_str().map(str::to_owned);
            let candidates: Vec<Value> = arr(&doc["routes"])
                .filter(|r| arr(&r["listeners"]).any(|x| x.as_str() == Some(name.as_str())))
                .filter(|r| {
                    arr(&r["hosts"])
                        .filter_map(Value::as_str)
                        .any(|p| host_covers(p, host))
                })
                .map(|r| {
                    let mut v = route_view(r);
                    v["chosen"] = json!(chosen.as_deref() == r["id"].as_str());
                    v
                })
                .collect();
            l["chosen"] = candidates
                .iter()
                .find(|c| c["chosen"] == true)
                .cloned()
                .unwrap_or(Value::Null);
            l["candidates"] = json!(candidates);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_covered_as_the_gateway_reads_them() {
        assert!(host_covers("shop.test", "shop.test"));
        assert!(host_covers("*.shop.test", "eu.shop.test"));
        assert!(!host_covers("*.shop.test", "a.eu.shop.test"));
        assert!(!host_covers("*.shop.test", "shop.test"));
        assert!(host_covers("*", "anything.test"));
    }

    #[test]
    fn an_odd_answer_ends_nothing() {
        for odd in [
            json!("no"),
            json!([1]),
            json!({"listeners": 1}),
            json!({"listeners": ["x", null]}),
        ] {
            assert_eq!(enrich(&odd, &json!({"routes": []})), odd);
        }
    }

    #[test]
    fn the_answer_gets_the_chosen_route_and_its_rivals() {
        let doc = json!({"routes": [
            {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"],
             "action": {"type": "forward", "upstream": "app"}, "middlewares": {"compress": true, "cache": null}},
            {"id": "api", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"], "path_prefix": "/api",
             "headers": [{"name": "x-key", "value": "s3cret"}], "action": {"type": "forward", "upstream": "api"}},
            {"id": "other", "tenant": "t", "listeners": ["web"], "hosts": ["other.test"],
             "action": {"type": "forward", "upstream": "app"}}
        ]});
        let answer =
            json!({"host": "shop.test", "listeners": [{"listener": "web", "route": "site"}]});
        let v = enrich(&answer, &doc);
        let l = &v["listeners"][0];
        assert_eq!(l["chosen"]["id"], "site");
        assert_eq!(l["chosen"]["middlewares"], json!(["compress"]));
        assert_eq!(l["candidates"].as_array().unwrap().len(), 2);
        assert_eq!(l["candidates"][1]["header_names"], json!(["x-key"]));
        assert!(
            !v.to_string().contains("s3cret"),
            "header values never shown"
        );
        let none = enrich(
            &json!({"host": "x.test", "listeners": [{"listener": "web", "route": null}]}),
            &doc,
        );
        assert_eq!(none["listeners"][0]["chosen"], Value::Null);
    }

    #[test]
    fn a_redirect_route_shows_where_it_sends_visitors() {
        let r = json!({"id": "go", "hosts": ["get.test"], "path_prefix": "/gateway",
            "action": {"type": "redirect", "to": "https://example.org/install.sh", "status": 307}});
        let v = route_view(&r);
        assert_eq!(v["action"], "redirect");
        assert_eq!(v["target"], "https://example.org/install.sh");
    }
}
