//! Watching requests as they are answered (`POST /api/v1/requests`): the
//! question goes on to one gateway, which keeps requests only while it is
//! asked (`POST /requests` there). What it answers names visitors (their
//! addresses and the pages they asked for), so it takes its own permission
//! and the audit log says who looked.

use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Longest filter, in bytes as JSON.
const MAX_FILTER: usize = 2_048;

/// Somebody who keeps watching is written to the audit log this often.
pub const AGAIN: Duration = Duration::from_secs(600);

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Question {
    /// A further gateway node; without it the panel's own gateway.
    pub node: Option<String>,
    pub after: Option<u64>,
    /// Checked by the gateway.
    pub filter: serde_json::Map<String, serde_json::Value>,
}

impl Question {
    /// What the gateway is asked.
    pub fn for_gateway(&self) -> serde_json::Value {
        serde_json::json!({"after": self.after, "filter": self.filter})
    }

    /// Longer than any filter there is; the audit log keeps them.
    pub fn too_long(&self) -> bool {
        serde_json::to_string(&self.filter).map_or(true, |f| f.len() > MAX_FILTER)
    }
}

/// Who watched what at which gateway, and when that was last written down.
#[derive(Debug, Default)]
pub struct Ledger {
    seen: Mutex<HashMap<u64, Instant>>,
    /// An account, a gateway and a filter are kept as one hash, with a key
    /// nobody knows.
    key: std::hash::RandomState,
}

/// Kept at most; beyond, what was written is forgotten and written again.
const MOST: usize = 10_000;

impl Ledger {
    fn watched(&self, who: &str, node: &str, q: &Question) -> u64 {
        let filter = serde_json::to_string(&q.filter).unwrap_or_default();
        self.key.hash_one((who, node, filter))
    }

    /// Whether `who` asking `node` for what `q` filters is to be written to
    /// the audit log now.
    pub fn due(&self, who: &str, node: &str, q: &Question, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|_, at| now.saturating_duration_since(*at) < AGAIN);
        !seen.contains_key(&self.watched(who, node, q))
    }

    /// It has been written.
    pub fn written(&self, who: &str, node: &str, q: &Question, now: Instant) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= MOST {
            seen.clear();
        }
        seen.insert(self.watched(who, node, q), now);
    }
}

/// Most bytes of a gateway's answer: the 500 requests it keeps, each with a
/// path of at most 512.
pub const MAX_ANSWER: usize = 4 << 20;
/// Most requests of an answer that are passed on, and bytes of one.
const MAX_SEEN: usize = 1_000;
const MAX_ONE: usize = 8_192;

/// A gateway's answer with what each reason means (`reason`) added to the
/// requests that were refused. It may come from another machine: requests
/// are read one at a time and only so many, everything else is passed on as
/// it is. `None`: not an answer to the question.
pub fn explained(body: &[u8]) -> Option<String> {
    use serde_json::value::RawValue;
    let answer: BTreeMap<String, &RawValue> = serde_json::from_slice(body).ok()?;
    let mut out = String::with_capacity(body.len());
    for (key, value) in answer {
        out.push(if out.is_empty() { '{' } else { ',' });
        out.push_str(&serde_json::Value::from(key.as_str()).to_string());
        out.push(':');
        if key != "requests" {
            out.push_str(value.get());
            continue;
        }
        let list: Vec<&RawValue> = serde_json::from_str(value.get()).ok()?;
        let known = list.iter().map(|r| r.get()).filter(|r| r.len() <= MAX_ONE);
        for (i, one) in known.take(MAX_SEEN).enumerate() {
            let mut one: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(one).ok()?;
            if let Some(words) = one.get("why").and_then(|w| w.as_str()).map(reason) {
                let words = words.to_owned();
                one.insert("reason".to_owned(), words.into());
            }
            out.push(if i == 0 { '[' } else { ',' });
            out.push_str(&serde_json::Value::Object(one).to_string());
        }
        out.push_str(if out.ends_with(':') { "[]" } else { "]" });
    }
    out.push_str(if out.is_empty() { "{}" } else { "}" });
    Some(out)
}

/// What a reason (`why`) means, for people.
fn reason(why: &str) -> &str {
    match why {
        "no_route" => "no route matches",
        "bad_host" => "no valid host name",
        "unsafe_request" => "unsafe path or framing",
        "method" => "CONNECT and TRACE are not passed on",
        "other_certificate" => "the connection was opened for another site",
        "client_requests" => "too many requests at once from this address",
        "blocklist" => "on the blocklist",
        "ip_denylist" => "on the route's deny list",
        "ip_allowlist" => "not on the route's allow list",
        "countries" => "country not allowed",
        "asn" => "network operator not allowed",
        "rate_limit" => "over the route's rate limit",
        "login_guard" => "too many failed sign-ins",
        "client_certificate" => "no accepted client certificate",
        "basic_auth" => "no valid user name and password",
        "forward_auth" => "stopped by the sign-in service",
        "api_unauthorized" => "not signed in, or no valid key or token",
        "api_forbidden" => "signed in, but not allowed",
        "api_unavailable" => "the identity provider did not answer",
        "api_rate_limit" => "over the API rate limit",
        "api_quota" => "quota used up",
        "memory" => "the gateway was short of memory",
        "route_in_flight" => "the route is full",
        "route_queue_timeout" => "waited too long for a place on the route",
        "tenant_in_flight" => "the tenant's share is full",
        "upstream_connections" => "the application is full",
        "upstream_queue_timeout" => "waited too long for a place at the application",
        "no_healthy_target" => "no healthy target",
        "upstream_connect" => "could not connect to the application",
        "upstream_timeout" => "the application did not answer in time",
        "upstream_broken" => "the application broke off the connection",
        "body_too_large" => "the body is too large",
        "body_too_slow" => "the body came too slowly",
        "body_broken" => "the body could not be read",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watching_is_written_down_once_in_a_while() {
        let l = Ledger::default();
        let t = Instant::now();
        let of = |filter: serde_json::Value| -> Question {
            serde_json::from_value(serde_json::json!({ "filter": filter })).unwrap()
        };
        let q = of(serde_json::json!({}));
        assert!(l.due("ops", "", &q, t));
        // Not written (the audit log failed): still due.
        assert!(l.due("ops", "", &q, t));
        l.written("ops", "", &q, t);
        assert!(!l.due("ops", "", &q, t));
        assert!(l.due("ops", "eu-2", &q, t), "another gateway");
        assert!(l.due("ali", "", &q, t), "somebody else");
        // Whom somebody looks for is what the log is for.
        let one = of(serde_json::json!({"client": "203.0.113.7"}));
        assert!(l.due("ops", "", &one, t), "another filter");
        l.written("ops", "", &one, t);
        assert!(!l.due("ops", "", &one, t) && !l.due("ops", "", &q, t));
        assert!(l.due("ops", "", &q, t + AGAIN));
        assert!(l.seen.lock().unwrap().is_empty(), "old entries go");
    }

    #[test]
    fn a_question_is_passed_on_without_the_node() {
        let q: Question = serde_json::from_value(serde_json::json!({
            "node": "eu-2", "after": 7, "filter": {"status": "5xx"}
        }))
        .unwrap();
        assert_eq!(
            q.for_gateway(),
            serde_json::json!({"after": 7, "filter": {"status": "5xx"}})
        );
        assert!(serde_json::from_str::<Question>(r#"{"query": "x"}"#).is_err());
        assert!(!q.too_long());
        let long: Question = serde_json::from_value(serde_json::json!({
            "filter": {"path": "x".repeat(3_000)}
        }))
        .unwrap();
        assert!(long.too_long());
    }

    #[test]
    fn refusals_get_words() {
        let explained = |a: &serde_json::Value| {
            let text = explained(a.to_string().as_bytes())?;
            Some(serde_json::from_str::<serde_json::Value>(&text).expect("JSON"))
        };
        let a = serde_json::json!({"next": 7, "requests": [{"why": "asn"}, {"status": 200}], "x\"y": [{}]});
        assert_eq!(
            explained(&a),
            Some(serde_json::json!({
                "next": 7,
                "requests": [{"why": "asn", "reason": "network operator not allowed"}, {"status": 200}],
                "x\"y": [{}],
            }))
        );
        for same in [
            serde_json::json!({}),
            serde_json::json!({"requests": []}),
            serde_json::json!({"requests": [{"why": 1}]}),
        ] {
            assert_eq!(explained(&same), Some(same));
        }
        for odd in [
            serde_json::json!("not an answer"),
            serde_json::json!([1]),
            serde_json::json!({"requests": 7}),
            serde_json::json!({"requests": ["x", null]}),
        ] {
            assert_eq!(explained(&odd), None, "{odd}");
        }
        // No more than a gateway keeps.
        let many = serde_json::json!({"requests": vec![serde_json::json!({"a": 0}); 5_000]});
        let many = explained(&many).expect("read");
        assert_eq!(many["requests"].as_array().map(Vec::len), Some(MAX_SEEN));
        let long = serde_json::json!({"requests": [{"path": "x".repeat(MAX_ONE)}, {"path": "/"}]});
        assert_eq!(
            explained(&long),
            Some(serde_json::json!({"requests": [{"path": "/"}]}))
        );
    }

    /// Every reason the gateway's source gives has words here.
    #[test]
    fn every_reason_has_words() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../gateway/src");
        let mut found = std::collections::BTreeSet::new();
        for f in [
            "proxy.rs",
            "middleware.rs",
            "http1_flat.rs",
            "forward_auth.rs",
            "error_page.rs",
            "api_gateway/mod.rs",
        ] {
            let text = std::fs::read_to_string(dir.join(f)).unwrap();
            let text = text.split("\nmod tests {").next().unwrap();
            for at in ["status_for(", "because(", "refused("] {
                for (i, _) in text.match_indices(at) {
                    let args = &text[i + at.len()..];
                    let mut depth = 1;
                    let end = args.find(|c| {
                        depth += i32::from(c == '(') - i32::from(c == ')');
                        depth == 0
                    });
                    // Strings that are an argument or an arm's value; the
                    // API gateway's own words are not the reasons.
                    let args = &args[..end.unwrap_or(0)];
                    for (n, w) in args.split('"').enumerate().filter(|(n, _)| n % 2 == 1) {
                        let next = args.split('"').nth(n + 1).unwrap_or_default().trim_start();
                        let last =
                            next.is_empty() || next.starts_with(',') || next.starts_with('}');
                        let ours = !f.starts_with("api_gateway") || w.starts_with("api_");
                        if last && ours && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                            found.insert(w.to_owned());
                        }
                    }
                }
            }
        }
        assert!(found.len() > 12, "{found:?}");
        for w in found {
            assert_ne!(reason(&w), w, "{w} has no words");
        }
    }
}
