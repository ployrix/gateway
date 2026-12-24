//! Every list and map of the configuration document has a bound: the
//! published schema is walked, and each list it has, those added later
//! too, is filled far beyond any sensible length and must be refused.

use ployrix_gateway_config::GatewayConfig;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// Lists (and maps) of a few known entries, where any other and any second
/// one is refused by its own place: they cannot be longer than there are
/// entries.
const KNOWN_ENTRIES: &[&str] = &[
    "routes[0].middlewares.browser_cache.classes",
    "routes[0].middlewares.disabled",
    "routes[0].middlewares.errors.pages",
    "routes[0].middlewares.order",
];
/// The same, refused when the document is read.
const KNOWN_KEYS: &[&str] = &["routes[0].middlewares.browser_cache.class_ttl_seconds"];

/// Longer than every bound but those of [`LONGEST`].
const LONG: usize = 10_001;
/// Lists that may be longer than that.
const LONGEST: &[(&str, usize)] = &[
    ("certificates", 50_001),
    ("upstreams", 50_001),
    ("routes", 100_001),
];

struct Walk<'a> {
    schema: &'a Value,
    seen: BTreeSet<String>,
    found: Vec<String>,
    /// Of the AI gateway, which this build may not have.
    left_out: usize,
    unbounded: Vec<String>,
}

type Wrap<'a> = &'a dyn Fn(Value) -> Value;

impl<'a> Walk<'a> {
    fn resolved(&self, mut s: &'a Value) -> &'a Value {
        while let Some(r) = s["$ref"].as_str() {
            s = self
                .schema
                .pointer(r.trim_start_matches('#'))
                .expect("a reference that leads somewhere");
        }
        s
    }

    /// What `s` may be, one by one, `null` left out.
    fn kinds(&self, s: &'a Value) -> Vec<&'a Value> {
        let s = self.resolved(s);
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(of) = s[key].as_array() {
                return of.iter().flat_map(|x| self.kinds(x)).collect();
            }
        }
        if s["type"] == "null" { vec![] } else { vec![s] }
    }

    fn is(s: &Value, kind: &str) -> bool {
        s["type"] == kind
            || s["type"]
                .as_array()
                .is_some_and(|t| t.contains(&json!(kind)))
    }

    /// A value `s` allows; whether it makes sense does not matter here.
    fn least(&self, name: &str, s: &'a Value) -> Value {
        let kinds = self.kinds(s);
        let s = *kinds.first().expect("something but null");
        if let Some(c) = s.get("const") {
            return c.clone();
        }
        if let Some(e) = s["enum"].as_array() {
            return e[0].clone();
        }
        if Self::is(s, "object") {
            let mut o = Map::new();
            for k in s["required"].as_array().into_iter().flatten() {
                let k = k.as_str().expect("a name");
                o.insert(k.to_owned(), self.least(k, &s["properties"][k]));
            }
            return Value::Object(o);
        }
        if Self::is(s, "array") {
            return json!([]);
        }
        if Self::is(s, "integer") || Self::is(s, "number") {
            return json!(s["minimum"].as_u64().unwrap_or(0).max(1));
        }
        if Self::is(s, "boolean") {
            return json!(false);
        }
        match name {
            "address" | "nameservers" | "resolvers" | "challenge_peers" => json!("10.0.0.1:80"),
            "input" | "output" => json!("1"),
            _ => json!("/x"),
        }
    }

    fn check(&mut self, at: &str, mut doc: Value) {
        if at == "routes[0].action.models" {
            // Without the section, that is all that is said of the route.
            doc["ai_gateway"] = json!({});
        }
        self.found.push(at.to_owned());
        let refused = match serde_json::from_value::<GatewayConfig>(doc) {
            Ok(c) => {
                let errors = c.validate().err().map(|e| e.0).unwrap_or_default();
                // Without the preview in the build, one message refuses
                // all of it.
                if errors
                    .iter()
                    .any(|e| e.message.contains("not included in this build"))
                {
                    self.left_out += 1;
                    return;
                }
                let known = KNOWN_ENTRIES.contains(&at);
                errors.iter().any(|e| {
                    e.path == at
                        || (known
                            && e.path
                                .strip_prefix(at)
                                .is_some_and(|r| r.starts_with(['[', '.'])))
                })
            }
            Err(e) => {
                let known = KNOWN_KEYS.contains(&at) && e.to_string().contains("unknown variant");
                if !known {
                    eprintln!("{at}: not read: {e}");
                }
                known
            }
        };
        if !refused {
            self.unbounded.push(at.to_owned());
        }
    }

    fn object(&mut self, s: &'a Value, at: &str, wrap: Wrap<'_>) {
        let Some(fields) = s["properties"].as_object() else {
            return;
        };
        // Each kind of object once, wherever it is met first.
        let mut names: Vec<_> = fields.keys().cloned().collect();
        names.push(s["properties"]["type"]["const"].to_string());
        if !self.seen.insert(names.join(",")) {
            return;
        }
        let base = self.least("", s);
        for (name, field) in fields {
            let here = if at.is_empty() {
                name.clone()
            } else {
                format!("{at}.{name}")
            };
            let with = |v: Value| {
                let mut o = base.clone();
                o[name.as_str()] = v;
                wrap(o)
            };
            let n = LONGEST
                .iter()
                .find(|(l, _)| *l == here)
                .map_or(LONG, |(_, n)| *n);
            for kind in self.kinds(field) {
                if Self::is(kind, "array") {
                    let item = &kind["items"];
                    let one = self.least(name, item);
                    self.check(&here, with(Value::Array(vec![one; n])));
                    for k in self.kinds(item) {
                        self.object(k, &format!("{here}[0]"), &|v| with(json!([v])));
                    }
                } else if kind["additionalProperties"].is_object() {
                    let one = self.least(name, &kind["additionalProperties"]);
                    let many: Map<_, _> = (0..n).map(|i| (format!("k{i}"), one.clone())).collect();
                    self.check(&here, with(Value::Object(many)));
                } else {
                    self.object(kind, &here, &with);
                }
            }
        }
    }
}

#[test]
fn every_list_of_the_document_is_bounded() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/gateway-config.schema.json"))
            .expect("the published schema");
    let mut w = Walk {
        schema: &schema,
        seen: BTreeSet::new(),
        found: Vec::new(),
        left_out: 0,
        unbounded: Vec::new(),
    };
    w.object(&schema, "", &|v| v);
    assert!(
        w.found.len() > 90,
        "only {} lists found: {:?}",
        w.found.len(),
        w.found
    );
    assert!(w.left_out < 12, "{} lists were not checked", w.left_out);
    assert!(w.unbounded.is_empty(), "no bound: {:#?}", w.unbounded);
}
