//! `--fix --dry-run`: the configuration changes findings propose, applied
//! to a copy of the document in memory, shown as a diff and validated.
//! Nothing is written and nothing is sent to the gateway: applying is the
//! panel's versioned apply with rollback and audit (G-DOC-05).

use crate::finding::{Change, Finding};
use ployrix_gateway_config::GatewayConfig;
use serde_json::Value;

/// One line of the diff.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Edit {
    /// The finding that proposes it.
    pub finding: &'static str,
    pub pointer: String,
    /// `None`: the field is not set in the document (its default applies).
    pub before: Option<Value>,
    pub after: Value,
}

/// The proposal for a set of findings.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Plan {
    pub edits: Vec<Edit>,
    /// Whether the changed document validates; the errors when not.
    pub valid: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

fn unescape(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// Sets `value` at the JSON pointer `ptr`, creating objects on the way.
/// Arrays are only indexed, never grown.
pub fn set(doc: &mut Value, ptr: &str, value: Value) -> Result<Option<Value>, String> {
    let tokens: Vec<String> = ptr
        .strip_prefix('/')
        .ok_or_else(|| format!("{ptr}: not a JSON pointer"))?
        .split('/')
        .map(unescape)
        .collect();
    let (last, path) = tokens.split_last().ok_or("empty pointer")?;
    let mut cur = doc;
    for t in path {
        cur = match cur {
            Value::Object(m) => m
                .entry(t.clone())
                .or_insert_with(|| Value::Object(serde_json::Map::new())),
            Value::Array(a) => t
                .parse::<usize>()
                .ok()
                .and_then(|i| a.get_mut(i))
                .ok_or_else(|| format!("{ptr}: no element {t}"))?,
            _ => return Err(format!("{ptr}: {t} is not an object")),
        };
    }
    match cur {
        Value::Object(m) => Ok(m.insert(last.clone(), value)),
        _ => Err(format!("{ptr}: the parent is not an object")),
    }
}

/// Applies every change the findings propose to a copy of `doc`.
pub fn plan(doc: &Value, findings: &[Finding]) -> Plan {
    let mut copy = doc.clone();
    let mut edits = Vec::new();
    let mut errors = Vec::new();
    for f in findings {
        for Change { pointer, value } in &f.changes {
            match set(&mut copy, pointer, value.clone()) {
                Ok(before) => edits.push(Edit {
                    finding: f.id,
                    pointer: pointer.clone(),
                    before,
                    after: value.clone(),
                }),
                Err(e) => errors.push(e),
            }
        }
    }
    let valid = match serde_json::to_vec(&copy).map(|b| GatewayConfig::from_json(&b)) {
        Ok(Ok(_)) => errors.is_empty(),
        Ok(Err(e)) => {
            errors.push(e.to_string());
            false
        }
        Err(e) => {
            errors.push(e.to_string());
            false
        }
    };
    Plan {
        edits,
        valid,
        errors,
    }
}

/// The plan as text, one line per change.
pub fn render(p: &Plan) -> String {
    let mut s = String::new();
    if p.edits.is_empty() {
        s.push_str("No finding proposes a configuration change.\n");
    }
    for e in &p.edits {
        let before = e
            .before
            .as_ref()
            .map_or_else(|| "(unset)".to_owned(), Value::to_string);
        s.push_str(&format!(
            "~ {}  {} -> {}   [{}]\n",
            e.pointer, before, e.after, e.finding
        ));
    }
    if p.valid {
        s.push_str("The changed document validates. Nothing was written: apply changes in the panel (versioned, with rollback and audit).\n");
    } else {
        s.push_str("The changed document does NOT validate:\n");
        for e in &p.errors {
            s.push_str(&format!("  {}\n", crate::finding::clean(e)));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;
    use serde_json::json;

    #[test]
    fn changes_are_applied_to_a_copy_and_validated() {
        let doc = json!({"version": 1, "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:1"}]}]});
        let f = Finding::new("CFG-003", Severity::Warning, "x", "y")
            .change("/limits/protection", json!("standard"))
            .change(
                "/upstreams/0/timeouts/response_body_idle_ms",
                json!(300_000),
            );
        let p = plan(&doc, &[f]);
        assert!(p.valid, "{:?}", p.errors);
        assert_eq!(p.edits.len(), 2);
        assert_eq!(p.edits[0].before, None);
        assert!(doc.get("limits").is_none(), "the original is untouched");
        let text = render(&p);
        assert!(
            text.contains("~ /limits/protection  (unset) -> \"standard\""),
            "{text}"
        );

        let bad = Finding::new("CFG-003", Severity::Warning, "x", "y")
            .change("/limits/protection", json!("nonsense"));
        let p = plan(&doc, &[bad]);
        assert!(!p.valid);
        assert!(render(&p).contains("does NOT validate"));
        let p = plan(
            &doc,
            &[Finding::new("CFG-003", Severity::Warning, "x", "y")
                .change("/upstreams/7/x", json!(1))],
        );
        assert!(!p.valid, "no array element 7");
    }
}
