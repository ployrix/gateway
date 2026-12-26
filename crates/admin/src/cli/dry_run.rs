//! What a dry run checks, and what it leaves open.

use super::{Failure, compare, faults, validation_text};
use crate::client::{Client, sanitize};
use crate::guard::HIDDEN;
use http::Method;
use serde_json::{Value, json};

/// What a dry run leaves open.
#[derive(Debug, Default)]
pub(super) struct Open {
    /// The checks that were not made, by the panel's names for them and the
    /// two below.
    pub(super) checks: Vec<String>,
    /// What the real apply only warns about.
    warnings: Vec<String>,
}

/// Whether the token of the apply may do this. The panel makes its other
/// checks only for a token that may apply, too.
pub(super) const PERMISSIONS: &str = "permissions";
/// Whether a version has another path for a secret file.
pub(super) const SECRET_PATHS: &str = "secret_paths";

impl Open {
    /// Everything but what is in the document itself.
    pub(super) fn all() -> Self {
        let checks = [
            PERMISSIONS,
            "content_manifests",
            "waf_health",
            "waf_load",
            "gateway_activation",
        ];
        Self {
            checks: checks.map(str::to_owned).to_vec(),
            warnings: Vec::new(),
        }
    }

    /// From the panel's answer to a dry run. Nothing is open for a document
    /// that runs already.
    pub(super) fn of(answer: &Value) -> Self {
        if answer["unchanged"] == true {
            return Self::default();
        }
        let texts = |key: &str| -> Vec<String> {
            let list = answer[key].as_array().into_iter().flatten();
            list.filter_map(Value::as_str).map(str::to_owned).collect()
        };
        Self {
            checks: texts("not_checked"),
            warnings: texts("warnings"),
        }
    }

    /// With what the validation of the document warned about. (The panel's
    /// answer to a dry run warns of other things: of the releases it serves.)
    pub(super) fn with(mut self, mut warnings: Vec<String>) -> Self {
        warnings.append(&mut self.warnings);
        self.warnings = warnings;
        self
    }

    pub(super) fn has(&self, check: &str) -> bool {
        self.checks.iter().any(|c| c == check)
    }

    /// Adds this to the answer with `--json` of a command that applied
    /// nothing.
    pub(super) fn put_into(&self, v: &mut Value) {
        v["applied"] = json!(false);
        v["permissions_checked"] = json!(!self.has(PERMISSIONS) && !self.has(SECRET_PATHS));
        v["not_checked"] = json!(self.checks);
        let mut warnings = v["warnings"].as_array().cloned().unwrap_or_default();
        warnings.extend(self.warnings.iter().map(|w| json!(w)));
        v["warnings"] = json!(warnings);
    }

    /// The same as sentences.
    fn lines(&self) -> Vec<String> {
        if self.has(PERMISSIONS) {
            return vec!["this token may not change the configuration, so the permissions of the real apply were not checked, nor uploaded sites, firewall rules and whether the gateway can run it (a port may be in use)".into()];
        }
        let mut lines = Vec::new();
        if self.has(SECRET_PATHS) {
            lines.push("where a path is not compared the version may have another one: only an owner may put that back, and this was not checked".into());
        }
        let rest: Vec<String> = (self.checks.iter())
            .filter(|c| *c != SECRET_PATHS)
            .map(|c| match c.as_str() {
                "content_manifests" => "whether the served releases are complete".into(),
                "waf_health" => "whether the WAF answers at its new address".into(),
                "waf_load" => "whether the WAF takes its rules".into(),
                "gateway_activation" => {
                    "whether the gateway can run it (a port may be in use)".into()
                }
                // One that a newer panel names.
                other => sanitize(other),
            })
            .collect();
        if !rest.is_empty() {
            lines.push(format!("only the real apply finds out {}", rest.join(", ")));
        }
        lines
    }

    pub(super) fn print(&self) {
        for w in &self.warnings {
            eprintln!("note: {}", sanitize(w));
        }
        for line in self.lines() {
            println!("{line}");
        }
    }
}

/// What the panel checks before an apply (authorization, validation, `base`
/// still current, the served releases, the WAF), without recording or applying
/// `doc`. The answer is what only the apply itself finds out: where that goes
/// wrong, the real run is refused although this one passed.
pub(super) async fn dry_apply(c: &Client, doc: &Value, base: Option<i64>) -> Result<Open, Failure> {
    let body = json!({"document": doc, "base": base, "dry_run": true});
    let answer = c.ok(Method::PUT, "/api/v1/config", Some(&body)).await?;
    Ok(Open::of(&answer))
}

/// [`dry_apply`] for a token that may apply. The panel refuses it to one that
/// only reads, whatever is in the document: such a token (of a job that checks
/// pull requests) has the validation and the differences, and is told that this
/// was all.
pub(super) async fn dry_run(c: &Client, doc: &Value, base: Option<i64>) -> Result<Open, Failure> {
    let me = c.ok(Method::GET, "/api/v1/auth/me", None).await?;
    let may = me["permissions"].as_array();
    if may.is_none_or(|all| all.iter().any(|p| p == "config_write")) {
        return dry_apply(c, doc, base).await;
    }
    Ok(Open::all())
}

/// Refuses a file that has the word for a hidden secret where the secret
/// belongs. What runs does not matter: a token that may only read finds the
/// word there as well, and on something new the word would be the secret.
pub(super) fn refuse_words(doc: &Value) -> Result<(), String> {
    // As the file would be with a value at each of them.
    fn with_values(doc: &Value) -> Value {
        match doc {
            Value::String(s) if s == HIDDEN => json!("x"),
            Value::String(s) => match s.strip_suffix("?…") {
                Some(address) => json!(format!("{address}?x")),
                None => doc.clone(),
            },
            Value::Array(a) => a.iter().map(with_values).collect(),
            Value::Object(o) => (o.iter())
                .map(|(k, v)| (k.clone(), with_values(v)))
                .collect(),
            _ => doc.clone(),
        }
    }
    match compare(&with_values(doc), doc).masked.first() {
        None => Ok(()),
        Some(at) => Err(format!(
            "{}: \"{HIDDEN}\" stands for a value that was not shown when the file was made. A token that may only read exports it like that: write the value itself, or export again with a token that may change the configuration",
            sanitize(at)
        )),
    }
}

/// Has a version validated as a token sees it that may only read: the words
/// in the place of its secrets are no mistakes of the version.
pub(super) async fn validate_as_shown(c: &Client, doc: &Value) -> Result<Option<String>, Failure> {
    let Some(mut r) = faults(c, doc).await? else {
        return Ok(None);
    };
    let mut words = Vec::new();
    places_of_words("", doc, &mut words);
    if let Some(errors) = r["errors"].as_array_mut().filter(|e| !e.is_empty()) {
        errors.retain(|e| !words.iter().any(|at| e["path"] == at.as_str()));
        if errors.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(validation_text(&r)))
}

/// Where `doc` has a word for something hidden, as the validator names places.
fn places_of_words(at: &str, doc: &Value, out: &mut Vec<String>) {
    match doc {
        Value::Object(o) => {
            for (k, v) in o {
                // The value of any header may be the word, but for the host's:
                // what is wrong at the others is the name.
                if at.ends_with("request_headers") && !k.eq_ignore_ascii_case("host") {
                    continue;
                }
                let dot = if at.is_empty() { "" } else { "." };
                places_of_words(&format!("{at}{dot}{k}"), v, out);
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                places_of_words(&format!("{at}[{i}]"), v, out);
            }
        }
        Value::String(s) if s.ends_with(HIDDEN) || s.ends_with("?…") => out.push(at.to_owned()),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_dry_run_leaves_open_is_said() {
        let of = |checks: &[&str]| Open::of(&json!({"not_checked": checks, "warnings": ["w"]}));
        assert!(of(&[]).lines().is_empty());
        assert_eq!(
            of(&["gateway_activation", "waf_load", "new\u{1b}one"]).lines(),
            [
                "only the real apply finds out whether the gateway can run it (a port may be in use), whether the WAF takes its rules, new one"
            ]
        );
        // One sentence says it all for a token that only reads.
        assert_eq!(Open::all().lines().len(), 1);

        // The warnings come after those that a plan had already.
        let mut v = json!({"warnings": ["of the plan"]});
        of(&["gateway_activation"]).put_into(&mut v);
        assert_eq!(
            v,
            json!({"applied": false, "permissions_checked": true,
                   "not_checked": ["gateway_activation"], "warnings": ["of the plan", "w"]})
        );
        let mut v = json!({"warnings": null});
        of(&[PERMISSIONS]).put_into(&mut v);
        assert_eq!(v["permissions_checked"], false);
        assert_eq!(v["warnings"], json!(["w"]));
        // A panel from before these fields names nothing.
        assert!(Open::of(&json!({})).lines().is_empty());
        let same = json!({"unchanged": true, "not_checked": ["gateway_activation"]});
        assert!(Open::of(&same).lines().is_empty());
    }

    #[test]
    fn the_word_for_a_secret_is_found_in_a_file() {
        let of = |middlewares: Value| json!({"routes": [{"id": "r", "middlewares": middlewares}]});
        for (doc, at) in [
            (
                of(json!({"basic_auth": [{"username": "u", "hash": HIDDEN}]})),
                "/routes[id=r]/middlewares/basic_auth/0/hash",
            ),
            (
                of(json!({"request_headers": {"X-Key": HIDDEN}})),
                "/routes[id=r]/middlewares/request_headers/X-Key",
            ),
            (
                json!({"blocklist": {"sources": ["https://lists.test/a?…"]}}),
                "/blocklist/sources/0",
            ),
        ] {
            let why = refuse_words(&doc).expect_err(at);
            assert!(why.starts_with(&format!("{at}: \"")), "{why}");
        }
        // For the path of a file, and for an address, the word is as good as
        // the path: applied, it keeps the stored one. Elsewhere it is a text.
        for doc in [
            json!({"acme": {"dns_provider": {"api_token_file": HIDDEN}}}),
            json!({"ai_gateway": {"providers": [{"base_url": format!("https://ai.test/{HIDDEN}")}]}}),
            of(json!({"response_headers": {"x": HIDDEN, "y": "really?…"}})),
            of(json!({"request_headers": {"x": "a value"}})),
        ] {
            assert_eq!(refuse_words(&doc), Ok(()));
        }
    }

    #[test]
    fn words_are_named_as_the_validator_names_places() {
        let doc = json!({
            "routes": [{"middlewares": {
                "basic_auth": [{"username": "u", "hash": HIDDEN}],
                "request_headers": {"Host": HIDDEN, "x-key": HIDDEN}}}],
            "blocklist": {"sources": ["/srv/list", "https://lists.test/a?…"]}});
        let mut found = Vec::new();
        places_of_words("", &doc, &mut found);
        found.sort();
        assert_eq!(
            found,
            [
                "blocklist.sources[1]",
                "routes[0].middlewares.basic_auth[0].hash",
                "routes[0].middlewares.request_headers.Host",
            ]
        );
    }
}
