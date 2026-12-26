//! Settings written in another letter case.
//!
//! Traefik and Caddy take `Middlewares` for `middlewares`. An import that
//! knew one spelling only would leave such a setting out without a word, a
//! password or an address list as well. All get the known spelling first.

use serde_json::Value;

/// What is in the object behind a setting.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Inside {
    /// Settings, whose names have one meaning in any letter case.
    Settings,
    /// Names somebody chose, each with settings.
    Names,
    /// Nothing that is read here.
    Unread,
}

/// How a program writes its settings.
pub(super) struct Spelling {
    /// The known spelling of a setting, if it has one. First the `handler`
    /// of its object, if any.
    pub known: fn(Option<&str>, &str) -> Option<String>,
    /// What is behind a setting: that which its object is behind, if any,
    /// that object's `handler`, and the setting itself.
    pub inside: fn(Option<&str>, Option<&str>, &str) -> Inside,
}

impl Spelling {
    /// Gives the settings in `v` their known spelling. One that is there
    /// twice is refused: which of the two counts is not known.
    pub fn respell(&self, v: &mut Value) -> Result<(), String> {
        self.walk(v, Inside::Settings, None)
    }

    fn walk(&self, v: &mut Value, inside: Inside, of: Option<&str>) -> Result<(), String> {
        let o = match v {
            _ if inside == Inside::Unread => return Ok(()),
            Value::Array(all) => {
                return (all.iter_mut()).try_for_each(|v| self.walk(v, Inside::Settings, of));
            }
            Value::Object(o) => o,
            _ => return Ok(()),
        };
        if inside == Inside::Names {
            return (o.values_mut()).try_for_each(|v| self.walk(v, Inside::Settings, None));
        }
        let handler = o.get("handler").and_then(Value::as_str).map(str::to_owned);
        let known = |k: &String| (self.known)(handler.as_deref(), k).filter(|to| to != k);
        let other = |k: &String| Some((k.clone(), known(k)?));
        let odd: Vec<(String, String)> = o.keys().filter_map(other).collect();
        for (from, to) in odd {
            if o.contains_key(&to) {
                return Err(format!(
                    "the setting '{to}' is there twice, once written '{from}': remove the one that does not count, then import again"
                ));
            }
            if let Some(v) = o.remove(&from) {
                o.insert(to, v);
            }
        }
        for (k, v) in o.iter_mut() {
            let inside = (self.inside)(of, handler.as_deref(), k);
            self.walk(v, inside, Some(k))?;
        }
        Ok(())
    }
}

/// `key` without letter case, as the two programs compare: some letters
/// outside ASCII are another case of one in it (the Kelvin sign and `k`).
pub(super) fn folded(key: &str) -> String {
    if key.is_ascii() {
        return key.to_ascii_lowercase();
    }
    (key.chars().flat_map(char::to_uppercase))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::{Request, Source, plan};
    use super::*;
    use serde_json::json;

    const SPELLING: Spelling = Spelling {
        known: |_, k| (folded(k) == "sourcerange").then(|| "sourceRange".to_owned()),
        inside: |of, _, k| match k {
            "names" => Inside::Names,
            "plugin" => Inside::Unread,
            _ if of == Some("names") => unreachable!("not a setting"),
            _ => Inside::Settings,
        },
    };

    #[test]
    fn settings_get_the_known_spelling_and_names_stay() {
        let mut v = json!({
            "SourceRange": 1,
            "list": [{ "SOURCERANGE": 2 }, "SourceRange"],
            "names": { "SourceRange": { "\u{17f}ourcerange": 3 } },
            "plugin": { "SourceRange": 4, "sourceRange": 5 },
        });
        SPELLING.respell(&mut v).expect("one of each");
        assert_eq!(
            v,
            json!({
                "sourceRange": 1,
                "list": [{ "sourceRange": 2 }, "SourceRange"],
                "names": { "SourceRange": { "sourceRange": 3 } },
                "plugin": { "SourceRange": 4, "sourceRange": 5 },
            })
        );
        let mut twice = json!({ "a": { "SourceRange": 1, "sourceRange": 2 } });
        let e = SPELLING.respell(&mut twice).expect_err("two of one");
        assert!(e.contains("'sourceRange' is there twice"), "{e}");
    }

    /// Changes the letter case of what is a setting in a configuration.
    fn shout(v: &mut Value, s: &Spelling, inside: Inside, of: Option<&str>) {
        match v {
            Value::Array(all) => all
                .iter_mut()
                .for_each(|v| shout(v, s, Inside::Settings, of)),
            Value::Object(o) => {
                let handler = o.get("handler").and_then(Value::as_str).map(str::to_owned);
                *o = std::mem::take(o)
                    .into_iter()
                    .map(|(k, mut v)| {
                        if inside == Inside::Names {
                            shout(&mut v, s, Inside::Settings, None);
                            return (k, v);
                        }
                        let within = (s.inside)(of, handler.as_deref(), &k);
                        shout(&mut v, s, within, Some(&k));
                        // `handler` tells what the others are.
                        (if k == "handler" { k } else { k.to_uppercase() }, v)
                    })
                    .collect();
            }
            _ => {}
        }
    }

    fn imported(source: Source, text: &Value) -> Value {
        let doc = json!({ "version": 1, "listeners": [
            { "name": "http", "address": "0.0.0.0:80", "protocol": "http" },
            { "name": "https", "address": "0.0.0.0:443", "protocol": "https" }] });
        let request = Request {
            acme: None,
            source,
            text: text.to_string(),
            tenant: Some("t".into()),
        };
        let p = plan(&doc, &request).unwrap_or_else(|e| panic!("{e}: {text}"));
        json!([p.document, p.report])
    }

    /// The same is imported however the settings are written.
    #[test]
    fn letter_case_changes_nothing_that_is_imported() {
        let traefik = json!({ "http": {
            "routers": { "Rule": { "rule": "Host(`a.test`) && PathPrefix(`/in`)", "service": "Url",
                "entryPoints": ["web"], "middlewares": ["Users", "Headers"] } },
            "services": { "Url": { "loadBalancer": { "servers": [{ "url": "http://10.0.0.1:80" }],
                "healthCheck": { "path": "/up", "headers": { "Path": "x" } } } } },
            "middlewares": {
                "Users": { "ipAllowList": { "sourceRange": ["10.0.0.0/8"] } },
                "Headers": { "headers": { "customResponseHeaders": { "Users": "1" }, "stsSeconds": 60 } } } } });
        let caddy = json!({ "apps": { "http": { "servers": { "Listen": {
            "listen": [":80"],
            "routes": [{
                "match": [{ "host": ["a.test"], "path": ["/in/*"], "header": { "Host": ["a.test"] } }],
                "handle": [
                    { "handler": "headers", "response": { "set": { "Uri": ["1"] } } },
                    { "handler": "static_response", "status_code": 403, "headers": { "Body": ["1"] } }],
                "terminal": true },
                { "match": [{ "host": ["a.test"] }],
                  "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.1:80" }],
                    "headers": { "request": { "set": { "Uri": ["1"] } } } }] }] } } } } });
        for (source, text, s, start) in [
            (
                Source::Traefik,
                traefik,
                &super::super::traefik::SPELLING,
                "",
            ),
            (
                Source::Caddy,
                caddy,
                &super::super::caddy::SPELLING,
                "/apps/http",
            ),
        ] {
            let mut odd = text.clone();
            let part = odd.pointer_mut(start).expect("a part");
            shout(part, s, Inside::Settings, None);
            assert_ne!(odd, text);
            assert_eq!(imported(source, &odd), imported(source, &text), "{odd}");
        }
    }
}
