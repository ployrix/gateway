//! Importing where an earlier import was.
//!
//! What was set on its routes since (a password, allowed addresses) must not
//! go because a source is read again, and a host must not get some routes
//! from then and some from now: what one of them closes, another would open.
//! So a host with routes of an earlier import either has what the source
//! says already, or keeps what it has.

use ployrix_gateway_config as config;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

/// What the ids of imported objects start with.
pub(super) const OURS: &str = "import-";

/// `object` as text, the same for all ways to write it (a field left out,
/// or given with its default), with the fields in `same` set to that.
fn normal<T: Serialize + DeserializeOwned>(object: &Value, same: &[(&str, Value)]) -> String {
    let mut o = object.clone();
    o["id"] = json!("x");
    for (key, value) in same {
        o[*key] = value.clone();
    }
    (T::deserialize(&o).ok())
        .and_then(|typed| serde_json::to_string(&typed).ok())
        .unwrap_or_else(|| o.to_string())
}

/// What a route does, whichever its hosts and listeners are.
pub(super) fn route(r: &Value) -> Rc<str> {
    let same = [("hosts", json!(["x.example"])), ("listeners", json!(["x"]))];
    normal::<config::Route>(r, &same).into()
}

pub(super) fn upstream(u: &Value) -> String {
    let mut u = u.clone();
    // beta.1 gave this to every one, with its defaults. An import of today
    // gives it to none, and that is no difference between two sources.
    let passive = |p: &Value| config::PassiveHealth::deserialize(p).ok();
    if passive(&u["passive_health"]) == passive(&json!({}))
        && let Some(fields) = u.as_object_mut()
    {
        fields.remove("passive_health");
    }
    normal::<config::Upstream>(&u, &[])
}

/// What a TCP or UDP route does, and where.
pub(super) fn stream(r: &Value, udp: bool) -> String {
    if udp {
        normal::<config::UdpRoute>(r, &[])
    } else {
        normal::<config::TcpRoute>(r, &[])
    }
}

/// What a host's routes do: by plain HTTP, and by HTTPS.
pub(super) type Does<'a> = [BTreeSet<&'a str>; 2];

/// Routes of an earlier import: what each does, and its id.
type Routes = Vec<(Rc<str>, String)>;

/// The routes of earlier imports by host: for plain HTTP, and for HTTPS.
#[derive(Default)]
pub(super) struct Earlier(HashMap<String, [Routes; 2]>);

/// What becomes of a host in an import.
#[derive(Debug, PartialEq)]
pub(super) enum Fate {
    /// Whether its routes for HTTP and those for HTTPS are added. What is
    /// not is there already.
    Adds([bool; 2]),
    /// It keeps the routes with these ids, which do something else.
    Keeps(Vec<String>),
    /// It keeps the routes with these ids, all of them for HTTPS and as
    /// they would be now, and gets none for HTTP.
    Lacks(Vec<String>),
}

impl Earlier {
    /// `https`: the listeners for it.
    pub(super) fn read(doc: &Value, https: &[String]) -> Self {
        let mut out = Self::default();
        let strings = |r: &Value, key: &str| -> Vec<String> {
            let all = r[key].as_array().into_iter().flatten();
            all.filter_map(|x| x.as_str().map(str::to_owned)).collect()
        };
        for r in doc["routes"].as_array().into_iter().flatten() {
            let Some(id) = r["id"].as_str().filter(|id| id.starts_with(OURS)) else {
                continue;
            };
            let does = route(r);
            let (secure, plain): (Vec<String>, Vec<String>) =
                (strings(r, "listeners").into_iter()).partition(|l| https.contains(l));
            for host in strings(r, "hosts") {
                let of = out.0.entry(host).or_default();
                for (scheme, on) in [&plain, &secure].into_iter().enumerate() {
                    if !on.is_empty() {
                        of[scheme].push((does.clone(), id.to_owned()));
                    }
                }
            }
        }
        out
    }

    /// Whether a host had a route that does this, for this scheme.
    pub(super) fn has(&self, host: &str, tls: bool, does: &str) -> bool {
        let of = self.0.get(host).map(|then| &then[usize::from(tls)]);
        of.is_some_and(|then| then.iter().any(|(d, _)| &**d == does))
    }

    pub(super) fn fate(&self, host: &str, now: &Does<'_>) -> Fate {
        let Some(then) = self.0.get(host) else {
            return Fate::Adds([true; 2]);
        };
        let as_now = |scheme: usize| {
            let then: BTreeSet<&str> = then[scheme].iter().map(|(does, _)| &**does).collect();
            then.is_empty() || then == now[scheme]
        };
        let ids = || {
            let ids: BTreeSet<&String> = then.iter().flatten().map(|(_, id)| id).collect();
            ids.into_iter().cloned().collect()
        };
        if !as_now(0) || !as_now(1) {
            return Fate::Keeps(ids());
        }
        // Routes for HTTPS may have had to wait for a listener or a
        // certificate. Those for HTTP never do: they were deleted, or one of
        // the operator's own was in their place. The document does not say
        // which, and what was deleted must not come back.
        if then[0].is_empty() && !now[0].is_empty() {
            return Fate::Lacks(ids());
        }
        Fate::Adds([then[0].is_empty(), then[1].is_empty()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_with_its_default_is_no_difference() {
        let short = json!({"id": "a", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                           "action": {"type": "respond", "status": 404}});
        let mut long = short.clone();
        long["id"] = json!("b");
        long["hosts"] = json!(["b.test", "c.test"]);
        long["path_prefix"] = json!("/");
        long["priority"] = json!(0);
        assert_eq!(route(&short), route(&long));
        long["middlewares"] = json!({"ip_allowlist": ["10.0.0.0/8"]});
        assert_ne!(route(&short), route(&long));
        // Nor is the one that beta.1 wrote.
        let up = |passive: Value| {
            let mut u = json!({"id": "a", "tenant": "t", "targets": [{"address": "10.0.0.1:80"}]});
            if !passive.is_null() {
                u["passive_health"] = passive;
            }
            upstream(&u)
        };
        assert_eq!(up(json!({})), up(Value::Null));
        assert_ne!(up(json!({"max_failures": 1})), up(Value::Null));
        // One of a later version is compared as it is written.
        long["later"] = json!(true);
        assert_eq!(route(&long), route(&long.clone()));
    }

    #[test]
    fn a_host_has_its_routes_from_one_import() {
        let doc = json!({"routes": [
            {"id": "import-a", "listeners": ["web"], "hosts": ["a.test", "c.test"], "x": 1},
            {"id": "import-a-tls", "listeners": ["tls"], "hosts": ["a.test", "b.test"], "x": 2},
            {"id": "mine", "listeners": ["web"], "hosts": ["b.test"], "x": 3}]});
        let earlier = Earlier::read(&doc, &["tls".to_owned()]);
        let (one, two) = (route(&doc["routes"][0]), route(&doc["routes"][1]));
        let of = |a: &[&Rc<str>], b: &[&Rc<str>]| -> [BTreeSet<String>; 2] {
            [a, b].map(|all| all.iter().map(|x| x.to_string()).collect())
        };
        let ask = |host: &str, by: [BTreeSet<String>; 2]| {
            let by = [0, 1].map(|i| by[i].iter().map(String::as_str).collect());
            earlier.fate(host, &by)
        };
        assert_eq!(ask("new.test", of(&[&one], &[])), Fate::Adds([true, true]));
        assert_eq!(
            ask("a.test", of(&[&one], &[&two])),
            Fate::Adds([false, false])
        );
        // HTTPS may need more than there was then. Plain HTTP does not: a
        // route for it that is missing may have been deleted.
        assert_eq!(
            ask("c.test", of(&[&one], &[&two])),
            Fate::Adds([false, true])
        );
        assert_eq!(
            ask("b.test", of(&[&one], &[&two])),
            Fate::Lacks(vec!["import-a-tls".into()])
        );
        assert_eq!(ask("b.test", of(&[], &[&two])), Fate::Adds([true, false]));
        // One that changed keeps the others from being added.
        let kept = Fate::Keeps(vec!["import-a".into(), "import-a-tls".into()]);
        assert_eq!(ask("a.test", of(&[&two], &[&two])), kept);
        assert_eq!(ask("a.test", of(&[&one, &two], &[&two])), kept);
        assert_eq!(ask("a.test", of(&[], &[&two])), kept);
        assert_eq!(
            ask("b.test", of(&[&one], &[&one])),
            Fate::Keeps(vec!["import-a-tls".into()])
        );
    }
}
