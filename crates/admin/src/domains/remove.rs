//! The way back from [`plan`](super::plan): a site goes with the routes, the
//! upstream and the certificates that were made for it. What an operator
//! made stays, and is named where it has to do with the site.

use super::{
    ACCESS, NARROW, Plan, SYSTEM, covers, host_of, is_https, is_numbered, is_of, is_set, item,
    leads, leads_to, list, middlewares, put, route_ids, route_of, settings, strs, twin, typed_name,
};
use crate::{guard, topology};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The document `doc` without the site of `domain`. Its names are those that
/// the site had.
pub fn removal(doc: &Value, domain: &str) -> Result<Plan, String> {
    let name = typed_name(domain)?;
    let id = route_of(doc, &name).ok_or_else(|| not_a_site(doc, &name))?;
    let names = [name.clone(), twin(&name)];
    let routes: Vec<Value> = (route_ids(id).iter())
        .filter_map(|id| item(doc, "routes", id))
        .filter(|r| is_of(r, &names))
        .collect();

    let mut left = doc.clone();
    let mut notes = Vec::new();
    let mut had = Vec::new();
    for route in &routes {
        let (its, others): (Vec<&str>, Vec<&str>) =
            strs(&route["hosts"]).partition(|h| names.iter().any(|n| n == h));
        notes.push(take_route(&mut left, doc, route, &its, others));
        for name in its {
            if !had.iter().any(|x| x == name) {
                had.push(name.to_owned());
            }
        }
    }
    let led: BTreeSet<&str> = (routes.iter())
        .filter_map(|r| r["action"]["upstream"].as_str())
        .collect();
    for up in led {
        notes.extend(take_upstream(&mut left, up, is_numbered(up, id)));
    }
    notes.extend(take_certificates(&mut left, id, &names));
    for r in list(&left, "routes") {
        let route = r["id"].as_str().unwrap_or("?");
        // (Another domain that is sent to the site, for one.)
        let to = topology::away(r).map(|(to, _)| to);
        let to = to.or(r["action"]["to"].as_str()).map(host_of);
        if let Some(to) = to.filter(|to| names.iter().any(|n| n.eq_ignore_ascii_case(to))) {
            notes.push(format!("route {route} still leads to {to}"));
        }
        let its: Vec<&str> = strs(&r["hosts"])
            .filter(|h| names.iter().any(|n| n == h))
            .collect();
        if its.is_empty() {
            continue;
        }
        let under = match r["path_prefix"].as_str() {
            None | Some("/") => String::new(),
            Some(path) => format!(" under {path}"),
        };
        notes.push(format!(
            "route {route} stays and answers for {}{under}: it was not made with the domain",
            its.join(" and ")
        ));
    }
    let (first, more) = who_answers_now(&left, &routes, &had);
    notes.extend(more);
    if let Some(files) = routes.first().and_then(|r| r["action"]["root"].as_str()) {
        notes.push(format!("the files in {files} stay where they are"));
    }
    notes.splice(0..0, first);
    Ok(Plan {
        document: left,
        notes,
        names: had,
    })
}

/// Why there is no site of `name` to take away.
fn not_a_site(doc: &Value, name: &str) -> String {
    let its = |r: &&Value| strs(&r["hosts"]).any(|h| h == name);
    let other = twin(name);
    if let Some(id) = route_of(doc, &other)
        && (route_ids(id).iter())
            .any(|id| item(doc, "routes", id).as_ref().is_some_and(|r| its(&r)))
    {
        return format!(
            "{name} goes with {other}: `ployrix-gateway domain remove {other}` takes both away"
        );
    }
    let theirs: Vec<&Value> = list(doc, "routes").filter(its).collect();
    if theirs.is_empty() {
        return format!("no route has {name} (`ployrix-gateway route list` shows them all)");
    }
    if theirs.iter().any(|r| r["tenant"] == SYSTEM) {
        return format!("{name} is the panel's own address, and that stays");
    }
    let ids: Vec<&str> = theirs.iter().filter_map(|r| r["id"].as_str()).collect();
    format!(
        "{name} is served by route {}, which `domain add` did not make: `ployrix-gateway route delete <route> --yes` takes one away",
        ids.join(", ")
    )
}

/// What went with an object besides what the wizard gives it.
fn and_what_was_set(set: &[&str]) -> String {
    if set.is_empty() {
        return String::new();
    }
    format!(", and with it what was set on it: {}", set.join(", "))
}

/// The fields of an object that say more than when they are left out, but
/// for the `known` ones.
fn more_than<'a>(object: &'a Value, known: &[&str]) -> Vec<&'a str> {
    (object.as_object().into_iter().flatten())
        .filter(|(k, v)| !known.contains(&k.as_str()) && is_set(k, v))
        .map(|(k, _)| k.as_str())
        .collect()
}

/// Takes the site's names, `its`, from one of its routes. For `others` that
/// an operator put there it stays.
fn take_route(
    left: &mut Value,
    doc: &Value,
    route: &Value,
    its: &[&str],
    others: Vec<&str>,
) -> String {
    let id = route["id"].as_str().unwrap_or_default();
    if !others.is_empty() {
        let said = format!(
            "route {id} stays for {}, without {} (`ployrix-gateway route delete {id} --yes` takes it away as well)",
            others.join(", "),
            its.join(", ")
        );
        let mut route = route.clone();
        route["hosts"] = json!(others);
        put(left, "routes", id, Some(route));
        return said;
    }
    put(left, "routes", id, None);
    // (Its redirect is what the wizard made it for.)
    let set = settings(route, &json!({"redirect": true}));
    format!(
        "route {id} goes ({} → {}){}",
        its.join(", "),
        place(doc, route),
        and_what_was_set(&set)
    )
}

/// Where a route leads its visitors, in words.
fn place(doc: &Value, route: &Value) -> String {
    match topology::away(route) {
        Some((to, _)) => format!("{}/…", to.trim_end_matches('/')),
        None if route["action"]["type"] == "redirect_https" => "the same page by HTTPS".into(),
        None => leads_to(doc, route),
    }
}

/// What to say of the routes for wildcards that have the visitors of the
/// site's names, `had`, from now on. First of all of one that asks less of
/// them than the `site` did: what was closed to most is open there.
fn who_answers_now(left: &Value, site: &[Value], had: &[String]) -> (Vec<String>, Vec<String>) {
    let of = |name: &str| {
        let its = |r: &&Value| strs(&r["hosts"]).any(|h| h == name);
        site.iter().filter(its).collect::<Vec<_>>()
    };
    let mut found: Vec<(&Value, &str, Vec<&str>)> = Vec::new();
    for name in had {
        // (By HTTPS nobody gets in without a certificate for the name.)
        let shown = |c: &Value| c["default"] == true || strs(&c["hosts"]).any(|h| covers(h, name));
        let certified = certificates(left).any(shown);
        let on = of(name).into_iter().flat_map(|r| strs(&r["listeners"]));
        for on in on.filter(|l| certified || !is_https(left, l)) {
            for (route, wildcard) in behind(left, name, on) {
                match found.iter_mut().find(|(r, ..)| r["id"] == route["id"]) {
                    Some((.., names)) if names.contains(&name.as_str()) => {}
                    Some((.., names)) => names.push(name),
                    None => found.push((route, wildcard, vec![name])),
                }
            }
        }
    }
    let (mut first, mut more) = (Vec::new(), Vec::new());
    for (route, wildcard, names) in found {
        let mut lost: Vec<&str> = Vec::new();
        for r in names.iter().flat_map(|name| of(name)) {
            for rule in middlewares(r).filter(|k| ACCESS.contains(k)) {
                let asked = middlewares(route).any(|k| k == rule)
                    && route["middlewares"][rule] == r["middlewares"][rule];
                if !asked && !lost.contains(&rule) {
                    lost.push(rule);
                }
            }
        }
        let id = route["id"].as_str().unwrap_or("?");
        let to = format!("from now on ({wildcard} → {})", place(left, route));
        let all = names.join(" and ");
        if lost.is_empty() || guard::shows_nothing(route) {
            more.push(format!("route {id} answers for {all} {to}"));
        } else {
            first.push(format!(
                "{all} can still be visited, and without what the site asked of visitors ({}): route {id} answers for {} {to}",
                lost.join(", "),
                if names.len() > 1 { "them" } else { "it" }
            ));
        }
    }
    (first, more)
}

/// The routes for wildcards that get requests for `name` on the listener
/// `on`, each with its wildcard. They have what the routes of the name itself
/// leave, and one for every host what those for `*.…` do.
fn behind<'a>(left: &'a Value, name: &str, on: &str) -> Vec<(&'a Value, &'a str)> {
    let here = |r: &&Value| strs(&r["listeners"]).any(|l| l == on);
    let near: [fn(&str, &str) -> bool; 3] = [
        |h, name| h == name,
        |h, name| h != name && covers(h, name),
        |h, _| h == "*",
    ];
    let mut out = Vec::new();
    for fits in near {
        let these: Vec<(&Value, &str)> = (list(left, "routes").filter(here))
            .filter_map(|r| Some((r, strs(&r["hosts"]).find(|h| fits(h, name))?)))
            .filter(|(r, h)| *h != "*" || !is_kept_from(left, name, &r["tenant"]))
            .collect();
        let whole = |r: &Value| NARROW.iter().all(|k| !is_set(k, &r[*k]));
        let all = these.iter().any(|(r, _)| whole(r));
        out.extend(these.into_iter().filter(|(_, h)| *h != name));
        if all {
            break;
        }
    }
    out
}

/// Whether `name` is kept for another tenant than this one, so that no route
/// of its for every host gets it (`exclusive_hosts`, and the panel's names).
fn is_kept_from(left: &Value, name: &str, tenant: &Value) -> bool {
    let kept = |r: &&Value| left["exclusive_hosts"] == true || r["tenant"] == SYSTEM;
    (list(left, "routes").chain(list(left, "tcp_routes")))
        .filter(kept)
        .filter(|r| r["tenant"] != *tenant)
        .any(|r| (strs(&r["hosts"]).chain(strs(&r["sni"]))).any(|h| covers(h, name)))
}

/// Takes the upstream `id` away if it is the site's `own` and nothing that
/// is left leads to it.
fn take_upstream(left: &mut Value, id: &str, own: bool) -> Option<String> {
    let up = item(left, "upstreams", id)?;
    match (own, leads(left, id, &[])) {
        (true, false) => {
            put(left, "upstreams", id, None);
            let set = more_than(&up, &["id", "tenant", "targets"]);
            Some(format!("upstream {id} goes{}", and_what_was_set(&set)))
        }
        (true, true) => {
            let to_it = |r: &&Value| leads(&json!({"routes": [r]}), id, &[]);
            let who = list(left, "routes").find(to_it);
            Some(match who.and_then(|r| r["id"].as_str()) {
                Some(route) => format!("upstream {id} stays: route {route} leads to it too"),
                None => format!("upstream {id} stays: something else leads to it too"),
            })
        }
        (false, false) => Some(format!(
            "upstream {id} stays, though nothing leads to it now (`ployrix-gateway upstream delete {id} --yes` takes it away)"
        )),
        (false, true) => None,
    }
}

/// Every certificate of a document, from files and automatic.
fn certificates(doc: &Value) -> impl Iterator<Item = &Value> {
    list(doc, "certificates").chain(list(&doc["acme"], "certificates"))
}

/// Whether something that is left shows a certificate for `host`.
fn is_shown(left: &Value, host: &str) -> bool {
    let other = |h: &str| h != host && covers(h, host);
    let elsewhere = certificates(left).any(|c| strs(&c["hosts"]).any(other));
    let routes = list(left, "routes").flat_map(|r| strs(&r["hosts"]));
    let tcp = (list(left, "tcp_routes"))
        .filter(|r| r["tls"].is_object())
        .flat_map(|r| strs(&r["sni"]));
    (routes.chain(tcp)).any(|h| h == host || !elsewhere && covers(h, host))
}

/// Ends the certificates that the wizard had the gateway get for the site
/// `id` with these `names`.
fn take_certificates(left: &mut Value, id: &str, names: &[String]) -> Vec<String> {
    let its = |h: &str| names.iter().any(|n| n == h);
    let made = [id.to_owned(), format!("{id}-alias")];
    let is_made = |c: &Value| {
        let name = c["name"].as_str().unwrap_or_default();
        made.iter().any(|base| is_numbered(name, base))
    };
    let over: Vec<&String> = names.iter().filter(|n| !is_shown(left, n)).collect();
    let mut notes = Vec::new();
    let mut gone = Vec::new();
    let entries = left.pointer_mut("/acme/certificates");
    if let Some(all) = entries.and_then(Value::as_array_mut) {
        all.retain_mut(|c| {
            if !is_made(c) || !strs(&c["hosts"]).any(its) {
                return true;
            }
            let was = c.clone();
            let hosts: Vec<&str> = strs(&was["hosts"])
                .filter(|h| !over.iter().any(|n| n == h))
                .collect();
            let name = was["name"].as_str().unwrap_or_default();
            if hosts.is_empty() {
                gone.push(was);
                return false;
            }
            notes.push(format!("certificate {name} stays for {}", hosts.join(", ")));
            c["hosts"] = json!(hosts);
            true
        });
    }
    // HTTPS with no certificate at all is no valid configuration.
    if certificates(left).next().is_none() && !gone.is_empty() {
        let by_https = |r: &&Value| strs(&r["listeners"]).any(|l| is_https(left, l));
        let user = (list(left, "routes").filter(by_https))
            .chain(list(left, "tcp_routes").filter(|r| r["tls"].is_object()))
            .next();
        if let Some(user) = user.and_then(|r| r["id"].as_str()) {
            let last = gone.remove(0);
            notes.push(format!(
                "certificate {} stays: route {user} is served by HTTPS too, and there is no other certificate",
                last["name"].as_str().unwrap_or_default()
            ));
            left["acme"]["certificates"] = json!([last]);
        } else if let Some(all) = left["listeners"].as_array_mut() {
            all.retain(|l| {
                if l["protocol"] != "https" {
                    return true;
                }
                let set = more_than(l, &["name", "address", "protocol"]);
                notes.push(format!(
                    "listener {} ({}) goes: HTTPS needs a certificate, and none is left{}",
                    l["name"].as_str().unwrap_or("?"),
                    l["address"].as_str().unwrap_or("?"),
                    and_what_was_set(&set)
                ));
                false
            });
        }
    }
    let mut out: Vec<String> = (gone.iter())
        .map(|c| {
            format!(
                "certificate {} goes ({}), and is not renewed any more",
                c["name"].as_str().unwrap_or_default(),
                strs(&c["hosts"]).collect::<Vec<_>>().join(", ")
            )
        })
        .collect();
    out.append(&mut notes);
    let theirs = |c: &&Value| !is_made(c) && strs(&c["hosts"]).any(its);
    let stays = |c: &Value| {
        let name = c["name"].as_str().unwrap_or_default();
        format!("certificate {name} stays: it was not made with the domain")
    };
    out.extend(list(left, "certificates").filter(theirs).map(stays));
    out.extend(list(&left["acme"], "certificates").filter(theirs).map(|c| {
        let (its, others): (Vec<&str>, Vec<&str>) = strs(&c["hosts"]).partition(|h| its(h));
        if others.is_empty() {
            return stays(c);
        }
        format!(
            "{}. Take {} out of it (`acme.certificates`) once DNS leads elsewhere: a name that fails keeps {} from being renewed",
            stays(c),
            its.join(" and "),
            others.join(" and ")
        )
    }));
    out
}

#[cfg(test)]
mod tests {
    use super::super::{NewAcme, Request, plan};
    use super::*;

    /// A gateway with one site of its operator, on plain HTTP.
    fn before() -> Value {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.5:80"}]}],
            "routes": [{"id": "own", "tenant": "t", "listeners": ["web"], "hosts": ["own.example"],
                        "action": {"type": "forward", "upstream": "app"}}]
        })
    }

    fn with(doc: &Value, domain: &str, change: impl FnOnce(&mut Request)) -> Value {
        let ask = json!({"domain": domain, "https": true, "target": "10.0.0.9:80"});
        let mut ask: Request = serde_json::from_value(ask).expect("request");
        ask.acme = Some(NewAcme {
            agree_to_terms: true,
            ..NewAcme::default()
        });
        change(&mut ask);
        plan(doc, &ask).expect("plan").document
    }

    /// What is left of a document, which is a valid one again.
    fn without(doc: &Value, domain: &str) -> Plan {
        let p = removal(doc, domain).expect("removal");
        let text = p.document.to_string();
        let left = ployrix_gateway_config::GatewayConfig::from_json(text.as_bytes());
        let left = left.unwrap_or_else(|e| panic!("{e}: {text}"));
        left.validate()
            .unwrap_or_else(|e| panic!("{e}: {:?}", p.notes));
        p
    }

    fn ids<'a>(doc: &'a Value, list: &str) -> Vec<&'a str> {
        let all = super::list(doc, list);
        all.filter_map(|x| x["id"].as_str().or(x["name"].as_str()))
            .collect()
    }

    fn says(p: &Plan, what: &str) {
        assert!(
            p.notes.iter().any(|n| n.contains(what)),
            "{what}: {:#?}",
            p.notes
        );
    }

    #[test]
    fn all_that_was_made_for_a_site_goes_with_it() {
        // (Automatic certificates stay on for the next one.)
        let mut start = before();
        start["acme"] = with(&start, "shop.example", |_| ())["acme"].take();
        start["acme"]["certificates"] = json!([]);
        for change in [
            (|_| ()) as fn(&mut Request),
            |r| r.https = false,
            |r| r.target = Some("/srv/shop".into()),
            |r| (r.target, r.redirect_to) = (None, Some("https://new.example".into())),
        ] {
            let site = with(&start, "shop.example", change);
            assert_ne!(site, start);
            let p = without(&site, "https://Shop.example/");
            assert_eq!(p.document, start, "{:#?}", p.notes);
            assert_eq!(p.names, ["shop.example", "www.shop.example"]);
        }
        let site = with(&start, "shop.example", |_| ());
        let p = without(&site, "shop.example");
        for goes in [
            "route domain-shop-example goes (shop.example → 10.0.0.9:80)",
            "route domain-shop-example-to-https goes (shop.example → the same page by HTTPS)",
            "route domain-shop-example-alias goes (www.shop.example → https://shop.example/…)",
            "upstream domain-shop-example goes",
            "certificate domain-shop-example goes (shop.example)",
            "certificate domain-shop-example-alias goes (www.shop.example)",
            "listener websecure (0.0.0.0:443) goes",
        ] {
            says(&p, goes);
        }
        let files = with(&start, "shop.example", |r| {
            r.target = Some("/srv/shop".into());
        });
        says(
            &without(&files, "shop.example"),
            "the files in /srv/shop stay",
        );
    }

    #[test]
    fn a_site_beside_it_stays_as_it_is() {
        // Two names with the same letters have ids that differ by a number.
        let one = with(&before(), "a-b.example", |_| ());
        let both = with(&one, "a.b.example", |_| ());
        assert!(ids(&both, "routes").contains(&"domain-a-b-example-2"));
        let p = without(&both, "a.b.example");
        assert_eq!(p.document, one, "{:#?}", p.notes);
        let p = without(&both, "a-b.example");
        assert_eq!(
            ids(&p.document, "routes"),
            [
                "own",
                "domain-a-b-example-2",
                "domain-a-b-example-2-to-https"
            ]
        );
        assert_eq!(
            ids(&p.document["acme"], "certificates"),
            ["domain-a-b-example-2"]
        );
        assert_eq!(ids(&p.document, "listeners"), ["web", "websecure"]);
    }

    #[test]
    fn what_an_operator_made_stays_and_is_named() {
        let mut doc = with(&before(), "shop.example", |_| ());
        let list = doc["routes"].as_array_mut().expect("routes");
        // Another name on the site's route, a password on its alias …
        let of = |list: &[Value], id: &str| list.iter().position(|r| r["id"] == id).expect("route");
        let main = of(list, "domain-shop-example");
        list[main]["hosts"] = json!(["shop.example", "static.example"]);
        let alias = of(list, "domain-shop-example-alias");
        list[alias]["middlewares"]["ip_allowlist"] = json!(["10.0.0.0/8"]);
        // … and a route of its own for some of its pages.
        list.push(
            json!({"id": "api", "tenant": "t", "listeners": ["websecure"],
                         "hosts": ["shop.example"], "path_prefix": "/api",
                         "action": {"type": "forward", "upstream": "app"}}),
        );
        let p = without(&doc, "shop.example");
        assert_eq!(
            ids(&p.document, "routes"),
            ["own", "domain-shop-example", "api"]
        );
        let kept = item(&p.document, "routes", "domain-shop-example").expect("kept");
        assert_eq!(kept["hosts"], json!(["static.example"]));
        assert_eq!(
            ids(&p.document, "upstreams"),
            ["app", "domain-shop-example"]
        );
        assert_eq!(
            p.document["acme"]["certificates"],
            json!([{"name": "domain-shop-example", "hosts": ["shop.example"]}])
        );
        for said in [
            "route domain-shop-example stays for static.example, without shop.example",
            "what was set on it: ip_allowlist",
            "upstream domain-shop-example stays: route domain-shop-example leads to it",
            "certificate domain-shop-example stays for shop.example",
            "route api stays and answers for shop.example under /api",
        ] {
            says(&p, said);
        }

        // An upstream that was there before, and certificates that were.
        let mut doc = with(&before(), "shop.example", |r| {
            (r.target, r.upstream) = (None, Some("app".into()));
        });
        doc["routes"][0]["action"] = json!({"type": "respond", "status": 404});
        doc["acme"]["certificates"][0]["name"] = json!("mine");
        let p = without(&doc, "shop.example");
        assert_eq!(ids(&p.document, "upstreams"), ["app"]);
        assert_eq!(ids(&p.document["acme"], "certificates"), ["mine"]);
        says(&p, "`ployrix-gateway upstream delete app --yes`");
        says(
            &p,
            "certificate mine stays: it was not made with the domain",
        );
        assert!(!p.notes.iter().any(|n| n.contains("out of it")));
        assert_eq!(ids(&p.document, "listeners"), ["web", "websecure"]);

        // One that another site is in as well needs all its names to be
        // renewed.
        doc["acme"]["certificates"][0]["hosts"] = json!(["shop.example", "own.example"]);
        says(
            &without(&doc, "shop.example"),
            "certificate mine stays: it was not made with the domain. Take shop.example out of it",
        );
    }

    /// Visitors of another domain that is sent to the site find nothing there
    /// afterwards.
    #[test]
    fn what_still_leads_to_the_site_is_named() {
        let to = |url: &'static str| {
            move |r: &mut Request| (r.target, r.redirect_to) = (None, Some(url.into()))
        };
        let doc = with(&before(), "shop.example", |_| ());
        let doc = with(&doc, "old.example", to("https://shop.example/new"));
        let doc = with(&doc, "far.example", to("https://shop.example.org/"));
        let mut doc = with(&doc, "past.example", to("https://www.shop.example"));
        // The name beside it, which an operator put on the site's own route.
        let list = doc["routes"].as_array_mut().expect("routes");
        let alias = |r: &&mut Value| r["id"] == "domain-shop-example-alias";
        let alias = list.iter_mut().find(alias).expect("alias");
        alias["hosts"] = json!(["www.shop.example", "store.example"]);
        let p = without(&doc, "shop.example");
        for said in [
            "route domain-old-example still leads to shop.example",
            "route domain-past-example still leads to www.shop.example",
            "route domain-shop-example-alias still leads to shop.example",
        ] {
            says(&p, said);
        }
        let still = p.notes.iter().filter(|n| n.contains("still leads"));
        assert_eq!(still.count(), 3, "{:#?}", p.notes);
    }

    /// A name without a route of its own belongs to the route for its
    /// wildcard, or for every host. That may be the application that the site
    /// closed to most visitors.
    #[test]
    fn what_answers_for_the_name_afterwards_is_named() {
        let route = |id: &str, on: &str, host: &str| {
            json!({"id": id, "tenant": "t", "listeners": [on], "hosts": [host],
                   "action": {"type": "forward", "upstream": "app"}})
        };
        let site = |wide: &[Value], rules: Value| {
            let mut doc = before();
            doc["listeners"]
                .as_array_mut()
                .expect("listeners")
                .push(json!({"name": "inside", "address": "10.0.0.1:8081", "protocol": "http"}));
            let list = doc["routes"].as_array_mut().expect("routes");
            list.extend(wide.iter().cloned());
            let mut doc = with(&doc, "intern.example.net", |r| {
                (r.https, r.target, r.upstream) = (false, None, Some("app".into()));
            });
            for r in doc["routes"].as_array_mut().expect("routes") {
                if r["id"] == "domain-intern-example-net" {
                    r["listeners"] = json!(["web"]);
                    r["middlewares"] = rules.clone();
                }
            }
            doc
        };
        let said = |wide: &[Value], rules: Value| {
            let notes = without(&site(wide, rules), "intern.example.net").notes;
            let after = |n: &String| n.contains("from now on");
            let at: Vec<usize> = (0..notes.len()).filter(|i| after(&notes[*i])).collect();
            (at, notes)
        };
        let closed = json!({"ip_allowlist": ["10.0.0.0/8"]});
        let all = route("all", "web", "*.example.net");
        let any = route("any", "web", "*");

        // Nothing was asked of visitors.
        let (at, notes) = said(std::slice::from_ref(&all), json!({}));
        let [i] = at[..] else { panic!("{notes:#?}") };
        assert!(i > 0, "{notes:#?}");
        assert_eq!(
            notes[i],
            "route all answers for intern.example.net from now on (*.example.net → upstream app)"
        );
        // Something was: that comes before all else.
        let first = "intern.example.net can still be visited, and without what the site asked of visitors (ip_allowlist): route all answers for it from now on (*.example.net → upstream app)";
        for wide in [&[all.clone()][..], &[any.clone(), all.clone()]] {
            let (at, notes) = said(wide, closed.clone());
            assert_eq!(at, [0], "{notes:#?}");
            assert_eq!(notes[0], first);
        }
        // One for every host has what the wildcard's leave.
        let mut part = all.clone();
        part["path_prefix"] = json!("/api");
        let (at, notes) = said(&[any.clone(), part], closed.clone());
        assert_eq!(at, [0, 1], "{notes:#?}");
        assert!(notes[1].contains("route any answers for it"), "{notes:#?}");

        // The same is asked there, or there is nothing to see.
        let mut same = all.clone();
        same["middlewares"] = closed.clone();
        let mut nobody = any.clone();
        nobody["action"] = json!({"type": "respond", "status": 404});
        for wide in [same, nobody] {
            let (at, notes) = said(&[wide], closed.clone());
            assert!(matches!(at[..], [i] if i > 0), "{notes:#?}");
        }
        // Another address list is another rule.
        let mut other = all.clone();
        other["middlewares"] = json!({"ip_allowlist": ["0.0.0.0/0"]});
        assert_eq!(said(&[other], closed.clone()).0, [0]);

        // On a listener where the site was not it answered before as well,
        // and a route of the name's own leaves nothing to it.
        let inside = route("inside", "inside", "*.example.net");
        assert!(said(&[inside], closed.clone()).0.is_empty());
        let mut doc = site(&[all, any], closed);
        let list = doc["routes"].as_array_mut().expect("routes");
        let mut own = route("mine", "web", "intern.example.net");
        own["priority"] = json!(-1);
        list.push(own);
        let p = without(&doc, "intern.example.net");
        says(&p, "route mine stays and answers for intern.example.net");
        assert!(!p.notes.iter().any(|n| n.contains("from now on")));
    }

    #[test]
    fn a_route_for_every_host_answers_only_where_it_can() {
        let start = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                          {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}],
            "certificates": [{"name": "own", "hosts": ["own.example"],
                              "cert_path": "/srv/c.pem", "key_path": "/srv/k.pem"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.5:80"}]}],
            "routes": [{"id": "any", "tenant": "ops", "listeners": ["websecure"], "hosts": ["*"],
                        "action": {"type": "respond", "status": 200, "body": "any"}}]
        });
        let mut doc = with(&start, "a.shop.example", |r| {
            (r.target, r.upstream) = (None, Some("app".into()));
        });
        let named = |doc: &Value| {
            let notes = without(doc, "a.shop.example").notes;
            notes.iter().any(|n| n.starts_with("route any answers for"))
        };
        // No certificate is left for the name: nobody gets in.
        assert!(!named(&doc));
        doc["certificates"][0]["default"] = json!(true);
        assert!(named(&doc));
        // Nor does it get a name that is kept for somebody else.
        doc["routes"].as_array_mut().expect("routes").push(
            json!({"id": "part", "tenant": "t", "listeners": ["websecure"], "path_prefix": "/api",
                   "hosts": ["*.shop.example"], "action": {"type": "forward", "upstream": "app"}}),
        );
        assert!(named(&doc));
        doc["exclusive_hosts"] = json!(true);
        assert!(!named(&doc));
    }

    #[test]
    fn https_keeps_its_last_certificate_while_something_is_served_by_it() {
        let mut doc = with(&before(), "shop.example", |_| ());
        doc["routes"][0]["listeners"] = json!(["web", "websecure"]);
        let p = without(&doc, "shop.example");
        assert_eq!(ids(&p.document, "listeners"), ["web", "websecure"]);
        assert_eq!(
            ids(&p.document["acme"], "certificates"),
            ["domain-shop-example"]
        );
        says(&p, "certificate domain-shop-example stays: route own");
        says(&p, "certificate domain-shop-example-alias goes");

        // A wildcard's visitors are shown it as well, unless there is one for
        // the wildcard.
        let mut doc = with(&before(), "a.shop.example", |_| ());
        doc["routes"][0]["listeners"] = json!(["websecure"]);
        doc["routes"][0]["hosts"] = json!(["*.shop.example"]);
        let kept = without(&doc, "a.shop.example").document;
        assert_eq!(
            ids(&kept["acme"], "certificates"),
            ["domain-a-shop-example"]
        );
        doc["certificates"] = json!([{"name": "all", "hosts": ["*.shop.example"],
                                      "cert_path": "/srv/c.pem", "key_path": "/srv/k.pem"}]);
        let p = without(&doc, "a.shop.example");
        assert_eq!(p.document["acme"]["certificates"], json!([]));
    }

    #[test]
    fn what_is_no_site_is_named() {
        let mut doc = with(&before(), "shop.example", |_| ());
        doc["routes"].as_array_mut().expect("routes").push(
            json!({"id": "ployrix-admin-panel", "tenant": "system", "listeners": ["web"],
                   "hosts": ["admin.example"], "action": {"type": "forward", "upstream": "app"}}),
        );
        for (name, why) in [
            (
                "www.shop.example",
                "`ployrix-gateway domain remove shop.example` takes both away",
            ),
            ("own.example", "route own, which `domain add` did not make"),
            ("admin.example", "the panel's own address"),
            ("other.example", "no route has other.example"),
            ("shop", "is not a domain name"),
        ] {
            let said = removal(&doc, name).expect_err(name);
            assert!(said.contains(why), "{name}: {said}");
        }
    }
}
