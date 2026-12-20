//! The domain wizard's engine: from "serve example.com from this upstream,
//! canonical www, HTTPS" to the routes, upstream and certificate a
//! configuration document needs. It only builds a document; validation,
//! guards, the diff preview and the apply with `base` are the management
//! API's usual path, so the panel, the terminal and the CLI get the same
//! result.
//!
//! Redirects use what the data plane already has, each a single hop whose
//! destination comes from this document, never from request headers:
//! - the canonical name on plain HTTP: `redirect_https` (301, 302, 307 or
//!   308) to `https://<that name><path?query>`;
//! - the other name (apex or `www`), on every listener: the `redirect`
//!   middleware to `https://<canonical><path?query>` (the chosen
//!   301/302/307/308).
//!
//! ACME HTTP-01 challenges are answered before routing, so the redirects
//! never block issuance; one certificate covers the canonical name and its
//! alias.

use serde::Deserialize;
use serde_json::{Value, json};

/// Which name is canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Canonical {
    /// `www.example.com`; `example.com` redirects to it.
    Www,
    /// `example.com`; `www.example.com` redirects to it.
    Apex,
    /// Only the name given; no alias.
    None,
}

/// A domain to serve.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub domain: String,
    pub canonical: Canonical,
    /// Serve HTTPS with an ACME certificate and redirect plain HTTP to it.
    pub https: bool,
    /// Status of the HTTP → HTTPS redirect: 301, 302, 307 or 308.
    #[serde(default = "default_status")]
    pub redirect_status: u16,
    /// An existing upstream id …
    #[serde(default)]
    pub upstream: Option<String>,
    /// … or a new upstream with this target (`host:port`).
    #[serde(default)]
    pub target: Option<String>,
    /// Defaults to the upstream's tenant, or the first route's.
    #[serde(default)]
    pub tenant: Option<String>,
}

fn default_status() -> u16 {
    308
}

/// What [`plan`] built.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub document: Value,
    /// Plain-language lines: which URL goes where, with which status.
    pub notes: Vec<String>,
}

const MAX_NAME: usize = 253;

/// A lower-case DNS name with at least two labels, no wildcard.
fn check_name(n: &str) -> Result<(), String> {
    let ok_label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if n.len() > MAX_NAME || n.split('.').count() < 2 || !n.split('.').all(ok_label) {
        return Err(format!(
            "{n:?} is not a domain name (lower-case letters, digits and '-', like example.com)"
        ));
    }
    Ok(())
}

fn slug(n: &str) -> String {
    n.replace('.', "-")
}

fn strs(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

/// The document `doc` with the domain added (or replaced, when the wizard
/// made it before: its objects are recognised by their ids).
pub fn plan(doc: &Value, r: &Request) -> Result<Plan, String> {
    if !doc.is_object() {
        return Err("no configuration yet; apply one first".into());
    }
    let given = r.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    check_name(&given)?;
    let apex = given.strip_prefix("www.").unwrap_or(&given).to_owned();
    check_name(&apex)?;
    let (canonical, alias) = match r.canonical {
        Canonical::Www => (format!("www.{apex}"), Some(apex.clone())),
        Canonical::Apex => (apex.clone(), Some(format!("www.{apex}"))),
        Canonical::None => (given.clone(), None),
    };
    if ![301, 302, 307, 308].contains(&r.redirect_status) {
        return Err("the redirect status is 301, 302, 307 or 308".into());
    }
    let code = r.redirect_status;
    let permanent = matches!(code, 301 | 308);
    let base = format!("domain-{}", slug(&canonical));
    let ids = [
        base.clone(),
        format!("{base}-to-https"),
        format!("{base}-alias"),
    ];

    // Listeners by protocol.
    let by = |proto: &str| -> Vec<String> {
        doc["listeners"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|l| l["protocol"] == proto)
            .filter_map(|l| l["name"].as_str().map(str::to_owned))
            .collect()
    };
    let (http, https) = (by("http"), by("https"));
    if http.is_empty() {
        return Err("the configuration has no plain HTTP listener; add one (port 80) first".into());
    }
    if r.https && https.is_empty() {
        return Err("the configuration has no HTTPS listener; add one (port 443) first".into());
    }
    if r.https && !doc["acme"].is_object() {
        return Err(
            "certificates are not set up: configure ACME (Certificates) first, then add the domain"
                .into(),
        );
    }

    // Upstream and tenant.
    let mut doc = doc.clone();
    let upstream_id = match (&r.upstream, &r.target) {
        (Some(u), None) if !u.trim().is_empty() => {
            let u = u.trim().to_owned();
            if !strs_ids(&doc["upstreams"]).any(|x| x == u) {
                return Err(format!("there is no upstream {u}"));
            }
            u
        }
        (None, Some(t)) if !t.trim().is_empty() => base.clone(),
        _ => return Err("give either an existing upstream or a target (host:port)".into()),
    };
    let tenant = match &r.tenant {
        Some(t) if !t.trim().is_empty() => t.trim().to_owned(),
        _ => doc["upstreams"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|u| u["id"] == upstream_id.as_str())
            .or_else(|| doc["routes"].as_array().and_then(|a| a.first()))
            .and_then(|x| x["tenant"].as_str())
            .ok_or("no tenant: give one")?
            .to_owned(),
    };

    // Names already served by another route on the same listeners are a
    // conflict to resolve by hand, never overwritten.
    let mine = |id: &str| ids.iter().any(|x| x == id);
    let names: Vec<&str> = std::iter::once(canonical.as_str())
        .chain(alias.as_deref())
        .collect();
    let mut taken = Vec::new();
    for route in doc["routes"].as_array().into_iter().flatten() {
        let id = route["id"].as_str().unwrap_or("");
        if mine(id) {
            continue;
        }
        if strs(&route["hosts"]).any(|h| names.contains(&h)) {
            taken.push(id.to_owned());
        }
    }
    if !taken.is_empty() {
        return Err(format!(
            "{} already served by route(s) {}; change or remove those first",
            names.join(" / "),
            taken.join(", ")
        ));
    }

    if let Some(t) = r.target.as_deref().filter(|t| !t.trim().is_empty()) {
        let up = json!({"id": base, "tenant": tenant, "targets": [{"address": t.trim()}], "passive_health": {}});
        put(&mut doc, "upstreams", &base, Some(up));
    }

    let scheme = if r.https { "https" } else { "http" };
    let serve_on = if r.https { &https } else { &http };
    let mut notes = Vec::new();
    put(
        &mut doc,
        "routes",
        &ids[0],
        Some(json!({
            "id": ids[0], "tenant": tenant, "listeners": serve_on, "hosts": [canonical],
            "action": {"type": "forward", "upstream": upstream_id},
        })),
    );
    notes.push(format!("{scheme}://{canonical}/ → upstream {upstream_id}"));
    if r.https {
        put(
            &mut doc,
            "routes",
            &ids[1],
            Some(json!({
                "id": ids[1], "tenant": tenant, "listeners": http, "hosts": [canonical],
                "action": {"type": "redirect_https", "status": r.redirect_status},
            })),
        );
        notes.push(format!(
            "http://{canonical}/… → https://{canonical}/… ({}, path and query kept)",
            r.redirect_status
        ));
    } else {
        put(&mut doc, "routes", &ids[1], None);
    }
    match &alias {
        Some(a) => {
            let mut listeners = http.clone();
            if r.https {
                listeners.extend(https.iter().cloned());
            }
            put(
                &mut doc,
                "routes",
                &ids[2],
                Some(json!({
                    "id": ids[2], "tenant": tenant, "listeners": listeners, "hosts": [a],
                    "middlewares": {"redirect": {"to": format!("{scheme}://{canonical}"),
                                                  "permanent": permanent, "status": code}},
                    "action": {"type": "forward", "upstream": upstream_id},
                })),
            );
            notes.push(format!(
                "http{}://{a}/… → {scheme}://{canonical}/… ({code}, one hop, path and query kept)",
                if r.https { "(s)" } else { "" }
            ));
        }
        None => put(&mut doc, "routes", &ids[2], None),
    }
    if r.https {
        let mut hosts = vec![canonical.clone()];
        hosts.extend(alias.clone());
        let acme = doc["acme"]
            .as_object_mut()
            .ok_or("the acme section is not an object")?;
        let certs = acme.entry("certificates").or_insert_with(|| json!([]));
        let list = certs
            .as_array_mut()
            .ok_or("acme.certificates is not a list")?;
        // A certificate entry the operator already made for one of these
        // names (the first domain's, added with the ACME settings) is
        // reused, so the names are never listed twice; names it lacks are
        // added to it. Names split over several entries are for the
        // operator to merge.
        let overlapping: Vec<usize> = list
            .iter()
            .enumerate()
            .filter(|(_, c)| c["name"] != base.as_str())
            .filter(|(_, c)| strs(&c["hosts"]).any(|h| hosts.iter().any(|n| n == h)))
            .map(|(i, _)| i)
            .collect();
        match overlapping.as_slice() {
            [] => {
                // Its own entry from an earlier run is replaced in place.
                let own = json!({"name": base, "hosts": hosts});
                match list.iter().position(|c| c["name"] == base.as_str()) {
                    Some(i) => list[i] = own,
                    None => list.push(own),
                }
                notes.push(format!(
                    "certificate {base} (ACME) for {}",
                    names.join(" and ")
                ));
            }
            [i] => {
                let i = *i;
                let cert = &mut list[i];
                let name = cert["name"].as_str().unwrap_or("").to_owned();
                let missing: Vec<String> = hosts
                    .iter()
                    .filter(|n| !strs(&cert["hosts"]).any(|h| h == n.as_str()))
                    .cloned()
                    .collect();
                if missing.is_empty() {
                    notes.push(format!(
                        "certificate {name} (ACME, already listed) covers {}",
                        names.join(" and ")
                    ));
                } else {
                    let list = cert["hosts"]
                        .as_array_mut()
                        .ok_or("a certificate's hosts are not a list")?;
                    list.extend(missing.iter().map(|m| json!(m)));
                    notes.push(format!(
                        "certificate {name} (ACME, already listed) now also covers {}",
                        missing.join(" and ")
                    ));
                }
                list.retain(|c| c["name"] != base.as_str());
            }
            many => {
                let named: Vec<&str> = many
                    .iter()
                    .filter_map(|i| list[*i]["name"].as_str())
                    .collect();
                return Err(format!(
                    "{} are split over the ACME certificates {}; put them in one certificate entry (or remove the entries) first",
                    names.join(" and "),
                    named.join(", ")
                ));
            }
        }
    }
    Ok(Plan {
        document: doc,
        notes,
    })
}

fn strs_ids(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["id"].as_str())
}

/// Replaces (or adds, or with `None` removes) the object with `id` in the
/// list `key` of `doc`, keeping the list's order.
fn put(doc: &mut Value, key: &str, id: &str, obj: Option<Value>) {
    if !doc[key].is_array() {
        doc[key] = json!([]);
    }
    let Some(list) = doc[key].as_array_mut() else {
        return;
    };
    match (list.iter().position(|x| x["id"] == id), obj) {
        (Some(i), Some(o)) => list[i] = o,
        (Some(i), None) => {
            list.remove(i);
        }
        (None, Some(o)) => list.push(o),
        (None, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
            ],
            "acme": {"directory_url": "https://acme.test/dir", "agree_to_terms": true,
                     "storage_dir": "/var/lib/g/acme", "certificates": []},
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:8080"}]}],
            "routes": [{"id": "other", "tenant": "t", "listeners": ["web"], "hosts": ["other.test"],
                        "action": {"type": "forward", "upstream": "app"}}]
        })
    }

    fn req(canonical: Canonical) -> Request {
        Request {
            domain: "Example.com.".into(),
            canonical,
            https: true,
            redirect_status: 308,
            upstream: Some("app".into()),
            target: None,
            tenant: None,
        }
    }

    fn route<'a>(d: &'a Value, id: &str) -> &'a Value {
        d["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("route {id}"))
    }

    fn validates(d: &Value) {
        ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{e}\n{d:#}"));
    }

    #[test]
    fn www_canonical_with_https_is_one_hop_from_every_other_url() {
        let p = plan(&doc(), &req(Canonical::Www)).unwrap();
        let d = &p.document;
        validates(d);
        let main = route(d, "domain-www-example-com");
        assert_eq!(main["hosts"], json!(["www.example.com"]));
        assert_eq!(main["listeners"], json!(["websecure"]));
        let up = route(d, "domain-www-example-com-to-https");
        assert_eq!(up["listeners"], json!(["web"]));
        assert_eq!(
            up["action"],
            json!({"type": "redirect_https", "status": 308})
        );
        let alias = route(d, "domain-www-example-com-alias");
        assert_eq!(alias["hosts"], json!(["example.com"]));
        assert_eq!(alias["listeners"], json!(["web", "websecure"]));
        // The destination is the configured canonical origin; the data plane
        // appends the request's path and query.
        assert_eq!(
            alias["middlewares"]["redirect"],
            json!({"to": "https://www.example.com", "permanent": true, "status": 308})
        );
        assert_eq!(
            d["acme"]["certificates"][0],
            json!({"name": "domain-www-example-com", "hosts": ["www.example.com", "example.com"]})
        );
        assert!(
            p.notes.iter().any(|n| n.contains("(308, one hop")),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn apex_canonical_and_temporary_status() {
        let mut r = req(Canonical::Apex);
        r.domain = "www.example.com".into();
        r.redirect_status = 302;
        let p = plan(&doc(), &r).unwrap();
        validates(&p.document);
        let alias = route(&p.document, "domain-example-com-alias");
        assert_eq!(alias["hosts"], json!(["www.example.com"]));
        assert_eq!(alias["middlewares"]["redirect"]["permanent"], false);
        assert_eq!(alias["middlewares"]["redirect"]["status"], 302);
    }

    #[test]
    fn plain_http_without_alias_and_a_new_upstream() {
        let mut r = req(Canonical::None);
        r.domain = "api.example.com".into();
        r.https = false;
        r.upstream = None;
        r.target = Some("10.0.0.5:9000".into());
        // A plain HTTP gateway: no HTTPS listener, no ACME.
        let mut base = doc();
        base.as_object_mut().unwrap().remove("acme");
        base["listeners"].as_array_mut().unwrap().pop();
        let p = plan(&base, &r).unwrap();
        validates(&p.document);
        let d = &p.document;
        assert_eq!(
            route(d, "domain-api-example-com")["listeners"],
            json!(["web"])
        );
        assert_eq!(
            d["routes"].as_array().unwrap().len(),
            2,
            "no redirect routes"
        );
        assert_eq!(d["upstreams"][1]["targets"][0]["address"], "10.0.0.5:9000");
        assert!(d.get("acme").is_none());
    }

    #[test]
    fn running_it_again_replaces_its_own_objects_only() {
        let once = plan(&doc(), &req(Canonical::Www)).unwrap().document;
        let mut r = req(Canonical::Www);
        r.https = false;
        let twice = plan(&once, &r).unwrap().document;
        validates(&twice);
        let ids: Vec<&str> = twice["routes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x["id"].as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "other",
                "domain-www-example-com",
                "domain-www-example-com-alias"
            ]
        );
        let again = plan(&once, &req(Canonical::Www)).unwrap().document;
        assert_eq!(again, once, "the same request changes nothing");
    }

    #[test]
    fn an_acme_entry_the_operator_made_for_the_domain_is_reused() {
        // The ACME section as the guide has it: one entry for the first
        // domain, before `domain add`.
        let mut d = doc();
        d["acme"]["certificates"] = json!([
            {"name": "example", "hosts": ["www.example.com", "example.com"]},
            {"name": "other", "hosts": ["other.test"]}
        ]);
        let p = plan(&d, &req(Canonical::Www)).unwrap();
        validates(&p.document);
        assert_eq!(
            p.document["acme"]["certificates"],
            d["acme"]["certificates"]
        );
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("certificate example (ACME, already listed)")),
            "{:?}",
            p.notes
        );
        let again = plan(&p.document, &req(Canonical::Www)).unwrap();
        assert_eq!(
            again.document, p.document,
            "the same request changes nothing"
        );

        // An entry with only one of the names gets the other.
        d["acme"]["certificates"][0]["hosts"] = json!(["example.com"]);
        let p = plan(&d, &req(Canonical::Www)).unwrap();
        validates(&p.document);
        assert_eq!(
            p.document["acme"]["certificates"][0],
            json!({"name": "example", "hosts": ["example.com", "www.example.com"]})
        );
        assert_eq!(
            p.document["acme"]["certificates"].as_array().unwrap().len(),
            2
        );

        // The names split over two entries: the operator decides.
        d["acme"]["certificates"][1]["hosts"] = json!(["www.example.com"]);
        let e = plan(&d, &req(Canonical::Www)).unwrap_err();
        assert!(e.contains("example, other"), "{e}");
    }

    #[test]
    fn its_own_certificate_entry_keeps_its_place_on_a_second_run() {
        let once = plan(&doc(), &req(Canonical::Www)).unwrap().document;
        let mut d = once.clone();
        d["acme"]["certificates"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "later", "hosts": ["later.test"]}));
        let again = plan(&d, &req(Canonical::Www)).unwrap().document;
        assert_eq!(again, d, "the same request changes nothing");
    }

    #[test]
    fn refusals_name_the_problem() {
        let mut taken = doc();
        taken["routes"][0]["hosts"] = json!(["example.com"]);
        let e = plan(&taken, &req(Canonical::Www)).unwrap_err();
        assert!(e.contains("other"), "{e}");
        for bad in ["*.example.com", "example", "exa mple.com", "-a.example.com"] {
            let mut r = req(Canonical::Www);
            r.domain = bad.into();
            assert!(plan(&doc(), &r).is_err(), "{bad}");
        }
        let mut r = req(Canonical::Www);
        r.redirect_status = 303;
        assert!(plan(&doc(), &r).is_err());
        let mut r = req(Canonical::Www);
        r.upstream = Some("nope".into());
        assert!(plan(&doc(), &r).unwrap_err().contains("nope"));
        let mut r = req(Canonical::Www);
        r.target = Some("1.2.3.4:80".into());
        assert!(plan(&doc(), &r).is_err(), "upstream and target together");
        let mut no_acme = doc();
        no_acme.as_object_mut().unwrap().remove("acme");
        assert!(
            plan(&no_acme, &req(Canonical::Www))
                .unwrap_err()
                .contains("ACME")
        );
        let mut no_tls = doc();
        no_tls["listeners"].as_array_mut().unwrap().pop();
        assert!(
            plan(&no_tls, &req(Canonical::Www))
                .unwrap_err()
                .contains("HTTPS listener")
        );
    }
}
