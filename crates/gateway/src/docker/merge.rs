//! Builds the live document from the base configuration (`--config`,
//! `--proxy` or empty) and the labelled containers.
//!
//! Precedence: the base document always wins. Containers are added one
//! service at a time, oldest first (creation time, then name); each addition
//! goes through the configuration's own validation, so a service whose host
//! is already taken (by the file or by an older container), or that breaks
//! any other rule, is refused and reported while the rest is served.

use super::labels::{self, Container, Site, Tls, Verdict};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

/// How the provider selects containers and fills what the base lacks.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Only containers on this network, reached at their address on it.
    pub network: Option<String>,
    /// Labels a container must also carry (`key=value`).
    pub constraints: Vec<(String, String)>,
    /// Address of listeners the provider adds (`:80`, `:443`).
    pub bind: IpAddr,
    /// ACME settings used when the base has no `acme` section.
    pub acme_directory: String,
    pub acme_email: Option<String>,
    pub acme_ca_bundle: Option<String>,
    pub state_dir: PathBuf,
    /// Host names containers may claim (`example.com`, `*.example.com` for
    /// any name below it). Empty: any name.
    pub allow_hosts: Vec<String>,
}

/// Whether `host` (a label host, possibly `*.x`) is within the allowlist.
pub fn host_allowed(allow: &[String], host: &str) -> bool {
    allow.is_empty()
        || allow.iter().any(|a| {
            let a = a.to_ascii_lowercase();
            let h = host.to_ascii_lowercase();
            match a.strip_prefix("*.") {
                Some(suffix) => h
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
                None => h == a,
            }
        })
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Routed,
    Refused,
}

/// One container's outcome, for `GET /providers/docker` and the log.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub container: String,
    pub id: String,
    pub state: State,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn routed(c: &Container, svc: &Service<'_>, target: &str) -> Report {
    Report {
        container: c.name.clone(),
        id: c.short_id().into(),
        state: State::Routed,
        hosts: svc.site.hosts.clone(),
        target: Some(target.to_owned()),
        reason: None,
    }
}

fn refused(c: &Container, hosts: Vec<String>, reason: String) -> Report {
    Report {
        container: c.name.clone(),
        id: c.short_id().into(),
        state: State::Refused,
        hosts,
        target: None,
        reason: Some(reason),
    }
}

/// A short, stable identifier for a service (ids and tenant).
fn ident(group: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, group.as_bytes());
    let hex: String = d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("docker-{hex}")
}

struct Service<'a> {
    group: String,
    site: Site,
    members: Vec<(&'a Container, String)>,
    oldest: (i64, &'a str),
}

/// The live document and one report per labelled container.
pub fn build(base: &Value, containers: &[Container], s: &Settings) -> (Value, Vec<Report>) {
    build_on(base, false, containers, s)
}

/// [`build`]; `stored`: `base` is the last known good document, so the
/// documents built on it are checked with the rules for stored documents
/// ([`ployrix_gateway_config::GatewayConfig::validate_stored`]), which
/// relax only what an earlier release accepted there.
pub fn build_on(
    base: &Value,
    stored: bool,
    containers: &[Container],
    s: &Settings,
) -> (Value, Vec<Report>) {
    let check = |doc: &Value| {
        let bytes = doc.to_string();
        if stored {
            ployrix_gateway_config::GatewayConfig::from_stored_json(bytes.as_bytes()).map(|_| ())
        } else {
            ployrix_gateway_config::GatewayConfig::from_json(bytes.as_bytes()).map(|_| ())
        }
    };
    let mut reports = Vec::new();
    // Read and group.
    let mut services: BTreeMap<String, Service<'_>> = BTreeMap::new();
    let mut ordered: Vec<&Container> = containers.iter().collect();
    ordered.sort_by(|a, b| (a.created, &a.name).cmp(&(b.created, &b.name)));
    for c in ordered {
        if !super::inventory::matches_constraints(c, s) {
            continue;
        }
        // An opted-in container off the gateway's network is reported, not
        // dropped: the operator sees which network it has to join.
        if let Some(n) = &s.network
            && !c.networks.contains_key(n)
        {
            if super::inventory::opted_in(c) {
                let why = if c.dnsrr {
                    labels::DNSRR_REASON.to_owned()
                } else {
                    format!("not on network {n}, the network the gateway reads (--docker-network)")
                };
                reports.push(refused(c, Vec::new(), why));
            }
            continue;
        }
        let site = match labels::read(c) {
            Verdict::Ignored => continue,
            Verdict::Bad(e) => {
                reports.push(refused(c, Vec::new(), e));
                continue;
            }
            Verdict::Site(site) => *site,
        };
        if let Some(h) = site.hosts.iter().find(|h| !host_allowed(&s.allow_hosts, h)) {
            reports.push(refused(
                c,
                site.hosts.clone(),
                format!("{h} is outside --docker-allow-host"),
            ));
            continue;
        }
        let target = match labels::target(c, &site, s.network.as_deref()) {
            Ok(t) => t,
            Err(e) => {
                reports.push(refused(c, site.hosts.clone(), e));
                continue;
            }
        };
        let group = c.group();
        match services.get_mut(&group) {
            Some(svc) if svc.site != site => {
                let first = svc.members[0].0.name.clone();
                reports.push(refused(
                    c,
                    site.hosts.clone(),
                    format!(
                        "its {} labels differ from {first} of the same service",
                        labels::PREFIX
                    ),
                ));
            }
            Some(svc) => svc.members.push((c, target)),
            None => {
                services.insert(
                    group.clone(),
                    Service {
                        group,
                        oldest: (c.created, c.name.as_str()),
                        site,
                        members: vec![(c, target)],
                    },
                );
            }
        }
    }
    let mut order: Vec<Service<'_>> = services.into_values().collect();
    order.sort_by(|a, b| a.oldest.cmp(&b.oldest));

    let mut doc = base.clone();
    if doc.get("version").is_none() {
        doc["version"] = json!(1);
    }
    // Usually every service fits: one validation for all of them. Only when
    // that fails is each service tried on its own, to find the ones refused.
    let mut all = doc.clone();
    let fits = order.iter().all(|svc| match add(&all, svc, s) {
        Ok(next) => {
            all = next;
            true
        }
        Err(_) => false,
    }) && check(&all).is_ok();
    if fits {
        for svc in &order {
            for (c, t) in &svc.members {
                reports.push(routed(c, svc, t));
            }
        }
        reports.sort_by(|a, b| (&a.container, &a.id).cmp(&(&b.container, &b.id)));
        return (all, reports);
    }
    // Hosts the file and the services accepted so far serve, to name the
    // holder when a later service asks for the same one.
    let mut claimed: BTreeMap<String, String> = BTreeMap::new();
    for route in base["routes"].as_array().into_iter().flatten() {
        for h in route["hosts"].as_array().into_iter().flatten() {
            if let Some(h) = h.as_str() {
                claimed
                    .entry(h.to_ascii_lowercase())
                    .or_insert_with(|| "the configuration file".to_owned());
            }
        }
    }
    for svc in order {
        if let Some((h, holder)) = svc
            .site
            .hosts
            .iter()
            .find_map(|h| claimed.get(&h.to_ascii_lowercase()).map(|o| (h, o)))
        {
            let why = format!("host {h} is already used by {holder}");
            for (c, _) in &svc.members {
                reports.push(refused(c, svc.site.hosts.clone(), why.clone()));
            }
            continue;
        }
        let candidate = match add(&doc, &svc, s) {
            Ok(c) => c,
            Err(e) => {
                for (c, _) in &svc.members {
                    reports.push(refused(c, svc.site.hosts.clone(), e.clone()));
                }
                continue;
            }
        };
        match check(&candidate) {
            Ok(_) => {
                doc = candidate;
                let name = svc.members[0].0.name.clone();
                for h in &svc.site.hosts {
                    claimed
                        .entry(h.to_ascii_lowercase())
                        .or_insert(name.clone());
                }
                for (c, t) in &svc.members {
                    reports.push(routed(c, &svc, t));
                }
            }
            Err(e) => {
                let why = format!("refused by the configuration's rules: {e}");
                for (c, _) in &svc.members {
                    reports.push(refused(c, svc.site.hosts.clone(), why.clone()));
                }
            }
        }
    }
    reports.sort_by(|a, b| (&a.container, &a.id).cmp(&(&b.container, &b.id)));
    (doc, reports)
}

/// Names of the base's listeners of a protocol.
fn listeners(doc: &Value, protocol: &str) -> Vec<(String, u16)> {
    doc["listeners"]
        .as_array()
        .map(|ls| {
            ls.iter()
                .filter(|l| l["protocol"] == protocol)
                .filter_map(|l| {
                    let port = l["address"]
                        .as_str()?
                        .parse::<std::net::SocketAddr>()
                        .ok()?
                        .port();
                    Some((l["name"].as_str()?.to_owned(), port))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn push(doc: &mut Value, key: &str, item: Value) {
    if !doc[key].is_array() {
        doc[key] = json!([]);
    }
    if let Some(a) = doc[key].as_array_mut() {
        a.push(item);
    }
}

fn ensure_listener(doc: &mut Value, protocol: &str, port: u16, bind: IpAddr) -> Vec<(String, u16)> {
    let have = listeners(doc, protocol);
    if !have.is_empty() {
        return have;
    }
    let name = format!("docker-{protocol}");
    push(
        doc,
        "listeners",
        json!({"name": name, "address": std::net::SocketAddr::new(bind, port).to_string(), "protocol": protocol}),
    );
    vec![(name, port)]
}

/// The document with one service added (validated by the caller).
fn add(doc: &Value, svc: &Service<'_>, s: &Settings) -> Result<Value, String> {
    let mut doc = doc.clone();
    let id = ident(&svc.group);
    let site = &svc.site;
    let https = labels::https(site);
    let http_listeners = ensure_listener(&mut doc, "http", 80, s.bind);
    let serve_on = if https {
        ensure_listener(&mut doc, "https", 443, s.bind)
    } else {
        http_listeners.clone()
    };

    let scheme = if site.https { "https://" } else { "" };
    let mut upstream = json!({
        "id": id,
        "tenant": id,
        "targets": svc.members.iter().map(|(_, t)| json!({"address": format!("{scheme}{t}")})).collect::<Vec<_>>(),
    });
    if site.https {
        upstream["tls"] = json!(ployrix_gateway_config::UpstreamTls {
            server_name: site.server_name.clone(),
            pins: site.pins.clone(),
            ..Default::default()
        });
    }
    if let Some(p) = &site.health_path {
        upstream["health_check"] = json!({"path": p});
    }
    if site.protection.is_some() || site.max_connections.is_some() || site.max_queue.is_some() {
        let mut l = serde_json::Map::new();
        if let Some(p) = site.protection {
            l.insert("protection".into(), json!(p));
        }
        if let Some(n) = site.max_connections {
            l.insert("max_connections".into(), json!(n));
        }
        if let Some(n) = site.max_queue {
            l.insert("max_queue".into(), json!(n));
        }
        upstream["limits"] = Value::Object(l);
    }
    push(&mut doc, "upstreams", upstream);

    let mut mw = serde_json::Map::new();
    if site.compress {
        mw.insert("compress".into(), json!(true));
    }
    if !site.deny.is_empty() {
        mw.insert("ip_denylist".into(), json!(site.deny));
    }
    if !site.allow.is_empty() {
        mw.insert("ip_allowlist".into(), json!(site.allow));
    }
    if let Some((average, burst)) = site.rate_limit {
        mw.insert(
            "rate_limit".into(),
            json!({"average": average, "burst": burst}),
        );
    }
    if !site.basic_auth.is_empty() {
        mw.insert(
            "basic_auth".into(),
            json!(
                site.basic_auth
                    .iter()
                    .map(|(u, h)| json!({"username": u, "hash": h}))
                    .collect::<Vec<_>>()
            ),
        );
    }
    if !site.request_headers.is_empty() {
        mw.insert("request_headers".into(), json!(site.request_headers));
    }
    if !site.response_headers.is_empty() {
        mw.insert("response_headers".into(), json!(site.response_headers));
    }
    if let Some((preset, ttl)) = site.browser_cache {
        let mut b = json!({"preset": preset});
        if let Some(t) = ttl {
            b["ttl_seconds"] = json!(t);
        }
        mw.insert("browser_cache".into(), b);
    }
    if let Some(p) = site.security {
        mw.insert("security_headers".into(), json!({"profile": p}));
    }
    let mut action = json!({"type": "forward", "upstream": id});
    if site.strip_path {
        action["rewrite"] = json!({"type": "replace_prefix", "with": "/"});
    }
    let mut route = json!({
        "id": id,
        "tenant": id,
        "listeners": serve_on.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
        "hosts": site.hosts,
        "path_prefix": site.path,
        "priority": site.priority,
        "action": action,
    });
    if let Some(x) = &site.path_regex {
        route["path_regex"] = json!(x);
    }
    if !mw.is_empty() {
        route["middlewares"] = Value::Object(mw);
    }
    if let Some(p) = site.protection {
        route["limits"] = json!({"protection": p});
    }
    push(&mut doc, "routes", route);

    if https {
        // Plain HTTP goes to HTTPS on 443 only (another port would have to
        // be named in the URL).
        if serve_on.iter().any(|(_, p)| *p == 443) {
            let mut to_https = json!({
                    "id": format!("{id}-to-https"),
                    "tenant": id,
                    "listeners": http_listeners.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                    "hosts": site.hosts,
                    "path_prefix": site.path,
                    "priority": site.priority,
                    "action": {"type": "redirect_https"},
            });
            if let Some(x) = &site.path_regex {
                to_https["path_regex"] = json!(x);
            }
            push(&mut doc, "routes", to_https);
        }
        if site.tls != Tls::File {
            if doc.get("acme").is_none() {
                let mut acme = json!({
                    "directory_url": s.acme_directory,
                    "agree_to_terms": true,
                    "storage_dir": s.state_dir.join("acme").to_str().ok_or("the state directory's path is not UTF-8")?,
                    "certificates": [],
                });
                if let Some(e) = &s.acme_email {
                    acme["contact"] = json!([format!("mailto:{e}")]);
                }
                if let Some(b) = &s.acme_ca_bundle {
                    acme["ca_bundle"] = json!(b);
                }
                doc["acme"] = acme;
            }
            let acme = doc.get_mut("acme").ok_or("no acme section")?;
            push(
                acme,
                "certificates",
                json!({"name": id, "hosts": site.hosts}),
            );
        }
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::GatewayConfig;

    fn settings() -> Settings {
        Settings {
            network: None,
            constraints: Vec::new(),
            bind: IpAddr::from([0, 0, 0, 0]),
            acme_directory: crate::quick::LETS_ENCRYPT.into(),
            acme_email: None,
            acme_ca_bundle: None,
            state_dir: "/state".into(),
            allow_hosts: Vec::new(),
        }
    }

    #[test]
    fn a_wildcard_container_uses_a_dns01_certificate_of_the_file() {
        let base = json!({
            "version": 1,
            "acme": {
                "directory_url": "https://ca.test/dir", "agree_to_terms": true, "storage_dir": "/state/acme",
                "dns_provider": {"provider": "cloudflare", "api_token_file": "/etc/gw/cf"},
                "certificates": [{"name": "wild", "hosts": ["*.apps.example.com"], "challenge": "dns-01"}]
            }
        });
        let (doc, reports) = build(
            &base,
            &[c(
                "a",
                1,
                [10, 0, 0, 2],
                &[
                    ("ployrix.gateway.enable", "true"),
                    ("ployrix.gateway.hosts", "*.apps.example.com"),
                    ("ployrix.gateway.tls", "file"),
                ],
            )],
            &settings(),
        );
        assert_eq!(reports[0].state, State::Routed, "{reports:?}");
        let cfg = GatewayConfig::from_json(doc.to_string().as_bytes()).expect("valid");
        let acme = cfg.acme.expect("acme");
        assert_eq!(
            acme.certificates.len(),
            1,
            "no second certificate for the wildcard"
        );
        assert!(
            cfg.routes
                .iter()
                .any(|r| r.hosts.iter().any(|h| h == "*.apps.example.com"))
        );
    }

    #[test]
    fn the_host_allowlist_keeps_other_names_out() {
        let allow = vec![
            "shop.example.com".to_owned(),
            "*.apps.example.com".to_owned(),
        ];
        for ok in [
            "shop.example.com",
            "SHOP.example.com",
            "a.apps.example.com",
            "x.y.apps.example.com",
            "*.apps.example.com",
        ] {
            assert!(host_allowed(&allow, ok), "{ok}");
        }
        for bad in [
            "example.com",
            "apps.example.com",
            "evilapps.example.com",
            "a.shop.example.com",
            "bank.com",
        ] {
            assert!(!host_allowed(&allow, bad), "{bad}");
        }
        let mut s = settings();
        s.allow_hosts = allow;
        let (doc, reports) = build(
            &json!({}),
            &[c(
                "a",
                1,
                [10, 0, 0, 2],
                &[
                    ("ployrix.gateway.enable", "true"),
                    ("ployrix.gateway.hosts", "bank.com"),
                ],
            )],
            &s,
        );
        assert_eq!(reports[0].state, State::Refused);
        assert!(
            reports[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("--docker-allow-host")
        );
        assert!(
            doc.get("routes")
                .is_none_or(|r| r.as_array().is_some_and(Vec::is_empty))
        );
    }

    fn c(name: &str, created: i64, ip: [u8; 4], labels: &[(&str, &str)]) -> Container {
        Container {
            id: format!("{name:0<64}"),
            name: name.into(),
            created,
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            networks: [("web".to_owned(), Some(IpAddr::from(ip)))].into(),
            ports: vec![80],
            group: None,
            dnsrr: false,
        }
    }

    fn enabled(hosts: &str) -> Vec<(&'static str, String)> {
        vec![
            ("ployrix.gateway.enable", "true".into()),
            ("ployrix.gateway.hosts", hosts.into()),
        ]
    }

    fn with(name: &str, created: i64, ip: [u8; 4], labels: &[(&str, String)]) -> Container {
        let l: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (*k, v.as_str())).collect();
        c(name, created, ip, &l)
    }

    fn valid(doc: &Value) {
        GatewayConfig::from_json(doc.to_string().as_bytes()).expect("valid document");
    }

    fn states(r: &[Report]) -> Vec<(String, State)> {
        r.iter()
            .map(|r| (r.container.clone(), r.state.clone()))
            .collect()
    }

    #[test]
    fn a_labelled_container_becomes_an_https_site_with_a_certificate() {
        let (doc, r) = build(
            &json!({}),
            &[with(
                "web",
                1,
                [172, 20, 0, 5],
                &enabled("shop.example.com"),
            )],
            &settings(),
        );
        valid(&doc);
        assert_eq!(states(&r), [("web".into(), State::Routed)]);
        assert_eq!(r[0].target.as_deref(), Some("172.20.0.5:80"));
        let names: Vec<_> = doc["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["name"].clone())
            .collect();
        assert_eq!(names, [json!("docker-http"), json!("docker-https")]);
        assert_eq!(
            doc["acme"]["certificates"][0]["hosts"][0],
            "shop.example.com"
        );
        assert_eq!(doc["acme"]["storage_dir"], "/state/acme");
        assert_eq!(doc["routes"][1]["action"]["type"], "redirect_https");
    }

    #[test]
    fn the_file_wins_and_the_oldest_container_wins() {
        let base = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:8080", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "file", "targets": [{"address": "10.0.0.1:80"}]}],
            "routes": [{"id": "r", "tenant": "file", "listeners": ["web"], "hosts": ["taken.lan"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        let containers = [
            with("young", 5, [172, 20, 0, 6], &enabled("app.lan")),
            with("old", 1, [172, 20, 0, 5], &enabled("app.lan")),
            with("thief", 2, [172, 20, 0, 7], &enabled("taken.lan")),
        ];
        let (doc, r) = build(&base, &containers, &settings());
        valid(&doc);
        assert_eq!(
            states(&r),
            [
                ("old".into(), State::Routed),
                ("thief".into(), State::Refused),
                ("young".into(), State::Refused)
            ]
        );
        // Routes go on the file's own http listener; nothing is added.
        assert_eq!(doc["listeners"].as_array().unwrap().len(), 1);
        assert_eq!(doc["routes"][0]["id"], "r");
        let young = r.iter().find(|r| r.container == "young").unwrap();
        assert_eq!(
            young.reason.as_deref(),
            Some("host app.lan is already used by old")
        );
        let thief = r.iter().find(|r| r.container == "thief").unwrap();
        assert_eq!(
            thief.reason.as_deref(),
            Some("host taken.lan is already used by the configuration file")
        );
    }

    #[test]
    fn an_opted_in_container_off_the_network_is_refused_by_name() {
        let mut st = settings();
        st.network = Some("gw".into());
        let mut off = with("lost", 1, [172, 20, 0, 5], &enabled("lost.lan"));
        off.networks = [("other".to_owned(), Some(IpAddr::from([10, 0, 0, 2])))].into();
        let mut plain = c("plain", 2, [172, 20, 0, 6], &[]);
        plain.networks.clear();
        let (_, r) = build(&json!({}), &[off, plain], &st);
        assert_eq!(r.len(), 1, "only the opted-in container is reported");
        assert_eq!(r[0].state, State::Refused);
        assert_eq!(
            r[0].reason.as_deref(),
            Some("not on network gw, the network the gateway reads (--docker-network)")
        );
    }

    #[test]
    fn compose_replicas_share_one_upstream_and_must_agree() {
        let mut labels = enabled("app.lan");
        labels.push(("com.docker.compose.project", "shop".into()));
        labels.push(("com.docker.compose.service", "web".into()));
        let mut other = labels.clone();
        other.push(("ployrix.gateway.compress", "true".into()));
        let (doc, r) = build(
            &json!({}),
            &[
                with("shop-web-1", 1, [172, 20, 0, 5], &labels),
                with("shop-web-2", 2, [172, 20, 0, 6], &labels),
                with("shop-web-3", 3, [172, 20, 0, 7], &other),
            ],
            &settings(),
        );
        valid(&doc);
        assert_eq!(doc["upstreams"][0]["targets"].as_array().unwrap().len(), 2);
        assert_eq!(r.iter().filter(|r| r.state == State::Routed).count(), 2);
        let third = r.iter().find(|r| r.container == "shop-web-3").unwrap();
        assert!(
            third
                .reason
                .as_ref()
                .unwrap()
                .contains("differ from shop-web-1")
        );
    }

    #[test]
    fn filters_keep_unrelated_containers_out() {
        let mut s = settings();
        s.network = Some("proxy".into());
        s.constraints = vec![("team".into(), "a".into())];
        let mut on_proxy = with(
            "a",
            1,
            [172, 20, 0, 5],
            &[enabled("a.lan"), vec![("team", "a".into())]].concat(),
        );
        on_proxy
            .networks
            .insert("proxy".into(), Some(IpAddr::from([172, 30, 0, 5])));
        let off_network = with(
            "b",
            1,
            [172, 20, 0, 6],
            &[enabled("b.lan"), vec![("team", "a".into())]].concat(),
        );
        let mut other_team = with(
            "c",
            1,
            [172, 20, 0, 7],
            &[enabled("c.lan"), vec![("team", "b".into())]].concat(),
        );
        other_team
            .networks
            .insert("proxy".into(), Some(IpAddr::from([172, 30, 0, 7])));
        let (doc, r) = build(&json!({}), &[on_proxy, off_network, other_team], &s);
        valid(&doc);
        // `b` is opted in but off the network: reported, not routed; `c`
        // fails the constraint and is not looked at.
        assert_eq!(
            states(&r),
            [("a".into(), State::Routed), ("b".into(), State::Refused)]
        );
        assert_eq!(r[0].target.as_deref(), Some("172.30.0.5:80"));
    }

    #[test]
    fn a_bad_container_never_blocks_the_others() {
        let mut bad = enabled("bad.lan");
        bad.push(("ployrix.gateway.basic_auth", "bob:not-a-bcrypt-hash".into()));
        let (doc, r) = build(
            &json!({}),
            &[
                with("bad", 1, [172, 20, 0, 5], &bad),
                with("good", 2, [172, 20, 0, 6], &enabled("good.lan")),
            ],
            &settings(),
        );
        valid(&doc);
        assert_eq!(
            states(&r),
            [
                ("bad".into(), State::Refused),
                ("good".into(), State::Routed)
            ]
        );
        assert!(doc.get("acme").is_none(), "local names need no certificate");
    }

    #[test]
    fn browser_cache_labels_reach_the_route() {
        let mut l = enabled("wp.lan");
        l.extend([
            ("ployrix.gateway.optimize", "wordpress".into()),
            ("ployrix.gateway.cache.ttl", "7d".into()),
        ]);
        let mut s = enabled("static.lan");
        s.push(("ployrix.gateway.cache", "static".into()));
        let (doc, r) = build(
            &json!({}),
            &[
                with("wp", 1, [172, 20, 0, 5], &l),
                with("st", 2, [172, 20, 0, 6], &s),
                with("plain", 3, [172, 20, 0, 7], &enabled("plain.lan")),
            ],
            &settings(),
        );
        valid(&doc);
        assert!(r.iter().all(|r| r.state == State::Routed), "{r:?}");
        let route = |host: &str| {
            doc["routes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["hosts"][0] == host && r["action"]["type"] == "forward")
                .unwrap()
                .clone()
        };
        assert_eq!(
            route("wp.lan")["middlewares"]["browser_cache"],
            json!({"preset": "wordpress", "ttl_seconds": 604_800})
        );
        assert_eq!(
            route("static.lan")["middlewares"]["browser_cache"],
            json!({"preset": "static"})
        );
        assert!(route("plain.lan").get("middlewares").is_none());
    }

    #[test]
    fn security_label_reaches_the_route() {
        let mut l = enabled("shop.lan");
        l.push(("ployrix.gateway.security", "strict".into()));
        let (doc, r) = build(
            &json!({}),
            &[
                with("shop", 1, [172, 20, 0, 5], &l),
                with("plain", 2, [172, 20, 0, 6], &enabled("plain.lan")),
            ],
            &settings(),
        );
        valid(&doc);
        assert!(r.iter().all(|r| r.state == State::Routed), "{r:?}");
        let routes = doc["routes"].as_array().unwrap();
        let shop = routes.iter().find(|r| r["hosts"][0] == "shop.lan").unwrap();
        assert_eq!(
            shop["middlewares"]["security_headers"],
            json!({"profile": "strict"})
        );
        let plain = routes
            .iter()
            .find(|r| r["hosts"][0] == "plain.lan")
            .unwrap();
        assert!(plain.get("middlewares").is_none());
    }

    #[test]
    fn middlewares_and_strip_path_reach_the_route() {
        let mut l = enabled("api.lan");
        l.extend([
            ("ployrix.gateway.path", "/api".into()),
            ("ployrix.gateway.strip_path", "true".into()),
            ("ployrix.gateway.compress", "true".into()),
            ("ployrix.gateway.allow", "10.0.0.0/8".into()),
            ("ployrix.gateway.rate_limit", "50".into()),
            (
                "ployrix.gateway.response_headers.X-Frame-Options",
                "DENY".into(),
            ),
            ("ployrix.gateway.health_path", "/health".into()),
        ]);
        let (doc, r) = build(
            &json!({}),
            &[with("api", 1, [172, 20, 0, 5], &l)],
            &settings(),
        );
        valid(&doc);
        assert_eq!(r[0].state, State::Routed, "{r:?}");
        let route = &doc["routes"][0];
        assert_eq!(route["action"]["rewrite"]["with"], "/");
        assert_eq!(route["middlewares"]["rate_limit"]["burst"], 50);
        assert_eq!(
            route["middlewares"]["response_headers"]["x-frame-options"],
            "DENY"
        );
        assert_eq!(doc["upstreams"][0]["health_check"]["path"], "/health");
    }

    #[test]
    fn a_container_that_speaks_tls_is_reached_over_it() {
        let pin = format!("sha256:{}", "ab".repeat(32));
        let run = |extra: &[(&str, &str)]| {
            let mut nas = with("nas", 1, [172, 20, 0, 5], &enabled("nas.lan"));
            for (k, v) in extra {
                nas.labels
                    .insert(format!("{}{k}", labels::PREFIX), (*v).to_owned());
            }
            build(&json!({}), &[nas], &settings())
        };
        for (labels, tls) in [
            (
                [("scheme", "https"), ("server_name", "NAS.internal")],
                json!({"server_name": "nas.internal"}),
            ),
            (
                [("scheme", "https"), ("pins", pin.as_str())],
                json!({"pins": [pin]}),
            ),
        ] {
            let (doc, r) = run(&labels);
            valid(&doc);
            assert_eq!(r[0].state, State::Routed, "{r:?}");
            let up = &doc["upstreams"][0];
            assert_eq!(up["targets"][0]["address"], "https://172.20.0.5:80");
            assert_eq!(up["tls"], tls);
        }
        // Refused with the reason, not left to answer 502 or to go out
        // unencrypted.
        for (labels, why) in [
            (&[("scheme", "https")][..], "server_name"),
            (&[("server_name", "nas.internal")], "scheme=https"),
            (&[("scheme", "tls")], "http or https"),
            (&[("scheme", "https"), ("pins", "sha256:00")], "64 hex"),
        ] {
            let (_, r) = run(labels);
            assert_eq!(r[0].state, State::Refused, "{labels:?}");
            let told = r[0].reason.clone().unwrap_or_default();
            assert!(told.contains(why), "{labels:?}: {told}");
        }
    }

    #[test]
    fn protection_labels_map_onto_route_and_upstream_limits() {
        let mut l = enabled("shop.lan");
        l.extend([
            ("ployrix.gateway.protection", "adaptive".into()),
            ("ployrix.gateway.max_connections", "64".into()),
            ("ployrix.gateway.max_queue", "32".into()),
        ]);
        let mut q = enabled("queue.lan");
        q.push(("ployrix.gateway.max_queue", "8".into()));
        let (doc, r) = build(
            &json!({}),
            &[
                with("shop", 1, [172, 20, 0, 5], &l),
                with("plain", 2, [172, 20, 0, 6], &enabled("plain.lan")),
                with("queue", 3, [172, 20, 0, 7], &q),
            ],
            &settings(),
        );
        let state = |n: &str| r.iter().find(|r| r.container == n).unwrap().state.clone();
        assert_eq!(state("shop"), State::Routed, "{r:?}");
        assert_eq!(state("plain"), State::Routed, "{r:?}");
        let up = |host: &str| {
            let route = doc["routes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["hosts"][0] == host)
                .unwrap()
                .clone();
            let id = route["action"]["upstream"].clone();
            let u = doc["upstreams"]
                .as_array()
                .unwrap()
                .iter()
                .find(|u| u["id"] == id)
                .unwrap()
                .clone();
            (route, u)
        };
        let (route, u) = up("shop.lan");
        assert_eq!(route["limits"], json!({"protection": "adaptive"}));
        assert_eq!(
            u["limits"],
            json!({"protection": "adaptive", "max_connections": 64, "max_queue": 32})
        );
        let (route, u) = up("plain.lan");
        assert!(route.get("limits").is_none() && u.get("limits").is_none());
        // A queue without a limit (and no profile) is refused by validation,
        // with the container's report saying why.
        let queue = r.iter().find(|r| r.container == "queue").unwrap();
        assert_eq!(queue.state, State::Refused, "{r:?}");
        assert!(
            queue.reason.as_ref().unwrap().contains("max_queue"),
            "{r:?}"
        );
        let cfg = GatewayConfig::from_json(doc.to_string().as_bytes()).expect("valid");
        let shop = cfg.upstreams.iter().find(|u| u.limits.is_some()).unwrap();
        let c = ployrix_gateway_config::UpstreamLimits::resolve(
            shop.limits.as_ref(),
            cfg.limits.protection,
        )
        .expect("on");
        assert_eq!((c.max, c.max_queue), (64, 32));
    }
}
