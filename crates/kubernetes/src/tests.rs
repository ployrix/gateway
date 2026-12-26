use crate::model::*;
use crate::translate::*;
use ployrix_gateway_config as gc;
use serde_json::json;
use std::collections::BTreeSet;
use std::net::IpAddr;

pub(crate) const CONTROLLER: &str = "ployrix.dev/gateway";

pub(crate) fn options() -> Options {
    Options {
        controller_name: CONTROLLER.into(),
        bind: "0.0.0.0".parse().unwrap(),
        template: serde_json::from_value(json!({ "version": gc::SCHEMA_VERSION })).unwrap(),
        reserved_ports: [9901].into(),
        own_ips: vec!["10.0.9.9".parse().unwrap()],
        memory: 16 << 30,
    }
}

pub(crate) fn obj<S: serde::de::DeserializeOwned>(
    ns: &str,
    name: &str,
    created: &str,
    spec: serde_json::Value,
) -> Object<S> {
    Object {
        meta: Meta {
            namespace: ns.into(),
            name: name.into(),
            created: created.into(),
            generation: 1,
        },
        spec: serde_json::from_value(spec).unwrap(),
    }
}

pub(crate) fn service(ns: &str, name: &str, port: u16, ips: &[&str]) -> (Service, EndpointSlice) {
    (
        Service {
            namespace: ns.into(),
            name: name.into(),
            external_name: false,
            ports: vec![ServicePort {
                name: "http".into(),
                port,
                app_protocol: None,
            }],
        },
        EndpointSlice {
            namespace: ns.into(),
            service: name.into(),
            ports: vec![("http".into(), 8080)],
            ready: ips.iter().map(|i| i.parse::<IpAddr>().unwrap()).collect(),
        },
    )
}

/// A class, a Gateway `infra/gw` with HTTP on 80 (all namespaces) and
/// HTTPS on 443 for `*.example.com`, and Service `web` in `team-a`.
pub(crate) fn cluster() -> Cluster {
    let mut c = Cluster::default();
    c.classes.push(obj(
        "",
        "ployrix",
        "2026-01-01T00:00:00Z",
        json!({ "controllerName": CONTROLLER }),
    ));
    c.classes.push(obj(
        "",
        "other",
        "2026-01-01T00:00:00Z",
        json!({ "controllerName": "example.com/other" }),
    ));
    c.gateways.push(obj(
        "infra",
        "gw",
        "2026-01-01T00:00:00Z",
        json!({
            "gatewayClassName": "ployrix",
            "listeners": [
                { "name": "http", "port": 80, "protocol": "HTTP",
                  "allowedRoutes": { "namespaces": { "from": "All" } } },
                { "name": "https", "port": 443, "protocol": "HTTPS", "hostname": "*.example.com",
                  "tls": { "certificateRefs": [{ "name": "wild" }] },
                  "allowedRoutes": { "namespaces": { "from": "All" } } }
            ]
        }),
    ));
    c.secrets.insert(
        ("infra".into(), "wild".into()),
        CertFiles {
            cert_path: "/state/infra/wild.crt".into(),
            key_path: "/state/infra/wild.key".into(),
        },
    );
    let (s, e) = service("team-a", "web", 80, &["10.0.0.2", "10.0.0.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    c
}

pub(crate) fn http_route(
    ns: &str,
    name: &str,
    created: &str,
    spec: serde_json::Value,
) -> Object<HttpRouteSpec> {
    obj(ns, name, created, spec)
}

pub(crate) fn simple(hosts: &[&str], backend: &str) -> serde_json::Value {
    json!({
        "parentRefs": [{ "name": "gw", "namespace": "infra" }],
        "hostnames": hosts,
        "rules": [{ "backendRefs": [{ "name": backend, "port": 80 }] }]
    })
}

pub(crate) fn accepted(t: &Translation, kind: RouteKind, ns: &str, name: &str) -> (bool, String) {
    let parents = &t.status.routes[&(kind, ns.to_owned(), name.to_owned())];
    let c = parents[0]
        .conditions
        .iter()
        .find(|c| c.kind == "Accepted")
        .unwrap();
    (c.status, format!("{}: {}", c.reason, c.message))
}

fn resolved(t: &Translation, kind: RouteKind, ns: &str, name: &str) -> (bool, &'static str) {
    let parents = &t.status.routes[&(kind, ns.to_owned(), name.to_owned())];
    let c = parents[0]
        .conditions
        .iter()
        .find(|c| c.kind == "ResolvedRefs")
        .unwrap();
    (c.status, c.reason)
}

/// Whether a route is only there to answer an error.
pub(crate) fn is_closed(r: &gc::Route) -> bool {
    matches!(
        r.action,
        gc::RouteAction::Respond {
            status: 500 | 503,
            ..
        }
    )
}

pub(crate) fn valid(t: &Translation) {
    if let Err(e) = t.config.validate() {
        panic!(
            "{e:?}\n{}",
            serde_json::to_string_pretty(&t.config).unwrap()
        );
    }
}

pub(crate) fn gateway_status(t: &Translation) -> &GatewayStatus {
    &t.status.gateways[&("infra".to_owned(), "gw".to_owned())]
}

#[test]
fn a_plain_route_becomes_listeners_certificates_routes_and_upstreams() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);

    let names: Vec<_> = t
        .config
        .listeners
        .iter()
        .map(|l| (l.name.clone(), l.protocol))
        .collect();
    assert_eq!(
        names,
        vec![
            ("p80".into(), gc::ListenerProtocol::Http),
            ("p443".into(), gc::ListenerProtocol::Https)
        ]
    );
    assert_eq!(t.config.certificates.len(), 1);
    assert_eq!(
        t.config.certificates[0].hosts,
        vec!["*.example.com".to_owned()]
    );
    assert!(!t.config.certificates[0].default);

    // One route per data-plane listener the route attached to.
    assert_eq!(t.config.routes.len(), 2);
    for r in &t.config.routes {
        assert_eq!(r.tenant, "team-a");
        assert_eq!(r.hosts, vec!["app.example.com".to_owned()]);
        assert_eq!(r.path_prefix, "/");
    }
    assert_eq!(t.config.upstreams.len(), 1);
    let u = &t.config.upstreams[0];
    let targets: Vec<String> = u
        .targets
        .iter()
        .map(|t| match &t.address {
            gc::TargetAddress::Ip(a) => a.to_string(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(targets, vec!["10.0.0.1:8080", "10.0.0.2:8080"]);
    assert_eq!(u.targets[0].weight, u.targets[1].weight);

    assert!(accepted(&t, RouteKind::Http, "team-a", "web").0);
    let gw = gateway_status(&t);
    assert!(
        gw.conditions
            .iter()
            .any(|c| c.kind == "Programmed" && c.status)
    );
    assert_eq!(
        gw.listeners
            .iter()
            .map(|l| l.attached_routes)
            .collect::<Vec<_>>(),
        vec![1, 1]
    );
    assert!(t.status.classes.contains_key("ployrix"));
    assert!(!t.status.classes.contains_key("other"));
}

#[test]
fn output_is_the_same_for_the_same_input() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "b",
        "2026-02-02T00:00:00Z",
        simple(&["b.example.com"], "web"),
    ));
    c.http_routes.push(http_route(
        "team-a",
        "a",
        "2026-02-01T00:00:00Z",
        simple(&["a.example.com"], "web"),
    ));
    let one = translate(&c, &options());
    c.http_routes.reverse();
    let two = translate(&c, &options());
    assert_eq!(one.config, two.config);
    assert_eq!(one.status, two.status);
}

#[test]
fn routes_without_host_names_catch_everything_and_hosts_follow_the_listener() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "any",
        "2026-02-01T00:00:00Z",
        simple(&[], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let mut hosts: Vec<_> = t
        .config
        .routes
        .iter()
        .map(|r| (r.listeners[0].clone(), r.hosts.clone()))
        .collect();
    hosts.sort();
    assert_eq!(
        hosts,
        vec![
            ("p443".into(), vec!["*.example.com".to_owned()]),
            ("p80".into(), vec!["*".to_owned()]),
        ]
    );
}

#[test]
fn host_names_outside_the_listener_are_not_attached_there() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["other.test"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    // Only the HTTP listener (no host name) takes it.
    assert_eq!(t.config.routes.len(), 1);
    assert_eq!(t.config.routes[0].listeners, vec!["p80".to_owned()]);
    let gw = gateway_status(&t);
    assert_eq!(
        gw.listeners
            .iter()
            .map(|l| l.attached_routes)
            .collect::<Vec<_>>(),
        vec![1, 0]
    );

    // Pinned to the HTTPS listener by sectionName, it is not accepted.
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "https" }],
            "hostnames": ["other.test"],
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(t.config.routes.is_empty());
    let (ok, why) = accepted(&t, RouteKind::Http, "team-a", "web");
    assert!(!ok);
    assert!(why.starts_with("NoMatchingListenerHostname"), "{why}");
}

#[test]
fn a_host_name_belongs_to_the_namespace_that_claimed_it_first() {
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-b",
        "late",
        "2026-03-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    c.http_routes.push(http_route(
        "team-a",
        "early",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(t.config.routes.iter().all(|r| r.tenant == "team-a"));
    assert!(accepted(&t, RouteKind::Http, "team-a", "early").0);
    let (ok, why) = accepted(&t, RouteKind::Http, "team-b", "late");
    assert!(!ok);
    assert!(
        why.contains("belongs to routes in another namespace"),
        "{why}"
    );
    assert!(
        !why.contains("team-a"),
        "other namespaces are not named: {why}"
    );

    // A wildcard of another namespace covering a claimed name is refused too.
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-a",
        "early",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    c.http_routes.push(http_route(
        "team-b",
        "wild",
        "2026-03-01T00:00:00Z",
        simple(&["*.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(!accepted(&t, RouteKind::Http, "team-b", "wild").0);
}

#[test]
fn identical_matches_go_to_the_oldest_route_of_the_namespace() {
    let mut c = cluster();
    let (s, e) = service("team-a", "api", 80, &["10.0.0.9"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-a",
        "new",
        "2026-03-01T00:00:00Z",
        simple(&["app.example.com"], "api"),
    ));
    c.http_routes.push(http_route(
        "team-a",
        "old",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        t.config.routes.len(),
        2,
        "one per listener, both from the older route"
    );
    for r in &t.config.routes {
        let gc::RouteAction::Forward { upstream, .. } = &r.action else {
            panic!("{:?}", r.action)
        };
        let u = t
            .config
            .upstreams
            .iter()
            .find(|u| &u.id == upstream)
            .unwrap();
        assert!(
            matches!(&u.targets[0].address, gc::TargetAddress::Ip(a) if a.ip().to_string() == "10.0.0.1")
        );
    }
    assert!(!accepted(&t, RouteKind::Http, "team-a", "new").0);
}

#[test]
fn matches_filters_and_rewrites_are_translated() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "http" }],
            "hostnames": ["app.example.com"],
            "rules": [
                {
                    "matches": [
                        { "path": { "type": "PathPrefix", "value": "/api/" },
                          "headers": [{ "name": "X-Version", "value": "2" }] },
                        { "path": { "type": "Exact", "value": "/health" } }
                    ],
                    "filters": [
                        { "type": "RequestHeaderModifier", "requestHeaderModifier": {
                            "set": [{ "name": "X-Team", "value": "a" }], "remove": ["X-Debug"] } },
                        { "type": "ResponseHeaderModifier", "responseHeaderModifier": {
                            "add": [{ "name": "X-Served-By", "value": "ployrix" }] } }
                    ],
                    "backendRefs": [{ "name": "web", "port": 80 }]
                },
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/v1" } }],
                    "filters": [{ "type": "URLRewrite", "urlRewrite": {
                        "hostname": "api.internal",
                        "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2" } } }],
                    "backendRefs": [{ "name": "web", "port": 80 }]
                },
                {
                    "matches": [{ "path": { "value": "/old" } }],
                    "filters": [{ "type": "RequestRedirect", "requestRedirect": {
                        "scheme": "https", "statusCode": 301 } }]
                },
                {
                    "matches": [{ "path": { "value": "/moved" } }],
                    "filters": [{ "type": "RequestRedirect", "requestRedirect": {
                        "hostname": "new.example.com", "statusCode": 302 } }]
                }
            ]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "web").0);
    let by_path = |p: &str| t.config.routes.iter().find(|r| r.path_prefix == p).unwrap();

    let api = by_path("/api");
    assert!(!api.path_exact);
    assert_eq!(
        api.headers,
        vec![gc::HeaderMatch {
            name: "x-version".into(),
            value: "2".into(),
            ..Default::default()
        }]
    );
    assert_eq!(
        api.middlewares
            .request_headers
            .get("x-team")
            .map(String::as_str),
        Some("a")
    );
    assert_eq!(
        api.middlewares
            .request_headers
            .get("x-debug")
            .map(String::as_str),
        Some("")
    );
    assert_eq!(
        api.middlewares
            .response_headers
            .get("+x-served-by")
            .map(String::as_str),
        Some("ployrix")
    );
    assert!(by_path("/health").path_exact);

    let gc::RouteAction::Forward { rewrite, .. } = &by_path("/v1").action else {
        panic!()
    };
    assert_eq!(
        rewrite,
        &Some(gc::PathRewrite::ReplacePrefix { with: "/v2".into() })
    );
    let headers = &by_path("/v1").middlewares.request_headers;
    assert_eq!(headers["host"], "api.internal");

    assert_eq!(
        by_path("/old").action,
        gc::RouteAction::RedirectHttps { status: 301 }
    );
    let moved = by_path("/moved");
    let r = moved.middlewares.redirect.as_ref().unwrap();
    assert_eq!(r.to, "http://new.example.com");
    assert!(!r.permanent);
}

#[test]
fn a_method_match_becomes_the_routes_methods() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["app.example.com"],
            "rules": [
                { "matches": [{ "path": { "value": "/api" }, "method": "POST" }],
                  "backendRefs": [{ "name": "web", "port": 80 }] },
                { "matches": [{ "path": { "value": "/api" } }],
                  "backendRefs": [{ "name": "web", "port": 80 }] }
            ]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let mut methods: Vec<Vec<String>> = t
        .config
        .routes
        .iter()
        .filter(|r| r.path_prefix == "/api")
        .map(|r| r.methods.clone())
        .collect();
    methods.sort();
    // Once per listener the route attaches to.
    methods.dedup();
    assert_eq!(methods, vec![Vec::<String>::new(), vec!["POST".to_owned()]]);
}

#[test]
fn query_parameter_matches_become_query_conditions() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "q",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["app.example.com"],
            "rules": [
                { "backendRefs": [{ "name": "web", "port": 80 }] },
                { "matches": [{ "queryParams": [
                    { "name": "v", "value": "2" }, { "name": "v", "value": "3" },
                    { "type": "Exact", "name": "a", "value": "b" }] }],
                  "backendRefs": [{ "name": "web", "port": 80 }] }
            ]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "q").0);
    let q = |name: &str, value: &str| gc::QueryMatch {
        name: name.into(),
        value: value.into(),
    };
    let all: Vec<_> = t.config.routes.iter().map(|r| r.query.clone()).collect();
    assert!(all.contains(&vec![q("a", "b"), q("v", "2")]), "{all:?}");
    assert!(all.contains(&Vec::new()), "{all:?}");
}

#[test]
fn path_expressions_match_the_whole_path() {
    let mut c = cluster();
    let backend = json!([{ "name": "web", "port": 80 }]);
    c.http_routes.push(http_route(
        "team-a",
        "x",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["x.example.com"],
            "rules": [
                { "matches": [{ "path": { "type": "RegularExpression", "value": "/a/[0-9]+|/b" } },
                              { "path": { "type": "RegularExpression", "value": "/c.*" } }],
                  "backendRefs": backend }
            ]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "x").0);
    let mut all: Vec<_> = t
        .config
        .routes
        .iter()
        .filter_map(|r| r.path_regex.as_deref())
        .collect();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all, ["^(?:/a/[0-9]+|/b)$", "^(?:/c.*)$"]);
    let whole = gc::path_regex::PathRegex::new(all[0]).expect("regex");
    assert!(whole.is_match("/a/42") && whole.is_match("/b"));
    assert!(!whole.is_match("/a/42/x") && !whole.is_match("/x/b"));
}

#[test]
fn header_expressions_match_the_whole_value_and_the_first_of_a_name_counts() {
    let mut c = cluster();
    let mut add = |name: &str, headers: serde_json::Value| {
        c.http_routes.push(http_route(
            "team-a",
            name,
            "2026-02-01T00:00:00Z",
            json!({
                "parentRefs": [{ "name": "gw", "namespace": "infra" }],
                "hostnames": [format!("{name}.example.com")],
                "rules": [{ "matches": [{ "headers": headers }],
                            "backendRefs": [{ "name": "web", "port": 80 }] }]
            }),
        ));
    };
    let like = |v: &str| json!({ "type": "RegularExpression", "name": "User-Agent", "value": v });
    add(
        "x",
        json!([like("curl/.*|wget"), { "name": "user-agent", "value": "later" }]),
    );
    add("open", json!([like("a)|(b")]));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "x").0);
    let (ok, why) = accepted(&t, RouteKind::Http, "team-a", "open");
    assert!(!ok && why.contains("user-agent"), "{why}");
    let found: Vec<_> = (t.config.routes.iter())
        .filter(|r| r.hosts == ["x.example.com"])
        .map(|r| r.headers.clone())
        .collect();
    let want = vec![gc::HeaderMatch {
        name: "user-agent".into(),
        regex: Some("^(?:curl/.*|wget)$".into()),
        ..Default::default()
    }];
    assert!(
        !found.is_empty() && found.iter().all(|h| *h == want),
        "{found:?}"
    );
}

#[test]
fn unsupported_features_refuse_the_whole_route() {
    let backend = json!([{ "name": "web", "port": 80 }]);
    for (what, rule) in [
        (
            "query",
            json!({ "matches": [{ "queryParams": [{ "type": "RegularExpression", "name": "a", "value": "b" }] }], "backendRefs": backend }),
        ),
        (
            "regex",
            json!({ "matches": [{ "path": { "type": "RegularExpression", "value": "/a)|(/b" } }], "backendRefs": backend }),
        ),
        (
            "mirror",
            json!({ "filters": [{ "type": "RequestMirror" }], "backendRefs": backend }),
        ),
        (
            "a time limit over the gateway's",
            json!({ "timeouts": { "request": "2h" }, "backendRefs": backend }),
        ),
        (
            "more retries than the gateway's",
            json!({ "retry": { "attempts": 5 }, "backendRefs": backend }),
        ),
        (
            "retries of a status that is no failure",
            json!({ "retry": { "codes": [404] }, "backendRefs": backend }),
        ),
        (
            "two mirrors",
            json!({ "filters": [
                { "type": "RequestMirror", "requestMirror": { "backendRef": { "name": "web", "port": 80 } } },
                { "type": "RequestMirror", "requestMirror": { "backendRef": { "name": "web", "port": 80 } } }
            ], "backendRefs": backend }),
        ),
        (
            "half a percent",
            json!({ "filters": [{ "type": "RequestMirror", "requestMirror": {
                "backendRef": { "name": "web", "port": 80 }, "fraction": { "numerator": 5, "denominator": 1000 } } }],
                "backendRefs": backend }),
        ),
        (
            "cookies for every website",
            json!({ "filters": [{ "type": "CORS", "cors": { "allowOrigins": ["*"], "allowCredentials": true } }],
                "backendRefs": backend }),
        ),
        (
            "backend filters",
            json!({ "backendRefs": [{ "name": "web", "port": 80, "filters": [{ "type": "RequestHeaderModifier" }] }] }),
        ),
    ] {
        let mut c = cluster();
        c.http_routes.push(http_route(
            "team-a",
            "bad",
            "2026-02-01T00:00:00Z",
            json!({
                "parentRefs": [{ "name": "gw", "namespace": "infra" }],
                "hostnames": ["app.example.com"],
                "rules": [ { "backendRefs": backend }, rule ]
            }),
        ));
        let t = translate(&c, &options());
        valid(&t);
        // Nothing of the route is served, and its places are closed: they
        // are not to be reached through another route of the host.
        assert!(t.config.upstreams.is_empty(), "{what}");
        assert!(!t.config.routes.is_empty(), "{what}");
        assert!(t.config.routes.iter().all(is_closed), "{what}");
        assert!(t.config.upstreams.is_empty(), "{what}");
        let (ok, why) = accepted(&t, RouteKind::Http, "team-a", "bad");
        assert!(!ok, "{what}");
        assert!(why.starts_with("UnsupportedValue"), "{what}: {why}");
    }
}

#[test]
fn backends_that_do_not_resolve_answer_500_and_empty_ones_503() {
    let mut c = cluster();
    let (s, e) = service("team-a", "idle", 80, &[]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-a",
        "missing",
        "2026-02-01T00:00:00Z",
        simple(&["m.example.com"], "nope"),
    ));
    c.http_routes.push(http_route(
        "team-a",
        "idle",
        "2026-02-02T00:00:00Z",
        simple(&["i.example.com"], "idle"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let action = |host: &str| {
        t.config
            .routes
            .iter()
            .find(|r| r.hosts == vec![host.to_owned()])
            .unwrap()
            .action
            .clone()
    };
    assert_eq!(
        action("m.example.com"),
        gc::RouteAction::Respond {
            status: 500,
            body: None
        }
    );
    assert_eq!(
        action("i.example.com"),
        gc::RouteAction::Respond {
            status: 503,
            body: None
        }
    );
    assert_eq!(
        resolved(&t, RouteKind::Http, "team-a", "missing"),
        (false, "BackendNotFound")
    );
    assert!(resolved(&t, RouteKind::Http, "team-a", "idle").0);
    assert!(t.config.upstreams.is_empty());
}

#[test]
fn cross_namespace_references_need_a_reference_grant() {
    let mut c = cluster();
    let (s, e) = service("shared", "db-ui", 80, &["10.0.2.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    let spec = json!({
        "parentRefs": [{ "name": "gw", "namespace": "infra" }],
        "hostnames": ["x.example.com"],
        "rules": [{ "backendRefs": [{ "name": "db-ui", "namespace": "shared", "port": 80 }] }]
    });
    c.http_routes
        .push(http_route("team-a", "x", "2026-02-01T00:00:00Z", spec));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        resolved(&t, RouteKind::Http, "team-a", "x"),
        (false, "RefNotPermitted")
    );
    assert!(t.config.routes.iter().all(|r| r.action
        == gc::RouteAction::Respond {
            status: 500,
            body: None
        }));

    c.grants.push(obj(
        "shared",
        "allow-team-a",
        "2026-01-01T00:00:00Z",
        json!({
            "from": [{ "group": GROUP, "kind": "HTTPRoute", "namespace": "team-a" }],
            "to": [{ "group": "", "kind": "Service", "name": "db-ui" }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(resolved(&t, RouteKind::Http, "team-a", "x").0);
    assert!(matches!(
        t.config.routes[0].action,
        gc::RouteAction::Forward { .. }
    ));
    // The upstream is the route's tenant's, though the Service is elsewhere.
    assert_eq!(t.config.upstreams[0].tenant, "team-a");
}

#[test]
fn listeners_only_take_routes_from_allowed_namespaces() {
    let mut c = cluster();
    c.gateways[0].spec.listeners[0].allowed_routes = None; // Same namespace only
    c.namespaces.insert(
        "team-a".into(),
        [("tier".to_owned(), "web".to_owned())].into(),
    );
    c.gateways[0].spec.listeners[1].allowed_routes = Some(
        serde_json::from_value(json!({ "namespaces": { "from": "Selector",
            "selector": { "matchLabels": { "tier": "web" } } } }))
        .unwrap(),
    );
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-a",
        "a",
        "2026-02-01T00:00:00Z",
        simple(&["a.example.com"], "web"),
    ));
    c.http_routes.push(http_route(
        "team-b",
        "b",
        "2026-02-01T00:00:00Z",
        simple(&["b.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let on: Vec<_> = t
        .config
        .routes
        .iter()
        .map(|r| (r.tenant.clone(), r.listeners[0].clone()))
        .collect();
    assert_eq!(on, vec![("team-a".to_owned(), "p443".to_owned())]);
    let (ok, why) = accepted(&t, RouteKind::Http, "team-b", "b");
    assert!(!ok);
    assert!(why.starts_with("NotAllowedByListeners"), "{why}");
}

#[test]
fn listener_problems_are_reported_and_do_not_reach_the_data_plane() {
    let mut c = cluster();
    c.gateways[0].spec.listeners.extend([
        serde_json::from_value(json!({ "name": "udp", "port": 53, "protocol": "UDP" })).unwrap(),
        serde_json::from_value(json!({ "name": "clash", "port": 80, "protocol": "TCP" })).unwrap(),
        serde_json::from_value(json!({ "name": "nocert", "port": 8443, "protocol": "HTTPS",
            "tls": { "certificateRefs": [{ "name": "missing" }] } }))
        .unwrap(),
    ]);
    let t = translate(&c, &options());
    valid(&t);
    let ports: Vec<_> = t.config.listeners.iter().map(|l| l.name.clone()).collect();
    assert_eq!(ports, vec!["p80", "p443"], "listeners in port order");
    let gw = gateway_status(&t);
    let reason = |name: &str, kind: &str| {
        let l = gw.listeners.iter().find(|l| l.name == name).unwrap();
        let c = l.conditions.iter().find(|c| c.kind == kind).unwrap();
        (c.status, c.reason)
    };
    assert_eq!(reason("udp", "Accepted"), (false, "UnsupportedProtocol"));
    let udp = gw.listeners.iter().find(|l| l.name == "udp").unwrap();
    let msg = &udp
        .conditions
        .iter()
        .find(|c| c.kind == "Accepted")
        .unwrap()
        .message;
    assert_eq!(
        msg,
        "UDP listeners are not supported; use HTTP, HTTPS (TLS mode Terminate), TLS (TLS mode Passthrough) or TCP"
    );
    assert_eq!(reason("clash", "Conflicted"), (true, "ProtocolConflict"));
    assert_eq!(
        reason("nocert", "ResolvedRefs"),
        (false, "InvalidCertificateRef")
    );
    assert_eq!(reason("http", "Programmed"), (true, "Programmed"));
}

#[test]
fn a_redirect_goes_where_the_gateway_api_says() {
    // On port 80, port 8090 and, over HTTPS, port 443 and 8443.
    let mut c = cluster();
    c.gateways.clear();
    c.http_routes.clear();
    let listeners: Vec<_> = [("HTTP", 80), ("HTTP", 8090), ("HTTPS", 443), ("HTTPS", 8443)]
        .iter()
        .map(|(protocol, port)| {
            json!({ "name": format!("l{port}"), "protocol": protocol, "port": port,
                "tls": (*protocol == "HTTPS").then(|| json!({ "certificateRefs": [{ "name": "wild" }] })) })
        })
        .collect();
    let spec = json!({ "gatewayClassName": "ployrix", "listeners": listeners });
    let since = "2026-01-01T00:00:00Z";
    c.gateways.push(obj("infra", "public", since, spec));
    let go = |redirect: serde_json::Value, kind: &str| {
        let mut c = c.clone();
        let spec = json!({ "parentRefs": [{ "name": "public" }], "hostnames": ["a.example.com"],
            "rules": [{ "matches": [{ "path": { "type": kind, "value": "/old" } }],
                "filters": [{ "type": "RequestRedirect", "requestRedirect": redirect }] }] });
        c.http_routes.push(http_route("infra", "r", since, spec));
        let t = translate(&c, &options());
        valid(&t);
        let (ok, why) = accepted(&t, RouteKind::Http, "infra", "r");
        let to = |port: u16| {
            let on = format!("p{port}");
            let mut routes = t.config.routes.iter();
            let r = routes.find(|r| r.listeners == [on.clone()])?;
            match (&r.action, &r.middlewares.redirect) {
                (gc::RouteAction::RedirectHttps { status }, None) => {
                    Some(format!("https {status}"))
                }
                (_, Some(to)) => Some(format!("{} {}", to.to, to.code())),
                _ => None,
            }
        };
        let all = [80, 8090, 443, 8443].map(|p| to(p).unwrap_or_default());
        assert_eq!(ok, all.iter().all(|t| !t.is_empty()), "{why}");
        (all, why)
    };
    // Without a scheme: that of the request, and the listener's port.
    let (to, _) = go(json!({ "hostname": "b.test" }), "PathPrefix");
    let own = [
        "http://b.test 302",
        "http://b.test:8090 302",
        "https://b.test 302",
        "https://b.test:8443 302",
    ];
    assert_eq!(to, own);
    // With one: its usual port, or the one given.
    let (to, _) = go(
        json!({ "hostname": "b.test", "scheme": "http", "statusCode": 301 }),
        "PathPrefix",
    );
    assert_eq!(to, ["http://b.test 301"; 4]);
    let (to, _) = go(
        json!({ "scheme": "https", "port": 8443, "statusCode": 308 }),
        "PathPrefix",
    );
    assert_eq!(to, ["https://{host}:8443 308"; 4]);
    let (to, _) = go(
        json!({ "port": 443, "scheme": "https", "hostname": "b.test" }),
        "PathPrefix",
    );
    assert_eq!(to, ["https://b.test 302"; 4]);
    let (to, _) = go(
        json!({ "scheme": "https", "statusCode": 301 }),
        "PathPrefix",
    );
    assert_eq!(to, ["https 301"; 4]);
    // The path, on the host asked for.
    let full = json!({ "path": { "type": "ReplaceFullPath", "replaceFullPath": "/new" } });
    let (to, _) = go(full, "Exact");
    let own = [
        "http://{host} 302",
        "http://{host}:8090 302",
        "https://{host} 302",
        "https://{host}:8443 302",
    ];
    assert_eq!(to, own);
    let prefix = json!({ "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2" } });
    assert_eq!(go(prefix.clone(), "PathPrefix").0, own);
    for (redirect, kind, why) in [
        (prefix, "Exact", "needs PathPrefix"),
        (json!({}), "PathPrefix", "changes nothing"),
        (json!({ "scheme": "ftp" }), "PathPrefix", "scheme ftp"),
        (
            json!({ "hostname": "b.test", "statusCode": 303 }),
            "PathPrefix",
            "status 303",
        ),
    ] {
        let (_, said) = go(redirect, kind);
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_certificate_that_fails_to_load_can_be_left_out() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let full = translate(&c, &options());
    let name = &full.config.certificates[0].name;
    assert_eq!(
        full.cert_secrets[name],
        ("infra".to_owned(), "wild".to_owned())
    );
    let bad = LeftOut {
        secrets: BTreeSet::from([full.cert_secrets[name].clone()]),
        ..Default::default()
    };
    let t = translate_without(&c, &options(), &bad);
    valid(&t);
    assert!(t.config.certificates.is_empty());
    assert_eq!(
        t.config.listeners.len(),
        1,
        "the HTTPS port is not opened without a certificate"
    );
    assert_eq!(t.config.routes.len(), 1);
}

#[test]
fn secrets_in_other_namespaces_need_a_grant() {
    let mut c = cluster();
    c.gateways[0].spec.listeners[1].tls = Some(
        serde_json::from_value(
            json!({ "certificateRefs": [{ "name": "wild", "namespace": "certs" }] }),
        )
        .unwrap(),
    );
    c.secrets.insert(
        ("certs".into(), "wild".into()),
        CertFiles {
            cert_path: "/state/certs/wild.crt".into(),
            key_path: "/state/certs/wild.key".into(),
        },
    );
    let t = translate(&c, &options());
    assert!(t.config.certificates.is_empty());
    c.grants.push(obj(
        "certs",
        "gw",
        "2026-01-01T00:00:00Z",
        json!({
            "from": [{ "group": GROUP, "kind": "Gateway", "namespace": "infra" }],
            "to": [{ "group": "", "kind": "Secret" }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(t.config.certificates.len(), 1);
}

#[test]
fn grpc_routes_use_h2c_and_method_paths() {
    let mut c = cluster();
    c.grpc_routes.push(obj(
        "team-a",
        "grpc",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "https" }],
            "hostnames": ["rpc.example.com"],
            "rules": [
                { "matches": [{ "method": { "service": "pkg.Greeter", "method": "Hello" } }],
                  "backendRefs": [{ "name": "web", "port": 80 }] },
                { "matches": [{ "method": { "service": "pkg.Store" } }],
                  "backendRefs": [{ "name": "web", "port": 80 }] }
            ]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Grpc, "team-a", "grpc").0);
    let paths: Vec<_> = t
        .config
        .routes
        .iter()
        .map(|r| (r.path_prefix.clone(), r.path_exact))
        .collect();
    assert_eq!(
        paths,
        vec![
            ("/pkg.Greeter/Hello".into(), true),
            ("/pkg.Store".into(), false)
        ]
    );
    assert!(
        t.config
            .upstreams
            .iter()
            .all(|u| u.protocol == gc::UpstreamProtocol::H2c)
    );
}

#[test]
fn tls_and_tcp_routes_become_stream_routes() {
    let mut c = cluster();
    c.gateways[0].spec.listeners.extend([
        serde_json::from_value(json!({ "name": "pass", "port": 8443, "protocol": "TLS",
            "tls": { "mode": "Passthrough" }, "allowedRoutes": { "namespaces": { "from": "All" } } }))
        .unwrap(),
        serde_json::from_value(json!({ "name": "pg", "port": 5432, "protocol": "TCP",
            "allowedRoutes": { "namespaces": { "from": "All" } } }))
        .unwrap(),
    ]);
    c.tls_routes.push(obj(
        "team-a",
        "pass",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "pass" }],
            "hostnames": ["db.example.com"],
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    ));
    c.tcp_routes.push(obj(
        "team-a",
        "pg",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "pg" }],
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    ));
    // A second TCPRoute on the same port loses to the first.
    c.tcp_routes.push(obj(
        "team-a",
        "pg2",
        "2026-03-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "pg" }],
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let mut tcp: Vec<_> = t
        .config
        .tcp_routes
        .iter()
        .map(|r| (r.listeners.clone(), r.sni.clone()))
        .collect();
    tcp.sort();
    assert_eq!(
        tcp,
        vec![
            (vec!["p5432".to_owned()], vec![]),
            (vec!["p8443".to_owned()], vec!["db.example.com".to_owned()]),
        ]
    );
    assert!(accepted(&t, RouteKind::Tls, "team-a", "pass").0);
    assert!(accepted(&t, RouteKind::Tcp, "team-a", "pg").0);
    assert!(!accepted(&t, RouteKind::Tcp, "team-a", "pg2").0);
    let protocols: Vec<_> = t
        .config
        .listeners
        .iter()
        .map(|l| (l.name.clone(), l.protocol))
        .collect();
    assert!(protocols.contains(&("p5432".into(), gc::ListenerProtocol::Tcp)));
    assert!(protocols.contains(&("p8443".into(), gc::ListenerProtocol::Tcp)));
}

/// A passthrough listener for every namespace, with a host name or without.
fn passthrough(name: &str, port: u16, host: Option<&str>) -> Listener {
    serde_json::from_value(json!({ "name": name, "port": port, "protocol": "TLS",
        "hostname": host, "tls": { "mode": "Passthrough" },
        "allowedRoutes": { "namespaces": { "from": "All" } } }))
    .expect("listener")
}

fn tls_route(ns: &str, name: &str, on: Option<&str>, hosts: &[&str]) -> Object<StreamRouteSpec> {
    let day = name.len();
    obj(
        ns,
        name,
        &format!("2026-02-{day:02}T00:00:00Z"),
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": on }],
            "hostnames": hosts,
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    )
}

#[test]
fn stream_routes_that_share_names_never_block_the_document() {
    let streams = |t: &Translation| {
        let mut all: Vec<_> = t
            .config
            .tcp_routes
            .iter()
            .flat_map(|r| {
                let name = |n: &String| (r.listeners.join(","), n.clone());
                r.sni.iter().map(name).collect::<Vec<_>>()
            })
            .collect();
        all.sort();
        all
    };
    let mut c = cluster();
    let listeners = &mut c.gateways[0].spec.listeners;
    listeners.extend([
        passthrough("one", 8443, None),
        passthrough("two", 8444, None),
    ]);
    c.tls_routes = vec![
        tls_route("team-a", "u1", Some("one"), &["q.example.com"]),
        tls_route("team-a", "u22", None, &["q.example.com", "r.example.com"]),
    ];
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        streams(&t),
        [
            ("p8443", "q.example.com"),
            ("p8443", "r.example.com"),
            ("p8444", "q.example.com"),
            ("p8444", "r.example.com"),
        ]
        .map(|(l, n)| (l.to_owned(), n.to_owned()))
    );
    assert!(accepted(&t, RouteKind::Tls, "team-a", "u1").0);
    assert!(accepted(&t, RouteKind::Tls, "team-a", "u22").0);
    // The names of many listeners, which are more than one route may have.
    let mut c = cluster();
    for i in 0..300 {
        let host = format!("n{i}.example.com");
        c.gateways[0]
            .spec
            .listeners
            .push(passthrough(&format!("l{i}"), 8443, Some(&host)));
    }
    c.tls_routes = vec![tls_route("team-a", "all", None, &[])];
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(streams(&t).len(), 300);
    assert_eq!(t.config.tcp_routes.len(), 2);
    assert!(accepted(&t, RouteKind::Tls, "team-a", "all").0);
}

#[test]
fn a_certificate_for_too_many_names_never_blocks_the_document() {
    let mut c = cluster();
    let most = gc::bounds::MAX_HOSTS_PER_CERTIFICATE;
    for i in 0..=most {
        c.gateways[0].spec.listeners.push(
            serde_json::from_value(json!({ "name": format!("n{i}"), "port": 443,
                "protocol": "HTTPS", "hostname": format!("n{i}.example.com"),
                "tls": { "certificateRefs": [{ "name": "wild" }] } }))
            .expect("listener"),
        );
    }
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(t.config.certificates[0].hosts.len(), most);
}

#[test]
fn weights_split_traffic_between_backends() {
    let mut c = cluster();
    let (s, e) = service("team-a", "canary", 80, &["10.0.0.50"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-a",
        "split",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "http" }],
            "rules": [{ "backendRefs": [
                { "name": "web", "port": 80, "weight": 90 },
                { "name": "canary", "port": 80, "weight": 10 }
            ] }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let u = &t.config.upstreams[0];
    let weight = |ip: &str| {
        u.targets
            .iter()
            .find(|t| matches!(&t.address, gc::TargetAddress::Ip(a) if a.ip().to_string() == ip))
            .unwrap()
            .weight
    };
    // web has two endpoints sharing 90, canary one with 10.
    let (a, b, canary) = (weight("10.0.0.1"), weight("10.0.0.2"), weight("10.0.0.50"));
    assert_eq!(a, b);
    let share = f64::from(canary) / f64::from(a + b + canary);
    assert!((share - 0.10).abs() < 0.01, "canary share {share}");
}

#[test]
fn gateways_of_other_classes_and_with_addresses_are_not_served() {
    let mut c = cluster();
    c.gateways[0].spec.gateway_class_name = "other".into();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    assert!(t.config.listeners.is_empty());
    assert!(t.status.gateways.is_empty());
    assert!(
        t.status.routes.is_empty(),
        "no status for parents that are not ours"
    );

    let mut c = cluster();
    c.gateways[0].spec.addresses = vec![json!({ "value": "203.0.113.1" })];
    let t = translate(&c, &options());
    assert!(t.config.listeners.is_empty());
    let gw = gateway_status(&t);
    assert!(
        gw.conditions
            .iter()
            .any(|c| c.kind == "Accepted" && !c.status && c.reason == "UnsupportedAddress")
    );
}

#[test]
fn ids_stay_short_and_stable() {
    let long = "n".repeat(300);
    let id = ident(&["k8s", &long, "Mixed Case/Name"]);
    assert!(id.len() <= gc::bounds::MAX_ID_LEN);
    assert_eq!(id, ident(&["k8s", &long, "Mixed Case/Name"]));
    assert_ne!(id, ident(&["k8s", &long, "Mixed Case/Other"]));
    assert_eq!(ident(&["a", "B c"]), "a.b-c");
    // No name an object can have is that of a long one.
    assert_eq!(id.matches('_').count(), 1);
    assert_ne!(id, ident(&[&id.replace('_', "-")]));
    // Two names that a 64-bit hash took for one.
    let [a, b] = ["4pmpktifxrktg", "ylzegnyggqlsc"].map(|end| {
        let name = format!("{}{end}", "a".repeat(107));
        ident(&["secret", "team", &name])
    });
    assert_ne!(a, b);
}

#[test]
fn external_name_services_are_never_routed_to() {
    let mut c = cluster();
    c.services[0].external_name = true;
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(t.config.upstreams.is_empty());
    assert_eq!(
        resolved(&t, RouteKind::Http, "team-a", "web"),
        (false, "BackendNotFound")
    );
}

#[test]
fn loopback_link_local_and_multicast_endpoints_are_never_targets() {
    let mut c = cluster();
    c.endpoints[0].ready = [
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "10.0.0.7",
    ]
    .iter()
    .map(|i| i.parse().unwrap())
    .collect();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let targets: Vec<String> = t.config.upstreams[0]
        .targets
        .iter()
        .map(|t| match &t.address {
            gc::TargetAddress::Ip(a) => a.ip().to_string(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(targets, vec!["10.0.0.7"]);

    // Only unroutable addresses: as if there were no endpoints.
    c.endpoints[0].ready = vec!["169.254.169.254".parse().unwrap()];
    let t = translate(&c, &options());
    assert!(t.config.routes.iter().all(|r| r.action
        == gc::RouteAction::Respond {
            status: 503,
            body: None
        }));
}

#[test]
fn catch_all_routes_of_one_namespace_never_serve_hosts_another_owns() {
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    // team-a owns app.example.com but only for /api.
    c.http_routes.push(http_route(
        "team-a",
        "api",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["app.example.com"],
            "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }],
                        "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    ));
    // team-b's route without host names on the shared port 80 listener.
    c.http_routes.push(http_route(
        "team-b",
        "everything",
        "2026-03-01T00:00:00Z",
        simple(&[], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-b", "everything").0);
    // app.example.com on port 80 answers 404 below its own routes (and so
    // HTTP-01 for it never reaches team-b), team-b still gets other hosts:
    // the gateway keeps each name for its tenant.
    assert!(t.config.exclusive_hosts);
    let app = |r: &&gc::Route| r.hosts.iter().any(|h| h == "app.example.com");
    let owners: BTreeSet<&str> = (t.config.routes.iter().filter(app))
        .map(|r| r.tenant.as_str())
        .collect();
    assert_eq!(owners, BTreeSet::from(["team-a"]));
    assert!(
        t.config
            .routes
            .iter()
            .any(|r| r.tenant == "team-b" && r.hosts == vec!["*".to_owned()])
    );
}

#[test]
fn reserved_and_surplus_ports_are_refused_per_listener() {
    let mut c = cluster();
    let listeners: Vec<_> = (0..=MAX_PORTS as u16)
        .map(|i| json!({ "name": format!("l{i}"), "port": 10_000 + i, "protocol": "HTTP" }))
        .chain([json!({ "name": "admin", "port": 9901, "protocol": "HTTP" })])
        .collect();
    c.gateways.push(obj(
        "team-x",
        "many",
        "2026-05-01T00:00:00Z",
        json!({ "gatewayClassName": "ployrix", "listeners": listeners }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(t.config.listeners.len(), MAX_PORTS);
    assert!(!t.config.listeners.iter().any(|l| l.address.port() == 9901));
    let st = &t.status.gateways[&("team-x".to_owned(), "many".to_owned())];
    let refused = |name: &str| {
        let l = st.listeners.iter().find(|l| l.name == name).unwrap();
        l.conditions
            .iter()
            .find(|c| c.kind == "Accepted")
            .map(|c| (c.status, c.reason, c.message.clone()))
            .unwrap()
    };
    assert_eq!(refused("admin").1, "PortUnavailable");
    assert!(!refused("admin").0);
    // The older Gateway's ports (80, 443) came first; the newest surplus
    // listener is the one left out.
    let last = refused(&format!("l{}", MAX_PORTS));
    assert!(!last.0 && last.2.contains("at most"), "{last:?}");
    // The other Gateway keeps working.
    assert!(t.config.listeners.iter().any(|l| l.address.port() == 80));
    // Ports the gateway could not listen on keep their places: leaving some
    // out does not bring others to try, and takes none from older Gateways.
    let left_out = LeftOut {
        ports: (10_000..10_030).collect(),
        ..Default::default()
    };
    let t = translate_without(&c, &options(), &left_out);
    valid(&t);
    let ports: BTreeSet<u16> = (t.config.listeners.iter())
        .map(|l| l.address.port())
        .collect();
    assert_eq!(ports, BTreeSet::from([80, 443]));
}

/// What the statuses of `t` say each has, as the controller reads it back.
pub(crate) fn remember(c: &mut Cluster, t: &Translation) {
    let said = |list: &[Condition]| {
        let c = list.iter().find(|c| c.kind == SERVES)?;
        Some(c.message.clone())
    };
    c.serving = Serving::default();
    for (key, st) in &t.status.gateways {
        for l in &st.listeners {
            let ours = format!(" ({CONTROLLER})");
            let what = said(&l.conditions);
            if let Some(m) = what.as_deref().and_then(|m| m.strip_suffix(&ours)) {
                let of = (key.clone(), l.name.clone());
                c.serving.listeners.insert(of, m.to_owned());
            }
        }
    }
    for ((ns, name), st) in &t.status.ingresses {
        let of = (RouteKind::Ingress.kind(), ns.clone(), name.clone());
        c.serving.routes.insert(of, st.has.clone());
    }
    for ((kind, ns, name), parents) in &t.status.routes {
        let said = parents.iter().filter_map(|p| said(&p.conditions));
        let hosts = said.flat_map(|m| listed_hosts(&m).collect::<Vec<_>>());
        let of = (kind.kind(), ns.clone(), name.clone());
        c.serving.routes.insert(of, hosts.collect());
    }
}

/// Which namespaces serve `host`.
pub(crate) fn owners(t: &Translation, host: &str) -> BTreeSet<String> {
    let has = |r: &&gc::Route| r.hosts.iter().any(|h| h == host) && !only_names(r);
    let of = |r: &gc::Route| r.tenant.clone();
    t.config.routes.iter().filter(has).map(of).collect()
}

/// Whether the route only says whose its hosts are.
fn only_names(r: &gc::Route) -> bool {
    r.path_exact && r.path_prefix == "/.well-known/ployrix-kept"
}

/// The hosts of `ns` that wait to be served.
pub(crate) fn waiting(t: &Translation, ns: &str) -> Vec<String> {
    let of = |r: &&gc::Route| only_names(r) && r.tenant == ns;
    let hosts = t.config.routes.iter().filter(of).flat_map(|r| &r.hosts);
    hosts.cloned().collect()
}

/// `team-b` has `b.test` with its own Gateway, certificate and route;
/// `team-a`, older, waits for the same names and ports.
fn two_for_one_name() -> (
    Cluster,
    impl Fn(&Translation) -> (BTreeSet<String>, Option<String>),
) {
    let mut c = cluster();
    for ns in ["team-a", "team-b"] {
        let (s, e) = service(ns, "web", 80, &["10.0.1.1"]);
        c.services.push(s);
        c.endpoints.push(e);
        c.secrets.insert(
            (ns.into(), "own".into()),
            CertFiles {
                cert_path: format!("/state/{ns}.crt").into(),
                key_path: format!("/state/{ns}.key").into(),
            },
        );
    }
    let gateway = |ns: &str, since: &str, host: &str| {
        let tls = json!({ "certificateRefs": [{ "name": "own" }] });
        obj(
            ns,
            "own",
            since,
            json!({ "gatewayClassName": "ployrix", "listeners": [
                { "name": "s", "port": 8443, "protocol": "HTTPS", "hostname": host, "tls": tls }
            ] }),
        )
    };
    c.gateways
        .push(gateway("team-b", "2026-05-01T00:00:00Z", "b.test"));
    let route = |ns: &str, since: &str| {
        let mut spec = simple(&["b.test"], "web");
        spec["parentRefs"] = json!([{ "name": "own" }]);
        http_route(ns, "r", since, spec)
    };
    c.http_routes.push(route("team-b", "2026-05-01T00:00:00Z"));
    let first = translate(&c, &options());
    valid(&first);
    remember(&mut c, &first);
    c.gateways
        .push(gateway("team-a", "2026-01-02T00:00:00Z", "b.test"));
    c.http_routes.push(route("team-a", "2026-01-02T00:00:00Z"));
    let has = |t: &Translation| {
        let of = |c: &&gc::Certificate| c.hosts.iter().any(|h| h == "b.test");
        let cert = t.config.certificates.iter().find(of);
        let path = cert.map(|c| c.cert_path.display().to_string());
        (owners(t, "b.test"), path)
    };
    (c, has)
}

#[test]
fn what_was_served_waits_for_its_owner_to_mend_it() {
    let theirs = || {
        (
            BTreeSet::from(["team-b".to_owned()]),
            Some("/state/team-b.crt".to_owned()),
        )
    };
    type Change = fn(&mut Cluster);
    let changes: [(&str, Change); 6] = [
        ("no secret", |c| {
            c.secrets.remove(&("team-b".to_owned(), "own".to_owned()));
        }),
        ("refused gateway", |c| {
            c.gateways[1].spec.addresses = vec![json!({ "value": "203.0.113.1" })];
        }),
        ("refused listener", |c| {
            let tls = c.gateways[1].spec.listeners[0].tls.as_mut();
            tls.expect("tls").options = Some(json!({ "a.test/b": "c" }));
        }),
        ("refused route", |c| {
            let rule = json!({ "filters": [{ "type": "Unknown" }] });
            let rule = serde_json::from_value(rule).expect("rule");
            c.http_routes[0].spec.rules.push(rule);
        }),
        ("a parent that is gone", |c| {
            c.http_routes[0].spec.parent_refs[0].section_name = Some("s".into());
            c.gateways[1].spec.listeners[0].allowed_routes = None;
            c.secrets.clear();
        }),
        ("two at once", |c| {
            c.secrets.clear();
            c.gateways[1].spec.addresses = vec![json!({ "value": "203.0.113.1" })];
        }),
    ];
    for (what, change) in changes {
        let (mut c, has) = two_for_one_name();
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(has(&t), theirs(), "{what}");
        remember(&mut c, &t);
        let good = c.clone();
        change(&mut c);
        for _ in 0..3 {
            let t = translate(&c, &options());
            valid(&t);
            let (routes, cert) = has(&t);
            assert!(!routes.contains("team-a"), "{what}");
            assert_ne!(cert.as_deref(), Some("/state/team-a.crt"), "{what}");
            remember(&mut c, &t);
        }
        // Mended.
        let mended = Cluster {
            serving: c.serving.clone(),
            ..good
        };
        let t = translate(&mended, &options());
        valid(&t);
        assert_eq!(has(&t), theirs(), "{what}");
    }
    // Given up, by the route or with all of it, the older one has it.
    let given: [(&str, Change); 3] = [
        ("route and listener", |c| {
            c.http_routes[0].spec.hostnames = vec!["c.test".into()];
            c.gateways[1].spec.listeners[0].hostname = Some("c.test".into());
        }),
        ("gone", |c| {
            c.http_routes.remove(0);
            c.gateways.remove(1);
        }),
        ("another class", |c| {
            c.gateways[1].spec.gateway_class_name = "other".into();
        }),
    ];
    for (what, change) in given {
        let (mut c, has) = two_for_one_name();
        change(&mut c);
        let t = translate(&c, &options());
        valid(&t);
        let ours = (
            BTreeSet::from(["team-a".to_owned()]),
            Some("/state/team-a.crt".to_owned()),
        );
        assert_eq!(has(&t), ours, "{what}");
    }
}

/// `team-b` has a route of `kind` on a shared listener without a host
/// name; the older one of `team-a` has another listener.
fn two_for_one_port(kind: RouteKind) -> Cluster {
    let mut c = cluster();
    for ns in ["team-a", "team-b"] {
        let (s, e) = service(ns, "web", 80, &["10.0.1.1"]);
        c.services.push(s);
        c.endpoints.push(e);
    }
    let (protocol, tls) = match kind {
        RouteKind::Tls => ("TLS", json!({ "mode": "Passthrough" })),
        RouteKind::Tcp => ("TCP", json!(null)),
        _ => ("HTTP", json!(null)),
    };
    for (name, port) in [("one", 9_001), ("two", 9_002)] {
        let l = json!({ "name": name, "port": port, "protocol": protocol, "tls": tls,
            "allowedRoutes": { "namespaces": { "from": "All" } } });
        let l = serde_json::from_value(l).expect("listener");
        c.gateways[0].spec.listeners.push(l);
    }
    for (ns, since, on) in [
        ("team-a", "2026-01-02T00:00:00Z", "two"),
        ("team-b", "2026-05-01T00:00:00Z", "one"),
    ] {
        let spec = json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": on }],
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
        });
        match kind {
            RouteKind::Http => c.http_routes.push(obj(ns, "r", since, spec)),
            RouteKind::Grpc => c.grpc_routes.push(obj(ns, "r", since, spec)),
            RouteKind::Tls => c.tls_routes.push(obj(ns, "r", since, spec)),
            RouteKind::Tcp => c.tcp_routes.push(obj(ns, "r", since, spec)),
            RouteKind::Ingress => unreachable!("has no parents"),
        }
    }
    c
}

/// Whose routes port 9001 has.
fn on_port(t: &Translation) -> BTreeSet<String> {
    let here = |l: &[String]| l.iter().any(|l| l == "p9001");
    let http = t.config.routes.iter().filter(|r| here(&r.listeners));
    let tcp = t.config.tcp_routes.iter().filter(|r| here(&r.listeners));
    http.map(|r| r.tenant.clone())
        .chain(tcp.map(|r| r.tenant.clone()))
        .collect()
}

#[test]
fn an_older_route_changed_later_takes_no_port_without_a_name() {
    use RouteKind::{Grpc, Http, Ingress, Tcp, Tls};
    for kind in [Http, Grpc, Tls, Tcp] {
        let mut c = two_for_one_port(kind);
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(on_port(&t), BTreeSet::from(["team-b".to_owned()]));
        remember(&mut c, &t);
        let section = |c: &mut Cluster, i: usize, to: &str| {
            let parents = match kind {
                Http => &mut c.http_routes[i].spec.parent_refs,
                Grpc => &mut c.grpc_routes[i].spec.parent_refs,
                Tls => &mut c.tls_routes[i].spec.parent_refs,
                Tcp => &mut c.tcp_routes[i].spec.parent_refs,
                Ingress => unreachable!("has no parents"),
            };
            parents[0].section_name = Some(to.into());
        };
        section(&mut c, 0, "one");
        for _ in 0..3 {
            let t = translate(&c, &options());
            valid(&t);
            assert_eq!(on_port(&t), BTreeSet::from(["team-b".to_owned()]));
            assert!(!accepted(&t, kind, "team-a", "r").0, "{kind:?}");
            remember(&mut c, &t);
        }
        // Not while the listener is broken for a round either.
        c.gateways[0].spec.addresses = vec![json!({ "value": "203.0.113.1" })];
        let t = translate(&c, &options());
        assert!(on_port(&t).is_empty());
        remember(&mut c, &t);
        c.gateways[0].spec.addresses.clear();
        let t = translate(&c, &options());
        assert_eq!(on_port(&t), BTreeSet::from(["team-b".to_owned()]));
        remember(&mut c, &t);
        // Once it leaves, the other has the port at once.
        section(&mut c, 1, "two");
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(on_port(&t), BTreeSet::from(["team-a".to_owned()]));
    }
}

#[test]
fn a_match_on_a_shared_port_stays_with_its_route() {
    let path = |p: &str| {
        let m = json!([{ "path": { "type": "PathPrefix", "value": p } }]);
        let rule = json!({ "matches": m, "backendRefs": [{ "name": "web", "port": 80 }] });
        vec![serde_json::from_value(rule).expect("rule")]
    };
    let whose = |t: &Translation, p: &str| {
        let here = |r: &&gc::Route| r.listeners == ["p9001"] && r.path_prefix == p;
        let of: Vec<_> = t.config.routes.iter().filter(here).collect();
        assert!(of.len() < 2);
        of.first().map(|r| r.tenant.clone())
    };
    let mut c = two_for_one_port(RouteKind::Http);
    c.http_routes[0].spec.parent_refs[0].section_name = Some("one".into());
    c.http_routes[0].spec.rules = path("/a");
    c.http_routes[1].spec.rules = path("/b");
    let t = translate(&c, &options());
    assert_eq!(whose(&t, "/a").as_deref(), Some("team-a"));
    assert_eq!(whose(&t, "/b").as_deref(), Some("team-b"));
    remember(&mut c, &t);
    // Both have the port; the older one now wants the other's path too.
    c.http_routes[0].spec.rules = path("/b");
    for _ in 0..3 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(whose(&t, "/b").as_deref(), Some("team-b"));
        let (ok, why) = accepted(&t, RouteKind::Http, "team-a", "r");
        assert!(!ok && why.contains("identical match"), "{why}");
        remember(&mut c, &t);
    }
    // It keeps the path while its route is refused, whatever that says.
    let good = c.http_routes[1].spec.rules.clone();
    let bad = json!({ "filters": [{ "type": "Unknown" }] });
    c.http_routes[1].spec.rules = vec![serde_json::from_value(bad).expect("rule")];
    for _ in 0..3 {
        let t = translate(&c, &options());
        assert_eq!(whose(&t, "/b"), None);
        remember(&mut c, &t);
    }
    c.http_routes[1].spec.rules = good;
    let t = translate(&c, &options());
    assert_eq!(whose(&t, "/b").as_deref(), Some("team-b"));
    remember(&mut c, &t);
    // Another path instead: the first is free in the same round.
    c.http_routes[1].spec.rules = path("/c");
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(whose(&t, "/b").as_deref(), Some("team-a"));
    assert_eq!(whose(&t, "/c").as_deref(), Some("team-b"));
}

#[test]
fn a_shared_certificate_stays_with_those_who_have_it() {
    let mut c = cluster();
    let gateway = |ns: &str, since: &str, port: u16, secret: serde_json::Value| {
        obj(
            ns,
            "own",
            since,
            json!({ "gatewayClassName": "ployrix", "listeners": [
                { "name": "s", "port": port, "protocol": "HTTPS", "hostname": "x.test",
                  "tls": { "certificateRefs": [secret] } }
            ] }),
        )
    };
    let shared = || json!({ "name": "shared", "namespace": "infra" });
    for (ns, name) in [("infra", "shared"), ("team-a", "mine")] {
        let files = CertFiles {
            cert_path: format!("/state/{name}.crt").into(),
            key_path: format!("/state/{name}.key").into(),
        };
        c.secrets.insert((ns.into(), name.into()), files);
    }
    c.grants.push(obj(
        "infra",
        "lend",
        "2026-01-01T00:00:00Z",
        json!({ "from": [
            { "group": GROUP, "kind": "Gateway", "namespace": "team-a" },
            { "group": GROUP, "kind": "Gateway", "namespace": "team-b" }
        ], "to": [{ "group": "", "kind": "Secret" }] }),
    ));
    let since = "2026-01-02T00:00:00Z";
    c.gateways.push(gateway("team-a", since, 8443, shared()));
    let later = "2026-05-01T00:00:00Z";
    c.gateways.push(gateway("team-b", later, 9443, shared()));
    let ports = |t: &Translation| -> Vec<u16> {
        let ports = t.config.listeners.iter().map(|l| l.address.port());
        ports.filter(|p| [8443, 9443].contains(p)).collect()
    };
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(ports(&t), [8443, 9443]);
    remember(&mut c, &t);
    // The older one takes a certificate of its own for the same name.
    let own = gateway("team-a", since, 8443, json!({ "name": "mine" }));
    c.gateways[1] = own;
    for _ in 0..3 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(ports(&t), [9443]);
        remember(&mut c, &t);
    }
    // Its port is still its own, and it is served once the name is free.
    c.gateways.push(obj(
        "team-0",
        "wants",
        "2026-01-01T00:00:00Z",
        json!({ "gatewayClassName": "ployrix",
                "listeners": [{ "name": "s", "port": 8443, "protocol": "TCP" }] }),
    ));
    c.gateways.remove(2);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(ports(&t), [8443]);
    let cert = t.config.certificates.iter().find(|c| c.hosts == ["x.test"]);
    let path = cert.map(|c| c.cert_path.display().to_string());
    assert_eq!(path.as_deref(), Some("/state/mine.crt"));
}

/// The Gateway of `ns` asks for this Secret.
fn asks_for(c: &mut Cluster, ns: &str, secret: serde_json::Value) {
    let g = c.gateways.iter_mut().find(|g| g.meta.namespace == ns);
    let l = &mut g.expect("gateway").spec.listeners[0];
    l.tls = Some(serde_json::from_value(json!({ "certificateRefs": [secret] })).expect("tls"));
}

/// `from` lends its Secrets to Gateways of `to`.
fn lends(from: &str, to: &str) -> Object<ReferenceGrantSpec> {
    let since = "2026-01-01T00:00:00Z";
    let spec = json!({ "from": [{ "group": GROUP, "kind": "Gateway", "namespace": to }],
        "to": [{ "group": "", "kind": "Secret" }] });
    obj(from, "lend", since, spec)
}

fn only(ns: &str) -> BTreeSet<String> {
    BTreeSet::from([ns.to_owned()])
}

#[test]
fn a_grant_that_is_gone_for_a_moment_gives_no_name_away() {
    // `team-b` is served with a Secret of `infra`; `team-a`, older, wants
    // the same name with a certificate of its own.
    let (mut c, has) = two_for_one_name();
    let a = c.gateways.pop().expect("team-a");
    c.serving = Serving::default();
    let files = c.secrets[&("team-b".to_owned(), "own".to_owned())].clone();
    c.secrets.insert(("infra".into(), "lent".into()), files);
    asks_for(
        &mut c,
        "team-b",
        json!({ "name": "lent", "namespace": "infra" }),
    );
    c.grants.push(lends("infra", "team-b"));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(has(&t).0, only("team-b"));
    remember(&mut c, &t);
    c.gateways.push(a);
    // The grant is deleted and made again: nobody has the name meanwhile.
    for (lent, holder) in [
        (true, only("team-b")),
        (false, BTreeSet::new()),
        (false, BTreeSet::new()),
        (true, only("team-b")),
    ] {
        c.grants.clear();
        c.grants.extend(lent.then(|| lends("infra", "team-b")));
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(has(&t).0, holder, "{lent}");
        remember(&mut c, &t);
    }
}

#[test]
fn a_name_is_kept_until_its_listener_lets_go() {
    let (mut c, has) = two_for_one_name();
    let b = c.gateways.remove(1);
    c.serving = Serving::default();
    asks_for(
        &mut c,
        "team-a",
        json!({ "name": "own", "namespace": "team-b" }),
    );
    c.grants.push(lends("team-b", "team-a"));
    let t = translate(&c, &options());
    assert_eq!(has(&t).0, only("team-a"));
    remember(&mut c, &t);
    c.gateways.push(b);
    let round = |c: &mut Cluster| {
        let t = translate(c, &options());
        valid(&t);
        remember(c, &t);
        has(&t).0
    };
    // Without the grant it is not served, nor with a Secret of its own that
    // is not there; the name is nobody else's.
    c.grants.clear();
    assert_eq!(round(&mut c), BTreeSet::new());
    // Not for somebody's route for every host either: the document names it.
    let t = translate(&c, &options());
    assert!(t.config.exclusive_hosts);
    assert_eq!(waiting(&t, "team-a"), ["b.test"]);
    assert_eq!(waiting(&t, "team-b"), [""; 0]);
    asks_for(&mut c, "team-a", json!({ "name": "missing" }));
    assert_eq!(round(&mut c), BTreeSet::new());
    assert_eq!(round(&mut c), BTreeSet::new());
    let of_a = c.gateways.iter_mut().find(|g| g.meta.namespace == "team-a");
    of_a.expect("team-a").spec.listeners[0].hostname = Some("other.test".into());
    assert_eq!(round(&mut c), only("team-b"));
    assert_eq!(round(&mut c), only("team-b"));
    assert_eq!(waiting(&translate(&c, &options()), "team-a"), [""; 0]);
}

#[test]
fn who_waits_for_a_certificate_comes_after_who_is_served() {
    // Both had the name with one Secret; `team-a`, older, then asked for a
    // certificate of its own and waits.
    let (mut c, has) = two_for_one_name();
    c.serving = Serving::default();
    asks_for(
        &mut c,
        "team-a",
        json!({ "name": "own", "namespace": "team-b" }),
    );
    let of_a = c.gateways.last_mut().expect("team-a");
    of_a.spec.listeners[0].port = 9443;
    c.grants.push(lends("team-b", "team-a"));
    let t = translate(&c, &options());
    valid(&t);
    remember(&mut c, &t);
    asks_for(&mut c, "team-a", json!({ "name": "own" }));
    let t = translate(&c, &options());
    remember(&mut c, &t);
    let path = |ns: &str| Some(format!("/state/{ns}.crt"));
    assert_eq!(has(&t).1, path("team-b"));
    // `team-b` renews with another Secret of its own.
    let files = CertFiles {
        cert_path: "/state/new.crt".into(),
        key_path: "/state/new.key".into(),
    };
    c.secrets.insert(("team-b".into(), "new".into()), files);
    asks_for(&mut c, "team-b", json!({ "name": "new" }));
    for _ in 0..3 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(has(&t).1, path("new"));
        remember(&mut c, &t);
    }
    // Then with one that is not there yet: the name waits for it, although
    // `team-a` could be served.
    asks_for(&mut c, "team-b", json!({ "name": "later" }));
    for there in [false, false, true, false, true] {
        let of = ("team-b".to_owned(), "later".to_owned());
        c.secrets.remove(&of);
        if there {
            let files = CertFiles {
                cert_path: "/state/later.crt".into(),
                key_path: "/state/later.key".into(),
            };
            c.secrets.insert(of, files);
        }
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(has(&t).1, path("later").filter(|_| there));
        remember(&mut c, &t);
    }
    // Once it is gone, who waited is served.
    c.gateways.retain(|g| g.meta.namespace != "team-b");
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(has(&t).1, path("team-a"));
}

#[test]
fn a_name_without_a_certificate_waits_for_its_owner_too() {
    let (mut c, has) = two_for_one_name();
    c.serving = Serving::default();
    for g in c.gateways.iter_mut().skip(1) {
        g.spec.listeners[0].protocol = "HTTP".into();
        g.spec.listeners[0].tls = None;
    }
    let a = c.gateways.pop().expect("team-a");
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(has(&t).0, only("team-b"));
    remember(&mut c, &t);
    c.gateways[1].spec.addresses = vec![json!({ "value": "203.0.113.1" })];
    c.gateways.push(a);
    for _ in 0..2 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(has(&t).0, BTreeSet::new());
        remember(&mut c, &t);
    }
    c.gateways[1].spec.addresses.clear();
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(has(&t).0, only("team-b"));
}

/// The certificate the gateway shows for `host`, as its store picks it.
fn shown(t: &Translation, host: &str) -> Option<String> {
    let certs = &t.config.certificates;
    let of = |h: &str| certs.iter().find(|c| c.hosts.iter().any(|x| x == h));
    let wild = host.split_once('.').map(|(_, p)| format!("*.{p}"));
    of(host)
        .or_else(|| of(&wild?))
        .or_else(|| certs.iter().find(|c| c.default))
        .map(|c| c.cert_path.display().to_string())
}

/// A Gateway of `ns` with one HTTPS listener for the routes of all, older
/// than any other.
fn https_gateway(ns: &str, name: &str, port: u16, host: Option<&str>) -> Object<GatewaySpec> {
    let mut l = json!({ "name": "s", "port": port, "protocol": "HTTPS",
        "tls": { "certificateRefs": [{ "name": "tls" }] },
        "allowedRoutes": { "namespaces": { "from": "All" } } });
    if let Some(h) = host {
        l["hostname"] = json!(h);
    }
    let spec = json!({ "gatewayClassName": "ployrix", "listeners": [l] });
    obj(ns, name, "2025-01-01T00:00:00Z", spec)
}

/// Namespaces with a certificate each, `/state/<namespace>.crt`, and a
/// route of `team-b` for `host` on the Gateway of `infra` for `shared`.
fn shared_gateway(shared: Option<&str>, host: &str) -> Cluster {
    let mut c = cluster();
    c.gateways.clear();
    c.http_routes.clear();
    for ns in ["infra", "team-b", "team-x"] {
        let files = CertFiles {
            cert_path: format!("/state/{ns}.crt").into(),
            key_path: format!("/state/{ns}.key").into(),
        };
        c.secrets.insert((ns.into(), "tls".into()), files);
        let (s, e) = service(ns, "web", 80, &["10.0.1.1"]);
        c.services.push(s);
        c.endpoints.push(e);
    }
    let shared = https_gateway("infra", "shared", 8443, shared);
    c.gateways.push(shared);
    c.http_routes.push(route_on("team-b", "r", host, "infra"));
    c
}

/// A route of `ns` for `host` on the shared Gateway of `on`.
fn route_on(ns: &str, name: &str, host: &str, on: &str) -> Object<HttpRouteSpec> {
    let mut spec = simple(&[host], "web");
    spec["parentRefs"] = json!([{ "name": "shared", "namespace": on }]);
    http_route(ns, name, "2026-05-01T00:00:00Z", spec)
}

/// Whether each listener of the Gateway of `ns` with this name is served.
fn all_served(t: &Translation, ns: &str, name: &str) -> bool {
    let g = &t.status.gateways[&(ns.to_owned(), name.to_owned())];
    let mut listeners = g.listeners.iter();
    listeners.all(|l| (l.conditions.iter()).any(|c| c.kind == "Programmed" && c.status))
}

#[test]
fn visitors_see_the_certificate_of_the_listener_they_arrive_at() {
    let (infra, b, x) = ("/state/infra.crt", "/state/team-b.crt", "/state/team-x.crt");
    for shared in [Some("*.example.com"), None] {
        for (ns, host, theirs) in [
            ("team-x", "b.example.com", infra),
            ("team-x", "*.example.com", infra),
            ("team-x", "free.example.com", infra),
            // From its own side a closer one may come.
            ("team-b", "b.example.com", b),
            ("infra", "b.example.com", infra),
        ] {
            let what = format!("{ns} {host} beside {shared:?}");
            if shared == Some(host) {
                continue;
            }
            // Whoever was there first, and however long.
            for first in [true, false] {
                let mut c = shared_gateway(shared, "b.example.com");
                let new = https_gateway(ns, "new", 9443, Some(host));
                let old = c.clone();
                c.gateways.push(new.clone());
                if first {
                    c.gateways.remove(0);
                    c.http_routes.clear();
                    let t = translate(&c, &options());
                    valid(&t);
                    let own = format!("/state/{ns}.crt");
                    assert_eq!(shown(&t, host), Some(own), "{what}");
                    remember(&mut c, &t);
                    c.gateways.clone_from(&old.gateways);
                    c.gateways.push(new);
                    c.http_routes.clone_from(&old.http_routes);
                }
                for _ in 0..2 {
                    let t = translate(&c, &options());
                    valid(&t);
                    assert_eq!(
                        shown(&t, "b.example.com").as_deref(),
                        Some(theirs),
                        "{what}"
                    );
                    assert_eq!(owners(&t, "b.example.com"), only("team-b"), "{what}");
                    // Nobody is refused for it.
                    assert!(all_served(&t, ns, "new"), "{what}");
                    assert!(all_served(&t, "infra", "shared"), "{what}");
                    let free = if host == "b.example.com" { infra } else { x };
                    let free = if ns == "team-x" { free } else { infra };
                    assert_eq!(
                        shown(&t, "free.example.com").as_deref(),
                        Some(free),
                        "{what}"
                    );
                    remember(&mut c, &t);
                }
            }
        }
    }
}

#[test]
fn a_change_of_the_others_shows_no_other_certificate() {
    type Change = fn(&mut Cluster);
    let changes: [(&str, Change); 6] = [
        ("a listener with another name", |c| {
            c.gateways[0].spec.listeners[0].name = "new".into();
        }),
        ("another port", |c| {
            c.gateways[0].spec.listeners[0].port = 8444;
        }),
        ("another host name", |c| {
            c.gateways[0].spec.listeners[0].hostname = None;
        }),
        ("a Secret that is not there", |c| {
            asks_for(c, "infra", json!({ "name": "missing" }));
        }),
        ("no Gateway", |c| {
            c.gateways.remove(0);
        }),
        ("a route with another name", |c| {
            c.http_routes[0].meta.name = "r2".into();
        }),
    ];
    for (what, change) in changes {
        let mut c = shared_gateway(Some("*.example.com"), "b.example.com");
        let new = https_gateway("team-x", "new", 9443, Some("b.example.com"));
        c.gateways.push(new);
        let before = c.clone();
        for step in 0..6 {
            if step == 2 {
                change(&mut c);
            } else if step == 4 {
                c.gateways.clone_from(&before.gateways);
            }
            let t = translate(&c, &options());
            valid(&t);
            if !owners(&t, "b.example.com").is_empty() {
                let theirs = Some("/state/infra.crt".to_owned());
                assert_eq!(shown(&t, "b.example.com"), theirs, "{what} {step}");
            } else {
                assert!([2, 3].contains(&step), "{what} {step}");
            }
            remember(&mut c, &t);
        }
    }
}

#[test]
fn a_route_keeps_no_certificate_from_anybody() {
    let infra = Some("/state/infra.crt".to_owned());
    // `team-x` is served below the platform's wildcard on a listener of its
    // own without a name, and has a route for the name of `team-b` that
    // cannot be served.
    let mut c = shared_gateway(Some("*.example.com"), "b.example.com");
    let mut own = https_gateway("team-x", "shared", 9443, None);
    own.spec.listeners[0].allowed_routes = None;
    c.gateways.push(own);
    c.http_routes
        .push(route_on("team-x", "evil", "evil.example.com", "team-x"));
    let mut dead = route_on("team-x", "dead", "v.example.com", "nobody");
    dead.meta = https_gateway("team-x", "dead", 1, None).meta;
    c.http_routes.push(dead);
    for step in 0..6 {
        match step {
            // The wildcard moves, goes and comes back.
            2 => c.gateways[0].spec.listeners[0].name = "other".into(),
            3 => c.gateways[0].spec.listeners[0].port = 8444,
            4 => c.serving = Serving::default(),
            _ => {}
        }
        let t = translate(&c, &options());
        valid(&t);
        assert!(all_served(&t, "infra", "shared"), "{step}");
        assert_eq!(shown(&t, "b.example.com"), infra, "{step}");
        let theirs = Some("/state/team-x.crt".to_owned());
        assert_eq!(shown(&t, "evil.example.com"), theirs, "{step}");
        remember(&mut c, &t);
    }
    let new = https_gateway("team-b", "own", 9445, Some("v.example.com"));
    c.gateways.push(new);
    let t = translate(&c, &options());
    valid(&t);
    assert!(all_served(&t, "team-b", "own"));
    let theirs = Some("/state/team-b.crt".to_owned());
    assert_eq!(shown(&t, "v.example.com"), theirs);
}

#[test]
fn a_wildcard_route_keeps_its_certificate_for_all_names() {
    for shared in [Some("*.example.com"), None] {
        let mut c = shared_gateway(shared, "*.example.com");
        c.gateways.push(https_gateway(
            "team-x",
            "new",
            9443,
            Some("any.example.com"),
        ));
        c.gateways
            .push(https_gateway("team-x", "wild", 9444, Some("*.example.com")));
        for _ in 0..2 {
            let t = translate(&c, &options());
            valid(&t);
            for h in ["any.example.com", "b.example.com"] {
                let infra = Some("/state/infra.crt".to_owned());
                assert_eq!(shown(&t, h), infra, "{h} beside {shared:?}");
            }
            assert!(all_served(&t, "infra", "shared"), "{shared:?}");
            // Who asked for the name is told.
            let g = &t.status.gateways[&("team-x".to_owned(), "new".to_owned())];
            let is = |c: &&Condition| c.kind == "Programmed";
            let c1 = g.listeners[0]
                .conditions
                .iter()
                .find(is)
                .expect("condition");
            assert!(
                c1.status && c1.message.contains("another namespace"),
                "{c1:?}"
            );
            remember(&mut c, &t);
        }
    }
}

#[test]
fn a_certificate_gets_only_names_it_is_valid_for() {
    // The shared certificate is not valid for the route's name: whoever
    // checks refuses it anyway, and the configuration must not fail.
    let mut c = shared_gateway(None, "b.example.com");
    let new = https_gateway("team-x", "new", 9443, Some("*.example.com"));
    c.gateways.push(new);
    let t = translate(&c, &options());
    valid(&t);
    let told = (
        ("infra".to_owned(), "tls".to_owned()),
        "b.example.com".to_owned(),
    );
    let one = [(told.0.clone(), vec![told.1.clone()])].into();
    assert_eq!(t.told, one);
    let left_out = LeftOut {
        hosts: BTreeSet::from([told]),
        ..Default::default()
    };
    let t = translate_without(&c, &options(), &left_out);
    valid(&t);
    assert!(t.told.is_empty() && all_served(&t, "infra", "shared"));
    // Those it is given beyond what one entry holds go into another.
    let most = gc::bounds::MAX_HOSTS_PER_CERTIFICATE;
    c.http_routes = (0..=most / 16)
        .map(|r| {
            let hosts: Vec<_> = (0..16).map(|i| format!("h{r}-{i}.example.com")).collect();
            let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
            let mut spec = simple(&hosts, "web");
            spec["parentRefs"] = json!([{ "name": "shared", "namespace": "infra" }]);
            http_route("team-b", &format!("r{r}"), "2026-05-01T00:00:00Z", spec)
        })
        .collect();
    let t = translate(&c, &options());
    valid(&t);
    let names: usize = t.told.values().map(Vec::len).sum();
    assert!(names > most, "{names}");
    for h in [
        "h0-0.example.com".to_owned(),
        format!("h{}-15.example.com", most / 16),
    ] {
        assert_eq!(shown(&t, &h).as_deref(), Some("/state/infra.crt"), "{h}");
    }
    for cert in &t.config.certificates {
        let of = &t.cert_secrets[&cert.name];
        assert_eq!(
            cert.cert_path.display().to_string(),
            format!("/state/{}.crt", of.0)
        );
    }
}

#[test]
fn a_status_has_room_for_every_match_a_route_can_have() {
    // 128 matches on four ports, the most the Gateway API allows of the
    // first, and an older route that wants them all.
    let mut c = cluster();
    let (s, e) = service("demo", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    let ports = [9001, 9002, 9003, 9004];
    let listeners: Vec<_> = (ports.iter())
        .map(|p| json!({ "name": format!("p{p}"), "port": p, "protocol": "HTTP" }))
        .collect();
    let since = "2026-01-01T00:00:00Z";
    let spec = json!({ "gatewayClassName": "ployrix", "listeners": listeners });
    c.gateways.push(obj("demo", "many", since, spec));
    let rules: Vec<_> = (0..16)
        .map(|r| {
            let of = |m| json!({ "path": { "type": "Exact", "value": format!("/{r}/{m}") } });
            let matches: Vec<_> = (0..8).map(of).collect();
            json!({ "matches": matches, "backendRefs": [{ "name": "web", "port": 80 }] })
        })
        .collect();
    let spec = json!({ "parentRefs": [{ "name": "many" }], "rules": rules });
    let route = |name: &str, since: &str| http_route("demo", name, since, spec.clone());
    c.http_routes.push(route("new", "2026-05-01T00:00:00Z"));
    let t = translate(&c, &options());
    valid(&t);
    let all = t.config.routes.len();
    assert!(all >= 512, "{all}");
    remember(&mut c, &t);
    c.http_routes.push(route("old", since));
    for _ in 0..2 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(t.config.routes.len(), all);
        let old = t.config.routes.iter().filter(|r| r.id.contains("old"));
        assert_eq!(old.count(), 0);
        remember(&mut c, &t);
    }
}

#[test]
fn a_listener_that_was_never_served_holds_no_name() {
    let (mut c, has) = two_for_one_name();
    // Both are on the shared Gateway; `team-a` also names its own, whose
    // Secret never was there.
    c.serving = Serving::default();
    c.secrets.remove(&("team-a".to_owned(), "own".to_owned()));
    c.gateways.remove(1);
    let shared: ParentRef =
        serde_json::from_value(json!({ "name": "gw", "namespace": "infra" })).expect("parent");
    c.http_routes[0].spec.parent_refs = vec![shared.clone()];
    c.http_routes[1].spec.parent_refs.insert(0, shared);
    let t = translate(&c, &options());
    assert_eq!(has(&t).0, BTreeSet::from(["team-a".to_owned()]));
    remember(&mut c, &t);
    // The shared Gateway shuts it out.
    let only = json!({ "namespaces": { "from": "Selector",
        "selector": { "matchLabels": { "team": "b" } } } });
    for l in &mut c.gateways[0].spec.listeners {
        l.allowed_routes = Some(serde_json::from_value(only.clone()).expect("allowed"));
    }
    let labels = [("team".to_owned(), "b".to_owned())];
    c.namespaces.insert("team-b".into(), labels.into());
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(has(&t).0, BTreeSet::from(["team-b".to_owned()]));
}

#[test]
fn a_listener_that_cannot_be_served_keeps_its_place_among_the_ports() {
    let mut c = cluster();
    c.gateways.push(obj(
        "team-b",
        "late",
        "2026-05-01T00:00:00Z",
        json!({ "gatewayClassName": "ployrix",
                "listeners": [{ "name": "own", "port": 8080, "protocol": "HTTP" }] }),
    ));
    let t = translate(&c, &options());
    remember(&mut c, &t);
    c.gateways[1].spec.addresses = vec![json!({ "value": "203.0.113.1" })];
    let more = (0..MAX_PORTS).map(|i| {
        let l = json!({ "name": format!("l{i}"), "port": 10_000 + i, "protocol": "HTTP" });
        serde_json::from_value(l).expect("listener")
    });
    c.gateways[0].spec.listeners.extend(more);
    for _ in 0..2 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(t.config.listeners.len(), MAX_PORTS - 1);
        remember(&mut c, &t);
    }
    c.gateways[1].spec.addresses.clear();
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(t.config.listeners.len(), MAX_PORTS);
    assert!(t.config.listeners.iter().any(|l| l.name == "p8080"));
}

#[test]
fn an_older_gateway_changed_later_takes_nothing_that_is_served() {
    let mut c = cluster();
    let files = |n: &str| CertFiles {
        cert_path: format!("/state/{n}.crt").into(),
        key_path: format!("/state/{n}.key").into(),
    };
    c.secrets
        .insert(("team-b".into(), "own".into()), files("own"));
    let https = |name: &str, port: u16, host: &str, secret: &str| {
        json!({ "name": name, "port": port, "protocol": "HTTPS", "hostname": host,
                "tls": { "certificateRefs": [{ "name": secret }] } })
    };
    c.gateways.push(obj(
        "team-b",
        "late",
        "2026-05-01T00:00:00Z",
        json!({ "gatewayClassName": "ployrix", "listeners": [
            https("shop", 8443, "b.test", "own"),
            { "name": "plain", "port": 8080, "protocol": "HTTP", "hostname": "b.test" }
        ] }),
    ));
    let before = translate(&c, &options());
    valid(&before);
    // The older one wants every port there is, the other's host name on
    // its ports and, with a certificate of its own, on another.
    let older = &mut c.gateways[0].spec.listeners;
    let mut more = vec![
        https("shop", 8443, "b.test", "wild"),
        https("again", 9443, "b.test", "wild"),
        json!({ "name": "plain", "port": 8080, "protocol": "TCP" }),
    ];
    more.extend(
        (0..MAX_PORTS)
            .map(|i| json!({ "name": format!("l{i}"), "port": 10_000 + i, "protocol": "HTTP" })),
    );
    older.extend(
        more.into_iter()
            .map(|l| serde_json::from_value(l).expect("listener")),
    );
    let served = |t: &Translation| -> Vec<bool> {
        let st = &t.status.gateways[&("team-b".to_owned(), "late".to_owned())];
        let programmed = |c: &Condition| c.kind == "Programmed" && c.status;
        st.listeners
            .iter()
            .map(|l| l.conditions.iter().any(programmed))
            .collect()
    };
    let cert = |t: &Translation| {
        let of = |c: &&gc::Certificate| c.hosts.iter().any(|h| h == "b.test");
        t.config
            .certificates
            .iter()
            .find(of)
            .map(|c| c.cert_path.clone())
    };
    // By age alone it would have them.
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(served(&t), [false, false]);
    remember(&mut c, &before);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(served(&t), [true, true]);
    assert_eq!(cert(&t), Some("/state/own.crt".into()));
    // (One port waits for the certificate of `b.test`.)
    assert_eq!(t.config.listeners.len(), MAX_PORTS - 1);
    // It stays so; what the others are told settles.
    remember(&mut c, &t);
    let second = translate(&c, &options());
    assert_eq!(second.config, t.config);
    remember(&mut c, &second);
    assert_eq!(translate(&c, &options()).status, second.status);
    // A listener that is changed is a new one.
    c.gateways[1].spec.listeners[0].hostname = Some("a.example.com".into());
    c.gateways[1].spec.listeners[0].port = 443;
    remember(&mut c, &t);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(served(&t), [true, true]);
    assert_eq!(cert(&t), Some("/state/infra/wild.crt".into()));
}

#[test]
fn an_older_route_changed_later_takes_no_host_name_that_is_served() {
    let mut c = cluster();
    for ns in ["team-b", "team-c"] {
        let (s, e) = service(ns, "web", 80, &["10.0.1.1"]);
        c.services.push(s);
        c.endpoints.push(e);
    }
    for (ns, since, host) in [
        ("team-c", "2026-02-01T00:00:00Z", "c.example.com"),
        ("team-a", "2026-03-01T00:00:00Z", "a.example.com"),
        ("team-b", "2026-04-01T00:00:00Z", "b.example.com"),
    ] {
        c.http_routes
            .push(http_route(ns, "r", since, simple(&[host], "web")));
    }
    let before = translate(&c, &options());
    valid(&before);
    let owner = |t: &Translation, host: &str| -> BTreeSet<String> {
        let has = |r: &&gc::Route| r.hosts.iter().any(|h| h == host);
        t.config
            .routes
            .iter()
            .filter(has)
            .map(|r| r.tenant.clone())
            .collect()
    };
    let only = |ns: &str| BTreeSet::from([ns.to_owned()]);
    c.http_routes[0].spec.hostnames = vec![
        "c.example.com".into(),
        "*.example.com".into(),
        "A.example.com".into(),
    ];
    c.http_routes[1].spec.hostnames = vec!["a.example.com".into(), "b.example.com".into()];
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(owner(&t, "a.example.com"), only("team-c"));
    remember(&mut c, &before);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(owner(&t, "a.example.com"), only("team-a"));
    assert_eq!(owner(&t, "b.example.com"), only("team-b"));
    assert_eq!(owner(&t, "c.example.com"), only("team-c"));
    assert_eq!(owner(&t, "*.example.com"), BTreeSet::new());
    for ns in ["team-a", "team-b", "team-c"] {
        assert!(accepted(&t, RouteKind::Http, ns, "r").0);
    }
    remember(&mut c, &t);
    let again = translate(&c, &options());
    assert_eq!((&again.config, &again.status), (&t.config, &t.status));
    // Given up, the name is free for the oldest that asks.
    c.http_routes[2].spec.hostnames = vec!["d.example.com".into()];
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(owner(&t, "b.example.com"), only("team-a"));
}

#[test]
fn a_status_has_room_for_the_host_names_it_lists() {
    let hosts: BTreeSet<String> = (0..2000)
        .map(|i| format!("{i:04}.a-long-name.example.com"))
        .collect();
    let message = host_list(&hosts);
    assert!(message.len() < 32_768);
    let read: Vec<String> = listed_hosts(&message).collect();
    assert!(read.len() > 400 && read.iter().all(|h| hosts.contains(h)));
    assert_eq!(listed_hosts("").count(), 0);
}

#[test]
fn endpoints_on_the_gateways_own_addresses_are_never_targets() {
    let mut c = cluster();
    c.endpoints[0].ready = vec!["10.0.9.9".parse().unwrap(), "10.0.0.2".parse().unwrap()];
    c.http_routes.push(http_route(
        "team-a",
        "r",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let targets: Vec<String> = t
        .config
        .upstreams
        .iter()
        .flat_map(|u| u.targets.iter().map(|t| t.address.to_string()))
        .collect();
    assert_eq!(targets, vec!["10.0.0.2:8080".to_owned()]);
}

fn forwarded<'a>(t: &'a Translation, path: &str) -> (&'a gc::Route, &'a gc::Upstream) {
    let r = t
        .config
        .routes
        .iter()
        .find(|r| r.path_prefix == path)
        .unwrap_or_else(|| panic!("no route for {path}"));
    let gc::RouteAction::Forward { upstream, .. } = &r.action else {
        panic!("{path}: {:?}", r.action)
    };
    let u = t.config.upstreams.iter().find(|u| u.id == *upstream);
    (r, u.expect("upstream"))
}

#[test]
fn time_limits_retries_copies_and_cors_are_translated() {
    let mut c = cluster();
    let (s, e) = service("team-a", "next", 80, &["10.0.3.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    let backend = json!([{ "name": "web", "port": 80 }]);
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "http" }],
            "hostnames": ["app.example.com"],
            "rules": [
                { "matches": [{ "path": { "value": "/slow" } }],
                  "timeouts": { "request": "2m", "backendRequest": "90s" },
                  "retry": { "attempts": 2, "codes": [503, 502, 503], "backoff": "100ms" },
                  "backendRefs": backend },
                { "matches": [{ "path": { "value": "/copied" } }],
                  "filters": [{ "type": "RequestMirror", "requestMirror": {
                      "backendRef": { "name": "next", "port": 80 },
                      "fraction": { "numerator": 1, "denominator": 4 } } }],
                  "backendRefs": backend },
                { "matches": [{ "path": { "value": "/lost" } }],
                  "filters": [{ "type": "RequestMirror", "requestMirror": {
                      "backendRef": { "name": "nowhere", "port": 80 } } }],
                  "backendRefs": backend },
                { "matches": [{ "path": { "value": "/api" } }],
                  "filters": [{ "type": "CORS", "cors": {
                      "allowOrigins": ["https://shop.example.com", "https://*.partner.test"],
                      "allowMethods": ["GET", "PUT"], "allowHeaders": ["Authorization"],
                      "exposeHeaders": ["X-Total"], "allowCredentials": true, "maxAge": 100000 } }],
                  "backendRefs": backend }
            ]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "web").0);

    let (slow, u) = forwarded(&t, "/slow");
    assert_eq!(
        (u.timeouts.total_ms, u.timeouts.response_header_ms),
        (120_000, 90_000)
    );
    let retry = slow.retry.as_ref().expect("retry");
    assert_eq!(
        (retry.attempts, retry.statuses.clone(), retry.backoff_ms),
        (3, vec![502, 503], 100)
    );

    let (copied, _) = forwarded(&t, "/copied");
    let m = copied.mirror.as_ref().expect("mirror");
    assert_eq!((m.percent, m.body, m.include_query), (25, true, true));
    let to = t.config.upstreams.iter().find(|u| u.id == m.upstream);
    assert!(
        matches!(&to.expect("mirror upstream").targets[0].address, gc::TargetAddress::Ip(a) if a.ip().to_string() == "10.0.3.1")
    );
    // Copies that have nowhere to go do not stop the requests.
    let (lost, _) = forwarded(&t, "/lost");
    assert!(lost.mirror.is_none());
    assert_eq!(
        resolved(&t, RouteKind::Http, "team-a", "web"),
        (false, "BackendNotFound")
    );

    let cors = forwarded(&t, "/api").0.middlewares.cors.clone();
    let cors = cors.expect("cors");
    assert_eq!(cors.allow_methods, ["GET", "PUT"]);
    assert!(cors.allow_credentials);
    assert_eq!(cors.max_age_seconds, 86_400);
}

#[test]
fn copies_to_another_namespace_need_its_reference_grant() {
    let mut c = cluster();
    let (s, e) = service("team-b", "sink", 80, &["10.0.4.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["app.example.com"],
            "rules": [{ "filters": [{ "type": "RequestMirror", "requestMirror": {
                            "backendRef": { "name": "sink", "namespace": "team-b", "port": 80 } } }],
                        "backendRefs": [{ "name": "web", "port": 80 }] }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(t.config.routes.iter().all(|r| r.mirror.is_none()));
    assert_eq!(
        resolved(&t, RouteKind::Http, "team-a", "web"),
        (false, "RefNotPermitted")
    );
    c.grants.push(obj(
        "team-b",
        "copies",
        "2026-01-01T00:00:00Z",
        json!({
            "from": [{ "group": GROUP, "kind": "HTTPRoute", "namespace": "team-a" }],
            "to": [{ "group": "", "kind": "Service" }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(t.config.routes.iter().all(|r| r.mirror.is_some()));
}

const CA: &str = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n";

fn policy(name: &str, created: &str, spec: serde_json::Value) -> Object<BackendTlsPolicySpec> {
    obj("team-a", name, created, spec)
}

fn to_web(validation: serde_json::Value) -> serde_json::Value {
    json!({ "targetRefs": [{ "group": "", "kind": "Service", "name": "web" }], "validation": validation })
}

fn policy_condition(t: &Translation, name: &str, kind: &str) -> Option<(bool, &'static str)> {
    let p = t
        .status
        .policies
        .get(&("team-a".to_owned(), name.to_owned()))?;
    assert_eq!(p.gateways, vec![("infra".to_owned(), "gw".to_owned())]);
    let c = p.conditions.iter().find(|c| c.kind == kind)?;
    Some((c.status, c.reason))
}

#[test]
fn a_backend_tls_policy_sends_requests_over_checked_tls() {
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    c.authorities
        .insert(("team-a".into(), "authority".into()), CA.into());
    c.backend_tls.push(policy(
        "tls",
        "2026-02-01T00:00:00Z",
        to_web(json!({ "hostname": "web.internal",
            "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "authority" }] })),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let u = &t.config.upstreams[0];
    assert!(u.is_https());
    assert_eq!(u.targets[0].address.to_string(), "https://10.0.0.1:8080");
    let tls = u.tls.as_ref().expect("tls");
    assert_eq!(tls.server_name.as_deref(), Some("web.internal"));
    assert_eq!(tls.ca.as_deref(), Some(CA));
    assert_eq!(u.protocol, gc::UpstreamProtocol::Http1);
    assert_eq!(
        policy_condition(&t, "tls", "Accepted"),
        Some((true, "Accepted"))
    );
    assert_eq!(
        policy_condition(&t, "tls", "ResolvedRefs"),
        Some((true, "ResolvedRefs"))
    );

    // The system's authorities, and HTTP/2 where the Service speaks it.
    c.backend_tls[0] = policy(
        "tls",
        "2026-02-01T00:00:00Z",
        to_web(json!({ "hostname": "web.example.com", "wellKnownCACertificates": "System" })),
    );
    c.services[0].ports[0].app_protocol = Some("kubernetes.io/h2c".into());
    let t = translate(&c, &options());
    valid(&t);
    let u = &t.config.upstreams[0];
    assert_eq!(u.tls.as_ref().and_then(|t| t.ca.clone()), None);
    assert_eq!(u.protocol, gc::UpstreamProtocol::H2);
}

#[test]
fn a_service_whose_tls_policy_cannot_be_followed_is_never_reached_without_tls() {
    let authority = json!([{ "group": "", "kind": "ConfigMap", "name": "authority" }]);
    for (what, validation, condition) in [
        (
            "the ConfigMap is missing",
            json!({ "hostname": "web.internal", "caCertificateRefs": authority }),
            ("ResolvedRefs", "InvalidCACertificateRef"),
        ),
        (
            "authorities from a Secret",
            json!({ "hostname": "web.internal", "caCertificateRefs": [{ "group": "", "kind": "Secret", "name": "x" }] }),
            ("ResolvedRefs", "InvalidKind"),
        ),
        (
            "nobody to trust",
            json!({ "hostname": "web.internal" }),
            ("Accepted", "Invalid"),
        ),
        (
            "both kinds of trust",
            json!({ "hostname": "web.internal", "caCertificateRefs": authority, "wellKnownCACertificates": "System" }),
            ("Accepted", "Invalid"),
        ),
        (
            "no name to check",
            json!({ "wellKnownCACertificates": "System" }),
            ("Accepted", "Invalid"),
        ),
        (
            "other names only",
            json!({ "hostname": "web.internal", "wellKnownCACertificates": "System",
                    "subjectAltNames": [{ "type": "URI", "uri": "spiffe://x/y" }] }),
            ("Accepted", "Invalid"),
        ),
    ] {
        let mut c = cluster();
        c.http_routes.push(http_route(
            "team-a",
            "web",
            "2026-02-01T00:00:00Z",
            simple(&["app.example.com"], "web"),
        ));
        c.backend_tls
            .push(policy("tls", "2026-02-01T00:00:00Z", to_web(validation)));
        let t = translate(&c, &options());
        valid(&t);
        assert!(t.config.upstreams.is_empty(), "{what}");
        assert!(
            t.config.routes.iter().all(|r| r.action
                == gc::RouteAction::Respond {
                    status: 500,
                    body: None
                }),
            "{what}"
        );
        assert_eq!(
            policy_condition(&t, "tls", condition.0),
            Some((false, condition.1)),
            "{what}"
        );
        assert_eq!(
            resolved(&t, RouteKind::Http, "team-a", "web"),
            (false, "InvalidBackendTLSPolicy"),
            "{what}"
        );
    }

    // A name no certificate can be for refuses the route.
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    c.backend_tls.push(policy(
        "tls",
        "2026-02-01T00:00:00Z",
        to_web(json!({ "hostname": "*.internal", "wellKnownCACertificates": "System" })),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(t.config.upstreams.is_empty() && t.config.routes.iter().all(is_closed));
}

#[test]
fn of_two_policies_the_one_for_the_port_counts_then_the_older() {
    let system =
        |host: &str| to_web(json!({ "hostname": host, "wellKnownCACertificates": "System" }));
    let mut c = cluster();
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    let name = |t: &Translation| {
        t.config.upstreams[0]
            .tls
            .as_ref()
            .and_then(|t| t.server_name.clone())
            .expect("name")
    };
    c.backend_tls
        .push(policy("new", "2026-03-01T00:00:00Z", system("new.test")));
    c.backend_tls
        .push(policy("old", "2026-02-01T00:00:00Z", system("old.test")));
    let t = translate(&c, &options());
    assert_eq!(name(&t), "old.test");
    assert_eq!(
        policy_condition(&t, "new", "Accepted"),
        Some((false, "Conflicted"))
    );
    c.backend_tls[0].spec.target_refs[0].section_name = Some("http".into());
    assert_eq!(name(&translate(&c, &options())), "new.test");
    // Another port's, another Service's and another namespace's do not count.
    c.backend_tls[0].spec.target_refs[0].section_name = Some("metrics".into());
    assert_eq!(name(&translate(&c, &options())), "old.test");
    c.backend_tls[1].spec.target_refs[0].name = "api".into();
    c.backend_tls[0].meta.namespace = "team-b".into();
    c.backend_tls[0].spec.target_refs[0].section_name = None;
    let t = translate(&c, &options());
    assert!(!t.config.upstreams[0].is_https());
    assert!(t.status.policies.is_empty());
}

#[test]
fn one_rule_does_not_mix_backends_with_and_without_tls() {
    let mut c = cluster();
    let (s, e) = service("team-a", "plain", 80, &["10.0.5.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    c.backend_tls.push(policy(
        "tls",
        "2026-02-01T00:00:00Z",
        to_web(json!({ "hostname": "web.test", "wellKnownCACertificates": "System" })),
    ));
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-02-01T00:00:00Z",
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["app.example.com"],
            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }, { "name": "plain", "port": 80 }] }]
        }),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let (ok, why) = accepted(&t, RouteKind::Http, "team-a", "web");
    assert!(!ok && why.contains("different TLS settings"), "{why}");
}

/// Client certificates that would not be asked for close the listener or
/// the Gateway instead.
#[test]
fn client_certificates_a_gateway_asks_for_are_not_left_out_silently() {
    let ask = json!({ "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca" }] });
    let mut c = cluster();
    let l = c.gateways[0].spec.listeners[1].tls.as_mut().expect("tls");
    l.frontend_validation = Some(ask.clone());
    let t = translate(&c, &options());
    valid(&t);
    let st = &t.status.gateways[&("infra".to_owned(), "gw".to_owned())];
    let of = |i: usize| {
        (
            st.listeners[i].conditions[0].status,
            st.listeners[i].conditions[0].reason,
        )
    };
    assert_eq!(of(0), (true, "Accepted"));
    assert_eq!(of(1), (false, "UnsupportedValue"));
    assert!(
        t.config
            .listeners
            .iter()
            .all(|l| l.protocol != gc::ListenerProtocol::Https)
    );

    // What another gateway calls it.
    for (options_, taken) in [
        (json!({ "example.com/client-auth": "require" }), false),
        (json!({}), true),
    ] {
        let mut c = cluster();
        let l = c.gateways[0].spec.listeners[1].tls.as_mut().expect("tls");
        l.options = Some(options_);
        let t = translate(&c, &options());
        valid(&t);
        let st = &t.status.gateways[&("infra".to_owned(), "gw".to_owned())];
        assert_eq!(st.listeners[1].conditions[0].status, taken);
    }

    for tls in [
        json!({ "frontend": { "default": { "validation": ask } } }),
        json!({ "backend": { "clientCertificateRef": { "name": "wild" } } }),
    ] {
        let mut c = cluster();
        c.gateways[0].spec.tls = serde_json::from_value(tls).expect("tls");
        let t = translate(&c, &options());
        valid(&t);
        let st = &t.status.gateways[&("infra".to_owned(), "gw".to_owned())];
        assert_eq!(
            (st.conditions[0].status, st.conditions[0].reason),
            (false, "Invalid")
        );
        assert!(t.config.listeners.is_empty());
    }
}

#[test]
fn a_gateway_says_when_policies_cannot_be_read() {
    let mut c = cluster();
    let has = |c: &Cluster| {
        translate(c, &options()).status.gateways[&("infra".to_owned(), "gw".to_owned())]
            .conditions
            .iter()
            .any(|x| x.kind == "ployrix.dev/BackendTLSPolicy" && !x.status)
    };
    assert!(!has(&c));
    c.backend_tls_unread = true;
    assert!(has(&c));
}

/// One namespace cannot use up the memory for everybody's expressions, nor
/// make the gateway refuse the whole configuration.
#[test]
fn a_namespace_has_its_own_part_of_the_memory_for_expressions() {
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.0.9"]);
    c.services.push(s);
    c.endpoints.push(e);
    let regex = |ns: &str, name: &str, at: &str, host: String, value: String| {
        http_route(
            ns,
            name,
            at,
            json!({
                "parentRefs": [{ "name": "gw", "namespace": "infra" }],
                "hostnames": [host],
                "rules": [{ "matches": [{ "path": { "type": "RegularExpression", "value": value } }],
                            "backendRefs": [{ "name": "web", "port": 80 }] }]
            }),
        )
    };
    for i in 0..80 {
        c.http_routes.push(regex(
            "team-a",
            &format!("big{i:02}"),
            "2026-02-01T00:00:00Z",
            format!("a{i}.example.com"),
            format!("/{i}/.*[ab].{{9}}"),
        ));
    }
    c.http_routes.push(regex(
        "team-b",
        "small",
        "2026-03-01T00:00:00Z",
        "b.example.com".into(),
        "/v[0-9]+".into(),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-b", "small").0);
    assert!(accepted(&t, RouteKind::Http, "team-a", "big00").0);
    let kept = t
        .config
        .routes
        .iter()
        .filter(|r| r.tenant == "team-a" && r.path_regex.is_some());
    let used: usize = kept
        .filter_map(|r| r.path_regex.as_deref())
        .map(|x| gc::path_regex::PathRegex::new(x).expect("regex").memory())
        .sum();
    let one = gc::path_regex::PathRegex::new("^(?:/0/.*[ab].{9})$")
        .expect("regex")
        .memory();
    let limit = gc::path_regex::MAX_TABLES / 8;
    assert!(
        80 * one > limit / 8 * 9,
        "the test needs larger expressions: {one}"
    );
    // An eighth more is for the places of routes that are refused.
    let served = t.config.routes.iter().filter(|r| !is_closed(r));
    let served = served.filter(|r| r.tenant == "team-a").count() * one;
    assert!(
        served <= limit && served + 2 * one > limit,
        "{served} of {limit}, {one} each"
    );
    assert!(used <= limit / 8 * 9, "{used} of {limit}");
    // Without room for its expression a place is closed by its beginning.
    let last = t
        .config
        .routes
        .iter()
        .find(|r| r.hosts == ["a79.example.com"]);
    let last = last.expect("closed");
    assert!(is_closed(last));
    assert_eq!(last.path_regex.as_deref(), Some("^/79/"));
    assert!(!accepted(&t, RouteKind::Http, "team-a", "big79").0);
}

/// A small table can take long to build: what one namespace writes counts
/// by that too, and costs the others nothing.
#[test]
fn expressions_that_take_long_have_a_limit_of_their_own() {
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.0.9"]);
    c.services.push(s);
    c.endpoints.push(e);
    let route = |ns: &str, name: &str, created: &str, values: Vec<String>| {
        let header = |(n, x): (usize, &String)| json!({ "name": format!("x-{n}"), "type": "RegularExpression", "value": x });
        let matches: Vec<serde_json::Value> = values
            .chunks(8)
            .map(|v| json!({ "headers": v.iter().enumerate().map(header).collect::<Vec<_>>() }))
            .collect();
        http_route(
            ns,
            name,
            created,
            json!({
                "parentRefs": [{ "name": "gw", "namespace": "infra" }],
                "hostnames": [format!("{name}.example.com")],
                "rules": [{ "matches": matches, "backendRefs": [{ "name": "web", "port": 80 }] }]
            }),
        )
    };
    for r in 0..8 {
        let slow = (0..512).map(|i| format!(".*((a*){{40}}){{40}}x{r}y{i}"));
        c.http_routes.push(route(
            "team-a",
            &format!("slow{r}"),
            &format!("2026-02-0{}T00:00:00Z", r + 1),
            slow.collect(),
        ));
    }
    let usual = |n: usize| (0..n).map(|i| format!("^v{i}[.][0-9]+$")).collect();
    let later = "2026-03-01T00:00:00Z";
    c.http_routes
        .push(route("team-b", "usual", later, usual(800)));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-b", "usual").0);
    // Not even all of the first route's: less than an eighth of them. (4,096
    // take half a minute in a debug build.)
    for r in 0..8 {
        let (_, why) = accepted(&t, RouteKind::Http, "team-a", &format!("slow{r}"));
        assert!(why.contains("not looked at"), "slow{r}: {why}");
    }
}

/// Expressions that are refused, or do not fit, cost as much to look at as
/// those that are taken: what one namespace writes must not hold up the
/// changes of all others.
#[test]
fn little_is_built_for_expressions_that_are_not_taken() {
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.0.9"]);
    c.services.push(s);
    c.endpoints.push(e);
    let route = |ns: &str, name: &str, created: &str, matches: Vec<serde_json::Value>| {
        http_route(
            ns,
            name,
            created,
            json!({
                "parentRefs": [{ "name": "gw", "namespace": "infra" }],
                "hostnames": [format!("{name}.example.com")],
                "rules": [{ "matches": matches, "backendRefs": [{ "name": "web", "port": 80 }] }]
            }),
        )
    };
    let header = |n: usize, x: String| json!({ "name": format!("x-{n}"), "type": "RegularExpression", "value": x });
    // One route: 128 matches of 8 headers, each with a table of its own.
    let many: Vec<serde_json::Value> = (0..128)
        .map(|m| {
            let of = |h| header(h, format!("[ab]*a[ab]{{10}}-{m}-{h}"));
            json!({ "headers": (0..8).map(of).collect::<Vec<_>>() })
        })
        .collect();
    c.http_routes
        .push(route("team-a", "first", "2026-01-15T00:00:00Z", vec![]));
    c.http_routes
        .push(route("team-a", "many", "2026-02-01T00:00:00Z", many));
    // Many routes: each with one that is too large.
    for i in 0..60 {
        let x = header(0, format!("{i}[ab]*a[ab]{{40}}"));
        c.http_routes.push(route(
            "team-a",
            &format!("huge{i:02}"),
            "2026-02-02T00:00:00Z",
            vec![json!({ "headers": [x] })],
        ));
    }
    let small = |ns, name| {
        let x = header(0, "v[0-9]+".into());
        route(
            ns,
            name,
            "2026-03-01T00:00:00Z",
            vec![json!({ "headers": [x] })],
        )
    };
    c.http_routes.push(small("team-b", "small"));
    c.http_routes.push(small("team-a", "late"));
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "first").0);
    assert!(accepted(&t, RouteKind::Http, "team-b", "small").0);
    let why = |name: &str| accepted(&t, RouteKind::Http, "team-a", name).1;
    assert!(why("many").contains("more than 4 MiB"), "{}", why("many"));
    assert!(
        why("huge00").contains("too much memory"),
        "{}",
        why("huge00")
    );
    assert!(why("huge59").contains("not looked at"), "{}", why("huge59"));
    let built = (0..60).filter(|i| why(&format!("huge{i:02}")).contains("too much memory"));
    assert!(built.count() <= 9);
    // The namespace has used up its share: the same answer every time.
    assert!(why("late").contains("not looked at"), "{}", why("late"));
    let again = translate(&c, &options());
    assert_eq!(
        accepted(&again, RouteKind::Http, "team-a", "late").1,
        why("late")
    );
}

/// The time grows with the cluster, not with its square: a namespace with
/// many objects does not keep the changes of the others waiting.
#[test]
fn large_clusters_are_translated_soon() {
    const N: usize = 6_000;
    let mut c = cluster();
    for i in 0..N {
        let host = format!("h{i}.apps.test");
        c.http_routes.push(http_route(
            "team-a",
            &format!("r{i:05}"),
            "2026-01-02T00:00:00Z",
            simple(&[&host], "web"),
        ));
        // Would take the names of others, and is looked at for each.
        let wild: Vec<String> = (0..16).map(|k| format!("*.w{i}-{k}.test")).collect();
        let wild: Vec<&str> = wild.iter().map(String::as_str).collect();
        c.http_routes.push(http_route(
            "team-b",
            &format!("w{i:05}"),
            "2026-01-03T00:00:00Z",
            simple(&wild, "web"),
        ));
        c.gateways.push(obj(
            "team-c",
            &format!("g{i:05}"),
            "2026-01-04T00:00:00Z",
            json!({"gatewayClassName": "ployrix",
                "listeners": [{"name": "x", "port": 80, "protocol": "HTTP"}]}),
        ));
    }
    let began = std::time::Instant::now();
    let t = translate(&c, &options());
    let took = began.elapsed();
    assert!(accepted(&t, RouteKind::Http, "team-a", "r05999").0);
    assert!(took < std::time::Duration::from_secs(40), "{took:?}");
}

/// Who opens every port with a route for every host takes no room from the
/// hosts of others, however many they have.
#[test]
fn many_open_ports_leave_the_routes_of_others() {
    let mut c = cluster();
    let ports: Vec<_> = (0..31)
        .map(|i| json!({ "name": format!("l{i}"), "port": 10_000 + i, "protocol": "HTTP" }))
        .collect();
    c.gateways.push(obj(
        "team-b",
        "many",
        "2026-01-02T00:00:00Z",
        json!({ "gatewayClassName": "ployrix", "listeners": ports }),
    ));
    c.http_routes.push(http_route(
        "team-b",
        "everything",
        "2026-01-02T00:00:00Z",
        json!({ "parentRefs": [{ "name": "many" }], "rules": [{}] }),
    ));
    for i in 0..3_000 {
        let hosts: Vec<String> = (0..16).map(|k| format!("h{i}-{k}.apps.test")).collect();
        let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
        c.http_routes.push(http_route(
            "team-a",
            &format!("r{i:05}"),
            "2026-01-03T00:00:00Z",
            simple(&hosts, "web"),
        ));
    }
    let t = translate(&c, &options());
    valid(&t);
    for r in &c.http_routes {
        let of = (RouteKind::Http, &*r.meta.namespace, &*r.meta.name);
        let (accepted, why) = accepted(&t, of.0, of.1, of.2);
        assert!(accepted, "{}: {why}", r.meta.name);
    }
}

/// Who may write the statuses of routes can say that a route has a name no
/// route may have: the others are served all the same.
#[test]
fn a_status_that_names_what_no_route_may_have_blocks_nobody() {
    let mut c = cluster();
    let names = ["*.test", "a..test", "-.test", "fine.test"];
    let mut spec = simple(&names, "web");
    spec["rules"][0]["filters"] = json!([{ "type": "ExtensionRef",
        "extensionRef": { "group": "example.test", "kind": "Unknown", "name": "x" } }]);
    c.http_routes
        .push(http_route("team-b", "odd", "2026-02-01T00:00:00Z", spec));
    c.http_routes.push(http_route(
        "team-a",
        "app",
        "2026-02-02T00:00:00Z",
        simple(&["app.test"], "web"),
    ));
    let of = ("HTTPRoute", "team-b".to_owned(), "odd".to_owned());
    let had = names.iter().map(|h| (*h).to_owned()).collect();
    c.serving.routes.insert(of, had);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(owners(&t, "app.test"), only("team-a"));
    let closed: Vec<_> = t.config.routes.iter().filter(|r| is_closed(r)).collect();
    assert!(!closed.is_empty() && closed.iter().all(|r| r.hosts == ["fine.test"]));
}

/// The manifest names the image released with this version.
#[test]
fn the_manifest_names_the_image_of_this_version() {
    let manifest = include_str!("../../../deploy/kubernetes/ployrix-gateway.yaml");
    let images: Vec<&str> = (manifest.lines())
        .filter_map(|l| l.trim().strip_prefix("image: "))
        .collect();
    let want = concat!(
        "ghcr.io/ployrix/gateway:",
        env!("CARGO_PKG_VERSION"),
        "-kubernetes"
    );
    assert_eq!(images, [want]);
}

/// The place of a route that is refused answers 500, as the Gateway API has
/// it for what cannot be configured: it is not to be reached through another
/// route of the host.
#[test]
fn the_places_of_refused_routes_are_closed() {
    let unknown = json!([{ "type": "ExtensionRef",
        "extensionRef": { "group": "example.test", "kind": "Auth", "name": "x" } }]);
    let closed = |matches: serde_json::Value| {
        let mut c = cluster();
        let mut spec = simple(&["app.example.com"], "web");
        c.http_routes.push(http_route(
            "team-a",
            "site",
            "2026-02-01T00:00:00Z",
            spec.clone(),
        ));
        spec["rules"][0]["filters"] = unknown.clone();
        spec["rules"][0]["matches"] = matches;
        c.http_routes
            .push(http_route("team-a", "admin", "2026-02-02T00:00:00Z", spec));
        let t = translate(&c, &options());
        valid(&t);
        assert!(accepted(&t, RouteKind::Http, "team-a", "site").0);
        assert!(!accepted(&t, RouteKind::Http, "team-a", "admin").0);
        let mut shut: Vec<String> = (t.config.routes.iter())
            .filter(|r| is_closed(r) && r.listeners == ["p80"])
            .map(|r| {
                assert_eq!(r.hosts, ["app.example.com"]);
                let path = r
                    .path_regex
                    .clone()
                    .unwrap_or_else(|| r.path_prefix.clone());
                format!("{path} {} {}", r.headers.len(), r.query.len())
            })
            .collect();
        shut.sort();
        shut
    };
    let path = |kind: &str, value: &str| json!({ "path": { "type": kind, "value": value } });
    assert_eq!(
        closed(json!([path("PathPrefix", "/admin")])),
        ["/admin 0 0"]
    );
    // What cannot be read is closed by its beginning, the rest as it is.
    assert_eq!(
        closed(json!([
            path("RegularExpression", "/adm(in"),
            path("Exact", "/keys"),
            path("Unknown", "/new"),
        ])),
        ["/keys 0 0", "^/adm 0 0", "^/new 0 0"]
    );
    // One that cannot be written down by what comes nearest.
    let long = format!("/{}", "a".repeat(3_000));
    assert_eq!(
        closed(json!([
            path("PathPrefix", "/caf\u{e9}"),
            path("PathPrefix", "/old%20files"),
            path("PathPrefix", "/a b.c"),
            path("Exact", &long),
            path("RegularExpression", "/(one|two)/.*"),
        ])),
        [
            "^/a b\\.c 0 0".to_owned(),
            format!("^/{} 0 0", "a".repeat(199)),
            "^/caf\u{e9} 0 0".to_owned(),
            "^/old 0 0".to_owned(),
            "^(?:/(one|two)/.*)$ 0 0".to_owned(),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
    let many = |n: usize| -> Vec<_> {
        let one = |i| json!({ "name": format!("x-{i}"), "value": "1" });
        (0..n).map(one).collect()
    };
    let under = |more: serde_json::Value| {
        let mut m = path("PathPrefix", "/admin");
        m.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        closed(json!([m]))
    };
    assert_eq!(under(json!({ "headers": many(9) })), ["/admin 8 0"]);
    assert_eq!(under(json!({ "queryParams": many(9) })), ["/admin 0 8"]);
    let value = "v".repeat(4_000);
    assert_eq!(
        under(json!({ "headers": [{ "name": "x-a", "value": value }] })),
        ["/admin 1 0"]
    );
    // A header whose value cannot be read closes the place for requests that
    // have it; with nothing left of the conditions the host stays open.
    let header = json!([{ "name": "x-a", "type": "RegularExpression", "value": "(" },
                        { "name": "x-b", "value": "1" }]);
    assert_eq!(
        closed(json!([{ "path": { "value": "/admin" }, "headers": header }])),
        ["/admin 2 0"]
    );
    let odd = json!([{ "name": "x-a", "type": "RegularExpression", "value": "(" }]);
    assert_eq!(closed(json!([{ "headers": odd }])), ["/ 1 0"]);
    assert_eq!(closed(json!([{ "queryParams": odd }])), [""; 0]);
    let own = json!([{ "name": "Upgrade", "value": "websocket" }]);
    assert_eq!(closed(json!([{ "headers": own }])), [""; 0]);

    // The same for gRPC.
    let mut c = cluster();
    let grpc = |filters: &serde_json::Value, matches: serde_json::Value| {
        json!({
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["rpc.example.com"],
            "rules": [{ "matches": matches, "filters": filters,
                        "backendRefs": [{ "name": "web", "port": 80 }] }]
        })
    };
    let method = json!([{ "method": { "service": "shop.Admin", "method": "Drop" } },
                        { "method": { "type": "RegularExpression", "service": "ops.(" } }]);
    c.grpc_routes.push(obj(
        "team-a",
        "all",
        "2026-02-01T00:00:00Z",
        grpc(&json!([]), json!([])),
    ));
    c.grpc_routes.push(obj(
        "team-a",
        "admin",
        "2026-02-02T00:00:00Z",
        grpc(&unknown, method),
    ));
    let t = translate(&c, &options());
    valid(&t);
    let mut shut: Vec<String> = (t.config.routes.iter())
        .filter(|r| is_closed(r) && r.listeners == ["p80"])
        .map(|r| {
            r.path_regex
                .clone()
                .unwrap_or_else(|| r.path_prefix.clone())
        })
        .collect();
    shut.sort();
    assert_eq!(shut, ["/shop.Admin/Drop", "^/ops"]);
}

/// When there is no room to close all places of a refused route, its hosts
/// answer nothing else of the namespace.
#[test]
fn without_room_for_closed_places_the_host_is_shut() {
    let mut c = cluster();
    let (s, e) = service("team-b", "web", 80, &["10.0.0.9"]);
    c.services.push(s);
    c.endpoints.push(e);
    let mut many = simple(&["app.example.com"], "web");
    let matches = |from: usize, n: usize| -> serde_json::Value {
        (from..from + n)
            .map(|i| json!({ "path": { "value": format!("/p{i}") } }))
            .collect()
    };
    let part = gc::bounds::MAX_ROUTES / 4;
    // Full by half (two listeners).
    many["rules"][0]["matches"] = matches(0, part / 2 - 10);
    let route = |ns: &str, name: &str, at: &str, spec| http_route(ns, name, at, spec);
    c.http_routes.push(route(
        "team-a",
        "many",
        "2026-02-01T00:00:00Z",
        many.clone(),
    ));
    let site = simple(&["shop.example.com"], "web");
    c.http_routes.push(route(
        "team-a",
        "site",
        "2026-02-02T00:00:00Z",
        site.clone(),
    ));
    many["hostnames"] = json!(["shop.example.com"]);
    many["rules"][0]["matches"] = matches(0, part / 8);
    c.http_routes
        .push(route("team-a", "more", "2026-02-03T00:00:00Z", many));
    c.http_routes.push(route(
        "team-b",
        "web",
        "2026-02-04T00:00:00Z",
        simple(&["b.example.com"], "web"),
    ));
    let t = translate(&c, &options());
    valid(&t);
    assert!(!accepted(&t, RouteKind::Http, "team-a", "more").0);
    let of = |host: &str| -> Vec<&gc::Route> {
        let has = |r: &&gc::Route| r.hosts.iter().any(|h| h == host);
        t.config.routes.iter().filter(has).collect()
    };
    let shop = of("shop.example.com");
    assert_eq!(shop.len(), 1);
    assert_eq!(shop[0].listeners.len(), 2, "on each listener");
    assert!(shop.iter().all(|r| is_closed(r) && r.path_prefix == "/"));
    assert!(of("app.example.com").iter().any(|r| !is_closed(r)));
    assert!(of("b.example.com").iter().all(|r| !is_closed(r)));
}
