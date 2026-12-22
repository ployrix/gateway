use crate::model::*;
use crate::translate::*;
use ployrix_gateway_config as gc;
use serde_json::json;
use std::collections::BTreeSet;
use std::net::IpAddr;

const CONTROLLER: &str = "ployrix.dev/gateway";

fn options() -> Options {
    Options {
        controller_name: CONTROLLER.into(),
        bind: "0.0.0.0".parse().unwrap(),
        template: serde_json::from_value(json!({ "version": gc::SCHEMA_VERSION })).unwrap(),
        reserved_ports: [9901].into(),
        own_ips: vec!["10.0.9.9".parse().unwrap()],
    }
}

fn obj<S: serde::de::DeserializeOwned>(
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

fn service(ns: &str, name: &str, port: u16, ips: &[&str]) -> (Service, EndpointSlice) {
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
fn cluster() -> Cluster {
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

fn http_route(
    ns: &str,
    name: &str,
    created: &str,
    spec: serde_json::Value,
) -> Object<HttpRouteSpec> {
    obj(ns, name, created, spec)
}

fn simple(hosts: &[&str], backend: &str) -> serde_json::Value {
    json!({
        "parentRefs": [{ "name": "gw", "namespace": "infra" }],
        "hostnames": hosts,
        "rules": [{ "backendRefs": [{ "name": backend, "port": 80 }] }]
    })
}

fn accepted(t: &Translation, kind: RouteKind, ns: &str, name: &str) -> (bool, String) {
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

fn valid(t: &Translation) {
    if let Err(e) = t.config.validate() {
        panic!(
            "{e:?}\n{}",
            serde_json::to_string_pretty(&t.config).unwrap()
        );
    }
}

fn gateway_status(t: &Translation) -> &GatewayStatus {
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
            value: "2".into()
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
            .get("x-served-by")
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

    assert_eq!(
        by_path("/old").action,
        gc::RouteAction::RedirectHttps { status: 301 }
    );
    let moved = by_path("/moved");
    let r = moved.middlewares.redirect.as_ref().unwrap();
    assert_eq!(r.to, "https://new.example.com");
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
fn unsupported_features_refuse_the_whole_route() {
    let backend = json!([{ "name": "web", "port": 80 }]);
    for (what, rule) in [
        (
            "query",
            json!({ "matches": [{ "queryParams": [{ "type": "RegularExpression", "name": "a", "value": "b" }] }], "backendRefs": backend }),
        ),
        (
            "regex",
            json!({ "matches": [{ "path": { "type": "RegularExpression", "value": "/a.*" } }], "backendRefs": backend }),
        ),
        (
            "mirror",
            json!({ "filters": [{ "type": "RequestMirror" }], "backendRefs": backend }),
        ),
        (
            "host rewrite",
            json!({ "filters": [{ "type": "URLRewrite", "urlRewrite": { "hostname": "x.test" } }], "backendRefs": backend }),
        ),
        (
            "timeouts",
            json!({ "timeouts": { "request": "5s" }, "backendRefs": backend }),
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
        assert!(
            t.config.routes.is_empty(),
            "{what}: nothing of the route is kept"
        );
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
    let bad = BTreeSet::from([full.cert_secrets[name].clone()]);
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
    // Without a foreign catch-all there is nothing to fence.
    let t = translate(&c, &options());
    assert!(!t.config.routes.iter().any(|r| r.id.starts_with("fence")));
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
    let fence: Vec<_> = t
        .config
        .routes
        .iter()
        .filter(|r| r.hosts.iter().any(|h| h == "app.example.com") && r.priority == i32::MIN)
        .collect();
    // app.example.com on port 80 answers 404 below its own routes (and so
    // HTTP-01 for it never reaches team-b), team-b still gets other hosts.
    assert_eq!(fence.len(), 1, "{fence:#?}");
    assert_eq!(fence[0].listeners, vec!["p80".to_owned()]);
    assert_eq!(fence[0].path_prefix, "/");
    assert_eq!(fence[0].tenant, "team-a");
    assert_eq!(
        fence[0].action,
        gc::RouteAction::Respond {
            status: 404,
            body: None
        }
    );
    assert!(
        t.config
            .routes
            .iter()
            .any(|r| r.tenant == "team-b" && r.hosts == vec!["*".to_owned()])
    );

    // A catch-all of the owner itself keeps the Gateway API fall-through.
    let mut c2 = cluster();
    c2.http_routes = c.http_routes.clone();
    c2.http_routes[1].meta.namespace = "team-a".into();
    let t = translate(&c2, &options());
    valid(&t);
    assert!(!t.config.routes.iter().any(|r| r.priority == i32::MIN));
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
