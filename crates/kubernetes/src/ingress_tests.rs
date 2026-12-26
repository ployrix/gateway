use crate::model::*;
use crate::tests::*;
use crate::translate::*;
use ployrix_gateway_config as gc;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const NGINX: &str = "nginx.ingress.kubernetes.io/";

fn ingress(ns: &str, name: &str, created: &str, set: &[(&str, &str)], spec: Value) -> Ingress {
    let mut spec: IngressSpec = serde_json::from_value(spec).unwrap();
    spec.ingress_class_name.get_or_insert("ployrix".into());
    Ingress {
        meta: Meta {
            namespace: ns.into(),
            name: name.into(),
            created: created.into(),
            generation: 1,
        },
        annotations: set
            .iter()
            .map(|(k, v)| {
                let own = k.contains('/').then(|| (*k).to_owned());
                (own.unwrap_or_else(|| format!("{NGINX}{k}")), (*v).into())
            })
            .collect(),
        spec,
    }
}

fn class(name: &str, controller: &str) -> Object<IngressClassSpec> {
    let spec = json!({ "controller": controller });
    obj("", name, "2026-01-01T00:00:00Z", spec)
}

/// `cluster()` without its Gateway, and an IngressClass.
fn bare() -> Cluster {
    let mut c = cluster();
    c.gateways.clear();
    c.secrets.clear();
    c.ingress_classes
        .push(class("ployrix", "ployrix.dev/gateway"));
    c
}

fn secret(c: &mut Cluster, ns: &str, name: &str) {
    c.secrets.insert(
        (ns.into(), name.into()),
        CertFiles {
            cert_path: format!("/state/{ns}/{name}.crt").into(),
            key_path: format!("/state/{ns}/{name}.key").into(),
        },
    );
}

fn to(service: &str) -> Value {
    json!({ "service": { "name": service, "port": { "number": 80 } } })
}

fn rule(host: &str, paths: &[(&str, &str)]) -> Value {
    let paths: Vec<_> = (paths.iter())
        .map(|(kind, path)| json!({ "path": path, "pathType": kind, "backend": to("web") }))
        .collect();
    json!({ "host": host, "http": { "paths": paths } })
}

fn add(c: &mut Cluster, name: &str, set: &[(&str, &str)], spec: Value) {
    let i = ingress("team-a", name, "2026-02-01T00:00:00Z", set, spec);
    c.ingresses.push(i);
}

fn status<'a>(t: &'a Translation, ns: &str, name: &str) -> &'a IngressStatus {
    &t.status.ingresses[&(ns.to_owned(), name.to_owned())]
}

/// One Ingress with one rule for `a.test`, translated.
fn one(set: &[(&str, &str)], paths: &[(&str, &str)]) -> Translation {
    let mut c = bare();
    add(
        &mut c,
        "web",
        set,
        json!({ "rules": [rule("a.test", paths)] }),
    );
    let t = translate(&c, &options());
    valid(&t);
    t
}

/// Why it is not served.
fn refused(set: &[(&str, &str)]) -> String {
    let t = one(set, &[("Prefix", "/")]);
    let st = status(&t, "team-a", "web");
    assert!(!st.served, "{set:?}");
    // Its place is closed, but for a second version of another's.
    let canary = set.iter().any(|(name, _)| *name == "canary");
    let want: &[&str] = if canary {
        &[]
    } else {
        &["p80 a.test / -> 503"]
    };
    assert_eq!(plan(&t), want, "{set:?}");
    assert_eq!(st.problems.len(), 1, "{:?}", st.problems);
    st.problems[0].clone()
}

/// What each route does, as `p80 a.test /x -> web`.
fn plan(t: &Translation) -> Vec<String> {
    let mut out: Vec<String> = (t.config.routes.iter())
        .map(|r| {
            let action = match (&r.middlewares.redirect, &r.action) {
                (Some(to), _) => format!("{} {}", to.status.unwrap_or(301), to.to),
                (None, gc::RouteAction::Forward { upstream, .. }) => {
                    let u = t.config.upstreams.iter().find(|u| u.id == *upstream);
                    let u = u.expect("upstream");
                    let first = u.targets.first().expect("target");
                    format!("to {}", first.address)
                }
                (None, gc::RouteAction::Respond { status, .. }) => status.to_string(),
                (None, gc::RouteAction::RedirectHttps { status: 308 }) => "https".into(),
                (None, other) => format!("{other:?}"),
            };
            let exact = if r.path_exact { "=" } else { "" };
            let path = r.path_regex.clone().map(|x| format!("~{x}"));
            let path = path.unwrap_or_else(|| format!("{exact}{}", r.path_prefix));
            format!(
                "{} {} {path} -> {action}",
                r.listeners.join("+"),
                r.hosts.join("+")
            )
        })
        .collect();
    out.sort();
    out
}

fn ports(t: &Translation) -> Vec<String> {
    t.config.listeners.iter().map(|l| l.name.clone()).collect()
}

#[test]
fn an_ingress_is_served_on_port_80_without_any_gateway() {
    let t = one(
        &[],
        &[("Prefix", "/api/"), ("Exact", "/x/"), ("Prefix", "/")],
    );
    let st = status(&t, "team-a", "web");
    assert!(st.served && st.problems.is_empty(), "{st:?}");
    assert_eq!(
        plan(&t),
        [
            "p80 a.test / -> to 10.0.0.1:8080",
            "p80 a.test /api -> to 10.0.0.1:8080",
            "p80 a.test =/x/ -> to 10.0.0.1:8080",
        ]
    );
    assert_eq!(ports(&t), ["p80"]);
    let st = status(&t, "team-a", "web");
    assert!(st.served && st.problems.is_empty(), "{st:?}");
    assert_eq!(st.has, ["a.test"]);
}

#[test]
fn only_ingresses_of_a_class_of_ours_are_served() {
    let mut c = bare();
    c.ingress_classes
        .push(class("nginx", "k8s.io/ingress-nginx"));
    let spec = |class: Option<&str>| {
        let mut s = json!({ "rules": [rule("a.test", &[("Prefix", "/")])] });
        if let Some(class) = class {
            s["ingressClassName"] = json!(class);
        }
        s
    };
    let named = |c: &mut Cluster, class: Option<&str>, old: Option<&str>| {
        c.ingresses.clear();
        let set: Vec<_> = (old.map(|o| ("kubernetes.io/ingress.class", o)))
            .into_iter()
            .collect();
        add(c, "web", &set, spec(None));
        c.ingresses[0].spec.ingress_class_name = class.map(str::to_owned);
        let t = translate(c, &options());
        valid(&t);
        let served = t.config.routes.iter().any(|r| !is_closed(r));
        (!t.status.ingresses.is_empty(), served)
    };
    assert_eq!(named(&mut c, Some("ployrix"), None), (true, true));
    assert_eq!(named(&mut c, None, Some("ployrix")), (true, true));
    for (class, old) in [
        (Some("nginx"), None),
        (Some("nginx"), Some("ployrix")),
        (Some("gone"), None),
        (None, Some("nginx")),
        (None, None),
    ] {
        assert_eq!(
            named(&mut c, class, old),
            (false, false),
            "{class:?} {old:?}"
        );
    }
    c.ingress_classes[0].spec.parameters = Some(json!({ "kind": "X", "name": "x" }));
    assert_eq!(named(&mut c, Some("ployrix"), None), (true, false));
}

#[test]
fn a_host_with_a_certificate_is_led_to_https() {
    let mut c = bare();
    secret(&mut c, "team-a", "cert");
    let spec = json!({
        "tls": [{ "hosts": ["A.test"], "secretName": "cert" }],
        "rules": [
            rule("a.test", &[("Prefix", "/"), ("Exact", "/.well-known/acme-challenge/x")]),
            rule("b.test", &[("Prefix", "/")]),
        ]
    });
    add(&mut c, "web", &[], spec.clone());
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        plan(&t),
        [
            "p443 a.test / -> to 10.0.0.1:8080",
            "p443 a.test =/.well-known/acme-challenge/x -> to 10.0.0.1:8080",
            "p80 a.test / -> https",
            "p80 a.test =/.well-known/acme-challenge/x -> to 10.0.0.1:8080",
            "p80 b.test / -> to 10.0.0.1:8080",
        ]
    );
    let cert = &t.config.certificates[..];
    assert_eq!(cert.len(), 1);
    assert_eq!(
        (cert[0].hosts.as_slice(), cert[0].default),
        (&["a.test".to_owned()][..], false)
    );

    // Without the certificate it is not open over HTTP either.
    c.secrets.clear();
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(ports(&t), ["p80"]);
    assert!(plan(&t).contains(&"p80 a.test / -> https".to_owned()));
    let st = status(&t, "team-a", "web");
    assert!(st.served);
    assert!(
        st.problems[0].contains("Secret team-a/cert is missing"),
        "{:?}",
        st.problems
    );

    // With the redirect off both are served.
    secret(&mut c, "team-a", "cert");
    c.ingresses.clear();
    add(&mut c, "web", &[("ssl-redirect", "false")], spec);
    let t = translate(&c, &options());
    valid(&t);
    assert!(
        plan(&t).iter().all(|r| r.ends_with(":8080")),
        "{:?}",
        plan(&t)
    );
    assert_eq!(ports(&t), ["p80", "p443"]);
}

#[test]
fn the_ingresses_of_a_namespace_share_the_certificate_of_a_host() {
    let mut c = bare();
    secret(&mut c, "team-a", "cert");
    let tls = json!([{ "secretName": "cert" }]);
    add(
        &mut c,
        "site",
        &[],
        json!({ "tls": tls, "rules": [rule("a.test", &[("Prefix", "/")])] }),
    );
    add(
        &mut c,
        "api",
        &[],
        json!({ "rules": [rule("a.test", &[("Prefix", "/api")])] }),
    );
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        plan(&t),
        [
            "p443 a.test / -> to 10.0.0.1:8080",
            "p443 a.test /api -> to 10.0.0.1:8080",
            "p80 a.test / -> https",
            "p80 a.test /api -> https",
        ]
    );
    // Not those of another one, whose host it is not either.
    let i = ingress(
        "team-b",
        "api",
        "2026-02-02T00:00:00Z",
        &[],
        json!({ "rules": [rule("a.test", &[("Prefix", "/b")])] }),
    );
    c.ingresses.push(i);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(owners(&t, "a.test"), BTreeSet::from(["team-a".to_owned()]));
    let st = status(&t, "team-b", "api");
    assert!(!st.served);
    assert_eq!(
        st.problems,
        ["host 'a.test' belongs to routes in another namespace"]
    );
}

#[test]
fn a_gateways_certificate_is_lent_to_the_namespaces_it_allows() {
    let mut c = cluster();
    c.ingress_classes
        .push(class("ployrix", "ployrix.dev/gateway"));
    let spec = json!({
        "tls": [{ "hosts": ["app.example.com"] }],
        "rules": [rule("app.example.com", &[("Prefix", "/")])]
    });
    add(&mut c, "web", &[], spec);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        plan(&t),
        [
            "p443 app.example.com / -> to 10.0.0.1:8080",
            "p80 app.example.com / -> https",
        ]
    );
    assert_eq!(status(&t, "team-a", "web").problems, [""; 0]);
    c.gateways[0].spec.listeners[1].allowed_routes = None;
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t), ["p80 app.example.com / -> https"]);
    let st = status(&t, "team-a", "web");
    assert!(
        st.problems[0].contains("allowedRoutes") && st.problems[0].contains("port 443"),
        "{st:?}"
    );
}

#[test]
fn a_default_backend_takes_what_no_rule_does() {
    let mut c = bare();
    add(
        &mut c,
        "web",
        &[],
        json!({ "defaultBackend": to("web"), "rules": [
            rule("a.test", &[("Prefix", "/api")]), { "host": "b.test" }] }),
    );
    let t = translate(&c, &options());
    valid(&t);
    let all = plan(&t);
    let mut hosts: Vec<&str> = (t.config.routes.iter())
        .filter(|r| r.path_prefix == "/")
        .flat_map(|r| r.hosts.iter().map(String::as_str))
        .collect();
    hosts.sort_unstable();
    assert_eq!(hosts, ["*", "a.test", "b.test"], "{all:?}");
    assert!(all.contains(&"p80 a.test /api -> to 10.0.0.1:8080".to_owned()));

    // For every name over HTTPS it needs a certificate for every name.
    c.ingresses.clear();
    secret(&mut c, "team-a", "cert");
    let tls = json!([{ "secretName": "cert" }]);
    add(
        &mut c,
        "web",
        &[],
        json!({ "defaultBackend": to("web"), "tls": tls }),
    );
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t), ["p80 * / -> https"]);
    assert!(t.config.certificates.is_empty());
    assert!(status(&t, "team-a", "web").problems[0].contains("default certificate"));
}

#[test]
fn a_service_that_is_not_there_answers_503() {
    let mut c = bare();
    let mut spec = json!({ "rules": [rule("a.test", &[("Prefix", "/")])] });
    let port = |spec: &mut Value, name: &str, port: Value| {
        spec["rules"][0]["http"]["paths"][0]["backend"] =
            json!({ "service": { "name": name, "port": port } });
    };
    let asked = |c: &mut Cluster, spec: &Value| {
        c.ingresses.clear();
        add(c, "web", &[], spec.clone());
        let t = translate(c, &options());
        valid(&t);
        (plan(&t), status(&t, "team-a", "web").problems.join("; "))
    };
    port(&mut spec, "web", json!({ "name": "http" }));
    assert_eq!(
        asked(&mut c, &spec),
        (
            vec!["p80 a.test / -> to 10.0.0.1:8080".to_owned()],
            String::new()
        )
    );
    for (name, on) in [
        ("web", json!({ "name": "admin" })),
        ("web", json!({ "number": 81 })),
        ("gone", json!({ "number": 80 })),
        ("gone", json!({ "name": "http" })),
    ] {
        port(&mut spec, name, on);
        let (plan, problems) = asked(&mut c, &spec);
        assert_eq!(plan, ["p80 a.test / -> 503"], "{name}");
        assert!(problems.contains(&format!("team-a/{name}")), "{problems}");
    }
    spec["rules"][0]["http"]["paths"][0]["backend"] =
        json!({ "resource": { "apiGroup": "x", "kind": "Bucket", "name": "b" } });
    let (plan, problems) = asked(&mut c, &spec);
    assert_eq!(plan, ["p80 a.test / -> 503"]);
    assert!(problems.contains("resource"));
}

#[test]
fn rewrites_work_as_with_nginx() {
    let of = |set: &[(&str, &str)], path: (&str, &str)| {
        let t = one(set, &[path]);
        let r = &t.config.routes[0];
        let gc::RouteAction::Forward { rewrite, .. } = &r.action else {
            panic!("{:?}", status(&t, "team-a", "web"));
        };
        (r.path_regex.clone(), rewrite.clone())
    };
    let replaced = |regex: &str, with: &str| {
        Some(gc::PathRewrite::ReplaceRegex {
            regex: regex.into(),
            with: with.into(),
        })
    };
    let whole = |path: &str| Some(gc::PathRewrite::Replace { path: path.into() });
    let any = "ImplementationSpecific";
    assert_eq!(
        of(
            &[("rewrite-target", "/$2"), ("use-regex", "true")],
            (any, "/api(/|$)(.*)")
        ),
        (
            Some("(?i)^(?:/api(/|$)(.*))".into()),
            replaced("(?i)^(?:/api(/|$)(.*))(?s:.*)$", "/${2}")
        )
    );
    // A part the path does not have is empty.
    assert_eq!(
        of(&[("rewrite-target", "/x/$3")], ("Prefix", "/api")),
        (Some("(?i)^(?:/api)".into()), whole("/x/"))
    );
    assert_eq!(
        of(&[("rewrite-target", "/")], ("Exact", "/api")),
        (None, whole("/"))
    );
    assert_eq!(
        of(&[("rewrite-target", "/x")], ("Prefix", "/")),
        (None, whole("/x"))
    );
    assert_eq!(
        of(&[("use-regex", "true")], (any, "/v[0-9]+")),
        (Some("(?i)^(?:/v[0-9]+)".into()), None)
    );
    // An expression without use-regex would match nothing as it stands.
    let t = one(&[], &[(any, "/v[0-9]+")]);
    assert!(status(&t, "team-a", "web").problems[0].contains("use-regex"));
    for bad in ["/$uri", "/$", "/a b", "/a?x=$1"] {
        let t = one(&[("rewrite-target", bad)], &[("Prefix", "/api(.*)")]);
        assert!(!status(&t, "team-a", "web").served, "{bad}");
    }
}

#[test]
fn settings_of_ingress_nginx_are_kept() {
    let t = one(
        &[
            ("whitelist-source-range", "10.0.0.0/8, 192.0.2.7"),
            ("denylist-source-range", "10.9.0.0/16"),
            ("limit-rps", "10"),
            ("proxy-body-size", "8m"),
            ("proxy-connect-timeout", "5"),
            ("proxy-read-timeout", "3600"),
            ("affinity", "cookie"),
            ("session-cookie-name", "at"),
            ("session-cookie-max-age", "600"),
            ("upstream-vhost", "inner.test"),
            ("x-forwarded-prefix", "/x"),
            ("enable-cors", "true"),
            ("cors-allow-origin", "https://b.test"),
            ("proxy-buffering", "off"),
            ("proxy-send-timeout", "60"),
            ("cert-manager.io/cluster-issuer", "le"),
        ],
        &[("Prefix", "/")],
    );
    let st = status(&t, "team-a", "web");
    assert!(st.served, "{st:?}");
    let (r, u) = (&t.config.routes[0], &t.config.upstreams[0]);
    let m = &r.middlewares;
    assert_eq!(m.ip_allowlist, ["10.0.0.0/8", "192.0.2.7"]);
    assert_eq!(m.ip_denylist, ["10.9.0.0/16"]);
    let limit = m.rate_limit.expect("limit");
    assert_eq!(
        (limit.average, limit.burst, limit.period_seconds),
        (10, 50, 1)
    );
    let cors = m.cors.as_ref().expect("cors");
    assert_eq!(cors.allow_origins, ["https://b.test"]);
    assert!(cors.allow_credentials);
    let max = r.limits.as_ref().and_then(|l| l.max_request_body_bytes);
    assert_eq!(max, Some(8 << 20));
    let t = &u.timeouts;
    assert_eq!(
        (t.connect_ms, t.response_header_ms, t.response_body_idle_ms),
        (5_000, 3_600_000, 3_600_000)
    );
    let sticky = u.sticky.as_ref().expect("sticky");
    assert_eq!(
        (sticky.cookie.as_deref(), sticky.max_age_seconds),
        (Some("at"), Some(600))
    );
    assert_eq!(m.request_headers["host"], "inner.test");
    assert_eq!(m.request_headers["x-forwarded-prefix"], "/x");

    // The same by our own names, which win.
    let t = one(
        &[
            ("limit-rpm", "7"),
            ("ployrix.dev/limit-rpm", "30"),
            ("ployrix.dev/upstream-hash-by", "$http_x_user"),
        ],
        &[("Prefix", "/")],
    );
    let limit = t.config.routes[0].middlewares.rate_limit.expect("limit");
    assert_eq!(
        (limit.average, limit.burst, limit.period_seconds),
        (30, 150, 60)
    );
    let u = &t.config.upstreams[0];
    assert_eq!(u.balancing, gc::Balancing::ConsistentHash);
    assert_eq!(u.hash_by, gc::HashBy::Header("x-user".into()));
}

#[test]
fn app_root_and_every_website() {
    let t = one(&[("app-root", "/app")], &[("Prefix", "/")]);
    assert_eq!(
        plan(&t),
        [
            "p80 a.test / -> to 10.0.0.1:8080",
            "p80 a.test =/ -> 302 http://{host}",
        ]
    );
    // No browser takes credentials from every website.
    let t = one(&[("enable-cors", "true")], &[("Prefix", "/")]);
    let cors = t.config.routes[0].middlewares.cors.as_ref().expect("cors");
    assert_eq!(cors.allow_origins, ["*"]);
    assert!(!cors.allow_credentials);
}

#[test]
fn what_is_not_done_is_not_served() {
    for (name, value) in [
        ("auth-url", "https://auth.test"),
        ("auth-type", "basic"),
        ("auth-tls-secret", "team-a/ca"),
        ("configuration-snippet", "deny all;"),
        ("server-snippet", "deny all;"),
        ("canary", "true"),
        ("enable-modsecurity", "true"),
        ("custom-http-errors", "404"),
        ("satisfy", "any"),
        ("nginx.org/rewrites", "x"),
        (
            "traefik.ingress.kubernetes.io/router.middlewares",
            "a-auth@kubernetescrd",
        ),
        ("kubernetes.io/ingress.allow-http", "false"),
        ("haproxy.org/allow-list", "10.0.0.0/8"),
        ("ployrix.dev/not-a-setting", "1"),
    ] {
        let why = refused(&[(name, value)]);
        let name = name.strip_prefix("ployrix.dev/").unwrap_or(name);
        assert!(why.contains(name), "{why}");
    }
    for (name, value) in [
        ("whitelist-source-range", ""),
        ("whitelist-source-range", "10.0.0.0/33"),
        ("denylist-source-range", "nobody"),
        ("limit-rps", "0"),
        ("limit-rps", "many"),
        ("ssl-redirect", "yes"),
        ("force-ssl-redirect", "true"),
        ("proxy-body-size", "8 apples"),
        ("proxy-body-size", "99999999999999999999"),
        ("proxy-read-timeout", "0"),
        ("backend-protocol", "FCGI"),
        ("backend-protocol", "HTTPS"),
        ("affinity", "header"),
        ("upstream-hash-by", "$host$uri"),
        ("upstream-vhost", "$host"),
        ("app-root", "//b.test"),
    ] {
        refused(&[(name, value)]);
    }
    refused(&[("limit-rps", "1"), ("limit-rpm", "1")]);
    refused(&[
        ("whitelist-source-range", "10.0.0.0/8"),
        ("ployrix.dev/allowlist-source-range", "0.0.0.0/0"),
    ]);
    refused(&[("enable-cors", "true"), ("cors-allow-origin", "b.test")]);
    // Turned off, they ask for nothing.
    for off in ["canary", "enable-modsecurity"] {
        let t = one(&[(off, "false")], &[("Prefix", "/")]);
        assert!(status(&t, "team-a", "web").served, "{off}");
    }
}

#[test]
fn a_port_of_a_gateway_with_another_protocol_is_not_shared() {
    let mut c = cluster();
    c.ingress_classes
        .push(class("ployrix", "ployrix.dev/gateway"));
    secret(&mut c, "team-a", "cert");
    let l = json!([
        { "name": "http", "port": 80, "protocol": "HTTP" },
        { "name": "tls", "port": 443, "protocol": "TLS", "tls": { "mode": "Passthrough" } }]);
    c.gateways[0].spec.listeners = serde_json::from_value(l).expect("listeners");
    add(
        &mut c,
        "web",
        &[],
        json!({ "tls": [{ "secretName": "cert" }], "rules": [rule("a.test", &[("Prefix", "/")])] }),
    );
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t), ["p80 a.test / -> https"]);
    assert!(status(&t, "team-a", "web").problems[0].contains("another protocol"));

    // One that is served keeps its ports from a Gateway that comes later.
    let gateways = std::mem::take(&mut c.gateways);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(ports(&t), ["p80", "p443"]);
    remember(&mut c, &t);
    c.gateways = gateways;
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t).len(), 2);
    let tls = &gateway_status(&t).listeners[1];
    let programmed = tls.conditions.iter().find(|c| c.kind == "Programmed");
    assert!(!programmed.expect("condition").status);
}

#[test]
fn an_older_ingress_changed_later_takes_no_host() {
    let mut c = bare();
    let spec = |host: &str| json!({ "rules": [rule(host, &[("Prefix", "/")])] });
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    let of_b = |set: &[(&str, &str)]| {
        ingress("team-b", "web", "2026-05-01T00:00:00Z", set, spec("b.test"))
    };
    add(&mut c, "web", &[], spec("a.test"));
    c.ingresses.push(of_b(&[]));
    let t = translate(&c, &options());
    remember(&mut c, &t);
    let b = BTreeSet::from(["team-b".to_owned()]);
    assert_eq!(owners(&t, "b.test"), b);
    c.ingresses[0] = ingress("team-a", "web", "2026-02-01T00:00:00Z", &[], spec("b.test"));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(owners(&t, "b.test"), b);
    remember(&mut c, &t);
    // Not while the owner's cannot be served either: its visitors are not
    // sent to somebody else's catch-all.
    c.ingresses[1] = of_b(&[("canary", "true")]);
    let t = translate(&c, &options());
    valid(&t);
    assert!(owners(&t, "b.test").is_empty());
    assert_eq!(waiting(&t, "team-b"), ["b.test"]);
    assert_eq!(status(&t, "team-b", "web").has, ["b.test"]);
    remember(&mut c, &t);
    c.ingresses[1] = of_b(&[("auth-url", "https://auth.test")]);
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t), ["p80 b.test / -> 503"]);
    assert_eq!(owners(&t, "b.test"), b);
    assert_eq!(status(&t, "team-b", "web").has, ["b.test"]);
    remember(&mut c, &t);
    c.ingresses[1] = of_b(&[]);
    let t = translate(&c, &options());
    assert_eq!(owners(&t, "b.test"), b);
}

#[test]
fn ingresses_and_routes_share_hosts_in_one_namespace_only() {
    let mut c = cluster();
    c.ingress_classes
        .push(class("ployrix", "ployrix.dev/gateway"));
    c.http_routes.push(http_route(
        "team-a",
        "web",
        "2026-01-15T00:00:00Z",
        simple(&["app.example.com"], "web"),
    ));
    add(
        &mut c,
        "web",
        &[],
        json!({ "rules": [rule("app.example.com", &[("Prefix", "/"), ("Prefix", "/api")])] }),
    );
    let t = translate(&c, &options());
    valid(&t);
    assert!(accepted(&t, RouteKind::Http, "team-a", "web").0);
    let st = status(&t, "team-a", "web");
    assert!(st.served);
    assert_eq!(st.problems, ["another route has an identical match"]);
}

#[test]
fn many_hosts_are_split_into_routes_the_document_takes() {
    let mut c = bare();
    let hosts = gc::bounds::MAX_HOSTS_PER_ROUTE + 5;
    let rules: Vec<_> = (0..hosts)
        .map(|n| rule(&format!("h{n}.test"), &[("Prefix", "/")]))
        .collect();
    add(&mut c, "web", &[], json!({ "rules": rules }));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(t.config.routes.len(), 2);
    assert_eq!(t.config.upstreams.len(), 1);
    assert_eq!(status(&t, "team-a", "web").has.len(), hosts);
}

/// Two Ingresses share a host, and the one that protects a path cannot be
/// served: the path is not to be had through the other.
#[test]
fn the_place_of_a_refused_ingress_is_closed() {
    let both = |set: &[(&str, &str)], mine: Value| {
        let mut c = bare();
        secret(&mut c, "team-a", "cert");
        let tls = json!([{ "hosts": ["a.test"], "secretName": "cert" }]);
        let site = json!({ "tls": tls, "rules": [rule("a.test", &[("Prefix", "/")])] });
        add(&mut c, "site", &[("ssl-redirect", "false")], site);
        add(&mut c, "admin", set, mine);
        let t = translate(&c, &options());
        valid(&t);
        assert!(!status(&t, "team-a", "admin").served, "{set:?}");
        assert!(status(&t, "team-a", "site").served);
        let mut plan = plan(&t);
        plan.retain(|r| !r.contains("a.test / -> to"));
        plan
    };
    let of = |paths: &[(&str, &str)]| json!({ "rules": [rule("a.test", paths)] });
    let auth = ("auth-url", "https://auth.test");
    assert_eq!(
        both(&[auth], of(&[("Prefix", "/admin"), ("Exact", "/keys")])),
        [
            "p443 a.test /admin -> 503",
            "p443 a.test =/keys -> 503",
            "p80 a.test /admin -> 503",
            "p80 a.test =/keys -> 503",
        ]
    );
    // An expression, as it is and when it is none.
    let regex = ("use-regex", "true");
    let found = both(
        &[auth, regex],
        of(&[("ImplementationSpecific", "/ad(min|m)")]),
    );
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].contains("/ad(min|m)") && found[0].ends_with("503"));
    let found = both(&[regex], of(&[("ImplementationSpecific", "/adm(in")]));
    assert_eq!(
        found,
        [
            "p443 a.test ~(?i)^/adm -> 503",
            "p80 a.test ~(?i)^/adm -> 503"
        ]
    );
    // What is behind it does not matter.
    let mut bucket = of(&[("Prefix", "/admin")]);
    bucket["rules"][0]["http"]["paths"][0]["backend"] =
        json!({ "resource": { "apiGroup": "x", "kind": "Bucket", "name": "b" } });
    assert_eq!(both(&[], bucket).len(), 2);
    // A second version of paths that another has closes nothing.
    let canary = ("canary", "true");
    assert_eq!(both(&[canary], of(&[("Prefix", "/admin")])), [""; 0]);
}

#[test]
fn how_expressions_begin() {
    use crate::ingress::literal;
    for (x, begins) in [
        ("/admin(/|$)(.*)", "/admin"),
        ("^/admin/", "/admin/"),
        ("/admins?", "/admin"),
        ("/a*", "/"),
        ("/ab{0,1}", "/a"),
        ("/a|/b", "/"),
        ("/(a|b)", "/"),
        ("/x[|]", "/x"),
        ("/x\\|y", "/x"),
        ("/x.y", "/x"),
        ("(?i)/admin", "/"),
        (".*", "/"),
        ("", "/"),
    ] {
        assert_eq!(literal(x), begins, "{x}");
    }
}

/// The host of an Ingress that is refused stays its namespace's.
#[test]
fn a_refused_ingress_keeps_its_host() {
    let mut c = bare();
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    let spec = json!({ "rules": [rule("a.test", &[("Prefix", "/")])] });
    add(
        &mut c,
        "web",
        &[("auth-url", "https://auth.test")],
        spec.clone(),
    );
    c.ingresses
        .push(ingress("team-b", "web", "2026-03-01T00:00:00Z", &[], spec));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t), ["p80 a.test / -> 503"]);
    assert_eq!(
        status(&t, "team-b", "web").problems,
        ["host 'a.test' belongs to routes in another namespace"]
    );
}

#[test]
fn a_host_without_tls_can_be_led_to_https() {
    let mut c = bare();
    secret(&mut c, "team-a", "cert");
    let of = |c: &mut Cluster, set: (&str, &str)| {
        let spec = json!({
            "tls": [{ "hosts": ["b.test"], "secretName": "cert" }],
            "rules": [rule("a.test", &[("Prefix", "/")])]
        });
        c.ingresses.clear();
        add(c, "web", &[set], spec);
        let t = translate(c, &options());
        valid(&t);
        t
    };
    let t = of(&mut c, ("force-ssl-redirect", "true"));
    assert_eq!(plan(&t), ["p80 a.test / -> https"]);
    let st = status(&t, "team-a", "web");
    assert!(
        st.served && st.problems[0].contains("no tls for host 'a.test'"),
        "{st:?}"
    );
    // Without it, only what has TLS.
    let t = of(&mut c, ("ssl-redirect", "true"));
    assert_eq!(plan(&t), ["p80 a.test / -> to 10.0.0.1:8080"]);
}

/// A Gateway's listener for a host is for the namespaces it allows, and
/// Ingresses of others do not pass it by.
#[test]
fn a_host_of_a_gateways_listener_is_for_those_it_allows() {
    let mut c = cluster();
    c.ingress_classes
        .push(class("ployrix", "ployrix.dev/gateway"));
    secret(&mut c, "team-a", "cert");
    let only = |from: Value| json!({ "namespaces": from });
    let listeners = |c: &mut Cluster, http: Value, https: Value| {
        let l = json!([
            { "name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": http },
            { "name": "https", "port": 443, "protocol": "HTTPS", "hostname": "shop.test",
              "tls": { "certificateRefs": [{ "name": "wild" }] }, "allowedRoutes": https }]);
        c.gateways[0].spec.listeners = serde_json::from_value(l).unwrap();
    };
    let (all, same) = (json!({ "from": "All" }), json!({ "from": "Same" }));
    let tls = json!([{ "hosts": ["shop.test", "a.test"], "secretName": "cert" }]);
    let rules = json!([
        rule("shop.test", &[("Prefix", "/")]),
        rule("a.test", &[("Prefix", "/")])
    ]);
    add(&mut c, "web", &[], json!({ "tls": tls, "rules": rules }));

    // Not on the port of the listener that has the name; the one for all
    // hosts takes everybody.
    listeners(&mut c, only(all.clone()), only(same.clone()));
    // Nor later, when the namespace has the name on the other port.
    for _ in 0..3 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(
            plan(&t),
            [
                "p443 a.test / -> to 10.0.0.1:8080",
                "p80 a.test+shop.test / -> https",
            ]
        );
        let st = status(&t, "team-a", "web");
        let why = &st.problems;
        assert!(
            why[0].contains("Gateway infra/gw") && why[0].contains("port 443"),
            "{why:?}"
        );
        // (On port 80 because the listener there lets it.)
        assert_eq!(st.has, ["a.test:80+443", "shop.test:80@*infra"]);
        remember(&mut c, &t);
    }
    c.serving = Serving::default();

    // On neither, when that is not for the namespace either. Other names
    // are nobody's.
    listeners(&mut c, only(same.clone()), only(same.clone()));
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(
        plan(&t),
        ["p443 a.test / -> to 10.0.0.1:8080", "p80 a.test / -> https"]
    );
    // Nor does a refused one close the name for those it is for.
    let served = std::mem::take(&mut c.ingresses[0].annotations);
    let auth = (format!("{NGINX}auth-url"), "https://auth.test".to_owned());
    c.ingresses[0].annotations = [auth].into();
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(plan(&t), ["p443 a.test / -> 503", "p80 a.test / -> 503"]);
    c.ingresses[0].annotations = served;

    // What was served before the Gateway was there stays, also when it
    // cannot be served for a while.
    let gateways = std::mem::take(&mut c.gateways);
    let t = translate(&c, &options());
    remember(&mut c, &t);
    c.gateways = gateways;
    let secrets = c.secrets.clone();
    for there in [true, false, false, true] {
        c.secrets.clone_from(&secrets);
        if !there {
            c.secrets.retain(|(ns, _), _| ns != "team-a");
        }
        let t = translate(&c, &options());
        valid(&t);
        let served = [
            "p443 a.test+shop.test / -> to 10.0.0.1:8080",
            "p80 a.test+shop.test / -> https",
        ];
        assert_eq!(plan(&t) == served, there, "{:?}", plan(&t));
        let of_a = if there { "a.test:80+443" } else { "a.test" };
        assert_eq!(status(&t, "team-a", "web").has, [of_a, "shop.test:80+443"]);
        remember(&mut c, &t);
    }
    // As long as it asks for it there.
    let tls = std::mem::take(&mut c.ingresses[0].spec.tls);
    let t = translate(&c, &options());
    remember(&mut c, &t);
    c.ingresses[0].spec.tls = tls;
    for _ in 0..2 {
        let t = translate(&c, &options());
        valid(&t);
        assert_eq!(
            status(&t, "team-a", "web").has,
            ["a.test:80+443", "shop.test"]
        );
        remember(&mut c, &t);
    }

    // What a listener lets a namespace have is over when it does not any
    // more, on the port it had by itself as on the other.
    let ports = |c: &mut Cluster| -> Vec<u16> {
        let t = translate(c, &options());
        valid(&t);
        remember(c, &t);
        let of = |p: &str| {
            let mut all = t.config.routes.iter();
            all.any(|r| r.hosts.iter().any(|h| h == "shop.test") && r.listeners == [p])
        };
        let all = [(80, "p80"), (443, "p443")].into_iter();
        all.filter(|(_, p)| of(p)).map(|(p, _)| p).collect()
    };
    for before in [false, true] {
        c.serving = Serving::default();
        let gateways = std::mem::take(&mut c.gateways);
        if before {
            assert_eq!(ports(&mut c), [80, 443]);
        }
        c.gateways = gateways;
        for (from, there) in [(&all, true), (&same, false), (&same, false), (&all, true)] {
            listeners(&mut c, only(from.clone()), only(from.clone()));
            let now = if there || before { &[80, 443][..] } else { &[] };
            assert_eq!(ports(&mut c), now, "{before} {from}");
        }
    }

    // A port it asked for in vain before the listener came is not its own.
    let gateways = std::mem::take(&mut c.gateways);
    c.serving = Serving::default();
    c.secrets.retain(|(ns, _), _| ns != "team-a");
    assert_eq!(ports(&mut c), [80]);
    c.gateways = gateways;
    listeners(&mut c, only(same.clone()), only(same.clone()));
    assert_eq!(ports(&mut c), [80]);
    c.secrets = secrets;
    assert_eq!(ports(&mut c), [80]);
    assert_eq!(ports(&mut c), [80]);
}

/// Who has a host by the leave of somebody's Gateways has it until those take
/// it back, whatever listeners others make for it.
#[test]
fn only_who_let_it_takes_a_host_back() {
    let from = |from: &str| json!({ "namespaces": { "from": from } });
    let tls = json!({ "certificateRefs": [{ "name": "own" }] });
    let gateway = |ns: &str, day: &str, listeners: &[(&str, &str)]| -> Object<GatewaySpec> {
        let listeners: Vec<Value> = (listeners.iter().enumerate())
            .map(|(i, (host, of))| {
                json!({ "name": format!("l{i}"), "port": 443, "protocol": "HTTPS",
                        "hostname": host, "tls": tls, "allowedRoutes": from(of) })
            })
            .collect();
        let spec = json!({ "gatewayClassName": "ployrix", "listeners": listeners });
        obj(ns, "gw", day, spec)
    };
    let (old, new) = ("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z");
    for route in [true, false] {
        for host in ["shop.example.com", "*.example.com"] {
            let mut c = cluster();
            c.ingress_classes = bare().ingress_classes;
            c.http_routes.clear();
            for ns in ["app", "evil", "infra"] {
                team(&mut c, ns);
                secret(&mut c, ns, "own");
            }
            let of = |ns: &str, host: &str, day: &str, gateway: &str| {
                let parent = json!([{ "name": "gw", "namespace": gateway },
                                    { "name": "second", "namespace": gateway }]);
                let spec = json!({ "parentRefs": parent, "hostnames": [host],
                                   "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
                http_route(ns, "r", day, spec)
            };
            if route {
                c.http_routes.push(of("app", host, new, "infra"));
            } else {
                let spec = json!({ "tls": [{ "hosts": [host], "secretName": "own" }],
                                   "rules": [rule(host, &[("Prefix", "/")])] });
                c.ingresses.push(ingress("app", "web", new, &[], spec));
            }
            let round = |c: &mut Cluster| {
                let t = translate(c, &options());
                valid(&t);
                crate::tests::remember(c, &t);
                let all = t.config.routes.iter();
                let on = all.filter(|r| r.listeners == ["p443"] && !is_closed(r));
                on.map(|r| (r.tenant.clone(), r.hosts.concat()))
                    .collect::<BTreeSet<_>>()
            };
            let apps = BTreeSet::from([("app".to_owned(), host.to_owned())]);
            let ours = |more: &[(&str, &str)]| {
                let all = [&[("*.example.com", "All")], more].concat();
                gateway("infra", old, &all)
            };
            c.gateways = vec![ours(&[])];
            assert_eq!(round(&mut c), apps, "{route} {host}");

            if host.starts_with("*.") {
                // Also not who had a name below it before.
                let theirs = |lets: &str| gateway("evil", old, &[("shop.example.com", lets)]);
                c.serving = Serving::default();
                for lets in ["All", "All", "Same", "Same"] {
                    c.gateways = vec![ours(&[]), theirs(lets)];
                    assert_eq!(round(&mut c), apps, "{route} {host} {lets}");
                }
            }

            // Another one's, which lets it first and then does not.
            c.http_routes
                .push(of("evil", "shop.example.com", old, "evil"));
            for lets in ["All", "Same", "Same"] {
                let theirs = gateway("evil", old, &[("shop.example.com", lets)]);
                c.gateways.truncate(1);
                c.gateways.push(theirs);
                assert_eq!(round(&mut c), apps, "{route} {host} {lets}");
            }
            // The owner's own for a name below: the wildcard would answer there.
            let (kept, with) = (c.gateways.clone(), c.serving.clone());
            c.gateways[0] = ours(&[("login.example.com", "Same")]);
            round(&mut c);
            for _ in 0..2 {
                let goes_on = round(&mut c) == apps;
                assert_eq!(goes_on, host == "shop.example.com", "{route} {host}");
            }
            (c.gateways, c.serving) = (kept, with);
            // Another Gateway of the same owner goes on with it.
            let mut second = ours(&[]);
            second.meta.name = "second".into();
            second.meta.created = new.into();
            c.gateways[0] = second;
            for _ in 0..2 {
                assert_eq!(round(&mut c), apps, "{route} {host}");
            }
            c.gateways[0] = ours(&[]);
            assert_eq!(round(&mut c), apps, "{route} {host}");

            // Or when it goes, and another one has the name.
            let (kept, with) = (c.gateways.clone(), c.serving.clone());
            c.gateways = vec![gateway("late", new, &[(host, "Same")])];
            round(&mut c);
            for _ in 0..2 {
                let there = round(&mut c);
                assert!(there.is_disjoint(&apps), "{route} {host}: {there:?}");
            }
            (c.gateways, c.serving) = (kept, with);
            if host == "shop.example.com" {
                c.gateways[0] = ours(&[(host, "Same")]);
            } else {
                c.gateways[0] = gateway("infra", old, &[(host, "Same")]);
            }
            // (Another one's listener for the very name would be before it. And
            // a listener has its name from the next round on.)
            c.gateways.truncate(1);
            round(&mut c);
            for _ in 0..2 {
                let there = round(&mut c);
                assert!(there.is_disjoint(&apps), "{route} {host}: {there:?}");
            }
        }
    }
}

/// Where nobody has a listener for a wildcard, all who have one for a name
/// below it let somebody have it, and each can take it back: else it would go
/// on answering for a name that is not for it any more.
#[test]
fn a_wildcard_ends_with_a_name_below_it() {
    let (old, new) = ("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z");
    let tls = json!({ "certificateRefs": [{ "name": "own" }] });
    let gateway = |ns: &str, name: &str, host: &str, from: &str| -> Object<GatewaySpec> {
        let open = json!({ "name": "open", "port": 443, "protocol": "HTTPS", "tls": tls,
                           "allowedRoutes": { "namespaces": { "from": "All" } } });
        let below = json!({ "name": "below", "port": 443, "protocol": "HTTPS", "tls": tls, "hostname": host,
                            "allowedRoutes": { "namespaces": { "from": from } } });
        let listeners = match ns {
            "infra" => json!([open, below]),
            _ => json!([below]),
        };
        let spec = json!({ "gatewayClassName": "ployrix", "listeners": listeners });
        obj(ns, name, old, spec)
    };
    for route in [true, false] {
        let mut c = cluster();
        c.ingress_classes = bare().ingress_classes;
        c.http_routes.clear();
        for ns in ["app", "other", "late", "infra"] {
            team(&mut c, ns);
            secret(&mut c, ns, "own");
        }
        let host = "*.example.com";
        if route {
            let parents = json!([{ "name": "gw", "namespace": "infra", "sectionName": "open" }]);
            let spec = json!({ "parentRefs": parents, "hostnames": [host],
                               "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
            c.http_routes.push(http_route("app", "r", new, spec));
        } else {
            let spec = json!({ "tls": [{ "hosts": [host], "secretName": "own" }],
                               "rules": [rule(host, &[("Prefix", "/")])] });
            c.ingresses.push(ingress("app", "web", new, &[], spec));
        }
        let has = |c: &mut Cluster, gateways: Vec<Object<GatewaySpec>>| {
            c.gateways = gateways;
            let mut has = false;
            for _ in 0..3 {
                let t = translate(c, &options());
                valid(&t);
                crate::tests::remember(c, &t);
                let mut all = t.config.routes.iter();
                has = all.any(|r| r.tenant == "app" && r.listeners == ["p443"] && !is_closed(r));
            }
            has
        };
        let infra = |from: &str| gateway("infra", "gw", "login.example.com", from);
        let other = |name: &str, from: &str| gateway("other", name, "shop.example.com", from);
        assert!(has(&mut c, vec![infra("All"), other("gw", "All")]));
        let written: Vec<String> = c.serving.routes.values().flatten().cloned().collect();
        assert!(
            !route || written == ["*.example.com:443@infra@other"],
            "{written:?}"
        );
        // Who has a name only later has no say, nor a Gateway that moved.
        let late = gateway("late", "gw", "a.example.com", "Same");
        assert!(has(
            &mut c,
            vec![infra("All"), other("gw", "All"), late.clone()]
        ));
        assert!(has(
            &mut c,
            vec![infra("All"), other("second", "All"), late]
        ));
        assert!(has(&mut c, vec![infra("All"), other("gw", "All")]));
        for gateways in [
            vec![infra("Same"), other("gw", "All")],
            vec![infra("All"), other("gw", "Same")],
        ] {
            let mut c = c.clone();
            assert!(!has(&mut c, gateways), "{route}");
        }
        // Who gave its name up has no say any more when it is back.
        let mut back = c.clone();
        assert!(has(&mut back, vec![infra("All")]));
        assert!(has(&mut back, vec![infra("All"), other("gw", "Same")]));
        // One owner says one thing, whichever of its Gateways does; and to a
        // route on one port the others do not matter.
        let on_another_port = |mut g: Object<GatewaySpec>| {
            g.spec.listeners[0].port = 8443;
            g
        };
        let second = on_another_port(other("second", "Same"));
        let late = gateway("late", "gw", "a.example.com", "Same");
        let both = vec![infra("All"), other("gw", "All"), second.clone(), late];
        assert!(has(&mut c.clone(), both));
        let mut new = c.clone();
        new.serving = Serving::default();
        assert_eq!(has(&mut new, vec![infra("All"), second]), route);
        // A listener that is refused, because another one has the name, lets
        // nobody in.
        let mut new = c.clone();
        new.serving = Serving::default();
        let refused = gateway("other", "gw", "login.example.com", "All");
        assert!(!has(&mut new, vec![infra("Same"), refused]));
        // Each asks for itself.
        let mut two = c.clone();
        two.serving = Serving::default();
        let parents = json!([{ "name": "gw", "namespace": "infra", "sectionName": "open" }]);
        let spec = json!({ "parentRefs": parents, "hostnames": [host],
                           "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
        let own = http_route("infra", "own", "2026-04-01T00:00:00Z", spec);
        two.http_routes.push(own);
        assert!(!has(&mut two, vec![infra("Same")]), "{route}");
        let of_infra = two.serving.routes.iter().find(|(of, _)| of.1 == "infra");
        assert!(of_infra.is_some_and(|(_, has)| has == &["*.example.com:443@infra"]));

        // Without their names there is nothing to take back.
        let open = |mut g: Object<GatewaySpec>| {
            g.spec.listeners.truncate(1);
            g
        };
        let late = gateway("late", "gw", "a.example.com", "Same");
        assert!(has(&mut c, vec![open(infra("All")), late]));
    }
}

/// The Gateways of `infra` and `edge`, an Ingress of `app` for `host`, and who
/// may ask for it too.
fn leaves(host: &str) -> Cluster {
    let mut c = cluster();
    c.ingress_classes = bare().ingress_classes;
    c.http_routes.clear();
    c.gateways.clear();
    for ns in ["app", "infra", "edge", "evil"] {
        team(&mut c, ns);
        secret(&mut c, ns, "own");
    }
    let spec = json!({ "tls": [{ "hosts": [host], "secretName": "own" }],
                       "rules": [rule(host, &[("Prefix", "/")])] });
    let of_app = ingress("app", "web", "2026-03-01T00:00:00Z", &[], spec);
    c.ingresses.push(of_app);
    c
}

/// A Gateway with these listeners: port, host and `allowedRoutes`.
fn listening(ns: &str, name: &str, at: &str, all: &[(u16, &str, &str)]) -> Object<GatewaySpec> {
    let one = |(i, (port, host, from)): (usize, &(u16, &str, &str))| {
        let mut l = json!({ "name": format!("l{i}"), "port": port, "protocol": "HTTP",
                            "allowedRoutes": { "namespaces": { "from": from } } });
        if !host.is_empty() {
            l["hostname"] = json!(host);
        }
        if *port == 443 {
            l["protocol"] = json!("HTTPS");
            l["tls"] = json!({ "certificateRefs": [{ "name": "own" }] });
        }
        l
    };
    let all: Vec<_> = all.iter().enumerate().map(one).collect();
    let spec = json!({ "gatewayClassName": "ployrix", "listeners": all });
    obj(ns, name, at, spec)
}

/// The ports `app` answers on for `host`, two rounds on.
fn has_on(c: &mut Cluster, host: &str) -> BTreeSet<String> {
    let mut has = BTreeSet::new();
    for _ in 0..3 {
        let t = translate(c, &options());
        valid(&t);
        crate::tests::remember(c, &t);
        let all = t.config.routes.iter();
        let of_app = all.filter(|r| r.tenant == "app" && !is_closed(r));
        let of_app = of_app.filter(|r| r.hosts.iter().any(|h| h == host));
        has = of_app.flat_map(|r| r.listeners.clone()).collect();
    }
    has
}

/// A listener on one port says nothing about another one, and who has a port
/// for all other names has a say about it.
#[test]
fn a_leave_is_about_its_port() {
    let old = "2026-01-01T00:00:00Z";
    let ports = |all: &[&str]| -> BTreeSet<String> { all.iter().map(|p| (*p).into()).collect() };
    let both = ports(&["p443", "p80"]);
    let wild = "*.example.com";
    let login = "login.example.com";
    for (host, before, after, wants) in [
        // One name less on a port nobody of `app` answers on.
        (
            wild,
            vec![(443, wild, "All")],
            vec![(443, wild, "All"), (8443, login, "Same")],
            &["p443", "p80"][..],
        ),
        (
            wild,
            vec![(443, login, "All")],
            vec![(443, login, "All"), (8443, "a.example.com", "Same")],
            &["p443", "p80"],
        ),
        // On its own port it counts, and only there while another listener
        // has a word for the other one.
        (
            wild,
            vec![(80, "", "All"), (443, wild, "All")],
            vec![(80, "", "All"), (443, wild, "All"), (443, login, "Same")],
            &["p80"],
        ),
        (
            wild,
            vec![(80, "", "All"), (443, login, "All")],
            vec![(80, "", "All"), (443, login, "Same")],
            &["p80"],
        ),
        // Nothing lets it in any more.
        (
            wild,
            vec![(443, login, "All")],
            vec![(443, login, "Same")],
            &[],
        ),
        // The port is for nobody else now.
        (
            wild,
            vec![(80, "", "All"), (443, login, "All")],
            vec![(80, "", "Same"), (443, login, "All")],
            &["p443"],
        ),
        (
            login,
            vec![(80, "", "All"), (443, wild, "All")],
            vec![(80, "", "Same"), (443, wild, "All")],
            &["p443"],
        ),
    ] {
        let mut c = leaves(host);
        c.gateways = vec![listening("infra", "gw", old, &before)];
        assert_eq!(has_on(&mut c, host), both, "{before:?}");
        c.gateways = vec![listening("infra", "gw", old, &after)];
        assert_eq!(has_on(&mut c, host), ports(wants), "{before:?} {after:?}");
        // As when the port for all other names is somebody else's.
        let split = |all: &[(u16, &str, &str)]| {
            let (edge, infra): (Vec<_>, Vec<_>) = all.iter().partition(|l| l.1.is_empty());
            let edge = (!edge.is_empty()).then(|| listening("edge", "gw", old, &edge));
            let infra = listening("infra", "gw", old, &infra);
            [infra].into_iter().chain(edge).collect::<Vec<_>>()
        };
        let mut c = leaves(host);
        c.gateways = split(&before);
        assert_eq!(has_on(&mut c, host), both, "{before:?}");
        c.gateways = split(&after);
        assert_eq!(has_on(&mut c, host), ports(wants), "{before:?} {after:?}");
    }
    // Who asks for it anew gets no port that is not for it, and not the names
    // it is kept from.
    for (gateways, wants) in [
        (vec![(80, "", "Same"), (443, login, "All")], &["p443"][..]),
        (vec![(80, "", "Same"), (80, login, "All")], &["p443", "p80"]),
        (vec![(443, login, "Same"), (8443, login, "All")], &["p80"]),
        (vec![(8443, login, "Same")], &[]),
    ] {
        let mut c = leaves(wild);
        c.gateways = vec![listening("infra", "gw", old, &gateways)];
        assert_eq!(has_on(&mut c, wild), ports(wants), "{gateways:?}");
    }
    // Each port is had by the leave of who has a name on it, and of who has it
    // for all other names if one is not. Only these can take it back.
    let shop = "shop.example.com";
    let infra = |from: &str| listening("infra", "gw", old, &[(443, login, from)]);
    let other = |port: u16, from: &str| listening("other", "gw", old, &[(port, shop, from)]);
    let edge = |from: &str| listening("edge", "gw", old, &[(443, "", from)]);
    for (port, mark) in [(443, "@infra@other"), (8443, "@*edge@infra")] {
        let mut c = leaves(wild);
        team(&mut c, "other");
        secret(&mut c, "other", "own");
        c.gateways = vec![infra("All"), other(port, "All"), edge("All")];
        assert_eq!(has_on(&mut c, wild), both);
        let written: Vec<String> = c.serving.routes.values().flatten().cloned().collect();
        assert!(
            written.len() == 1 && written[0].ends_with(&format!("+443{mark}")),
            "{written:?}"
        );
        for (gateways, stays) in [
            (vec![infra("Same"), other(port, "All"), edge("All")], false),
            (
                vec![infra("All"), other(port, "Same"), edge("All")],
                port != 443,
            ),
            (
                vec![infra("All"), other(port, "All"), edge("Same")],
                port == 443,
            ),
        ] {
            let mut c = c.clone();
            c.gateways = gateways;
            let stayed = has_on(&mut c, wild).contains("p443");
            assert_eq!(stayed, stays, "{:?}", c.gateways);
        }
    }
    // Somebody else's name on another port changes nothing, nor does one more
    // of the owner's: who let the names on this port goes on doing so. (The
    // port itself is not for `app`.)
    let late = "2026-04-01T00:00:00Z";
    for port in [80, 443] {
        let mut c = leaves(wild);
        let infra = listening(
            "infra",
            "gw",
            old,
            &[(port, "", "Same"), (port, login, "All")],
        );
        c.gateways = vec![infra];
        assert_eq!(has_on(&mut c, wild), both);
        for (ns, name) in [
            ("evil", "a.example.com"),
            ("infra", "a.example.com"),
            ("evil", login),
        ] {
            let mut c = c.clone();
            c.gateways
                .push(listening(ns, "more", late, &[(8443, name, "Same")]));
            assert_eq!(has_on(&mut c, wild), both, "{ns} {name} {port}");
            if name != login {
                continue;
            }
            // When it was there before and is changed, it ends what it had a
            // say in: the port nobody has the name on, not the one of `infra`.
            // (With one more name `app` could not have that anew.)
            c.serving = Serving::default();
            c.gateways[1] = listening(ns, "more", late, &[(8443, name, "All")]);
            assert_eq!(has_on(&mut c, wild), both, "{ns} {name} {port}");
            let more = [(8443, name, "Same"), (8443, "a.example.com", "Same")];
            c.gateways[1] = listening(ns, "more", late, &more);
            assert_eq!(has_on(&mut c, wild), [format!("p{port}")].into());
        }
    }
    // Who let the port for all other names can take it back, whatever else it
    // lets; so can who has names and makes such a listener only now.
    for (before, after) in [
        (
            vec![(80, "", "All"), (80, shop, "All")],
            vec![(80, "", "Same"), (80, shop, "All")],
        ),
        (
            vec![(80, "", "All"), (443, shop, "All")],
            vec![(80, "", "Same"), (443, shop, "All")],
        ),
        (
            vec![(443, shop, "All")],
            vec![(80, "", "Same"), (443, shop, "All")],
        ),
    ] {
        let with = |host: &str, all: &[(u16, &str, &str)]| {
            let infra = listening("infra", "gw", old, &[(443, host, "All")]);
            vec![infra, listening("edge", "gw", old, all)]
        };
        // Whether somebody has the wildcard itself or only names below it.
        for host in [wild, login] {
            let mut c = leaves(wild);
            c.gateways = with(host, &before);
            assert_eq!(has_on(&mut c, wild), both, "{host} {before:?}");
            // (A new listener does not take what `infra` lets.)
            let ends = before.len() > 1 || host == login;
            c.gateways = with(host, &after);
            let stays = has_on(&mut c, wild).contains("p80");
            assert_eq!(stays, !ends, "{host} {before:?} {after:?}");
        }
    }
    // Names that are given up take nothing along.
    let mut c = leaves(wild);
    let rest = (443, "", "Same");
    c.gateways = vec![listening("infra", "gw", old, &[rest, (443, login, "All")])];
    assert_eq!(has_on(&mut c, wild), both);
    let theirs = listening("evil", "gw", late, &[(443, "a.example.com", "Same")]);
    c.gateways = vec![listening("infra", "gw", old, &[rest]), theirs];
    assert_eq!(has_on(&mut c, wild), both);
}

/// A listener that waits for its first Secret has its name already: a younger
/// one, or an older one that is changed, does not get it, nor what it lets
/// somebody have; and its certificate comes before theirs on other ports.
#[test]
fn a_listener_has_its_name_before_its_first_secret() {
    let (old, late) = ("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z");
    let both: BTreeSet<String> = ["p443", "p80"].map(Into::into).into();
    let shop = "shop.example.com";
    for (host, name) in [(shop, shop), ("*.example.com", "login.example.com")] {
        let mut c = leaves(host);
        secret(&mut c, "infra", "first");
        let mut infra = listening("infra", "gw", old, &[(443, name, "All")]);
        let refs = &mut infra.spec.listeners[0]
            .tls
            .as_mut()
            .expect("tls")
            .certificate_refs;
        refs[0].name = "first".into();
        let first = ("infra".to_owned(), "first".to_owned());
        let files = c.secrets.remove(&first).expect("Secret");
        // One older Gateway of `evil` is there, for something else.
        let evil = |at: &str, all: &[(u16, &str, &str)]| listening("evil", "gw", at, all);
        let since = "2025-01-01T00:00:00Z";
        c.gateways = vec![infra.clone(), evil(since, &[(8080, "evil.test", "Same")])];
        assert_eq!(has_on(&mut c, host), both, "{host}");
        let mut waits = c.ingresses[0].clone();
        waits.meta.namespace = "evil".into();
        waits.meta.created = "2025-02-01T00:00:00Z".into();
        c.ingresses.push(waits);
        assert_eq!(has_on(&mut c, host), both, "{host}");
        for theirs in [
            evil(late, &[(443, name, "Same")]),
            evil(since, &[(443, name, "Same")]),
            evil(late, &[(8443, name, "Same")]),
        ] {
            let mut c = c.clone();
            c.gateways[1] = theirs;
            c.gateways[1].spec.listeners[0].protocol = "HTTPS".into();
            let tls = json!({ "certificateRefs": [{ "name": "own" }] });
            c.gateways[1].spec.listeners[0].tls = serde_json::from_value(tls).expect("tls");
            assert_eq!(has_on(&mut c, host), both, "{host} {:?}", c.gateways[1]);
            // Nor when both are new.
            let mut new = c.clone();
            new.serving = Serving::default();
            let t = translate(&new, &options());
            let younger = c.gateways[1].meta.created == late;
            let evil = &t.status.gateways[&("evil".to_owned(), "gw".to_owned())].listeners[0];
            let served = evil
                .conditions
                .iter()
                .any(|c| c.kind == "Programmed" && c.status);
            assert_eq!(served, !younger, "{host} {:?}", evil.conditions);
            // And it is served when its Secret is there.
            c.secrets.insert(first.clone(), files.clone());
            assert_eq!(has_on(&mut c, host), both, "{host} {:?}", c.gateways[1]);
            let t = translate(&c, &options());
            let of = |ns: &str| {
                let st = &t.status.gateways[&(ns.to_owned(), "gw".to_owned())];
                let mut all = st.listeners[0].conditions.iter();
                all.any(|c| c.kind == "Programmed" && c.status)
            };
            assert!(of("infra") && !of("evil"), "{host} {:?}", c.gateways[1]);
        }
    }
}

/// Listeners for every name may have a certificate each: one that waits for
/// its Secret keeps none from having its own on another port.
#[test]
fn a_waiting_listener_for_every_name_holds_no_other_up() {
    let mut c = leaves("shop.example.com");
    secret(&mut c, "infra", "there");
    let all = [(443, "", "Same"), (8443, "", "Same")];
    let mut infra = listening("infra", "gw", "2026-01-01T00:00:00Z", &all);
    for (i, name) in ["waits", "there"].into_iter().enumerate() {
        let tls = json!({ "certificateRefs": [{ "name": name }] });
        let l = &mut infra.spec.listeners[i];
        l.protocol = "HTTPS".into();
        l.tls = serde_json::from_value(tls).expect("tls");
    }
    // First only the one that waits, then the other as well.
    let all = std::mem::take(&mut infra.spec.listeners);
    infra.spec.listeners.push(all[0].clone());
    c.gateways = vec![infra];
    for n in [1, 1, 2, 2] {
        c.gateways[0].spec.listeners = all[..n].to_vec();
        let t = translate(&c, &options());
        valid(&t);
        let st = &t.status.gateways[&("infra".to_owned(), "gw".to_owned())];
        let served = st.listeners.iter().map(|l| {
            let mut all = l.conditions.iter();
            all.any(|c| c.kind == "Programmed" && c.status)
        });
        assert_eq!(served.collect::<Vec<_>>(), [false, true][..n], "{st:?}");
        crate::tests::remember(&mut c, &t);
    }
}

/// Whatever the Gateways of two owners look like: what a namespace has by
/// their leave stays its own when somebody else asks for it, makes listeners
/// of its own, or an owner has one more on a port of its own.
#[test]
fn what_is_had_by_leave_is_not_asked_for_again() {
    let mut seed = 0x9e37_79b9_u32;
    let mut pick = |of: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize % of
    };
    let names = ["", "*.example.com", "shop.example.com", "login.example.com"];
    let ports = [80, 443, 8443];
    let (old, late) = ("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z");
    let mut had = 0;
    for _ in 0..400 {
        let host = names[1 + pick(2)];
        let mut some = |most: usize| -> Vec<(u16, &str, &str)> {
            let mut all: Vec<_> = (0..=pick(most))
                .map(|_| {
                    let from = if pick(4) == 0 { "Same" } else { "All" };
                    (ports[pick(3)], names[pick(4)], from)
                })
                .collect();
            all.sort_unstable();
            all.dedup_by_key(|l| (l.0, l.1));
            all
        };
        let (infra, edge, theirs) = (some(4), some(2), some(3));
        let mut c = leaves(host);
        c.gateways = vec![
            listening("infra", "gw", old, &infra),
            listening("edge", "gw", old, &edge),
        ];
        let before = has_on(&mut c, host);
        had += usize::from(!before.is_empty());

        // An older Ingress of somebody else, and listeners that are younger.
        let mut more = c.clone();
        let mut older = more.ingresses[0].clone();
        older.meta.namespace = "evil".into();
        older.meta.created = old.into();
        more.ingresses.push(older);
        let spec = json!({ "parentRefs": [{ "name": "gw" }], "hostnames": ["shop.example.com"],
                           "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
        more.http_routes
            .push(http_route("evil", "take", late, spec));
        let what = format!("{host}: infra {infra:?}, edge {edge:?}");
        assert!(has_on(&mut more, host).is_superset(&before), "{what}");
        more.gateways.push(listening("evil", "gw", late, &theirs));
        let now = has_on(&mut more, host);
        assert!(now.is_superset(&before), "{what}, evil {theirs:?}: {now:?}");
        // One more name of an owner, where nobody else answers.
        let mut more = infra.clone();
        more.push((9000, "a.example.com", "Same"));
        c.gateways[0] = listening("infra", "gw", old, &more);
        let now = has_on(&mut c, host);
        assert!(now.is_superset(&before), "{what}: {now:?}");
    }
    assert!(had > 200, "{had}");
}

/// How it is written down.
#[test]
fn a_leave_is_written_with_the_port() {
    for (entry, ports) in [
        ("a.test", vec![(80, vec![])]),
        ("a.test:80+443", vec![(80, vec![]), (443, vec![])]),
        ("a.test:80@x", vec![(80, vec!["x"])]),
        (
            "*.a.test:80+443@x@y",
            vec![(80, vec![]), (443, vec!["x", "y"])],
        ),
        ("a.test:-", vec![]),
    ] {
        let of = |(port, by): (u16, Vec<&str>)| (port, by.into_iter().map(str::to_owned).collect());
        let ports: crate::translate::OnPorts = ports.into_iter().map(of).collect();
        assert_eq!(crate::translate::ports_in(entry), ports);
        let host = crate::translate::host_in(entry);
        assert_eq!(crate::translate::with_ports(host, &ports), entry);
    }
    // What one of a namespace has by itself, the namespace has.
    let both = |a: &str, b: &str| {
        let mut all = crate::translate::ports_in(a);
        crate::translate::add_ports(&mut all, &crate::translate::ports_in(b));
        crate::translate::with_ports("a.test", &all)
    };
    let (own, leave) = ("a.test:80+443", "a.test:443@x+8080@x");
    let all = "a.test:80+443+8080@x";
    assert_eq!(
        (both(own, leave), both(leave, own)),
        (all.into(), all.into())
    );
    // Where there is no room for all of it, the names count, then the ports
    // that are had without a leave. The short ones lose nothing.
    let long = |at: usize| format!("{}@{}", 8000 + at, "n".repeat(63));
    let long: Vec<String> = (0..32).map(long).collect();
    let mut hosts: Vec<String> = (0..15)
        .map(|i| format!("{i:03}{}.test:443+{}", "h".repeat(245), long.join("+")))
        .collect();
    hosts.push("shop.test:80+443@x".into());
    let message = crate::translate::host_list(&hosts);
    let listed: Vec<String> = crate::translate::listed_hosts(&message).collect();
    assert!(message.len() < 32_768 && listed.len() == 16);
    assert_eq!(listed[15], hosts[15]);
    let short = listed.iter().filter(|h| h.ends_with(".test:443")).count();
    assert!((1..15).contains(&short), "{listed:?}");
}

/// A listener that is refused for a while keeps what it says about its name.
#[test]
fn a_refused_listener_still_says_who_may() {
    let options = |l: &mut Value| l["tls"]["options"] = json!({ "example.test/x": "1" });
    let kinds = |l: &mut Value| l["allowedRoutes"]["kinds"] = json!([{ "kind": "UDPRoute" }]);
    let refused: [fn(&mut Value); 2] = [options, kinds];
    for refuse in refused {
        for first in ["Same", "All"] {
            let mut c = cluster();
            c.ingress_classes = bare().ingress_classes;
            c.http_routes.clear();
            for ns in ["app", "infra"] {
                team(&mut c, ns);
                secret(&mut c, ns, "own");
            }
            let gateway = |from: &str, set: Option<fn(&mut Value)>| {
                let mut l = json!({ "name": "admin", "port": 443, "protocol": "HTTPS",
                    "hostname": "admin.test", "allowedRoutes": { "namespaces": { "from": from } },
                    "tls": { "certificateRefs": [{ "name": "own" }] } });
                if let Some(set) = set {
                    set(&mut l);
                }
                let spec = json!({ "gatewayClassName": "ployrix", "listeners": [l] });
                vec![obj("infra", "gw", "2026-01-01T00:00:00Z", spec)]
            };
            let spec = json!({ "tls": [{ "hosts": ["admin.test"], "secretName": "own" }],
                               "rules": [rule("admin.test", &[("Prefix", "/")])] });
            c.ingresses
                .push(ingress("app", "web", "2026-02-01T00:00:00Z", &[], spec));
            let mut on = |gateways: Vec<Object<GatewaySpec>>| {
                c.gateways = gateways;
                let mut last = false;
                for _ in 0..2 {
                    let t = translate(&c, &crate::ingress_tests::options());
                    crate::tests::remember(&mut c, &t);
                    let mut all = t.config.routes.iter().filter(|r| !is_closed(r));
                    last =
                        all.any(|r| r.tenant == "app" && r.listeners.iter().any(|l| l == "p443"));
                }
                last
            };
            let lets = first == "All";
            assert_eq!(on(gateway(first, None)), lets);
            assert_eq!(on(gateway(first, Some(refuse))), lets, "{first}");
            assert!(!on(gateway("Same", None)), "{first}");
        }
    }
}

/// A route with a new name keeps the port only the old one had, also where
/// others of the namespace have the host.
#[test]
fn a_port_goes_to_the_new_name_beside_others() {
    let day = "2026-01-01T00:00:00Z";
    let mut c = cluster();
    c.http_routes.clear();
    for ns in ["app", "infra"] {
        team(&mut c, ns);
    }
    let from = |from: &str| json!({ "namespaces": { "from": from } });
    let listeners = |c: &mut Cluster, more: Option<Value>| {
        let mut all = vec![
            json!({ "name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": from("All") }),
            json!({ "name": "alt", "port": 8080, "protocol": "HTTP", "allowedRoutes": from("All") }),
        ];
        all.extend(more);
        c.gateways[0].spec.listeners = serde_json::from_value(json!(all)).unwrap();
    };
    let route = |name: &str, listener: &str| {
        let on = json!([{ "name": "gw", "namespace": "infra", "sectionName": listener }]);
        let spec = json!({ "parentRefs": on, "hostnames": ["shop.test"],
                           "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
        http_route("app", name, day, spec)
    };
    let on_alt = |c: &mut Cluster| {
        let t = translate(c, &options());
        valid(&t);
        crate::tests::remember(c, &t);
        let mut all = plan(&t).into_iter();
        all.any(|r| r.starts_with("p8080 shop.test /") && r.contains("-> to "))
    };
    listeners(&mut c, None);
    c.http_routes = vec![route("beside", "http"), route("old", "alt")];
    assert!(on_alt(&mut c));
    let own = json!({ "name": "own", "port": 8080, "protocol": "HTTP", "hostname": "shop.test",
                      "allowedRoutes": from("Same") });
    listeners(&mut c, Some(own.clone()));
    assert!(on_alt(&mut c));
    c.http_routes[1] = route("new", "alt");
    assert!(on_alt(&mut c));
    assert!(on_alt(&mut c));

    // One that came to it beside that one has it as well, also when the
    // first goes while no gateway runs.
    let mut second = route("second", "alt");
    second.spec.rules[0].matches =
        serde_json::from_value(json!([{ "path": { "value": "/second" } }])).unwrap();
    c.http_routes.push(second);
    assert!(on_alt(&mut c));
    c.http_routes.remove(1);
    c.serving.routes.retain(|(_, _, name), _| name != "new");
    assert!(on_alt(&mut c));

    // It is over when none asks for it.
    c.http_routes.truncate(1);
    assert!(!on_alt(&mut c));
    c.http_routes.push(route("new", "alt"));
    assert!(!on_alt(&mut c));
}

/// The same for routes, and for the others of a namespace that has the host
/// on another port: neither comes to a listener's port by another way.
#[test]
fn a_host_on_one_port_opens_no_other() {
    let day = "2026-01-01T00:00:00Z";
    let from = |from: &str| json!({ "namespaces": { "from": from } });
    let certificate = json!({ "certificateRefs": [{ "name": "wild" }] });
    for second in ["HTTPRoute", "Ingress", "HTTPRoute of another"] {
        let mut c = cluster();
        c.ingress_classes = bare().ingress_classes;
        c.http_routes.clear();
        team(&mut c, "app");
        secret(&mut c, "app", "cert");
        let listeners = json!([
            { "name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": from("All") },
            { "name": "admin", "port": 443, "protocol": "HTTPS", "hostname": "admin.test",
              "tls": certificate, "allowedRoutes": from("Same") },
            { "name": "open", "port": 443, "protocol": "HTTPS", "hostname": "*.app.test",
              "tls": certificate, "allowedRoutes": from("All") },
            { "name": "every", "port": 443, "protocol": "HTTPS",
              "tls": certificate, "allowedRoutes": from("All") }]);
        c.gateways[0].spec.listeners = serde_json::from_value(listeners).unwrap();
        let route = |name: &str, parents: Value| {
            let spec = json!({ "parentRefs": parents, "hostnames": ["admin.test"],
                               "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
            http_route("app", name, day, spec)
        };
        let on = |listener: &str| json!([{ "name": "gw", "namespace": "infra", "sectionName": listener }]);
        c.http_routes.push(route("a", on("http")));
        let t = translate(&c, &options());
        crate::tests::remember(&mut c, &t);
        match second {
            "HTTPRoute" => {
                let all = json!([{ "name": "gw", "namespace": "infra" }]);
                c.http_routes[0] = route("a", all);
            }
            "Ingress" => {
                let spec = json!({ "tls": [{ "hosts": ["admin.test"], "secretName": "cert" }],
                                   "rules": [rule("admin.test", &[("Prefix", "/x")])] });
                c.ingresses.push(ingress("app", "b", day, &[], spec));
            }
            _ => c.http_routes.push(route("b", on("every"))),
        }
        for n in 0..4 {
            let t = translate(&c, &options());
            valid(&t);
            let there = (t.config.routes.iter())
                .filter(|r| r.hosts.iter().any(|h| h == "admin.test"))
                .flat_map(|r| r.listeners.clone());
            let there: BTreeSet<String> = there.collect();
            assert_eq!(there, BTreeSet::from(["p80".to_owned()]), "{second} {n}");
            crate::tests::remember(&mut c, &t);
        }
    }
}

/// Nor does a namespace keep it from the listener's own when it asks for it
/// only where it may not have it.
#[test]
fn a_host_goes_back_to_the_listeners_own() {
    let day = "2026-01-01T00:00:00Z";
    let from = |from: &str| json!({ "namespaces": { "from": from } });
    let certificate = json!({ "certificateRefs": [{ "name": "wild" }] });
    let mut c = cluster();
    c.http_routes.clear();
    for ns in ["app", "infra"] {
        team(&mut c, ns);
    }
    let listeners = json!([
        { "name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": from("All") },
        { "name": "admin", "port": 443, "protocol": "HTTPS", "hostname": "admin.test",
          "tls": certificate, "allowedRoutes": from("Same") },
        { "name": "every", "port": 443, "protocol": "HTTPS",
          "tls": certificate, "allowedRoutes": from("All") }]);
    c.gateways[0].spec.listeners = serde_json::from_value(listeners).unwrap();
    let route = |ns: &str, listeners: &[&str]| {
        let on = |l: &&str| json!({ "name": "gw", "namespace": "infra", "sectionName": l });
        let parents: Vec<Value> = listeners.iter().map(on).collect();
        let spec = json!({ "parentRefs": parents, "hostnames": ["admin.test"],
                           "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
        http_route(ns, "r", day, spec)
    };
    let of = |c: &mut Cluster| -> Vec<String> {
        let t = translate(c, &options());
        valid(&t);
        crate::tests::remember(c, &t);
        owners(&t, "admin.test").into_iter().collect()
    };
    c.http_routes.push(route("app", &["http", "every"]));
    assert_eq!(of(&mut c), ["app"]);
    c.http_routes.push(route("infra", &["admin"]));
    assert_eq!(of(&mut c), ["app"]);
    c.http_routes[0] = route("app", &["every"]);
    assert_eq!(of(&mut c), ["infra"]);
    c.http_routes[0] = route("app", &["http", "every"]);
    assert_eq!(of(&mut c), ["infra"]);

    // It keeps it on the way to a port where it may have it.
    c.gateways[0].spec.listeners[1].allowed_routes =
        c.gateways[0].spec.listeners[0].allowed_routes.clone();
    c.serving = Serving::default();
    c.http_routes = vec![route("infra", &["http"])];
    assert_eq!(of(&mut c), ["infra"]);
    let mut waits = route("app", &["http"]);
    waits.meta.created = "2025-01-01T00:00:00Z".into();
    c.http_routes.push(waits);
    c.http_routes[0] = route("infra", &["admin"]);
    assert_eq!(of(&mut c), ["infra"]);
}

/// What is written down is where the host is served, for each that asks for
/// it.
#[test]
fn a_host_is_written_down_with_its_ports() {
    let mut c = bare();
    secret(&mut c, "team-a", "cert");
    let spec = json!({ "tls": [{ "hosts": ["a.test"], "secretName": "cert" }],
                       "rules": [rule("a.test", &[("Prefix", "/")])] });
    add(&mut c, "web", &[], spec.clone());
    let younger = ingress("team-a", "same", "2026-03-01T00:00:00Z", &[], spec);
    c.ingresses.push(younger);
    let no_http = Options {
        reserved_ports: [80].into(),
        ..options()
    };
    for (o, expected) in [(options(), "a.test:80+443"), (no_http, "a.test:443")] {
        c.serving = Serving::default();
        for _ in 0..2 {
            let t = translate(&c, &o);
            valid(&t);
            assert_eq!(status(&t, "team-a", "web").has, [expected]);
            remember(&mut c, &t);
        }
        let t = translate(&c, &o);
        assert_eq!(status(&t, "team-a", "same").has, [expected]);
    }
}

/// Each route has a copy of an Ingress's lists.
#[test]
fn long_lists_do_not_use_up_the_memory() {
    let mut c = bare();
    let (s, e) = service("team-b", "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
    let list: Vec<String> = (0..250).map(|n| format!("10.0.{n}.0/24")).collect();
    let list = list.join(",");
    let deny = ("denylist-source-range", list.as_str());
    let paths: Vec<String> = (0..400).map(|n| format!("/p{n}")).collect();
    let paths: Vec<(&str, &str)> = paths.iter().map(|p| ("Prefix", p.as_str())).collect();
    for n in 0..4 {
        let host = format!("a{n}.test");
        let spec = json!({ "rules": [rule(&host, &paths)] });
        add(&mut c, &format!("web{n}"), &[deny], spec);
    }
    let spec = json!({ "rules": [rule("b.test", &[("Prefix", "/")])] });
    c.ingresses
        .push(ingress("team-b", "web", "2026-03-01T00:00:00Z", &[], spec));
    // Half of 208 MiB for one namespace: 46 for an Ingress with its lists.
    let t = translate(&c, &with_room(208));
    valid(&t);
    assert!(status(&t, "team-b", "web").served);
    let served = |n| status(&t, "team-a", &format!("web{n}")).served;
    assert!(served(0) && !served(3), "{:?}", t.status.ingresses);
    let why = &status(&t, "team-a", "web3").problems[0];
    assert!(why.contains("need more than 104 MiB"), "{why}");
    // And what had no room is closed.
    let of_last = t.config.routes.iter().filter(|r| r.hosts == ["a3.test"]);
    assert_eq!(of_last.filter(|r| is_closed(r)).count(), 400);
}

/// Hosts and `tls` of one Ingress are not multiplied with each other.
#[test]
fn many_hosts_and_tls_are_translated_soon() {
    let mut c = bare();
    let n = 2_000;
    let hosts: Vec<String> = (0..n).map(|i| format!("h{i}.test")).collect();
    let rules: Vec<Value> = hosts.iter().map(|h| rule(h, &[("Prefix", "/")])).collect();
    let tls: Vec<Value> = (0..n)
        .map(|i| json!({ "hosts": hosts, "secretName": format!("s{i}") }))
        .collect();
    let small: Vec<Value> = (hosts.iter().enumerate())
        .map(|(i, h)| json!({ "hosts": [h], "secretName": format!("s{i}") }))
        .collect();
    for i in 0..n {
        secret(&mut c, "team-a", &format!("s{i}"));
    }
    // 4 million names in one Ingress are more than etcd takes: a tenth.
    let few = json!({ "tls": tls[..n / 10], "rules": rules });
    add(&mut c, "all", &[], few);
    add(&mut c, "each", &[], json!({ "tls": small, "rules": rules }));
    let started = std::time::Instant::now();
    let t = translate(&c, &options());
    let took = started.elapsed();
    valid(&t);
    assert!(status(&t, "team-a", "all").served);
    assert!(took.as_secs() < 10, "{took:?}");
}

/// A listener's name is not reached through a route for more names than
/// that, by whoever the listener does not let in; whatever is asked for, the
/// document stays one the gateway takes.
#[test]
fn a_name_only_a_listener_has_is_nobody_elses() {
    let gateway = |ns: &str, port: u16, host: Option<&str>, all: bool| {
        let from = if all { "All" } else { "Same" };
        let spec = json!({ "gatewayClassName": "ployrix", "listeners": [
            { "name": "web", "port": port, "protocol": "HTTP", "hostname": host,
              "allowedRoutes": { "namespaces": { "from": from } } }] });
        obj(ns, "gw", "2026-01-01T00:00:00Z", spec)
    };
    let has = |t: &Translation, host: &str| -> Option<String> {
        let mut of = t.config.routes.iter();
        of.find(|r| r.hosts.contains(&host.to_owned()))
            .map(|r| r.tenant.clone())
    };
    let team = |c: &mut Cluster, host: Option<&str>| {
        let mut rule = rule("", &[("Prefix", "/")]);
        rule["host"] = json!(host);
        c.ingresses.push(ingress(
            "team-b",
            "wide",
            "2026-02-01T00:00:00Z",
            &[],
            json!({ "rules": [rule] }),
        ));
    };
    let login = Some("login.example.com");
    let wild = Some("*.example.com");

    // For every host: the name is not among them.
    let mut c = bare();
    c.gateways.push(gateway("infra", 80, login, false));
    team(&mut c, None);
    let t = translate(&c, &options());
    valid(&t);
    assert!(status(&t, "team-b", "wide").served);
    assert_eq!(has(&t, "login.example.com").as_deref(), Some("infra"));
    // A wildcard over it is refused: both cannot be in one document.
    let mut c = bare();
    c.gateways.push(gateway("infra", 80, login, false));
    team(&mut c, wild);
    let t = translate(&c, &options());
    valid(&t);
    let st = status(&t, "team-b", "wide");
    assert!(
        !st.served && st.problems[0].contains("covers 'login"),
        "{st:?}"
    );
    // Unless the listener lets the namespace in.
    let mut c = bare();
    c.gateways.push(gateway("infra", 80, login, true));
    team(&mut c, wild);
    let t = translate(&c, &options());
    valid(&t);
    assert!(status(&t, "team-b", "wide").served);

    let names = [None, login, wild, Some("other.example.com")];
    for (first, second) in names.iter().flat_map(|a| names.map(|b| (*a, b))) {
        for (all, asked) in [false, true]
            .into_iter()
            .flat_map(|all| names.map(|n| (all, n)))
        {
            let mut c = bare();
            c.gateways.push(gateway("infra", 80, first, false));
            c.gateways.push(gateway("ops", 8080, second, all));
            team(&mut c, asked);
            team(&mut c, None);
            c.ingresses[1].meta.name = "every".into();
            let t = translate(&c, &options());
            valid(&t);
            // What is served there is served by whom the listener lets in.
            if first == login && second != login {
                let owner = has(&t, "login.example.com");
                assert!(owner.as_deref() != Some("team-b"), "{second:?} {asked:?}");
            }
        }
    }
}

/// With `n` MiB for routes.
fn with_room(n: u64) -> Options {
    Options {
        memory: (4 * n).min(64 + n) << 20,
        ..options()
    }
}

fn team(c: &mut Cluster, ns: &str) {
    let (s, e) = service(ns, "web", 80, &["10.0.1.1"]);
    c.services.push(s);
    c.endpoints.push(e);
}

/// The statuses of `t` as the controller finds them again.
fn remember(c: &mut Cluster, t: &Translation) {
    for ((ns, name), st) in &t.status.ingresses {
        let of = ("Ingress", ns.clone(), name.clone());
        c.serving.routes.insert(of, st.has.clone());
    }
}

/// What a host gets for `/`: of its own routes, or of one for every host
/// that may have it.
fn front<'a>(t: &'a Translation, host: &str) -> Vec<&'a gc::Route> {
    let of = |h: &str| -> Vec<&gc::Route> {
        (t.config.routes.iter())
            .filter(|r| r.hosts.iter().any(|x| x == h))
            .collect()
    };
    match of(host) {
        own if own.is_empty() => of("*"),
        own => own,
    }
}

/// Older routes that are changed, or many of them, take no room from what
/// others have served: neither its host nor its visitors.
#[test]
fn who_grows_takes_no_room_from_others() {
    let mut c = bare();
    let old = ["old-1", "old-2", "old-3"];
    let paths = |n: usize| -> Vec<String> { (0..n).map(|i| format!("/p{i}")).collect() };
    let of = |ns: &str, n: usize| {
        let paths = paths(n);
        let paths: Vec<_> = paths.iter().map(|p| ("Prefix", p.as_str())).collect();
        json!({ "rules": [rule(&format!("{ns}.test"), &paths)], "defaultBackend": to("web") })
    };
    for ns in old {
        team(&mut c, ns);
        c.ingresses
            .push(ingress(ns, "web", "2026-02-01T00:00:00Z", &[], of(ns, 1)));
    }
    team(&mut c, "young");
    let spec = json!({ "rules": [rule("shop.test", &[("Prefix", "/")])] });
    c.ingresses
        .push(ingress("young", "shop", "2026-03-01T00:00:00Z", &[], spec));
    let o = with_room(8);
    let t = translate(&c, &o);
    valid(&t);
    assert!(t.status.ingresses.values().all(|s| s.served));
    remember(&mut c, &t);
    let serving = c.serving.clone();
    for (n, ns) in old.iter().enumerate() {
        c.ingresses[n] = ingress(ns, "web", "2026-02-01T00:00:00Z", &[], of(ns, 250));
    }
    // Also after a start without any status.
    for serving in [serving, Serving::default()] {
        c.serving = serving;
        let t = translate(&c, &o);
        valid(&t);
        assert!(status(&t, "young", "shop").served);
        let refused = |ns: &&&str| !status(&t, ns, "web").served;
        let refused: Vec<_> = old.iter().filter(refused).collect();
        let [refused] = refused[..] else {
            panic!("{refused:?}");
        };
        let why = &status(&t, refused, "web").problems[0];
        assert!(
            why.contains("no room for more than 7 MiB of routes"),
            "{why}"
        );
        // Its host is no visitor of the others' routes for every host.
        let front = front(&t, &format!("{refused}.test"));
        assert!(!front.is_empty());
        assert!(front.iter().all(|r| r.tenant == *refused && is_closed(r)));
    }
}

/// With hardly any room left a refused Ingress is closed all the same.
#[test]
fn what_is_refused_is_closed_in_a_full_table() {
    let mut c = bare();
    for ns in ["old-1", "old-2", "young"] {
        team(&mut c, ns);
    }
    let hosts = |ns: &str| -> Vec<Value> {
        (0..1_500)
            .map(|i| rule(&format!("h{i}.{ns}.test"), &[("Prefix", "/")]))
            .collect()
    };
    let (d1, d2, d3) = (
        "2026-02-01T00:00:00Z",
        "2026-02-02T00:00:00Z",
        "2026-02-03T00:00:00Z",
    );
    let wild = json!({ "rules": [rule("*.shop.test", &[("Prefix", "/")])] });
    c.ingresses.push(ingress("young", "wild", d1, &[], wild));
    for ns in ["old-1", "old-2"] {
        let spec = json!({ "rules": hosts(ns) });
        c.ingresses.push(ingress(ns, "x", d2, &[], spec));
    }
    let paths: Vec<String> = (0..200).map(|i| format!("/p{i}")).collect();
    let paths: Vec<_> = paths.iter().map(|p| ("Prefix", p.as_str())).collect();
    let admin = json!({ "rules": [rule("admin.shop.test", &paths)] });
    let set = [("auth-url", "x")];
    c.ingresses.push(ingress("young", "admin", d3, &set, admin));
    let t = translate(&c, &with_room(8));
    valid(&t);
    assert!(status(&t, "young", "wild").served && !status(&t, "young", "admin").served);
    let front = front(&t, "admin.shop.test");
    assert!(!front.is_empty() && front.iter().all(|r| is_closed(r)));
}

/// An upstream has all targets of its Service, for each rule that names it.
#[test]
fn many_targets_do_not_use_up_the_memory() {
    let mut c = cluster();
    let ips: Vec<String> = (0..1_000)
        .map(|i| format!("10.1.{}.{}", i / 250, 1 + i % 250))
        .collect();
    let ips: Vec<&str> = ips.iter().map(String::as_str).collect();
    let (s, e) = service("team-a", "large", 80, &ips);
    c.services.push(s);
    c.endpoints.push(e);
    for i in 0..60 {
        let spec = simple(&[&format!("a{i}.example.com")], "large");
        let route = http_route("team-a", &format!("r{i:02}"), "2026-02-01T00:00:00Z", spec);
        c.http_routes.push(route);
    }
    let t = translate(&c, &with_room(256));
    valid(&t);
    let targets: usize = t.config.upstreams.iter().map(|u| u.targets.len()).sum();
    assert_eq!(targets, 51_000);
    let (_, why) = accepted(&t, RouteKind::Http, "team-a", "r51");
    assert!(why.contains("need more than 128 MiB"), "{why}");
}

/// A listener has its name while its certificate is not there, too, and for
/// routes of the Gateway API as for Ingresses.
#[test]
fn a_listeners_name_is_not_another_namespaces() {
    for (secret_there, https) in [(false, true), (true, true), (true, false)] {
        for host in ["login.example.com", "*.example.com", "a.example.com"] {
            let mut c = cluster();
            c.secrets.clear();
            c.ingress_classes
                .push(class("ployrix", "ployrix.dev/gateway"));
            let mut login = json!({
                "name": "login", "port": 443, "protocol": "HTTPS", "hostname": "login.example.com",
                "tls": { "certificateRefs": [{ "name": "login" }] },
                "allowedRoutes": { "namespaces": { "from": "Same" } },
            });
            let mut wide = json!({
                "name": "wide", "port": 443, "protocol": "HTTPS",
                "tls": { "certificateRefs": [{ "name": "wide" }] },
                "allowedRoutes": { "namespaces": { "from": "All" } },
            });
            if !https {
                for l in [&mut login, &mut wide] {
                    (l["port"], l["protocol"]) = (json!(80), json!("HTTP"));
                    l.as_object_mut().unwrap().remove("tls");
                }
            }
            let class = &c.gateways[0].spec.gateway_class_name;
            let spec = json!({ "gatewayClassName": class, "listeners": [login, wide] });
            c.gateways[0].spec = serde_json::from_value(spec).unwrap();
            let (ns, name) = (
                c.gateways[0].meta.namespace.clone(),
                c.gateways[0].meta.name.clone(),
            );
            secret(&mut c, &ns, "wide");
            if secret_there {
                secret(&mut c, &ns, "login");
            }
            team(&mut c, "team-b");
            let mut by_route = c.clone();
            let spec = json!({ "rules": [rule(host, &[("Prefix", "/")])] });
            let day = "2026-02-02T00:00:00Z";
            c.ingresses.push(ingress("team-b", "x", day, &[], spec));
            let spec = json!({
                "parentRefs": [{ "name": name, "namespace": ns }], "hostnames": [host],
                "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }],
            });
            let route = http_route("team-b", "x", day, spec);
            by_route.http_routes.push(route);
            for (what, c) in [("Ingress", &c), ("HTTPRoute", &by_route)] {
                let t = translate(c, &options());
                valid(&t);
                let has = (t.config.routes.iter()).any(|r| {
                    r.tenant == "team-b" && r.hosts.iter().any(|h| h == host) && !is_closed(r)
                });
                let of = format!("{what} {host}, Secret there: {secret_there}, HTTPS: {https}");
                // An Ingress has port 80 for a name without a listener.
                assert_eq!(has, host == "a.example.com", "{of}: {:?}", plan(&t));
            }
        }
    }
}

/// The status says so where a refused route leaves a match open.
#[test]
fn a_match_that_stays_open_is_named() {
    for (path, open) in [("/", true), ("/admin", false)] {
        let mut c = cluster();
        let mut spec = simple(&["app.example.com"], "web");
        spec["rules"][0]["matches"] = json!([{
            "path": { "type": "PathPrefix", "value": path },
            "queryParams": [{ "name": "admin", "value": "v".repeat(5_000) }],
        }]);
        let route = http_route("team-a", "bad", "2026-02-01T00:00:00Z", spec);
        c.http_routes.push(route);
        let t = translate(&c, &options());
        valid(&t);
        let (served, why) = accepted(&t, RouteKind::Http, "team-a", "bad");
        assert!(!served);
        assert_eq!(
            why.contains("other routes for the host get it"),
            open,
            "{why}"
        );
        assert_eq!(t.config.routes.is_empty(), open);
    }
}

/// An Ingress of `ns` with `n` hosts below `domain`, all with one path.
fn hosts_of(domain: &str, n: usize) -> Value {
    let all = (0..n).map(|i| rule(&format!("h{i}.{domain}"), &[("Prefix", "/")]));
    json!({ "rules": all.collect::<Vec<_>>() })
}

const EVERY: &str = "every host";

/// `*` of a namespace, for all paths.
fn every(ns: &str, created: &str) -> Ingress {
    ingress(
        ns,
        "every",
        created,
        &[],
        json!({ "defaultBackend": to("web") }),
    )
}

/// Hosts that are shut, some of them served before and others new, are in the
/// document once for each listener, whatever they are shut for.
#[test]
fn old_and_new_hosts_are_shut_in_a_valid_document() {
    let mut c = bare();
    for ns in ["evil", "good"] {
        team(&mut c, ns);
        secret(&mut c, ns, "cert");
    }
    let day = "2026-02-01T00:00:00Z";
    let spec = |host: &str, n: usize| {
        let paths: Vec<String> = (0..n).map(|i| format!("/{i}")).collect();
        let paths: Vec<_> = paths.iter().map(|p| ("Exact", p.as_str())).collect();
        json!({ "rules": [rule(host, &paths)],
                "tls": [{ "hosts": [host], "secretName": "cert" }] })
    };
    let o = Options {
        memory: 4 << 20,
        ..options()
    };
    let put = |c: &mut Cluster, ns: &str, name: &str, n: usize| {
        let spec = spec(&format!("{name}.{ns}.test"), n);
        c.ingresses.retain(|i| i.meta.name != name);
        c.ingresses.push(ingress(ns, name, day, &[], spec));
    };
    put(&mut c, "evil", "had", 1);
    let t = translate(&c, &o);
    assert!(status(&t, "evil", "had").served);
    remember(&mut c, &t);
    for name in ["fill", "had", "new"] {
        put(&mut c, "evil", name, 40);
    }
    put(&mut c, "good", "site", 1);
    let t = translate(&c, &o);
    valid(&t);
    let shut = |host: &str| {
        let mut all = t.config.routes.iter();
        all.any(|r| r.hosts.iter().any(|h| h == host) && r.path_prefix == "/" && is_closed(r))
    };
    assert!(shut("had.evil.test") && shut("new.evil.test"));
    assert!(status(&t, "good", "site").served);
}

/// With less memory than before there may be no room for all names that are
/// served. Then nothing is served for every host: it would get the visitors
/// of those. They are not forgotten.
#[test]
fn a_served_name_without_room_goes_to_nobody() {
    let mut c = bare();
    team(&mut c, "shops");
    team(&mut c, "late");
    let day = "2026-02-01T00:00:00Z";
    let spec = hosts_of("shops.test", 3_000);
    c.ingresses.push(ingress("shops", "all", day, &[], spec));
    c.ingresses.push(every("late", "2026-03-01T00:00:00Z"));
    let o = with_room(64);
    let t = translate(&c, &o);
    assert!(status(&t, "shops", "all").served && !t.names_lost);
    assert_eq!(front(&t, "unknown.test")[0].tenant, "late");
    remember(&mut c, &t);
    let less = translate(&c, &with_room(2));
    valid(&less);
    assert!(less.names_lost && !status(&less, "shops", "all").served);
    assert_eq!(status(&less, "shops", "all").has.len(), 3_000);
    let all = less.config.routes.iter();
    assert_eq!(all.filter(|r| r.hosts.iter().any(|h| h == "*")).count(), 0);
    let why = &status(&less, "late", "every").problems;
    assert!(why.iter().any(|w| w.contains(EVERY)), "{why:?}");
    remember(&mut c, &less);
    let t = translate(&c, &o);
    assert!(status(&t, "shops", "all").served && !t.names_lost);
    assert_eq!(front(&t, "unknown.test")[0].tenant, "late");
}

/// Hosts of a refused Ingress that are too many to be shut one by one are not
/// reached through what its namespace has for more names, and the status of
/// both says so. Others are not concerned.
#[test]
fn too_many_refused_hosts_close_what_would_answer_for_them() {
    for wide in ["*", "*.shop.test"] {
        let mut c = bare();
        team(&mut c, "team");
        team(&mut c, "good");
        let old = "2026-01-01T00:00:00Z";
        let mut spec = json!({ "rules": [rule(wide, &[("Prefix", "/")])] });
        if wide == "*" {
            spec["rules"][0].as_object_mut().unwrap().remove("host");
        }
        c.ingresses.push(ingress("team", "wide", old, &[], spec));
        let mut good = json!({ "rules": [rule("", &[("Prefix", "/good")])] });
        good["rules"][0].as_object_mut().unwrap().remove("host");
        c.ingresses.push(ingress("good", "every", old, &[], good));
        let spec = hosts_of("shop.test", 3_000);
        let set = [("auth-url", "x")];
        let day = "2026-02-01T00:00:00Z";
        c.ingresses.push(ingress("team", "admin", day, &set, spec));
        let t = translate(&c, &with_room(2));
        valid(&t);
        assert!(!t.names_lost);
        for host in ["h0.shop.test", "h2999.shop.test"] {
            let mut all = t.config.routes.iter().filter(|r| r.tenant == "team");
            let on = |r: &gc::Route| {
                let name = |h: &String| h == host || h == "*.shop.test" || h == "*";
                r.hosts.iter().any(name)
            };
            assert!(all.all(|r| !on(r) || is_closed(r)), "{wide} {host}");
        }
        assert!(front(&t, "x.test").iter().any(|r| r.tenant == "good"));
        let why = &status(&t, "team", "admin").problems;
        let said = |w: &String| w.starts_with("to close its hosts");
        assert!(why.iter().any(said), "{why:?}");
        if wide == "*" {
            let why = &status(&t, "team", "wide").problems;
            assert!(why.iter().any(|w| w.contains(EVERY)), "{why:?}");
        }
    }
}

/// A refused Ingress for a host of another namespace, where that has no room
/// to be named: what its own namespace has for every host is not open there.
#[test]
fn a_refused_host_of_another_namespace_is_not_open() {
    let mut c = bare();
    team(&mut c, "owner");
    team(&mut c, "team");
    let set = [("auth-url", "x")];
    let spec = hosts_of("shop.test", 3_000);
    let day = "2026-01-01T00:00:00Z";
    c.ingresses.push(ingress("owner", "all", day, &set, spec));
    c.ingresses.push(every("team", "2026-02-01T00:00:00Z"));
    let all = translate(&c, &with_room(2));
    let named = |t: &Translation, h: &str| {
        let mut all = t.config.routes.iter().flat_map(|r| &r.hosts);
        all.any(|n| n == h)
    };
    let mut lost = (0..3_000).map(|i| format!("h{i}.shop.test"));
    let lost = lost.find(|h| !named(&all, h)).expect("no room for all");
    // Nobody asked `team` to close it.
    assert_eq!(front(&all, &lost)[0].tenant, "team");
    let spec = json!({ "rules": [rule(&lost, &[("Prefix", "/admin")])] });
    let day = "2026-03-01T00:00:00Z";
    c.ingresses.push(ingress("team", "admin", day, &set, spec));
    let t = translate(&c, &with_room(2));
    valid(&t);
    assert!(!named(&t, &lost) && front(&t, &lost).is_empty());
    let why = &status(&t, "team", "admin").problems;
    let said = |w: &String| w.starts_with("to close its hosts");
    assert!(why.iter().any(said), "{why:?}");
}

/// Never served names that need all the room there is, with a wildcard over
/// each of the last: closing takes many rounds, and costs nobody else what
/// they serve for every host.
#[test]
fn hosts_that_do_not_fit_close_nothing_of_others() {
    let mut c = bare();
    team(&mut c, "evil");
    team(&mut c, "good");
    let (old, day) = ("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z");
    c.ingresses.push(every("good", old));
    let long = format!("{0}.{0}.{0}.evil.test", "y".repeat(40));
    let of = |at: std::ops::Range<usize>, begin: &str| {
        let rules = at.map(|i| rule(&format!("{begin}.z{i:06}.{long}"), &[("Prefix", "/")]));
        json!({ "rules": rules.collect::<Vec<_>>() })
    };
    let spec = json!({ "rules": [rule("tls.good.test", &[("Prefix", "/")])],
                       "tls": [{ "hosts": ["tls.good.test"], "secretName": "cert" }] });
    secret(&mut c, "good", "cert");
    c.ingresses.push(ingress("good", "tls", old, &[], spec));
    let mut closed = 0;
    for n in (4_000..4_400).step_by(16) {
        let mut c = c.clone();
        let wild = of(n - 900..n, "*");
        c.ingresses.push(ingress("evil", "wild", old, &[], wild));
        let set = [("auth-url", "x")];
        c.ingresses
            .push(ingress("evil", "none", day, &set, of(0..n, "w")));
        let t = translate(&c, &with_room(16));
        assert!(!t.names_lost, "{n}");
        assert_eq!(front(&t, "unknown.test")[0].tenant, "good", "{n}");
        for r in t.config.routes.iter().filter(|r| r.tenant == "evil") {
            let wild = r.hosts.iter().filter_map(|h| h.strip_prefix("*."));
            let shut = |name: &str| {
                let host = format!("w.{name}");
                let mut all = t.config.routes.iter().filter(|r| r.hosts.contains(&host));
                all.any(is_closed)
            };
            assert!(is_closed(r) || wild.clone().all(shut), "{n}");
        }
        let why = &status(&t, "evil", "none").problems;
        closed += usize::from(why.iter().any(|w| w.starts_with("to close its hosts")));
    }
    assert!(closed > 5, "{closed}");
}

/// A refused wildcard cannot be closed where somebody else has a name below
/// it: the namespace's own routes for every host are there then, and the
/// status says so.
#[test]
fn a_wildcard_over_the_name_of_another_is_said_to_be_open() {
    let said = |t: &Translation, name: &str| {
        let why = &status(t, "team", name).problems;
        why.iter().any(|w| w.starts_with("for names below"))
    };
    for set in [&[][..], &[("auth-url", "x")]] {
        let mut c = bare();
        team(&mut c, "team");
        team(&mut c, "other");
        let admin = json!({ "rules": [rule("*.shop.test", &[("Prefix", "/admin")])] });
        let day = "2026-03-01T00:00:00Z";
        c.ingresses.push(ingress("team", "admin", day, set, admin));
        c.ingresses.push(every("team", "2026-01-01T00:00:00Z"));
        assert!(!said(&translate(&c, &options()), "admin"));
        let of = json!({ "rules": [rule("x.shop.test", &[("Prefix", "/")])] });
        let day = "2026-02-01T00:00:00Z";
        c.ingresses.push(ingress("other", "x", day, &[], of));
        let t = translate(&c, &options());
        valid(&t);
        assert!(said(&t, "admin") && !said(&t, "every"));
        // Without such routes nothing is open.
        c.ingresses.retain(|i| i.meta.name != "every");
        assert!(!said(&translate(&c, &options()), "admin"));
        // Whoever has the wildcard answers for the names below it.
        c.ingresses.push(every("team", "2026-01-01T00:00:00Z"));
        let of = json!({ "rules": [rule("*.shop.test", &[("Prefix", "/")])] });
        c.ingresses.push(ingress("other", "x", day, &[], of));
        assert!(!said(&translate(&c, &options()), "admin"));
    }
}

/// Over HTTPS as well where the Ingress has no `tls` of its own: a refused one
/// is closed there, and the `tls` of others of its namespace count for it.
#[test]
fn a_wildcard_can_be_open_over_https_only() {
    let day = "2026-01-01T00:00:00Z";
    for (refused, tls_of_others, open) in [
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        let mut c = cluster();
        c.ingress_classes = bare().ingress_classes;
        c.http_routes.clear();
        for ns in ["team", "other"] {
            team(&mut c, ns);
        }
        let listeners = json!([{ "name": "https", "port": 443, "protocol": "HTTPS",
            "tls": { "certificateRefs": [{ "name": "wild" }] },
            "allowedRoutes": { "namespaces": { "from": "All" } } }]);
        c.gateways[0].spec.listeners = serde_json::from_value(listeners).unwrap();
        let every = json!({ "parentRefs": [{ "name": "gw", "namespace": "infra" }],
                            "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
        c.http_routes.push(http_route("team", "every", day, every));
        let of = json!({ "rules": [rule("x.shop.test", &[("Prefix", "/")])] });
        c.ingresses.push(ingress("other", "x", day, &[], of));
        let day = "2026-02-01T00:00:00Z";
        let set: &[(&str, &str)] = if refused { &[("auth-url", "x")] } else { &[] };
        let admin = json!({ "rules": [rule("*.shop.test", &[("Prefix", "/admin")])] });
        c.ingresses.push(ingress("team", "admin", day, set, admin));
        if tls_of_others {
            let tls = json!({ "tls": [{ "hosts": ["*.shop.test"], "secretName": "cert" }],
                              "rules": [rule("own.test", &[("Prefix", "/")])] });
            c.ingresses.push(ingress("team", "tls", day, &[], tls));
        }
        let t = translate(&c, &options());
        valid(&t);
        let why = &status(&t, "team", "admin").problems;
        let said = why.iter().any(|w| w.starts_with("for names below"));
        assert_eq!(said, open, "{refused} {tls_of_others}: {why:?}");
    }
}

/// The same with routes of a Gateway, where the ports can differ.
#[test]
fn a_wildcard_is_open_only_on_the_ports_it_is_asked_for() {
    for (port, open) in [(80, true), (8080, false)] {
        let mut c = cluster();
        let day = "2026-01-01T00:00:00Z";
        let class = c.gateways[0].spec.gateway_class_name.clone();
        let from = json!({ "namespaces": { "from": "All" } });
        let listener = |name: &str, port: u16| json!({ "name": name, "port": port, "protocol": "HTTP", "allowedRoutes": from });
        let spec = json!({ "gatewayClassName": class,
                           "listeners": [listener("a", 80), listener("b", 8080)] });
        c.gateways = vec![obj("shop", "gw", day, spec)];
        c.http_routes.clear();
        let mut route = |ns: &str, name: &str, port: u16, hosts: Value| {
            let parent = json!({ "name": "gw", "namespace": "shop", "port": port });
            let spec = json!({ "parentRefs": [parent], "hostnames": hosts,
                               "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
            c.http_routes.push(http_route(ns, name, day, spec));
        };
        route("other", "login", 80, json!(["login.zone.test"]));
        route("team", "wild", 80, json!(["*.zone.test"]));
        route("other", "wild", 8080, json!(["login.more.test"]));
        route("third", "wild", 8080, json!(["*.more.test"]));
        route("team", "every", port, json!([]));
        team(&mut c, "team");
        team(&mut c, "other");
        let t = translate(&c, &options());
        valid(&t);
        let said = format!("{:?}", t.status.routes);
        assert_eq!(
            said.contains("for names below the wildcard"),
            open,
            "{port}: {said}"
        );
        assert_eq!(t.refused["*.zone.test"], "team");
    }
}

/// Two of a namespace ask for the same: when the one that serves it goes, as
/// with a new name, the other has the host, not who asked for it in vain.
#[test]
fn a_host_stays_with_its_namespace_when_one_of_two_goes() {
    let days = [
        "2026-01-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        "2026-03-01T00:00:00Z",
    ];
    let kinds = [("Ingress", "Ingress"), ("HTTPRoute", "HTTPRoute")];
    // Both are there for a while, or one comes as the other goes; with the
    // host's name, or a place without one; and with a controller that never
    // saw the first one, where both were there.
    let all = kinds.iter().flat_map(|k| {
        let ways = [
            (true, true, false),
            (true, true, true),
            (true, false, false),
            (false, true, false),
            (false, false, false),
        ];
        ways.map(|(both, named, anew)| (*k, both, named, anew))
    });
    for ((first, second), both, named, anew) in all {
        let mut c = cluster();
        let class = c.gateways[0].spec.gateway_class_name.clone();
        c.classes.truncate(1);
        c.ingress_classes = bare().ingress_classes;
        let every = json!({ "namespaces": { "from": "All" } });
        let spec = json!({ "gatewayClassName": class, "listeners": [
            { "name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": every }] });
        c.gateways = vec![obj("shop", "gw", days[0], spec)];
        c.http_routes.clear();
        for ns in ["shop", "evil"] {
            team(&mut c, ns);
        }
        let ask = |c: &mut Cluster, kind: &str, ns: &str, name: &str, day: &str| {
            if kind == "Ingress" {
                let host = if named { "a.shop.test" } else { "" };
                let of = json!({ "rules": [rule(host, &[("Prefix", "/")])] });
                c.ingresses.push(ingress(ns, name, day, &[], of));
            } else {
                let hosts: &[&str] = if named { &["a.shop.test"] } else { &[] };
                let spec = json!({ "parentRefs": [{ "name": "gw", "namespace": "shop" }],
                                   "hostnames": hosts,
                                   "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
                c.http_routes.push(http_route(ns, name, day, spec));
            }
        };
        ask(&mut c, first, "shop", "old", days[1]);
        let t = translate(&c, &options());
        crate::tests::remember(&mut c, &t);
        for kind in ["Ingress", "HTTPRoute"] {
            ask(&mut c, kind, "evil", "waits", days[0]);
        }
        ask(&mut c, second, "shop", "new", days[2]);
        if both {
            let t = translate(&c, &options());
            crate::tests::remember(&mut c, &t);
        }
        c.ingresses.retain(|i| i.meta.name != "old");
        c.http_routes.retain(|r| r.meta.name != "old");
        if anew {
            c.serving.routes.retain(|(_, _, name), _| name != "old");
        }
        for _ in 0..2 {
            let t = translate(&c, &options());
            valid(&t);
            let of = if named { "a.shop.test" } else { "*" };
            let has: Vec<_> = owners(&t, of).into_iter().collect();
            assert_eq!(has, ["shop"], "{first}, {second}, {both}, {named}, {anew}");
            crate::tests::remember(&mut c, &t);
        }
        // Nobody of the namespace asks for it any more.
        c.ingresses.retain(|i| i.meta.name != "new");
        c.http_routes.retain(|r| r.meta.name != "new");
        let t = translate(&c, &options());
        let of = if named { "a.shop.test" } else { "*" };
        let has: Vec<_> = owners(&t, of).into_iter().collect();
        assert_eq!(has, ["evil"], "{first}, {second}, {both}, {named}, {anew}");
    }
}

/// What there is no room for has no hosts either: with the next change each
/// of them would have a place in the document, and take the memory after all.
#[test]
fn what_has_no_room_has_no_hosts() {
    let mut c = bare();
    team(&mut c, "shop");
    for n in 0..20 {
        let hosts: Vec<String> = (0..200).map(|h| format!("h{h}.i{n}.test")).collect();
        let rules: Vec<_> = hosts.iter().map(|h| rule(h, &[("Prefix", "/")])).collect();
        let (name, day) = (
            format!("i{n:02}"),
            format!("2026-01-{:02}T00:00:00Z", n + 1),
        );
        c.ingresses
            .push(ingress("shop", &name, &day, &[], json!({ "rules": rules })));
    }
    let o = with_room(8);
    let has = |t: &Translation| -> Vec<(bool, usize)> {
        let all = t.status.ingresses.values();
        all.map(|st| (st.served, st.has.len())).collect()
    };
    let first = translate(&c, &o);
    valid(&first);
    let had = has(&first);
    assert!(had.contains(&(true, 200)) && had.contains(&(false, 0)));
    assert!(had.iter().all(|(served, n)| *served == (*n > 0)), "{had:?}");
    remember(&mut c, &first);
    let second = translate(&c, &o);
    assert_eq!(has(&second), had);
    assert_eq!(second.config.routes.len(), first.config.routes.len());
}

/// There was no room to write down all hosts of a namespace: what its
/// Ingresses ask for is not given to others at a start, unless they are
/// known to have it.
#[test]
fn hosts_that_may_have_been_there_are_not_given_away() {
    let mut c = bare();
    for ns in ["shop", "evil", "third"] {
        team(&mut c, ns);
    }
    let asks = |hosts: &[&str]| {
        let rules = hosts.iter().map(|h| rule(h, &[("Prefix", "/")]));
        json!({ "rules": rules.collect::<Vec<_>>() })
    };
    let [old, day] = ["2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"];
    let hosts = ["a.shop.test", "third.test", "*.wide.test"];
    c.ingresses
        .push(ingress("shop", "shop", day, &[], asks(&hosts)));
    let hosts = ["a.shop.test", "x.wide.test", "own.test"];
    c.ingresses
        .push(ingress("evil", "evil", old, &[], asks(&hosts)));
    c.ingresses
        .push(ingress("third", "third", day, &[], asks(&["third.test"])));
    let third = (RouteKind::Ingress.kind(), "third".into(), "third".into());
    c.serving.routes.insert(third, vec!["third.test".into()]);
    let of = |t: &Translation, host: &str| owners(t, host).into_iter().collect::<Vec<_>>();

    // By age alone.
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(of(&t, "a.shop.test"), ["evil"]);
    assert_eq!(of(&t, "third.test"), ["third"]);

    c.serving.unsure = ["shop".to_owned()].into();
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(of(&t, "a.shop.test"), ["shop"]);
    assert_eq!(of(&t, "*.wide.test"), ["shop"]);
    assert!(of(&t, "x.wide.test").is_empty());
    assert_eq!(of(&t, "own.test"), ["evil"]);
    assert_eq!(of(&t, "third.test"), ["third"]);
    assert_eq!(t.refused["a.shop.test"], "evil");
    assert_eq!(t.refused["third.test"], "shop");

    // Nobody knows: then it is by age again.
    c.serving.unsure.insert("evil".into());
    let t = translate(&c, &options());
    valid(&t);
    assert_eq!(of(&t, "a.shop.test"), ["evil"]);
}

/// Names a route has but does not serve for the moment need their room
/// beside those of the routes that are chosen.
#[test]
fn names_that_wait_are_not_given_away_twice() {
    let mut c = cluster();
    let class = c.gateways[0].spec.gateway_class_name.clone();
    let day = "2026-01-01T00:00:00Z";
    let listener = |name: &str, port: u16, protocol: &str, tls: Value| {
        json!({ "name": name, "port": port, "protocol": protocol, "tls": tls,
                "hostname": format!("*.{name}.test") })
    };
    let certificate = json!({ "certificateRefs": [{ "name": "cert" }] });
    let listeners = [
        listener("a", 443, "HTTPS", certificate),
        listener("b", 80, "HTTP", Value::Null),
    ];
    let spec = json!({ "gatewayClassName": class, "listeners": listeners });
    c.gateways = vec![obj("shop", "gw", day, spec)];
    c.http_routes.clear();
    secret(&mut c, "shop", "cert");
    let good = ["b1", "b2", "b3", "b4", "b5"];
    for ns in good.iter().chain(&["shop"]) {
        team(&mut c, ns);
    }
    for r in 0..100 {
        let mut hosts: Vec<String> = (0..15).map(|i| format!("h{r}-{i}.a.test")).collect();
        hosts.push(format!("h{r}.b.test"));
        let spec = json!({ "parentRefs": [{ "name": "gw" }], "hostnames": hosts,
                           "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }] });
        c.http_routes
            .push(http_route("shop", &format!("r{r}"), day, spec));
    }
    c.classes.truncate(1);
    c.ingress_classes = bare().ingress_classes;
    c.ingresses.push(every("b1", day));
    let o = with_room(16);
    let t = translate(&c, &o);
    assert!(!t.names_lost);
    crate::tests::remember(&mut c, &t);
    // Its certificate is gone, and others need all the room.
    c.secrets.remove(&("shop".to_owned(), "cert".to_owned()));
    let later = "2026-02-01T00:00:00Z";
    for ns in good {
        for i in 0..300 {
            let spec = hosts_of(&format!("s{i}.{ns}.test"), 1);
            c.ingresses
                .push(ingress(ns, &format!("s{i}"), later, &[], spec));
        }
    }
    for _ in 0..3 {
        let t = translate(&c, &o);
        valid(&t);
        assert!(!t.names_lost);
        crate::tests::remember(&mut c, &t);
    }
}

/// Names one after the other, each served for once, take no room from others.
#[test]
fn names_count_as_their_namespaces_part() {
    let mut c = bare();
    let good = ["a", "b", "c"];
    for ns in good {
        team(&mut c, ns);
        for i in 0..40 {
            let spec = hosts_of(&format!("s{i}.{ns}.test"), 1);
            let day = "2026-02-01T00:00:00Z";
            c.ingresses
                .push(ingress(ns, &format!("s{i}"), day, &[], spec));
        }
    }
    team(&mut c, "evil");
    let o = with_room(8);
    for step in 0..12 {
        let spec = hosts_of(&format!("s{step}.evil.test"), 400);
        // Of one day: the later ones come first by name.
        let name = format!("x{:02}", 50 - step);
        c.ingresses
            .push(ingress("evil", &name, "2026-01-01T00:00:00Z", &[], spec));
        let t = translate(&c, &o);
        valid(&t);
        let mut all = t.status.ingresses.iter();
        assert!(all.all(|((ns, _), s)| s.served || ns == "evil"), "{step}");
        remember(&mut c, &t);
    }
    let evil = c.serving.routes.iter().filter(|(of, _)| of.1 == "evil");
    assert!(evil.map(|(_, h)| h.len()).sum::<usize>() > 1_000);
}

/// Many listeners below a wildcard, and many routes for it.
#[test]
fn a_wildcard_is_looked_at_once() {
    let mut c = cluster();
    let class = c.gateways[0].spec.gateway_class_name.clone();
    let day = "2026-01-01T00:00:00Z";
    let gateway = |name: &str, hosts: Vec<Option<String>>| {
        let of = |(i, h): (usize, Option<String>)| json!({ "name": format!("l{i}"), "port": 80, "protocol": "HTTP", "hostname": h });
        let all: Vec<Value> = hosts.into_iter().enumerate().map(of).collect();
        let spec = json!({ "gatewayClassName": class, "listeners": all });
        obj("team", name, day, spec)
    };
    c.gateways = vec![gateway("wide", vec![None])];
    for g in 0..128 {
        let hosts = (0..64).map(|l| Some(format!("n{g}-{l}.team.test")));
        c.gateways.push(gateway(&format!("g{g}"), hosts.collect()));
    }
    team(&mut c, "team");
    for i in 0..4_000 {
        let spec = json!({
            "parentRefs": [{ "name": "wide" }], "hostnames": ["*.team.test"],
            "rules": [{ "matches": [{ "path": { "value": format!("/{i}") } }],
                        "backendRefs": [{ "name": "web", "port": 80 }] }],
        });
        c.http_routes
            .push(http_route("team", &format!("r{i}"), day, spec));
    }
    let started = std::time::Instant::now();
    let t = translate(&c, &options());
    let took = started.elapsed();
    assert!(accepted(&t, RouteKind::Http, "team", "r3999").0);
    assert!(took.as_secs() < 10, "{took:?}");
}

/// The same numbers on every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 40).unwrap() % n
    }
}

/// Whatever comes, grows, is refused or goes, with room for all or for few:
/// the document is valid, the order of the input does not matter, a name that
/// is served goes to nobody else, and what is refused is not open.
#[test]
fn clusters_by_chance() {
    let namespaces = ["n0", "n1", "n2", "n3"];
    let (mut full, mut lost) = (0, 0);
    for seed in 1..=40u64 {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut c = bare();
        for ns in namespaces {
            team(&mut c, ns);
            secret(&mut c, ns, "cert");
        }
        let mut o = options();
        for step in 0..10 {
            let name = format!("i{step}");
            let ns = namespaces[dice.below(4)];
            let n = [1, 3, 40, 150][dice.below(4)];
            let paths = [("Prefix", ["/", "/a", "/b"][dice.below(3)])];
            let mut rules = Vec::new();
            for h in 0..n {
                // Some of them are asked for by all.
                let of = ["shared", ns][usize::from(dice.below(8) > 0)];
                rules.push(rule(&format!("h{h}.{of}.test"), &paths));
            }
            let mut spec = json!({ "rules": rules });
            if dice.below(3) == 0 {
                let hosts = spec["rules"].as_array().unwrap().iter();
                let hosts: Vec<Value> = hosts.map(|r| r["host"].clone()).collect();
                spec["tls"] = json!([{ "hosts": hosts, "secretName": "cert" }]);
            }
            if dice.below(4) == 0 {
                spec["defaultBackend"] = to("web");
            }
            let set: &[_] = [&[][..], &[("auth-url", "x")]][usize::from(dice.below(3) == 0)];
            let day = format!("2026-02-{:02}T00:00:00Z", 1 + dice.below(28));
            c.ingresses.push(ingress(ns, &name, &day, set, spec));
            if dice.below(4) == 0 {
                c.ingresses.swap_remove(dice.below(c.ingresses.len()));
            }
            o.memory = [1u64 << 20, 4 << 20, 12 << 20][dice.below(3)];
            let had = c.serving.clone();
            let t = translate(&c, &o);
            valid(&t);
            let mut other = c.clone();
            other.ingresses.reverse();
            other.services.reverse();
            let again = translate(&other, &o);
            assert!(t.config == again.config && t.status == again.status);
            full += usize::from(format!("{:?}", t.status).contains("no room for more"));
            lost += usize::from(t.names_lost);
            let at = format!("seed {seed} step {step}");
            for i in &c.ingresses {
                let (ns, name) = (i.meta.namespace.as_str(), i.meta.name.as_str());
                let of = ("Ingress", ns.to_owned(), name.to_owned());
                for r in &i.spec.rules {
                    let host = r.host.as_deref().unwrap();
                    let front = front(&t, host);
                    let was = had
                        .routes
                        .get(&of)
                        .is_some_and(|h| h.iter().any(|h| h == host));
                    if was {
                        assert!(front.iter().all(|r| r.tenant == ns), "{at}: {host} of {ns}");
                    }
                    let path = &r.http.as_ref().unwrap().paths[0].path;
                    if status(&t, ns, name).served || path.as_deref() == Some("/") {
                        continue;
                    }
                    // What closes the path comes before what is for `/`.
                    let own = || front.iter().filter(|r| r.tenant == ns);
                    let closed = own().any(|r| r.path_prefix != "/" || is_closed(r));
                    let open = own().any(|r| r.path_prefix == "/" && !is_closed(r));
                    assert!(closed || !open, "{at}: {host} of {ns}");
                }
            }
            remember(&mut c, &t);
        }
    }
    assert!(full > 50 && lost > 10, "{full} {lost}");
}
