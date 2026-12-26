use super::*;
use proptest::prelude::*;

fn base() -> GatewayConfig {
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
        "upstreams": [
            {"id": "u-a", "tenant": "org-a", "targets": [{"address": "10.0.0.1:80"}]},
            {"id": "u-b", "tenant": "org-b", "targets": [{"address": "10.0.0.2:80", "weight": 3}]}
        ],
        "routes": [
            {"id": "r-a", "tenant": "org-a", "listeners": ["web"], "hosts": ["a.example.com"],
             "action": {"type": "forward", "upstream": "u-a"}},
            {"id": "r-b", "tenant": "org-b", "listeners": ["web"], "hosts": ["b.example.com"],
             "action": {"type": "forward", "upstream": "u-b"}}
        ]
    }))
    .expect("base config parses")
}

fn messages(c: &GatewayConfig) -> Vec<String> {
    match c.validate() {
        Ok(()) => vec![],
        Err(e) => e.0.into_iter().map(|e| e.to_string()).collect(),
    }
}

#[test]
fn base_document_is_valid_and_defaults_apply() {
    let c = base();
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(c.routes[0].path_prefix, "/");
    assert_eq!(c.upstreams[0].targets[0].weight, 1);
    assert_eq!(c.limits, Limits::default());
}

#[test]
fn unknown_fields_are_rejected() {
    let err = GatewayConfig::from_json(br#"{"version":1,"listners":[]}"#).unwrap_err();
    assert!(err.to_string().contains("unknown field"), "{err}");
}

#[test]
fn wrong_schema_version_is_rejected() {
    let mut c = base();
    c.version = 2;
    assert!(messages(&c)[0].contains("unsupported schema version 2"));
}

#[test]
fn route_cannot_forward_to_another_tenants_upstream() {
    let mut c = base();
    c.routes[0].action = RouteAction::Forward {
        upstream: "u-b".into(),
        rewrite: None,
    };
    let m = messages(&c);
    assert!(
        m.iter().any(|m| m.contains("belongs to another tenant")),
        "{m:?}"
    );
}

#[test]
fn host_cannot_be_claimed_by_two_tenants() {
    let mut c = base();
    c.routes[1].hosts = vec!["a.example.com".into()];
    let m = messages(&c);
    assert!(
        m.iter()
            .any(|m| m.contains("already belongs to another tenant")),
        "{m:?}"
    );
}

/// Whoever has the reverse name of an address gets certificates for it.
#[test]
fn the_reverse_name_of_an_address_is_its_owners() {
    assert_eq!(reverse_name("a.example.com"), None);
    let v6 = reverse_name("[2001:db8::1]").expect("an address");
    assert!(v6.starts_with("1.0.0.0.") && v6.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
    for (address, name, fine) in [
        ("192.0.2.1", "1.2.0.192.in-addr.arpa", false),
        ("192.0.2.1", "*.2.0.192.in-addr.arpa", false),
        ("192.0.2.1", "2.2.0.192.in-addr.arpa", true),
        ("[2001:db8::1]", v6.as_str(), false),
    ] {
        for same in [true, false] {
            let mut c = base();
            c.routes[0].hosts = vec![address.into()];
            c.routes[1].hosts = vec![name.into()];
            c.routes[1].action = RouteAction::Respond {
                status: 200,
                body: None,
            };
            if same {
                c.routes[1].tenant = c.routes[0].tenant.clone();
            }
            let refused = (messages(&c).iter()).any(|m| m.contains("is the reverse name of host"));
            assert_eq!(refused, !same && !fine, "{address} {name} {same}");
        }
    }
}

/// Another spelling of an address is not another host.
#[test]
fn an_ipv6_host_has_one_spelling() {
    for other in [
        "[2001:db8:0::1]",
        "[2001:0DB8::0001]",
        "[2001:db8::0.0.0.1]",
        " [2001:db8:0:0:0:0:0:1] ",
    ] {
        let mut c = base();
        c.routes[0].hosts = vec!["[2001:db8::1]".into()];
        c.routes[1].hosts = vec![other.into()];
        // A document that was not brought to it is refused for that.
        let m = messages(&c);
        assert!(!m.is_empty(), "{other}");
        c.normalize();
        assert_eq!(c.routes[1].hosts, ["[2001:db8::1]"]);
        let m = messages(&c);
        let taken = "already belongs to another tenant";
        assert!(m.iter().any(|m| m.contains(taken)), "{other}: {m:?}");
    }
}

#[test]
fn wildcard_cannot_cover_another_tenants_host() {
    let mut c = base();
    c.routes[1].hosts = vec!["*.example.com".into()];
    let m = messages(&c);
    assert!(
        m.iter().any(|m| m.contains("belong to different tenants")),
        "{m:?}"
    );
}

#[test]
fn same_tenant_may_use_wildcard_and_exact_host() {
    let mut c = base();
    c.routes[1].tenant = "org-a".into();
    c.upstreams[1].tenant = "org-a".into();
    c.routes[1].hosts = vec!["*.example.com".into()];
    assert_eq!(messages(&c), Vec::<String>::new());
}

#[test]
fn ambiguous_routes_are_rejected() {
    let mut c = base();
    let mut dup = c.routes[0].clone();
    dup.id = "r-a2".into();
    c.routes.push(dup);
    let m = messages(&c);
    assert!(
        m.iter()
            .any(|m| m.contains("another route already matches")),
        "{m:?}"
    );
}

#[test]
fn bad_names_paths_and_hosts_are_all_reported() {
    let mut c = base();
    c.routes[0].id = "Bad ID".into();
    c.routes[0].path_prefix = "/a/../b".into();
    c.routes[0].hosts = vec!["exa mple.com".into(), "*.com".into()];
    c.routes[0].listeners = vec!["nope".into()];
    let m = messages(&c);
    assert!(m.len() >= 5, "{m:?}");
    assert!(m.iter().any(|m| m.starts_with("routes[0].id")));
    assert!(m.iter().any(|m| m.starts_with("routes[0].path_prefix")));
    assert!(m.iter().any(|m| m.starts_with("routes[0].hosts[0]")));
    assert!(m.iter().any(|m| m.starts_with("routes[0].hosts[1]")));
    assert!(m.iter().any(|m| m.starts_with("routes[0].listeners[0]")));
}

#[test]
fn https_listener_needs_a_certificate_and_absolute_paths() {
    let mut c = base();
    c.listeners.push(Listener::new(
        "websecure",
        "127.0.0.1:8443".parse().expect("addr"),
        ListenerProtocol::Https,
    ));
    assert!(
        messages(&c)
            .iter()
            .any(|m| m.contains("needs at least one certificate"))
    );
    c.certificates.push(Certificate {
        name: "c".into(),
        hosts: vec!["a.example.com".into()],
        cert_path: "relative.pem".into(),
        key_path: "/abs/key.pem".into(),
        default: false,
    });
    let m = messages(&c);
    assert_eq!(
        m,
        vec![
            "certificates[0].cert_path: must be an absolute path of at most 1024 bytes".to_string()
        ]
    );
}

#[test]
fn target_limits_are_enforced() {
    let mut c = base();
    c.upstreams[0].targets = vec![
        Target {
            address: "0.0.0.0:80".parse().expect("addr"),
            weight: 1,
        },
        Target {
            address: "10.0.0.9:0".parse().expect("addr"),
            weight: 0,
        },
        Target {
            address: "10.0.0.9:0".parse().expect("addr"),
            weight: 5000,
        },
    ];
    let m = messages(&c);
    assert!(m.iter().any(|m| m.contains("unicast")));
    assert!(m.iter().any(|m| m.contains("port must not be 0")));
    assert!(m.iter().any(|m| m.contains("duplicate target")));
    assert!(m.iter().any(|m| m.contains("weight: must be between 1")));
}

#[test]
fn health_check_timeout_must_fit_the_interval() {
    let mut c = base();
    c.upstreams[0].health_check = Some(HealthCheck {
        path: "/health".into(),
        host: None,
        port: None,
        interval_ms: 1_000,
        timeout_ms: 5_000,
        healthy_threshold: 1,
        unhealthy_threshold: 2,
        expect_status: None,
        expect_body: None,
    });
    assert!(messages(&c).iter().any(|m| m.contains("timeout_ms")));
}

#[test]
fn normalize_lowercases_hosts_and_strips_dot() {
    let json = br#"{"version":1,
      "listeners":[{"name":"web","address":"127.0.0.1:1","protocol":"http"}],
      "upstreams":[{"id":"u","tenant":"t","targets":[{"address":"10.0.0.1:80"}]}],
      "routes":[{"id":"r","tenant":"t","listeners":["web"],"hosts":["App.Example.COM."],
                 "action":{"type":"forward","upstream":"u"}}]}"#;
    let c = GatewayConfig::from_json(json).expect("valid");
    assert_eq!(c.routes[0].hosts, vec!["app.example.com"]);
}

#[test]
fn redirect_status_is_checked() {
    let mut c = base();
    c.routes[0].action = RouteAction::RedirectHttps { status: 200 };
    assert!(
        messages(&c)
            .iter()
            .any(|m| m.contains("301, 302, 307 or 308"))
    );
}

#[test]
fn round_trip_is_lossless() {
    let c = base();
    let json = serde_json::to_vec(&c).expect("serialize");
    let back = GatewayConfig::from_json(&json).expect("parse back");
    assert_eq!(c, back);
}

proptest! {
    #[test]
    fn host_pattern_check_never_panics(s in "\\PC{0,300}") {
        let _ = check_host_pattern(&s);
        let _ = check_path_prefix(&s);
        let _ = is_valid_id(&s);
    }

    #[test]
    fn accepted_path_prefixes_have_no_dot_segments(s in "/[a-z./%?]{0,40}") {
        if check_path_prefix(&s).is_ok() {
            prop_assert!(!s.split('/').any(|seg| seg == ".." || seg == "."));
            prop_assert!(!s.contains('%') && !s.contains('?'));
        }
    }

    #[test]
    fn arbitrary_json_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = GatewayConfig::from_json(&bytes);
    }
}

#[test]
fn target_names_round_trip_and_normalize() {
    let mut c = base();
    c.upstreams[0].targets[0].address = "App-1.Internal.:8080".parse().expect("name");
    c.upstreams[0].targets.push(Target {
        address: "[::1]:9000".parse().expect("ipv6"),
        weight: 1,
    });
    c.normalize();
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(
        c.upstreams[0].targets[0].address,
        TargetAddress::Name {
            host: "app-1.internal".into(),
            port: 8080
        }
    );
    let json = serde_json::to_string(&c).expect("serialize");
    assert!(
        json.contains(r#""address":"app-1.internal:8080""#),
        "{json}"
    );
    assert!(json.contains(r#""address":"[::1]:9000""#), "{json}");
    let back = GatewayConfig::from_json(json.as_bytes()).expect("parse back");
    assert_eq!(back, c);
    assert_eq!(
        c.target_names().into_iter().collect::<Vec<_>>(),
        vec![("app-1.internal", 8080)]
    );
}

#[test]
fn resolver_settings_are_bounded() {
    let mut c = base();
    c.resolver.refresh_ms = 10;
    c.resolver.timeout_ms = 60_000;
    let m = messages(&c);
    assert!(
        m.iter().any(|m| m.starts_with("resolver.refresh_ms")),
        "{m:?}"
    );
    assert!(
        m.iter().any(|m| m.starts_with("resolver.timeout_ms")),
        "{m:?}"
    );
}

#[test]
fn header_conditions_are_checked_and_part_of_the_match_key() {
    let mut c = base();
    let mut verify = c.routes[0].clone();
    verify.id = "r-a-verify".into();
    verify.headers = vec![HeaderMatch {
        name: "X-Ployrix-Verify".into(),
        value: "abc".into(),
        ..HeaderMatch::default()
    }];
    c.routes.push(verify);
    c.normalize();
    assert_eq!(
        messages(&c),
        Vec::<String>::new(),
        "headers make the key unique"
    );
    assert_eq!(c.routes[2].headers[0].name, "x-ployrix-verify");

    for (name, value, expect) in [
        ("Host", "x", "cannot be matched"),
        ("bad name", "x", "HTTP header name"),
        ("x-a", "", "printable ASCII"),
        ("x-a", "line\nbreak", "printable ASCII"),
    ] {
        let mut bad = c.clone();
        bad.routes[2].headers = vec![HeaderMatch {
            name: name.into(),
            value: value.into(),
            ..HeaderMatch::default()
        }];
        bad.normalize();
        let m = messages(&bad);
        assert!(
            m.iter().any(|m| m.contains(expect)),
            "{name}={value:?}: {m:?}"
        );
    }
    for (value, regex, expect) in [
        ("", "(?i)bot|crawler", None),
        ("x", "bot", Some("either value or regex")),
        ("", "", Some("must not be empty")),
        ("", "(bot", Some("not a regular expression")),
        ("", "[ab]*a[ab]{40}", Some("too much memory")),
    ] {
        let mut like = c.clone();
        like.routes[2].headers = vec![HeaderMatch {
            name: "user-agent".into(),
            value: value.into(),
            regex: Some(regex.into()),
            ..HeaderMatch::default()
        }];
        let m = messages(&like);
        match expect {
            None => assert_eq!(m, Vec::<String>::new()),
            Some(e) => assert!(m.iter().any(|m| m.contains(e)), "{regex:?}: {m:?}"),
        }
    }
    // Each of these takes long to refuse: a few are enough.
    let mut huge = c.clone();
    for r in 0..100 {
        let mut route = c.routes[2].clone();
        route.id = format!("huge-{r}");
        route.headers = vec![HeaderMatch {
            name: "user-agent".into(),
            regex: Some(format!("[ab]*a[ab]{{40}}{r}")),
            ..HeaderMatch::default()
        }];
        huge.routes.push(route);
    }
    let m = messages(&huge);
    assert_eq!(
        m.iter().filter(|m| m.contains("too much memory")).count(),
        8
    );
    // The tables of all expressions count together.
    let mut many = c.clone();
    let conditions = |r: usize| {
        let one = |h: usize| HeaderMatch {
            name: format!("x-{h}"),
            regex: Some(format!("[ab]*a[ab]{{10}}{r}x{h}")),
            ..HeaderMatch::default()
        };
        (0..8).map(one).collect::<Vec<_>>()
    };
    for r in 0..40 {
        let mut route = c.routes[2].clone();
        route.id = format!("many-{r}");
        route.headers = conditions(r);
        many.routes.push(route);
    }
    let m = messages(&many);
    assert!(m.iter().any(|m| m.contains("more than 32 MiB")), "{m:?}");
    let mut twice = c.clone();
    twice.routes[2].headers.push(HeaderMatch {
        name: "x-ployrix-verify".into(),
        value: "other".into(),
        ..HeaderMatch::default()
    });
    assert!(messages(&twice).iter().any(|m| m.contains("listed twice")));
    // It is written only where it is so.
    let shown = |h: &HeaderMatch| serde_json::to_value(h).expect("header");
    let mut one = c.routes[2].headers[0].clone();
    let short = serde_json::json!({"name": "x-ployrix-verify", "value": "abc"});
    assert_eq!(shown(&one), short);
    one.joined = true;
    assert_eq!(shown(&one)["joined"], true);
}

#[test]
fn method_conditions_are_normalized_checked_and_part_of_the_match_key() {
    let mut c = base();
    let mut post = c.routes[0].clone();
    post.id = "r-a-post".into();
    post.methods = vec!["post".into(), " POST ".into(), "Put".into()];
    c.routes.push(post);
    c.normalize();
    assert_eq!(
        messages(&c),
        Vec::<String>::new(),
        "methods make the key unique"
    );
    assert_eq!(c.routes[2].methods, vec!["POST", "PUT"]);
    for (methods, expect) in [
        (vec!["GE T".to_owned()], "HTTP method name"),
        (vec![String::new()], "HTTP method name"),
        (
            (0..10).map(|i| format!("M{}", "X".repeat(i))).collect(),
            "more than 9 methods",
        ),
    ] {
        let mut bad = c.clone();
        bad.routes[2].methods = methods.clone();
        bad.normalize();
        let m = messages(&bad);
        assert!(m.iter().any(|m| m.contains(expect)), "{methods:?}: {m:?}");
    }
    let mut same = c.clone();
    same.routes[2].methods.clear();
    assert!(
        messages(&same)
            .iter()
            .any(|m| m.contains("already matches"))
    );
}

#[test]
fn origin_redirect_status_is_one_of_four_and_agrees_with_permanent() {
    let check = |redirect: serde_json::Value| {
        let mut c = base();
        c.routes[0].middlewares =
            serde_json::from_value(serde_json::json!({ "redirect": redirect })).expect("parses");
        (
            messages(&c),
            c.routes[0].middlewares.redirect.as_ref().map(|r| r.code()),
        )
    };
    for (r, code) in [
        (serde_json::json!({"to": "https://a.test"}), 302),
        (
            serde_json::json!({"to": "https://a.test", "permanent": true}),
            301,
        ),
        (
            serde_json::json!({"to": "https://a.test", "status": 307}),
            307,
        ),
        (
            serde_json::json!({"to": "https://a.test", "status": 308}),
            308,
        ),
        (
            serde_json::json!({"to": "https://a.test", "permanent": true, "status": 308}),
            308,
        ),
        (
            serde_json::json!({"to": "https://a.test", "permanent": false, "status": 301}),
            301,
        ),
    ] {
        assert_eq!(check(r.clone()), (vec![], Some(code)), "{r}");
    }
    for (r, why) in [
        (
            serde_json::json!({"to": "https://a.test", "status": 200}),
            "not a redirect status",
        ),
        (
            serde_json::json!({"to": "https://a.test", "status": 303}),
            "not a redirect status",
        ),
        (
            serde_json::json!({"to": "https://a.test", "permanent": true, "status": 307}),
            "temporary",
        ),
        (
            serde_json::json!({"to": "https://a.test", "permanent": true, "status": 302}),
            "temporary",
        ),
    ] {
        let m = check(r.clone()).0;
        assert!(
            m.iter()
                .any(|x| x.contains("redirect.status") && x.contains(why)),
            "{r}: {m:?}"
        );
    }
    for (path, bad) in [
        (serde_json::json!({"type": "replace", "path": "/new/"}), ""),
        (
            serde_json::json!({"type": "replace_prefix", "with": "/"}),
            "",
        ),
        (
            serde_json::json!({"type": "replace", "path": "/a?b=1"}),
            "redirect.path.path",
        ),
        (
            serde_json::json!({"type": "replace_prefix", "with": "x"}),
            "redirect.path.with",
        ),
        (
            serde_json::json!({"type": "replace_regex", "regex": "^/(a|b)/", "with": "/$1-"}),
            "",
        ),
        (
            serde_json::json!({"type": "replace_regex", "regex": "^/(a|b", "with": "/$1"}),
            "redirect.path.regex",
        ),
        (
            serde_json::json!({"type": "replace_regex", "regex": "^/(a|b)", "with": "/$2"}),
            "redirect.path.with",
        ),
    ] {
        let m = check(serde_json::json!({"to": "https://{host}", "path": path})).0;
        assert_eq!(m.is_empty(), bad.is_empty(), "{path}: {m:?}");
        assert!(m.iter().all(|m| m.contains(bad)), "{path}: {m:?}");
    }
    // Older documents without `status` serialize unchanged.
    let r: OriginRedirect =
        serde_json::from_value(serde_json::json!({"to": "https://a.test"})).unwrap();
    assert_eq!(
        serde_json::to_value(&r).unwrap(),
        serde_json::json!({"to": "https://a.test", "permanent": false})
    );
}

#[test]
fn middlewares_are_validated() {
    let good_hash = format!("$2y$05${}", "a".repeat(53));
    let mut c = base();
    c.routes[0].middlewares = serde_json::from_value(serde_json::json!({
        "ip_allowlist": ["10.0.0.0/8", "2001:db8::/32", "192.0.2.1"],
        "rate_limit": {"average": 10, "burst": 20},
        "redirect": {"to": "https://example.com:8443"},
        "basic_auth": [{"username": "ops", "hash": good_hash}],
        "request_headers": {"X-A": "1", "X-B": "", "+x-a": "2", "Host": "app.internal:8080"},
        "response_headers": {"Strict-Transport-Security": "max-age=31536000", "+Set-Cookie": "a=b"}
    }))
    .expect("parses");
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(
        c.routes[0].middlewares.rate_limit.map(|r| r.period_seconds),
        Some(1)
    );

    let bad = serde_json::json!({
        "ip_allowlist": ["10.0.0.0/33", "nope"],
        "rate_limit": {"average": 0, "burst": 1, "period_seconds": 0},
        "redirect": {"to": "https://example.com/path"},
        "basic_auth": [{"username": "a:b", "hash": "plain"}, {"username": "a:b", "hash": good_hash}],
        "request_headers": {"Host": "a/b", "X-Bad": "line\nbreak", "+Host": "a", "+": "a", "+x-n": ""},
        "response_headers": {"bad name": "x", "Host": "a.test", "+Connection": "x"}
    });
    c.routes[0].middlewares = serde_json::from_value(bad).expect("parses");
    let m = messages(&c);
    for expect in [
        "ip_allowlist[0]",
        "ip_allowlist[1]",
        "rate_limit:",
        "rate_limit.period_seconds",
        "redirect.to",
        "basic_auth[0].username",
        "basic_auth[0].hash",
        "listed twice",
        "request_headers.Host",
        "request_headers.X-Bad",
        "request_headers.+Host",
        "request_headers.+:",
        "request_headers.+x-n",
        "response_headers.bad name",
        "response_headers.Host",
        "response_headers.+Connection",
    ] {
        assert!(m.iter().any(|x| x.contains(expect)), "{expect}: {m:?}");
    }

    let mut redirect_route = base();
    redirect_route.routes[0].action = RouteAction::RedirectHttps { status: 308 };
    redirect_route.routes[0].middlewares.ip_allowlist = vec!["10.0.0.0/8".into()];
    assert!(
        messages(&redirect_route)
            .iter()
            .any(|m| m.contains("redirect_https routes cannot have middlewares"))
    );
}

#[test]
fn origins_are_checked() {
    for ok in [
        "https://example.com",
        "http://a.b:8080",
        "https://192.0.2.1",
        "http://[::1]:80",
        "https://[2001:db8::1]",
    ] {
        assert_eq!(check_origin(ok), Ok(()), "{ok}");
    }
    for ok in ["https://{host}", "http://{host}:8080", "https://a.b"] {
        assert_eq!(check_redirect_origin(ok), Ok(()), "{ok}");
        assert_eq!(check_origin(ok).is_ok(), !ok.contains('{'), "{ok}");
    }
    for bad in [
        "{host}",
        "https://{host}/x",
        "https://{host}.evil.test",
        "https://a.{host}",
        "https://{host}:0",
        "https://u@{host}",
        "ftp://{host}",
        "https://{host}{host}",
    ] {
        assert!(check_redirect_origin(bad).is_err(), "{bad}");
    }
    for bad in [
        "example.com",
        "https://",
        "https://Example.com",
        "https://a.b/x",
        "https://a.b:0",
        "http://[::1",
        "http://[::1]x",
        "https://a_b.c",
        "ftp://a.b",
    ] {
        assert!(check_origin(bad).is_err(), "{bad}");
    }
}

#[test]
fn acme_section_is_validated() {
    let mut c = base();
    c.acme = Some(
        serde_json::from_value(serde_json::json!({
            "directory_url": "https://ca.test/dir",
            "agree_to_terms": true,
            "contact": ["mailto:ops@example.com"],
            "storage_dir": "/var/lib/gw/acme",
            "certificates": [{"name": "site", "hosts": ["Shop.Example.com."]}]
        }))
        .expect("parses"),
    );
    c.normalize();
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(c.acme.as_ref().map(|a| a.renew_before_days), Some(30));
    assert_eq!(
        c.acme.as_ref().unwrap().certificates[0].hosts,
        ["shop.example.com"]
    );

    let mut bad = base();
    bad.acme = Some(
        serde_json::from_value(serde_json::json!({
            "directory_url": "http://ca.test/dir",
            "agree_to_terms": false,
            "contact": ["ops@example.com"],
            "storage_dir": "relative",
            "ca_bundle": "also-relative",
            "renew_before_days": 0,
            "certificates": [
                {"name": "a", "hosts": ["*.example.com", "192.0.2.1"]},
                {"name": "a", "hosts": []},
                {"name": "b", "hosts": ["x.test", "x.test"]}
            ]
        }))
        .expect("parses"),
    );
    let m = messages(&bad);
    for expect in [
        "acme.directory_url",
        "acme.agree_to_terms",
        "acme.contact[0]",
        "acme.storage_dir",
        "acme.ca_bundle",
        "acme.renew_before_days",
        "acme.certificates[0].hosts[0]",
        "acme.certificates[0].hosts[1]",
        "acme.certificates[1].name",
        "acme.certificates[1].hosts",
        "acme.certificates[2].hosts[1]",
    ] {
        assert!(m.iter().any(|x| x.contains(expect)), "{expect}: {m:?}");
    }
}

#[test]
fn an_acme_directory_with_a_user_name_is_refused_but_a_stored_one_loads() {
    let mut c = base();
    c.acme = Some(
        serde_json::from_value(serde_json::json!({
            "directory_url": "https://user:secret@CA.test/dir",
            "agree_to_terms": true,
            "storage_dir": "/var/lib/gw/acme",
            "certificates": [{"name": "site", "hosts": ["a.test"]}]
        }))
        .expect("parses"),
    );
    c.normalize();
    let m = messages(&c);
    assert!(
        m.iter()
            .any(|x| x.contains("acme.directory_url") && x.contains("user name or password")),
        "{m:?}"
    );
    assert!(
        m.iter().all(|x| !x.contains("secret")),
        "the password is never echoed: {m:?}"
    );
    // A document this installation stored earlier still loads.
    c.validate_stored().expect("a stored document loads");
    let bytes = serde_json::to_vec(&c).expect("json");
    GatewayConfig::from_stored_json(&bytes).expect("loads");
    assert!(
        GatewayConfig::from_json(&bytes).is_err(),
        "a new write is refused"
    );
}

#[test]
fn user_information_is_found_and_removed_from_urls() {
    use crate::{url_has_userinfo, url_without_userinfo};
    for (url, has, shown) in [
        ("https://ca.test/dir", false, "https://ca.test/dir"),
        ("https://u:p@ca.test/dir", true, "https://ca.test/dir"),
        (
            "https://u@ca.test:8443/dir?x=1",
            true,
            "https://ca.test:8443/dir?x=1",
        ),
        ("https://a@b@ca.test", true, "https://ca.test"),
        // An `@` in the path or query is not user information.
        ("https://ca.test/dir/@me", false, "https://ca.test/dir/@me"),
        (
            "https://ca.test/dir?who=a@b",
            false,
            "https://ca.test/dir?who=a@b",
        ),
    ] {
        assert_eq!(url_has_userinfo(url), has, "{url}");
        assert_eq!(url_without_userinfo(url), shown, "{url}");
    }
}

#[test]
fn dns01_allows_wildcards_and_needs_a_hook() {
    let mut c = base();
    let acme = |hook: serde_json::Value, challenge: &str| {
        let mut v = serde_json::json!({
            "directory_url": "https://ca.test/dir",
            "agree_to_terms": true,
            "storage_dir": "/var/lib/gw/acme",
            "certificates": [{"name": "w", "hosts": ["*.example.com", "example.com"], "challenge": challenge}]
        });
        if !hook.is_null() {
            v["dns_hook"] = hook;
        }
        serde_json::from_value::<Acme>(v).expect("parses")
    };
    let hook = serde_json::json!({
        "endpoint": "http://127.0.0.1:8420/api/v1/internal/acme-dns",
        "username": "local",
        "password_file": "/etc/gw/dns-password"
    });
    c.acme = Some(acme(hook.clone(), "dns-01"));
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(
        c.acme
            .as_ref()
            .unwrap()
            .dns_hook
            .as_ref()
            .unwrap()
            .propagation_seconds,
        10
    );

    c.acme = Some(acme(serde_json::Value::Null, "dns-01"));
    assert!(messages(&c).iter().any(|m| m.contains("acme.dns_hook")));

    c.acme = Some(acme(hook, "http-01"));
    assert!(
        messages(&c).iter().any(|m| m.contains("hosts[0]")),
        "wildcard needs dns-01"
    );

    c.acme = Some(acme(
        serde_json::json!({
            "endpoint": "http://user:pw@host/x?y",
            "username": "a:b",
            "password_file": "rel",
            "propagation_seconds": 601
        }),
        "dns-01",
    ));
    let m = messages(&c);
    for expect in [
        "dns_hook.endpoint",
        "dns_hook.username",
        "dns_hook.password_file",
        "dns_hook.propagation_seconds",
    ] {
        assert!(m.iter().any(|x| x.contains(expect)), "{expect}: {m:?}");
    }
}

#[test]
fn tls_alpn01_needs_a_tls_port_of_this_node() {
    let mut c = base();
    let acme = |hosts: serde_json::Value| {
        serde_json::from_value::<Acme>(serde_json::json!({
            "directory_url": "https://ca.test/dir",
            "agree_to_terms": true,
            "storage_dir": "/var/lib/gw/acme",
            "certificates": [{"name": "w", "hosts": hosts, "challenge": "tls-alpn-01"}]
        }))
        .expect("parses")
    };
    let listeners = |c: &mut GatewayConfig, protocol: ListenerProtocol| {
        for l in &mut c.listeners {
            l.protocol = protocol;
        }
    };
    let says = |c: &GatewayConfig, what: &str| messages(c).iter().any(|m| m.contains(what));
    c.acme = Some(acme(serde_json::json!(["own.example.com"])));
    // Port 80 is not asked for, a TLS port is.
    listeners(&mut c, ListenerProtocol::Https);
    assert!(!says(&c, "TLS-ALPN-01") && !says(&c, "HTTP-01"));
    listeners(&mut c, ListenerProtocol::Tcp);
    assert!(!says(&c, "TLS-ALPN-01"));
    listeners(&mut c, ListenerProtocol::Http);
    assert!(says(&c, "needs an https or tcp listener"));

    listeners(&mut c, ListenerProtocol::Https);
    c.cluster = serde_json::from_value(serde_json::json!({"challenge_peers": ["10.0.0.2:80"]}))
        .expect("parses");
    assert!(says(&c, "nodes pass on HTTP-01 validations only"));
    c.cluster = None;
    c.acme = Some(acme(serde_json::json!(["*.example.com"])));
    assert!(says(&c, "hosts[0]"), "a wildcard needs dns-01");
}

#[test]
fn a_propagation_check_is_bounded() {
    let mut c = base();
    let acme = |hook: serde_json::Value, challenge: &str| {
        serde_json::from_value::<Acme>(serde_json::json!({
            "directory_url": "https://ca.test/dir",
            "agree_to_terms": true,
            "storage_dir": "/var/lib/gw/acme",
            "dns_hook": hook,
            "certificates": [{"name": "w", "hosts": ["*.example.com"], "challenge": challenge}]
        }))
        .expect("parses")
    };
    let hook = |check: serde_json::Value, seconds: u32| {
        serde_json::json!({
            "endpoint": "http://ployrix:8080/acme-dns",
            "username": "gw",
            "password_file": "/run/secrets/dns",
            "propagation_seconds": seconds,
            "propagation_check": check
        })
    };
    c.acme = Some(acme(hook(serde_json::json!({}), 60), "dns-01"));
    assert_eq!(messages(&c), Vec::<String>::new());
    let check = c.acme.as_ref().unwrap().dns_hook.as_ref().unwrap();
    assert_eq!(
        check.propagation_check.as_ref().unwrap(),
        &PropagationCheck::default(),
        "the serde defaults are Default's"
    );
    let many: Vec<String> = (0..9).map(|i| format!("10.0.0.{i}:53")).collect();
    for (bad, seconds, expect) in [
        (
            serde_json::json!({ "resolvers": many }),
            60,
            "propagation_check",
        ),
        (
            serde_json::json!({ "nameservers": ["10.0.0.1:0"] }),
            60,
            "propagation_check",
        ),
        (
            serde_json::json!({ "nameserver_port": 0 }),
            60,
            "propagation_check",
        ),
        (serde_json::json!({}), 0, "propagation_seconds"),
        (serde_json::json!({}), 301, "propagation_seconds"),
    ] {
        c.acme = Some(acme(hook(bad.clone(), seconds), "dns-01"));
        let m = messages(&c);
        assert!(m.iter().any(|x| x.contains(expect)), "{bad}: {m:?}");
    }
}

#[test]
fn balancing_and_passive_health_are_validated() {
    let mut v: serde_json::Value = serde_json::json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "balancing": "consistent_hash",
            "passive_health": {"max_failures": 3},
            "targets": [{"address": "127.0.0.1:9000"}]}],
        "routes": []
    });
    let cfg: GatewayConfig = serde_json::from_value(v.clone()).expect("parses");
    assert!(cfg.validate().is_ok());
    let p = cfg.upstreams[0].passive_health.as_ref().expect("passive");
    assert_eq!((p.max_failures, p.ejection_seconds), (3, 30));
    for bad in [
        serde_json::json!({"max_failures": 0}),
        serde_json::json!({"max_failures": 101}),
        serde_json::json!({"ejection_seconds": 0}),
        serde_json::json!({"ejection_seconds": 3601}),
    ] {
        v["upstreams"][0]["passive_health"] = bad.clone();
        let cfg: GatewayConfig = serde_json::from_value(v.clone()).expect("parses");
        assert!(cfg.validate().is_err(), "{bad}");
    }
    v["upstreams"][0]["balancing"] = serde_json::json!("random");
    assert!(serde_json::from_value::<GatewayConfig>(v).is_err());
}

#[test]
fn mapped_cidrs_become_ipv4_and_bcrypt_cost_is_bounded() {
    assert_eq!(
        parse_cidr("::ffff:10.0.0.0/104").unwrap(),
        ("10.0.0.0".parse().unwrap(), 8)
    );
    assert_eq!(
        parse_cidr("::ffff:203.0.113.5").unwrap(),
        ("203.0.113.5".parse().unwrap(), 32)
    );
    assert!(parse_cidr("::ffff:0.0.0.0/64").is_err());
    let mut v = serde_json::to_value(base()).unwrap();
    let hash =
        |cost: &str| format!("$2b${cost}$abcdefghijklmnopqrstuuSSVu0D5d4ZFSU.LqYCrBizmq0ln3EPi");
    for (cost, ok) in [
        ("10", true),
        ("04", true),
        ("14", true),
        ("15", false),
        ("31", false),
        ("03", false),
    ] {
        v["routes"][0]["middlewares"] =
            serde_json::json!({"basic_auth": [{"username": "u", "hash": hash(cost)}]});
        let cfg: GatewayConfig = serde_json::from_value(v.clone()).expect("parses");
        assert_eq!(cfg.validate().is_ok(), ok, "cost {cost}");
    }
}

#[test]
fn trusted_proxies_are_validated() {
    let mut c = base();
    c.listeners[0].trusted_proxies = vec!["10.0.0.0/8".into(), "::1".into()];
    assert!(c.validate().is_ok());
    c.listeners[0].proxy_protocol = true;
    assert!(c.validate().is_ok());
    c.listeners[0].trusted_proxies = vec!["10.0.0.0/33".into()];
    assert!(c.validate().is_err());
    c.listeners[0].trusted_proxies.clear();
    assert!(
        messages(&c)
            .iter()
            .any(|m| m.contains("needs trusted_proxies")),
        "PROXY without trusted peers"
    );
    c.listeners[0].proxy_protocol = false;
    c.listeners[0].trusted_proxies = vec!["10.0.0.1".into(); 65];
    assert!(c.validate().is_err());
    // Defaults are left out of the serialized document.
    let v = serde_json::to_value(base()).unwrap();
    assert!(v["listeners"][0].get("trusted_proxies").is_none());
    assert!(v["listeners"][0].get("proxy_protocol").is_none());
    assert!(v["listeners"][0].get("trust_all_peers").is_none());
}

#[test]
fn trusting_every_peer_needs_to_be_said() {
    let problems = |entries: &[&str], said: bool| {
        let mut c = base();
        c.listeners[0].trusted_proxies = entries.iter().map(|e| (*e).to_owned()).collect();
        c.listeners[0].trust_all_peers = said;
        match c.validate() {
            Ok(()) => Vec::new(),
            Err(e) => e.0.into_iter().map(|e| e.path).collect::<Vec<_>>(),
        }
    };
    // Every address, or most of them, in any spelling.
    for wide in [
        "0.0.0.0/0",
        "::/0",
        "10.1.2.3/0",
        "0.0.0.0/1",
        "128.0.0.0/1",
        "64.0.0.0/7",
        "2000::/3",
        "::/6",
        "::ffff:0.0.0.0/96",
        "::ffff:0.0.0.0/100",
    ] {
        assert_eq!(
            problems(&["10.0.0.1", wide], false),
            ["listeners[0].trusted_proxies[1]"],
            "{wide}"
        );
        assert_eq!(problems(&["10.0.0.1", wide], true), [""; 0], "{wide}");
    }
    let mut c = base();
    c.listeners[0].trusted_proxies = vec!["0.0.0.0/0".into()];
    assert!(
        messages(&c)
            .iter()
            .any(|m| m.contains("trusts every peer") && m.contains("trust_all_peers")),
        "the message names the way out"
    );
    // A stored document with such split ranges loads, trusting no proxy
    // on that listener (and reading no PROXY header); the parts are
    // reported. Validated as stored without being prepared, it is still
    // refused: nothing relaxes the rule.
    let mut c = base();
    c.listeners[0].trusted_proxies = vec!["0.0.0.0/1".into(), "128.0.0.0/1".into()];
    c.listeners[0].proxy_protocol = true;
    assert!(c.validate().is_err());
    assert!(c.validate_stored().is_err());
    let bytes = serde_json::to_vec(&c).expect("json");
    assert!(
        GatewayConfig::from_json(&bytes).is_err(),
        "a new write is refused"
    );
    let (loaded, left_out) = GatewayConfig::from_stored_json(&bytes).expect("loads");
    assert!(loaded.listeners[0].trusted_proxies.is_empty());
    assert!(!loaded.listeners[0].proxy_protocol);
    let paths: Vec<&str> = left_out.iter().map(|u| u.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "listeners[0].trusted_proxies",
            "listeners[0].proxy_protocol"
        ]
    );
    assert!(
        left_out[0].what.contains("'web'") && left_out[0].what.contains("128.0.0.0/1"),
        "{:?}",
        left_out[0]
    );
    // Several narrower ranges that trust as much together: the same.
    let mut split = base();
    split.listeners[0].trusted_proxies =
        (0..16).map(|i| format!("{}.0.0.0/8", 16 + i * 2)).collect();
    let (loaded, left_out) =
        GatewayConfig::from_stored_json(&serde_json::to_vec(&split).expect("json")).expect("loads");
    assert!(loaded.listeners[0].trusted_proxies.is_empty());
    assert_eq!(left_out.len(), 1);
    // Removing them for good gives a document new writes accept.
    let mut removed = c.clone();
    assert_eq!(removed.remove_unbuilt().len(), 2);
    removed.validate().expect("a new write without them");
    // With trust_all_peers said, the ranges are what the operator meant.
    let mut said = c.clone();
    said.listeners[0].trust_all_peers = true;
    said.listeners[0].trusted_proxies.push("0.0.0.0/0".into());
    let (kept, left_out) =
        GatewayConfig::from_stored_json(&serde_json::to_vec(&said).expect("json")).expect("loads");
    assert_eq!(left_out, vec![]);
    assert_eq!(kept.listeners[0].trusted_proxies.len(), 3);
    // Real ranges, however large, need nothing said.
    let real = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "100.64.0.0/10",
        "fc00::/7",
        "fd00::/8",
        "2001:db8::/32",
        "::ffff:10.0.0.0/104",
        "192.0.2.7",
        "::1",
    ];
    assert_eq!(problems(&real, false), [""; 0]);
    // Ranges that are each small enough but cover as much as a /4
    // together are the same statement, split up.
    let many: Vec<String> = (0..16).map(|i| format!("{}.0.0.0/8", 16 + i * 2)).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        problems(&many, false),
        ["listeners[0].trusted_proxies"],
        "sixteen /8s"
    );
    assert_eq!(problems(&many, true), [""; 0]);
    assert_eq!(problems(&many[..15], false), [""; 0], "under a /4");
    let v6: Vec<String> = (0..8)
        .map(|i| format!("{:x}::/7", 0x2000 + i * 0x400))
        .collect();
    let v6: Vec<&str> = v6.iter().map(String::as_str).collect();
    assert_eq!(problems(&v6, false), ["listeners[0].trusted_proxies"]);
    assert_eq!(problems(&v6[..7], false), [""; 0]);
    // Said without need: refused, so it never waits for a wide entry.
    assert_eq!(problems(&real, true), ["listeners[0].trust_all_peers"]);
    assert_eq!(problems(&[], true), ["listeners[0].trust_all_peers"]);
    // In a document.
    let doc = |listener: serde_json::Value| {
        GatewayConfig::from_json(
            serde_json::json!({"version": 1, "listeners": [listener]})
                .to_string()
                .as_bytes(),
        )
    };
    assert!(
        doc(
            serde_json::json!({"name": "web", "address": "127.0.0.1:80", "protocol": "http",
            "trusted_proxies": ["0.0.0.0/0", "::/0"]})
        )
        .is_err()
    );
    assert!(
        doc(
            serde_json::json!({"name": "web", "address": "127.0.0.1:80", "protocol": "http",
            "trusted_proxies": ["0.0.0.0/0", "::/0"], "trust_all_peers": true})
        )
        .is_ok()
    );
}

#[test]
fn fallbacks_stay_within_the_tenant_and_do_not_chain() {
    let mut c = base();
    let mut b = c.upstreams[0].clone();
    b.id = "b".into();
    c.upstreams[0].fallback = Some("b".into());
    c.upstreams.push(b.clone());
    let bi = c.upstreams.len() - 1;
    assert!(c.validate().is_ok(), "{:?}", messages(&c));
    c.upstreams[bi].fallback = Some(c.upstreams[0].id.clone());
    let m = messages(&c);
    assert!(
        m.iter().any(|m| m.contains("has a fallback itself")),
        "{m:?}"
    );
    c.upstreams[bi].fallback = None;
    c.upstreams[bi].tenant = "other".into();
    assert!(messages(&c).iter().any(|m| m.contains("another tenant")));
    c.upstreams[0].fallback = Some(c.upstreams[0].id.clone());
    assert!(messages(&c).iter().any(|m| m.contains("its own fallback")));
    c.upstreams[0].fallback = Some("nope".into());
    assert!(messages(&c).iter().any(|m| m.contains("unknown upstream")));
}

#[test]
fn routes_sharing_php_fpm_agree_on_its_connection_limit() {
    let php = |max: serde_json::Value| -> RouteAction {
        serde_json::from_value(serde_json::json!({
            "type": "php", "root": "/srv/a", "fpm": "10.0.0.9:9000", "max_connections": max
        }))
        .expect("php action")
    };
    let mut c = base();
    c.routes[0].action = php(serde_json::json!(8));
    c.routes[1].action = php(serde_json::json!(8));
    assert!(messages(&c).is_empty(), "{:?}", messages(&c));
    c.routes[1].action = php(serde_json::json!(4));
    assert!(
        messages(&c)
            .iter()
            .any(|m| m.contains("routes[1].action.max_connections")),
        "{:?}",
        messages(&c)
    );
    c.routes[0].action = php(serde_json::json!(0));
    assert!(
        messages(&c)
            .iter()
            .any(|m| m.contains("between 1 and 4096"))
    );
}

fn with_tcp(routes: serde_json::Value) -> GatewayConfig {
    let mut c = base();
    c.listeners.push(Listener::new(
        "tls",
        "127.0.0.1:8443".parse().unwrap(),
        ListenerProtocol::Tcp,
    ));
    c.tcp_routes = serde_json::from_value(routes).expect("tcp routes parse");
    c
}

#[test]
fn tcp_routes_validate() {
    let c = with_tcp(serde_json::json!([
        {"id": "t-a", "tenant": "org-a", "listeners": ["tls"], "sni": ["db.a.example.com"], "upstream": "u-a",
         "send_proxy_protocol": "v2"},
        {"id": "t-any", "tenant": "org-b", "listeners": ["tls"], "upstream": "u-b"}
    ]));
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(c.tcp_routes[1].idle_timeout_seconds, 3_600);
}

#[test]
fn tcp_routes_are_refused_when_wrong() {
    let c = with_tcp(serde_json::json!([
        // Another tenant's upstream and host; an http listener.
        {"id": "t-1", "tenant": "org-a", "listeners": ["web"], "sni": ["b.example.com"], "upstream": "u-b"},
        // Two catch-alls on one listener; idle out of range.
        {"id": "t-2", "tenant": "org-a", "listeners": ["tls"], "upstream": "u-a"},
        {"id": "t-3", "tenant": "org-a", "listeners": ["tls"], "upstream": "u-a", "idle_timeout_seconds": 0},
        // The same name twice on a listener.
        {"id": "t-4", "tenant": "org-a", "listeners": ["tls"], "sni": ["x.a.example.com"], "upstream": "u-a"},
        {"id": "t-5", "tenant": "org-a", "listeners": ["tls", "nope"], "sni": ["x.a.example.com"], "upstream": "u-a"}
    ]));
    let m = messages(&c).join("\n");
    for want in [
        "tcp_routes[0].listeners[0]: listener 'web' is not a tcp listener",
        "tcp_routes[0].sni[0]: host 'b.example.com' already belongs to another tenant",
        "tcp_routes[0].upstream: upstream 'u-b' belongs to another tenant",
        "tcp_routes[2].sni: listener 'tls' already has a catch-all route",
        "tcp_routes[2].idle_timeout_seconds",
        "tcp_routes[4].sni: listener 'tls' already has a route for 'x.a.example.com'",
        "tcp_routes[4].listeners[1]: unknown listener 'nope'",
    ] {
        assert!(m.contains(want), "missing '{want}' in:\n{m}");
    }
    // An HTTP route cannot use a tcp listener.
    let mut c = with_tcp(serde_json::json!([]));
    c.routes[0].listeners.push("tls".into());
    assert!(
        messages(&c)
            .join("\n")
            .contains("is a tcp listener; use tcp_routes")
    );
}

#[test]
fn tls_on_a_tcp_route_is_checked() {
    let route = |tls: serde_json::Value| {
        let mut c = with_tcp(serde_json::json!([
            {"id": "db", "tenant": "org-a", "listeners": ["tls"], "sni": ["db.a.example.com"],
             "upstream": "u-a", "tls": tls}
        ]));
        c.certificates = serde_json::from_value(serde_json::json!([
            {"name": "a", "hosts": ["db.a.example.com"], "cert_path": "/c.pem", "key_path": "/k.pem"}
        ]))
        .unwrap();
        c
    };
    let c = route(serde_json::json!({"alpn": ["postgresql"]}));
    assert_eq!(messages(&c), Vec::<String>::new());

    // TLS at both ends, and never around bytes that are passed on.
    let https = |mut c: GatewayConfig| {
        let u = c.upstreams.iter_mut().find(|u| u.id == "u-a").unwrap();
        for t in &mut u.targets {
            t.address = "https://10.0.0.1:5432".parse().unwrap();
        }
        c
    };
    assert_eq!(
        messages(&https(route(serde_json::json!({})))),
        Vec::<String>::new()
    );
    let m = messages(&https(route(serde_json::Value::Null))).join("\n");
    assert!(m.contains("without tls passes bytes on"), "{m}");

    let m = messages(&route(serde_json::json!({"alpn": ["", "a b", "x"]}))).join("\n");
    assert!(
        m.contains("tls.alpn[0]") && m.contains("tls.alpn[1]"),
        "{m}"
    );
    assert!(!m.contains("tls.alpn[2]"), "{m}");
    let many: Vec<String> = (0..17).map(|n| format!("p{n}")).collect();
    let m = messages(&route(serde_json::json!({"alpn": many}))).join("\n");
    assert!(m.contains("at most 16 protocol names"), "{m}");

    let mut c = route(serde_json::json!({}));
    c.certificates.clear();
    c.listeners
        .retain(|l| l.protocol != ListenerProtocol::Https);
    let m = messages(&c).join("\n");
    assert!(
        m.contains("a tcp route with tls needs a certificate"),
        "{m}"
    );
}

fn with_udp(routes: serde_json::Value) -> GatewayConfig {
    let mut c = base();
    c.listeners.push(Listener::new(
        "dns",
        "127.0.0.1:5353".parse().unwrap(),
        ListenerProtocol::Udp,
    ));
    c.udp_routes = serde_json::from_value(routes).expect("udp routes parse");
    c
}

#[test]
fn udp_routes_are_checked() {
    let one = serde_json::json!([
        {"id": "dns", "tenant": "org-a", "listeners": ["dns"], "upstream": "u-a"}
    ]);
    let c = with_udp(one.clone());
    assert_eq!(messages(&c), Vec::<String>::new());
    assert_eq!(c.udp_routes[0].idle_timeout_seconds, 60);

    let m = messages(&with_udp(serde_json::json!([
        {"id": "a", "tenant": "org-a", "listeners": ["web", "dns", "nope"], "upstream": "u-b"},
        {"id": "a", "tenant": "org-a", "listeners": ["dns"], "upstream": "none", "idle_timeout_seconds": 0},
        {"id": "c", "tenant": "org-a", "listeners": [], "upstream": "u-a"}
    ])))
    .join("\n");
    for want in [
        "udp_routes[0].listeners[0]: listener 'web' is not a udp listener",
        "udp_routes[0].listeners[2]: unknown listener 'nope'",
        "udp_routes[0].upstream: upstream 'u-b' belongs to another tenant",
        "udp_routes[1].id: duplicate udp route 'a'",
        "udp_routes[1].listeners[0]: listener 'dns' already has a route",
        "udp_routes[1].upstream: unknown upstream 'none'",
        "udp_routes[1].idle_timeout_seconds",
        "udp_routes[2].listeners: must name at least one listener",
    ] {
        assert!(m.contains(want), "missing '{want}' in:\n{m}");
    }

    // Neither other kind of route, nor TLS targets, nor proxies to believe.
    let mut c = with_udp(one.clone());
    c.routes[0].listeners.push("dns".into());
    c.tcp_routes = serde_json::from_value(serde_json::json!([
        {"id": "t", "tenant": "org-a", "listeners": ["dns"], "upstream": "u-a"}
    ]))
    .unwrap();
    let dns = c.listeners.last_mut().unwrap();
    dns.trusted_proxies = vec!["10.0.0.1".into()];
    let m = messages(&c).join("\n");
    for want in [
        "is a udp listener; use udp_routes",
        "listener 'dns' is not a tcp listener",
        "trusted_proxies: a udp listener takes the client from the datagram",
    ] {
        assert!(m.contains(want), "missing '{want}' in:\n{m}");
    }
}

/// TCP and UDP have ports of their own; HTTP/3 takes both.
#[test]
fn a_udp_listener_may_share_the_number_of_a_tcp_port() {
    let twice = |tcp: ListenerProtocol, h3: bool| {
        let mut c = with_udp(serde_json::json!([]));
        let mut l = Listener::new("same", "127.0.0.1:5353".parse().unwrap(), tcp);
        l.http3 = h3.then(|| serde_json::from_value(serde_json::json!({})).unwrap());
        c.listeners.push(l);
        messages(&c).join("\n").contains("is used twice")
    };
    assert!(!twice(ListenerProtocol::Tcp, false));
    assert!(!twice(ListenerProtocol::Https, false));
    assert!(twice(ListenerProtocol::Https, true));
    assert!(twice(ListenerProtocol::Udp, false));
}

#[test]
fn http3_is_for_https_listeners() {
    let mut c = base();
    c.listeners[0].http3 = Some(Http3 {
        advertise_port: Some(0),
    });
    let m = messages(&c).join("\n");
    assert!(
        m.contains("listeners[0].http3: only https listeners"),
        "{m}"
    );
    assert!(
        m.contains("listeners[0].http3.advertise_port: must not be 0"),
        "{m}"
    );
}

#[test]
fn catch_all_hosts_exact_paths_and_h2c() {
    let mut c = base();
    // `*` belongs to nobody: two tenants may use it on different paths.
    c.routes[0].hosts = vec!["*".into()];
    c.routes[1].hosts = vec!["*".into()];
    c.routes[1].path_prefix = "/b".into();
    c.upstreams[1].protocol = UpstreamProtocol::H2c;
    assert_eq!(messages(&c), Vec::<String>::new());
    // The same path once exact and once as a prefix is two match keys.
    c.routes[1].path_prefix = "/".into();
    c.routes[1].tenant = "org-a".into();
    c.routes[1].action = c.routes[0].action.clone();
    assert!(!messages(&c).is_empty(), "duplicate match key refused");
    c.routes[1].path_exact = true;
    assert_eq!(messages(&c), Vec::<String>::new());
    let json = serde_json::to_value(&c.upstreams[1]).expect("json");
    assert_eq!(json["protocol"], "h2c");
    assert!(
        serde_json::to_value(&c.upstreams[0])
            .expect("json")
            .get("protocol")
            .is_none()
    );
}

#[test]
fn respond_routes_need_a_real_status() {
    let mut doc = base();
    doc.routes[0].action = RouteAction::Respond {
        status: 503,
        body: None,
    };
    doc.validate().expect("503 is fine");
    for bad in [0, 199, 600] {
        doc.routes[0].action = RouteAction::Respond {
            status: bad,
            body: None,
        };
        assert!(
            messages(&doc).iter().any(|m| m.contains("action.status")),
            "{bad}: {:?}",
            messages(&doc)
        );
    }
}

#[test]
fn a_route_named_like_the_unmatched_requests_label_is_refused_but_still_loads_when_stored() {
    let mut doc = base();
    assert!(doc.warnings().is_empty());
    doc.routes[0].id = "none".into();
    // A new write is refused, with the reason.
    let m = messages(&doc);
    assert!(
        m.iter()
            .any(|m| m.starts_with("routes[0].id") && m.contains("reserved")),
        "{m:?}"
    );
    let bytes = serde_json::to_vec(&doc).expect("json");
    assert!(GatewayConfig::from_json(&bytes).is_err());
    // One stored by an earlier release loads, with a warning.
    doc.validate_stored().expect("a stored document loads");
    let (c, _) = GatewayConfig::from_stored_json(&bytes).expect("loads");
    assert_eq!(c.routes[0].id, "none");
    let w = c.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0].path, "routes[0].id");
}

#[test]
fn a_respond_body_is_refused_with_a_status_that_has_none() {
    let mut doc = base();
    for status in [204, 205, 304] {
        doc.routes[0].action = RouteAction::Respond {
            status,
            body: Some("x".into()),
        };
        assert!(
            messages(&doc)
                .iter()
                .any(|m| m.starts_with("routes[0].action.body") && m.contains("has no body")),
            "{status}: {:?}",
            messages(&doc)
        );
        // One stored by an earlier build still loads; the gateway drops
        // the body when it answers.
        doc.validate_stored()
            .unwrap_or_else(|e| panic!("{status}: a stored document loads: {e}"));
        let bytes = serde_json::to_vec(&doc).expect("json");
        assert!(GatewayConfig::from_json(&bytes).is_err(), "{status}");
        GatewayConfig::from_stored_json(&bytes).expect("loads");
        doc.routes[0].action = RouteAction::Respond { status, body: None };
        doc.validate().expect("without a body it is fine");
    }
    doc.routes[0].action = RouteAction::Respond {
        status: 200,
        body: Some("ok".into()),
    };
    doc.validate().expect("200 with a body is fine");
}

/// A `respond` action has no `Location`, so a redirect status there sent
/// a redirect to nowhere: refused for new writes (the `redirect` action
/// is the way), still loaded when stored.
#[test]
fn a_respond_route_cannot_answer_with_a_redirect_status() {
    let mut doc = base();
    for status in [301, 302, 303, 307, 308] {
        doc.routes[0].action = RouteAction::Respond { status, body: None };
        assert!(
            messages(&doc)
                .iter()
                .any(|m| m.starts_with("routes[0].action.status")
                    && m.contains("\"redirect\" action")),
            "{status}: {:?}",
            messages(&doc)
        );
        doc.validate_stored()
            .unwrap_or_else(|e| panic!("{status}: a stored document loads: {e}"));
    }
    for status in [300, 304] {
        doc.routes[0].action = RouteAction::Respond { status, body: None };
        doc.validate().expect("no Location is needed");
    }
}

#[test]
fn a_respond_route_cannot_set_location() {
    let mut doc = base();
    doc.routes[0].action = RouteAction::Respond {
        status: 200,
        body: None,
    };
    doc.routes[0]
        .middlewares
        .response_headers
        .insert("location".into(), "https://a.test\\@b.test".into());
    assert!(
        messages(&doc).iter().any(|m| m
            .starts_with("routes[0].middlewares.response_headers.location")
            && m.contains("\"redirect\" action")),
        "{:?}",
        messages(&doc)
    );
    doc.validate_stored().expect("a stored document loads");
}

#[test]
fn a_stored_respond_route_with_a_redirect_status_loads_with_a_warning() {
    let mut doc = base();
    doc.routes[0].action = RouteAction::Respond {
        status: 302,
        body: None,
    };
    let bytes = serde_json::to_vec(&doc).expect("json");
    assert!(GatewayConfig::from_json(&bytes).is_err());
    let (c, _) = GatewayConfig::from_stored_json(&bytes).expect("loads");
    let w = c.warnings();
    assert!(
        w.iter()
            .any(|w| w.path == "routes[0].action.status" && w.message.contains("Location")),
        "{w:?}"
    );
}

#[test]
fn a_redirect_route_goes_to_one_fixed_absolute_url() {
    let parsed: RouteAction = serde_json::from_value(serde_json::json!({
        "type": "redirect", "to": "https://github.com/o/r/raw/main/install.sh"
    }))
    .expect("parses");
    assert_eq!(
        parsed,
        RouteAction::Redirect {
            to: "https://github.com/o/r/raw/main/install.sh".into(),
            status: 302,
            keep_query: false,
        }
    );
    assert_eq!(parsed.kind(), "redirect");
    // Defaults are not written back.
    assert_eq!(
        serde_json::to_value(&parsed).expect("json"),
        serde_json::json!({"type": "redirect", "to": "https://github.com/o/r/raw/main/install.sh", "status": 302})
    );

    let mut doc = base();
    let set = |doc: &mut GatewayConfig, to: &str, status: u16, keep_query: bool| {
        doc.routes[0].action = RouteAction::Redirect {
            to: to.into(),
            status,
            keep_query,
        };
    };
    for good in [
        "https://github.com/o/r/raw/main/install.sh",
        "http://example.com",
        "https://example.com:8443/a?b=c#top",
        "https://10.0.0.1/x",
        "https://[2001:db8::1]:443/x",
    ] {
        set(&mut doc, good, 302, false);
        doc.validate().unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for status in [301, 307, 308] {
        set(&mut doc, "https://example.com/", status, true);
        doc.validate().expect("redirect status");
    }
    let refused = |doc: &GatewayConfig, field: &str| {
        messages(doc)
            .iter()
            .any(|m| m.starts_with(&format!("routes[0].action.{field}")))
    };
    for status in [200, 300, 303, 304, 404] {
        set(&mut doc, "https://example.com/", status, false);
        assert!(refused(&doc, "status"), "{status}");
    }
    let long = format!("https://example.com/{}", "a".repeat(2048));
    for bad in [
        "",
        "/local/path",
        "//example.com/x",
        "example.com/x",
        "ftp://example.com/x",
        "javascript:alert(1)",
        "HTTPS://example.com/",
        "https://",
        "https:///x",
        "https://Example.com/",
        "https://user:pw@example.com/",
        "https://example.com@evil.test/",
        "https://example.com\\@evil.test/",
        "https://example.com/a b",
        "https://example.com/a\r\nSet-Cookie: x=1",
        "https://example.com/\u{7f}",
        "https://example.com/ü",
        "https://example.com:0/",
        "https://example.com:99999/",
        long.as_str(),
    ] {
        set(&mut doc, bad, 302, false);
        assert!(refused(&doc, "to"), "{bad:?}: {:?}", messages(&doc));
    }
    // The query goes after the URL's own query, never after a fragment.
    set(&mut doc, "https://example.com/a#b", 302, true);
    assert!(refused(&doc, "keep_query"));
    // A route header cannot replace or remove the target.
    set(&mut doc, "https://example.com/", 302, false);
    doc.routes[0]
        .middlewares
        .response_headers
        .insert("Location".into(), String::new());
    assert!(
        messages(&doc)
            .iter()
            .any(|m| m.starts_with("routes[0].middlewares.response_headers.Location")),
        "{:?}",
        messages(&doc)
    );
}

#[test]
fn a_respond_body_is_short_text_and_left_out_when_unset() {
    let mut doc = base();
    doc.routes[0].action = RouteAction::Respond {
        status: 503,
        body: Some("x".repeat(1024)),
    };
    doc.validate().expect("1024 bytes are fine");
    doc.routes[0].action = RouteAction::Respond {
        status: 503,
        body: Some("x".repeat(1025)),
    };
    assert!(
        messages(&doc).iter().any(|m| m.contains("action.body")),
        "{:?}",
        messages(&doc)
    );
    let plain = serde_json::to_value(RouteAction::Respond {
        status: 404,
        body: None,
    })
    .expect("json");
    assert_eq!(plain, serde_json::json!({"type": "respond", "status": 404}));
}

#[test]
fn challenge_peers_are_bounded_unicast_and_distinct() {
    let doc = |peers: serde_json::Value| {
        serde_json::from_value::<GatewayConfig>(serde_json::json!({
            "version": 1, "cluster": {"challenge_peers": peers}
        }))
        .expect("parse")
    };
    assert!(
        doc(serde_json::json!(["10.0.0.2:80", "[fd00::2]:80"]))
            .validate()
            .is_ok()
    );
    for (peers, path) in [
        (
            serde_json::json!(["10.0.0.2:0"]),
            "cluster.challenge_peers[0]",
        ),
        (
            serde_json::json!(["0.0.0.0:80"]),
            "cluster.challenge_peers[0]",
        ),
        (
            serde_json::json!(["224.0.0.1:80"]),
            "cluster.challenge_peers[0]",
        ),
        (
            serde_json::json!(["10.0.0.2:80", "10.0.0.2:80"]),
            "cluster.challenge_peers[1]",
        ),
    ] {
        let errs = doc(peers.clone()).validate().expect_err("refused");
        assert!(errs.0.iter().any(|e| e.path == path), "{peers}: {errs:?}");
    }
    let many: Vec<String> = (1..=17).map(|i| format!("10.0.0.{i}:80")).collect();
    let errs = doc(serde_json::json!(many))
        .validate()
        .expect_err("too many");
    assert!(errs.0.iter().any(|e| e.path == "cluster.challenge_peers"));
}

#[test]
fn route_middlewares_are_checked_on_their_own() {
    let mut m = Middlewares {
        compress: true,
        ..Middlewares::default()
    };
    assert!(GatewayConfig::validate_middlewares(&m).is_ok());
    m.cache = Some(CachePolicy {
        preset: None,
        default_ttl_seconds: 120,
        max_ttl_seconds: 60,
        stale_while_revalidate_seconds: 0,
        stale_if_error_seconds: 700_000,
        bypass_cookies: None,
        bypass_headers: Some(vec!["x api key".into(), "X-Tenant-Key".into()]),
        bypass_paths: vec!["no-slash".into()],
        bypass_query: Vec::new(),
        ignore_query: Vec::new(),
        vary_device: false,
        private: false,
        private_max_ttl_seconds: 600,
        soft_purge: None,
        warm: None,
    });
    m.login_guard = Some(LoginGuard {
        preset: None,
        paths: Vec::new(),
        max_failures: 0,
        window_seconds: 300,
        ban_seconds: 900,
    });
    let errs = GatewayConfig::validate_middlewares(&m).unwrap_err().0;
    let paths: Vec<&str> = errs.iter().map(|e| e.path.as_str()).collect();
    for want in [
        "middlewares.cache.default_ttl_seconds",
        "middlewares.cache.stale_if_error_seconds",
        "middlewares.cache.bypass_paths[0]",
        "middlewares.cache.bypass_headers[0]",
        "middlewares.login_guard",
        "middlewares.login_guard.max_failures",
    ] {
        assert!(paths.contains(&want), "{want} in {paths:?}");
    }
    assert!(
        !paths.contains(&"middlewares.cache.bypass_headers[1]"),
        "a header name in any case is accepted: {paths:?}"
    );
}

#[test]
fn ignored_query_names_are_checked() {
    let check = |names: Vec<String>| {
        let m = Middlewares {
            cache: Some(CachePolicy {
                ignore_query: names,
                ..CachePolicy::default()
            }),
            ..Middlewares::default()
        };
        GatewayConfig::validate_middlewares(&m)
    };
    assert!(check(vec!["utm_*".into(), "fbclid".into(), "_ga".into()]).is_ok());
    for bad in [
        "",
        "*",
        "a*b",
        "**",
        "a&b",
        "a=b",
        "a b",
        "a\tb",
        &"x".repeat(65),
    ] {
        let errs = check(vec![bad.to_owned()]).expect_err(bad).0;
        assert!(
            errs.iter()
                .any(|e| e.path == "middlewares.cache.ignore_query[0]"),
            "{bad:?}: {errs:?}"
        );
    }
    let many: Vec<String> = (0..65).map(|i| format!("p{i}")).collect();
    assert!(check(many).is_err());
}

#[test]
fn a_dns_provider_is_checked_like_a_hook() {
    let mut c = base();
    let acme = |extra: serde_json::Value| {
        let mut v = serde_json::json!({
            "directory_url": "https://ca.test/dir",
            "agree_to_terms": true,
            "storage_dir": "/var/lib/gw/acme",
            "certificates": [{"name": "w", "hosts": ["*.example.com"], "challenge": "dns-01"}]
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::from_value::<Acme>(v).expect("parses")
    };
    let cf = serde_json::json!({"provider": "cloudflare", "api_token_file": "/etc/gw/cf-token"});
    c.acme = Some(acme(serde_json::json!({ "dns_provider": cf })));
    assert_eq!(messages(&c), Vec::<String>::new());

    c.acme = Some(acme(serde_json::json!({
        "dns_provider": cf,
        "dns_hook": {"endpoint": "http://127.0.0.1:1/x", "username": "u", "password_file": "/p"}
    })));
    assert!(
        messages(&c).iter().any(|m| m.contains("not both")),
        "{:?}",
        messages(&c)
    );

    c.acme = Some(acme(serde_json::json!({ "dns_provider": {
        "provider": "cloudflare", "api_token_file": "rel", "zone_id": "a/b",
        "api_url": "http://api.example.com/v4", "propagation_seconds": 601
    }})));
    let m = messages(&c);
    for expect in [
        "dns_provider.api_token_file",
        "dns_provider.zone_id",
        "dns_provider.api_url",
        "dns_provider.propagation_seconds",
    ] {
        assert!(m.iter().any(|x| x.contains(expect)), "{expect}: {m:?}");
    }

    // Every provider by name; a zone by name for all, an id for Cloudflare only.
    for kind in [
        "cloudflare",
        "digitalocean",
        "hetzner",
        "desec",
        "gandi",
        "vultr",
        "linode",
        "porkbun",
        "hostinger",
        "route53",
    ] {
        c.acme = Some(acme(serde_json::json!({ "dns_provider": {
            "provider": kind, "api_token_file": "/etc/gw/t", "zone": "example.com"
        }})));
        assert_eq!(messages(&c), Vec::<String>::new(), "{kind}");
    }
    c.acme = Some(acme(serde_json::json!({ "dns_provider": {
        "provider": "gandi", "api_token_file": "/etc/gw/t", "zone_id": "abc"
    }})));
    assert!(messages(&c).iter().any(|m| m.contains("is for cloudflare")));
    for bad in ["Example.com", "com", "a..b", "-a.com", "a.com.", "a b.com"] {
        c.acme = Some(acme(serde_json::json!({ "dns_provider": {
            "provider": "hetzner", "api_token_file": "/etc/gw/t", "zone": bad
        }})));
        assert!(
            messages(&c).iter().any(|m| m.contains("dns_provider.zone")),
            "{bad}"
        );
    }
    for ok in [
        "https://cf.internal/client/v4",
        "http://127.0.0.1:8080/client/v4",
    ] {
        c.acme = Some(acme(serde_json::json!({ "dns_provider": {
            "provider": "cloudflare", "api_token_file": "/t", "api_url": ok
        }})));
        assert_eq!(messages(&c), Vec::<String>::new(), "{ok}");
    }
    assert!(
        serde_json::from_value::<Acme>(serde_json::json!({
            "directory_url": "https://ca.test/dir", "agree_to_terms": true, "storage_dir": "/a",
            "dns_provider": {"provider": "godaddy", "api_token_file": "/t"}
        }))
        .is_err(),
        "unknown providers are refused"
    );
}

#[test]
fn an_own_name_server_or_acme_dns_takes_the_records() {
    let problems = |provider: serde_json::Value| {
        let mut c = base();
        c.acme = Some(
            serde_json::from_value::<Acme>(serde_json::json!({
                "directory_url": "https://ca.test/dir", "agree_to_terms": true,
                "storage_dir": "/var/lib/gw/acme",
                "certificates": [{"name": "w", "hosts": ["*.example.com"], "challenge": "dns-01"}],
                "dns_provider": provider,
            }))
            .expect("parses"),
        );
        messages(&c)
    };
    let with = |provider: &str, key: &str, value: Option<&str>| {
        let mut p = serde_json::json!({"provider": provider, "api_token_file": "/etc/gw/t"});
        if let Some(v) = value {
            p[key] = v.into();
        }
        problems(p)
    };
    for (server, reads) in [
        ("ns1.example.com", ("ns1.example.com", 53)),
        ("ns1.example.com:5353", ("ns1.example.com", 5353)),
        ("192.0.2.1", ("192.0.2.1", 53)),
        ("192.0.2.1:54", ("192.0.2.1", 54)),
        ("2001:db8::1", ("2001:db8::1", 53)),
        ("[2001:db8::1]:54", ("2001:db8::1", 54)),
    ] {
        assert_eq!(dns_server(server), Some(reads), "{server}");
        assert_eq!(with("rfc2136", "server", Some(server)), [""; 0], "{server}");
    }
    for bad in [
        "",
        ":53",
        "ns1:0",
        "ns1:99999",
        "ns1:x",
        "a b",
        "*.example.com",
        "0.0.0.0",
        "[::]:53",
        "[2001:db8::1",
        "https://ns1.example.com",
        "ns1.example.com/x",
        "user@ns1",
    ] {
        assert_eq!(dns_server(bad), None, "{bad:?}");
        assert_eq!(with("rfc2136", "server", Some(bad)).len(), 1, "{bad:?}");
    }
    let one = |m: Vec<String>, what: &str| assert!(m.len() == 1 && m[0].contains(what), "{m:?}");
    one(with("rfc2136", "server", None), "dns_provider.server");
    one(with("cloudflare", "server", Some("ns1")), "is for rfc2136");
    assert_eq!(
        with("acme_dns", "api_url", Some("https://auth.example.org")),
        [""; 0]
    );
    one(with("acme_dns", "api_url", None), "dns_provider.api_url");
    let both = serde_json::json!({
        "provider": "acme_dns", "api_token_file": "/t", "api_url": "https://a.org", "zone": "a.org"
    });
    one(problems(both), "has no zones");
    let both = serde_json::json!({
        "provider": "rfc2136", "api_token_file": "/t", "api_url": "https://a.org", "server": "ns1"
    });
    one(problems(both), "has no API");
}

#[test]
fn unix_targets_parse_display_and_round_trip() {
    let a: TargetAddress = "unix:/run/app/app.sock".parse().expect("unix");
    assert_eq!(a, TargetAddress::Unix("/run/app/app.sock".into()));
    assert_eq!(a.to_string(), "unix:/run/app/app.sock");
    assert_eq!(a.port(), None);
    let json = serde_json::to_string(&a).expect("serialize");
    assert_eq!(json, r#""unix:/run/app/app.sock""#);
    assert_eq!(
        serde_json::from_str::<TargetAddress>(&json).expect("back"),
        a
    );

    let mut c = base();
    c.upstreams[0].targets.push(Target {
        address: a,
        weight: 2,
    });
    c.normalize();
    assert_eq!(messages(&c), Vec::<String>::new());
    // Not a host name for the resolver.
    assert!(c.target_names().is_empty());
    let back = GatewayConfig::from_json(serde_json::to_string(&c).expect("json").as_bytes())
        .expect("parse back");
    assert_eq!(back, c);
}

#[test]
fn bad_unix_target_paths_are_refused_with_a_reason() {
    let long = format!("unix:/{}", "a".repeat(107));
    let exact = format!("unix:/{}", "a".repeat(106));
    assert!(exact.parse::<TargetAddress>().is_ok());
    for (input, says) in [
        ("unix:relative.sock", "must be absolute"),
        ("unix:", "must be absolute"),
        (long.as_str(), "the limit is 107"),
        ("unix:/run/a\0b.sock", "control character or NUL"),
        ("unix:/run/a\nb.sock", "control character or NUL"),
        ("unix:/run/app/", "names a directory"),
        ("unix:/var/run/docker.sock", "Docker API"),
        ("unix:/run/docker.sock", "Docker API"),
    ] {
        let err = input.parse::<TargetAddress>().unwrap_err();
        assert!(err.contains(says), "{input:?}: {err}");
    }
    // A NUL inside a JSON document is refused too.
    let doc = r#"{"version":1,"upstreams":[{"id":"u","tenant":"t","targets":[{"address":"unix:/run/a\u0000b"}]}]}"#;
    let err = GatewayConfig::from_json(doc.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("NUL"), "{err}");
}

#[test]
fn a_password_in_a_target_is_refused_and_not_shown() {
    for (input, shown) in [
        ("https://user:s3cret@app:443", "'https://***@app:443'"),
        ("http://user:s3cret@app:80", "'http://***@app:80'"),
        ("user:s3cret@app:80", "'***@app:80'"),
        ("user@app:80", "'***@app:80'"),
        ("https://user:s3/cr@et?#@app", "'https://***@app'"),
    ] {
        let err = input.parse::<TargetAddress>().unwrap_err();
        assert!(err.starts_with(shown), "{input}: {err}");
        assert!(!err.contains("s3") && !err.contains("cr"), "{err}");
    }
    assert_eq!(
        crate::without_credentials("https://app:443"),
        "https://app:443"
    );
}

/// What a value in the wrong place is could be a password (Traefik lists
/// users as `name:hash`), and a refusal is logged. The place is named.
#[test]
fn a_value_in_the_wrong_place_is_not_repeated() {
    let with = |middlewares: serde_json::Value| {
        let route = |id: &str| {
            serde_json::json!({"id": id, "tenant": "t", "listeners": [], "hosts": ["a.test"],
                "action": {"type": "respond", "status": 200}})
        };
        let mut second = route("b");
        second["middlewares"] = middlewares;
        serde_json::json!({"version": 1, "routes": [route("a"), second]})
    };
    for (document, says, place) in [
        (
            with(serde_json::json!({"basic_auth": [{"username": "u", "hash": "h"}, "u:s3cret"]})),
            ": invalid type: string, expected struct BasicAuthUser at line 1 column ",
            "in routes[1].middlewares.basic_auth[1]",
        ),
        (
            with(serde_json::json!({"request_headers": "s3cret"})),
            ": invalid type: string, expected a map at line 1 column ",
            "in routes[1].middlewares.request_headers",
        ),
        // Its own quotes do not end it.
        (
            with(serde_json::json!({"request_headers": "\\\" s3cret\", expected \u{1b}s3cret"})),
            ": invalid type: string, expected a map at line 1 column ",
            "in routes[1].middlewares.request_headers",
        ),
        // Nor does a comma or a bracket in a text count.
        (
            with(serde_json::json!({"request_headers": {"x-a": "b,c]}\"", "x-key": 3141592}})),
            ": invalid type: integer, expected a string at line 1 column ",
            "in routes[1].middlewares.request_headers.x-key",
        ),
        // The list or the object itself is wrong, not what is in it.
        (
            with(serde_json::json!({"request_headers": [["x-key", "s3cret"]]})),
            ": invalid type: sequence, expected a map at line 1 column ",
            "in routes[1].middlewares.request_headers",
        ),
        (
            with(serde_json::json!({"basic_auth": {"u": "s3cret"}})),
            ": invalid type: map, expected a sequence at line 1 column ",
            "in routes[1].middlewares.basic_auth",
        ),
        // A key that does not exist is still named, and what is out of range.
        (
            with(serde_json::json!({"compres": true})),
            ": unknown field `compres`, expected one of ",
            "in routes[1].middlewares.compres",
        ),
        (
            serde_json::json!({"version": -7}),
            ": invalid value: integer `-7`, expected u32 at line 1 column ",
            "in version",
        ),
        // What is missing is missing in all of it.
        (
            serde_json::json!({"version": 1, "upstreams": [{"id": "u", "tenant": "t"}]}),
            ": missing field `targets` at line 1 column ",
            "in upstreams[0]",
        ),
    ] {
        let e = GatewayConfig::from_json(document.to_string().as_bytes()).unwrap_err();
        let said = e.to_string();
        assert!(said.contains(says) && said.ends_with(place), "{said}");
        for hidden in ["s3cret", "3141592"] {
            assert!(!said.contains(hidden), "{said}");
            assert!(!format!("{e:?}").contains(hidden), "{e:?}");
        }
    }
    // The line is that of the file.
    let file = b"{\n \"version\": 1,\n \"route\\u0073\": {}\n}";
    let said = GatewayConfig::from_json(file).unwrap_err().to_string();
    assert!(said.contains("at line 3 column "), "{said}");
    assert!(said.ends_with("in routes"), "{said}");
    // What is said of the whole document has no place in it.
    let said = GatewayConfig::from_json(b"7").unwrap_err().to_string();
    assert!(said.ends_with("at line 1 column 1"), "{said}");
}

/// Of a configuration as it is written, here or for another proxy, only the
/// passwords of its addresses are hidden.
#[test]
fn the_passwords_of_addresses_are_hidden_in_a_text() {
    for (text, shown) in [
        ("http://me:s3cret@10.0.0.5:80", "http://***@10.0.0.5:80"),
        ("me:s3cret@10.0.0.5:80", "***@10.0.0.5:80"),
        (
            "return 301 https://me:s3cret@new.test/a?c=d;",
            "return 301 https://***@new.test/a?c=d;",
        ),
        // Whatever a password consists of.
        ("http://me:s3/c@r?e,t@app/x", "http://***@app/x"),
        ("http://me:s3@c/r@app/x", "http://***@app/x"),
        (
            "http://me:s3cret@a:80,http://me:s3cret@b:80",
            "http://***@a:80,http://***@b:80",
        ),
        (
            r#"{"dial": "me:s3cret@app:80", "to": 'https://s3cret@b'}"#,
            r#"{"dial": "***@app:80", "to": 'https://***@b'}"#,
        ),
    ] {
        assert_eq!(crate::hide_passwords(text), shown);
        assert!(!shown.contains("s3"));
    }
    for text in [
        "https://cdn.test/npm/vue@3.5/vue.js",
        "http://app:8080/@me",
        "http://[::1]/@me",
        "ops@example.com, mailto:ops@example.com",
        "unix:/run/a@b.sock",
        "location ~ ^/a:b@c { root /srv/a:b@c; }",
        "https://app.test/?next=/a",
        "~^(www\\.)?(.+)$",
    ] {
        assert_eq!(crate::hide_passwords(text), text);
    }
}

/// A token can stand in the query of an address, or behind a `#`.
#[test]
fn a_query_is_not_shown() {
    for (input, shown) in [
        ("https://app/x?token=s3cret", "https://app/x?…"),
        ("https://app/#token=s3cret", "https://app/#…"),
        ("app?s3cret", "app?…"),
        (
            "https://me:s3cret@app/x?token=s3cret",
            "https://***@app/x?…",
        ),
        // The @ is one of the query's.
        (
            "https://app/?mail=a@b.test&token=s3cret",
            "https://***@b.test&…",
        ),
        ("https://app/?mail=a@b.test/s3cret", "https://***@b.test/…"),
        ("https://app/a&b", "https://app/a&b"),
    ] {
        assert_eq!(crate::without_credentials(input), shown, "{input}");
    }
    let err = "https://app/?token=s3cret"
        .parse::<TargetAddress>()
        .unwrap_err();
    assert!(!err.contains("s3cret"), "{err}");
}

#[test]
fn tcp_routes_and_check_ports_refuse_unix_targets() {
    let mut c = with_tcp(serde_json::json!([
        {"id": "t-1", "tenant": "org-a", "listeners": ["tls"], "upstream": "u-a"}
    ]));
    c.upstreams[0].targets[0].address = "unix:/run/app/app.sock".parse().expect("unix");
    let m = messages(&c).join("\n");
    assert!(
        m.contains("tcp_routes[0].upstream: upstream 'u-a' has a unix socket target")
            && m.contains("tcp routes can only use ip or host targets"),
        "{m}"
    );
    // Nor when connections go there only while the others are down.
    let own = c.upstreams[0].clone();
    for (address, why) in [
        (
            "unix:/run/app/app.sock",
            "upstream 'spare' has a unix socket target",
        ),
        (
            "https://10.0.0.7:443",
            "upstream 'spare' has https:// targets",
        ),
    ] {
        c.upstreams[0].targets[0].address = "10.0.0.6:443".parse().expect("ip");
        c.upstreams[0].fallback = Some("spare".into());
        let mut spare = own.clone();
        spare.id = "spare".into();
        spare.targets[0].address = address.parse().expect("target");
        c.upstreams.push(spare);
        let m = messages(&c).join("\n");
        assert!(m.contains(why), "{address}: {m}");
        c.upstreams.pop();
        c.upstreams[0] = own.clone();
    }
    // The same upstream serves HTTP routes without complaint.
    c.tcp_routes.clear();
    assert_eq!(messages(&c), Vec::<String>::new());
    // A check port has nothing to replace on a socket.
    c.upstreams[0].health_check = Some(
        serde_json::from_value(serde_json::json!({"path": "/up", "port": 9000}))
            .expect("health check"),
    );
    let m = messages(&c).join("\n");
    assert!(m.contains("upstreams[0].health_check.port"), "{m}");
    c.upstreams[0].health_check =
        Some(serde_json::from_value(serde_json::json!({"path": "/up"})).expect("health check"));
    assert_eq!(messages(&c), Vec::<String>::new());
}

#[test]
fn the_private_tier_is_off_and_bounded_by_default() {
    let p: CachePolicy = serde_json::from_str("{}").unwrap();
    assert!(!p.private);
    assert_eq!(p.private_max_ttl_seconds, 600);
    assert!(!serde_json::to_string(&p).unwrap().contains("private"));
    let check = |secs: u32| {
        let m = Middlewares {
            cache: Some(CachePolicy {
                private: true,
                private_max_ttl_seconds: secs,
                ..CachePolicy::default()
            }),
            ..Middlewares::default()
        };
        GatewayConfig::validate_middlewares(&m)
    };
    assert!(check(1).is_ok() && check(3_600).is_ok());
    for bad in [0, 3_601] {
        let errs = check(bad).expect_err("out of range").0;
        assert!(
            errs.iter()
                .any(|e| e.path == "middlewares.cache.private_max_ttl_seconds")
        );
    }
}

#[test]
fn soft_purge_and_warm_follow_the_preset_unless_set() {
    let plain = CachePolicy::default();
    assert!(!plain.soft_purge_on() && plain.warm_plan().is_none());
    let wp = CachePolicy {
        preset: Some(CachePreset::Wordpress),
        ..CachePolicy::default()
    };
    assert!(wp.soft_purge_on());
    let w = wp.warm_plan().expect("preset warms");
    assert_eq!(w.paths, ["/"]);
    assert_eq!(w.sitemap.as_deref(), Some("/wp-sitemap.xml"));
    // An explicit false wins; so does an explicit (empty) warm-up.
    let off = CachePolicy {
        soft_purge: Some(false),
        warm: Some(CacheWarm {
            paths: vec![],
            sitemap: None,
            max_urls: 200,
            concurrency: 2,
        }),
        ..wp.clone()
    };
    assert!(!off.soft_purge_on() && off.warm_plan().is_none());
    assert!(
        CachePolicy {
            soft_purge: Some(true),
            ..plain
        }
        .soft_purge_on()
    );
    // Defaults of a given warm-up.
    let w: CacheWarm = serde_json::from_str(r#"{"paths":["/a"]}"#).unwrap();
    assert_eq!((w.max_urls, w.concurrency), (200, 2));
}

#[test]
fn warm_settings_are_checked() {
    let check = |w: CacheWarm| {
        let m = Middlewares {
            cache: Some(CachePolicy {
                warm: Some(w),
                ..CachePolicy::default()
            }),
            ..Middlewares::default()
        };
        GatewayConfig::validate_middlewares(&m)
    };
    let good = || CacheWarm {
        paths: vec!["/".into(), "/a?b=1".into()],
        sitemap: Some("/wp-sitemap.xml".into()),
        max_urls: 2_000,
        concurrency: 8,
    };
    assert!(check(good()).is_ok());
    for bad in [
        "a",
        "//evil.test/x",
        "http://evil.test/",
        "/a b",
        "/a#f",
        "/\\x",
        "/a/../b",
        "/%2e%2e/x",
        "/a%2fb",
        "/a%5Cb",
        "/a%00",
        "/a//b",
        &format!("/{}", "x".repeat(2_048)),
    ] {
        let mut w = good();
        w.paths = vec![bad.to_owned()];
        let errs = check(w).expect_err(bad).0;
        assert!(
            errs.iter()
                .any(|e| e.path == "middlewares.cache.warm.paths[0]"),
            "{bad}"
        );
        let mut w = good();
        w.sitemap = Some(bad.to_owned());
        let errs = check(w).expect_err(bad).0;
        assert!(
            errs.iter()
                .any(|e| e.path == "middlewares.cache.warm.sitemap"),
            "{bad}"
        );
    }
    let mut w = good();
    w.paths = (0..65).map(|i| format!("/p{i}")).collect();
    assert!(check(w).is_err());
    for (urls, conc) in [(0, 2), (2_001, 2), (200, 0), (200, 9)] {
        let mut w = good();
        (w.max_urls, w.concurrency) = (urls, conc);
        assert!(check(w).is_err(), "{urls} {conc}");
    }
}

#[test]
fn error_pages_are_bounded_and_strict() {
    let with = |errors: serde_json::Value| {
        let mut v = serde_json::to_value(base()).expect("json");
        v["routes"][0]["middlewares"] = serde_json::json!({ "errors": errors });
        serde_json::from_value::<GatewayConfig>(v)
    };
    let ok = with(serde_json::json!({
        "status": ["404", "500-599"],
        "pages": {"404": "<p>{{status}}</p>", "5xx": "<p>x</p>"},
        "intercept_upstream": true
    }))
    .expect("parses");
    assert_eq!(messages(&ok), Vec::<String>::new());
    assert!(
        with(serde_json::json!({"pages": {"404": "x"}, "bogus": 1}))
            .expect_err("unknown field")
            .to_string()
            .contains("unknown field")
    );
    let big = "a".repeat(bounds::MAX_ERROR_PAGE_BYTES + 1);
    for (errors, want) in [
        (
            serde_json::json!({}),
            "needs pages, a dir or intercept_upstream",
        ),
        (
            serde_json::json!({"pages": {"404": big}}),
            "exceed the limit of 65536",
        ),
        (
            serde_json::json!({"pages": {"399": "x"}}),
            "key must be a code",
        ),
        (
            serde_json::json!({"pages": {"6xx": "x"}}),
            "key must be a code",
        ),
        (
            serde_json::json!({"pages": {"404": ""}}),
            "must not be empty",
        ),
        (
            serde_json::json!({"intercept_upstream": true}),
            "needs the status codes",
        ),
        (
            serde_json::json!({"status": ["599-500"], "pages": {"404": "x"}}),
            "must be a code",
        ),
        (
            serde_json::json!({"status": ["200"], "pages": {"404": "x"}}),
            "must be a code",
        ),
        (serde_json::json!({"dir": "relative/errors"}), "absolute"),
        (serde_json::json!({"dir": "/srv/../etc"}), "'..'"),
    ] {
        let c = with(errors.clone()).expect("parses");
        let m = messages(&c);
        assert!(
            m.iter()
                .any(|m| m.contains("routes[0].middlewares.errors") && m.contains(want)),
            "{errors}: {m:?}"
        );
    }
    // Per route: eight full pages are over 512 KiB.
    let page = "a".repeat(bounds::MAX_ERROR_PAGE_BYTES);
    let pages: serde_json::Map<String, serde_json::Value> = (500..509)
        .map(|c| (c.to_string(), serde_json::Value::from(page.clone())))
        .collect();
    let c = with(serde_json::json!({ "pages": pages })).expect("parses");
    assert!(messages(&c).iter().any(|m| m.contains("per route")));
}

#[test]
fn error_page_branding_defaults_on_and_is_strict() {
    let c = base();
    assert!(c.error_pages.branding);
    let json = serde_json::to_value(&c).expect("json");
    assert!(
        json.get("error_pages").is_none(),
        "the default is not written"
    );
    let mut v = json;
    v["error_pages"] = serde_json::json!({"branding": false});
    let off: GatewayConfig = serde_json::from_value(v.clone()).expect("parses");
    assert!(!off.error_pages.branding);
    v["error_pages"] = serde_json::json!({"branding": false, "logo": "x"});
    assert!(serde_json::from_value::<GatewayConfig>(v).is_err());
}

fn with_countries(geoip: bool, countries: serde_json::Value) -> GatewayConfig {
    let mut c = base();
    if geoip {
        c.geoip = Some(GeoIp {
            database: Some("/var/lib/ployrix/country.mmdb".into()),
            asn_database: None,
        });
    }
    c.routes[0].middlewares.countries = Some(serde_json::from_value(countries).expect("parses"));
    c
}

#[test]
fn countries_are_validated() {
    let ok = with_countries(
        true,
        serde_json::json!({"allow": ["IT", "TR"], "deny": ["IN"]}),
    );
    assert_eq!(messages(&ok), Vec::<String>::new());

    let cases = [
        (
            true,
            serde_json::json!({"allow": ["it"]}),
            "countries.allow[0]",
        ),
        (
            true,
            serde_json::json!({"deny": ["ITA"]}),
            "countries.deny[0]",
        ),
        (
            true,
            serde_json::json!({"deny": ["I1"]}),
            "countries.deny[0]",
        ),
        (
            true,
            serde_json::json!({"allow": ["IT", "IT"]}),
            "duplicate IT",
        ),
        (
            true,
            serde_json::json!({"allow": ["IT"], "deny": ["IT"]}),
            "in allow as well",
        ),
        (true, serde_json::json!({}), "at least one country"),
        (
            true,
            serde_json::json!({"unknown": "allow"}),
            "at least one country",
        ),
        (
            false,
            serde_json::json!({"deny": ["IN"]}),
            "needs the top-level 'geoip'",
        ),
    ];
    for (geoip, doc, expect) in cases {
        let m = messages(&with_countries(geoip, doc.clone()));
        assert!(m.iter().any(|x| x.contains(expect)), "{doc}: {m:?}");
    }

    let many: Vec<String> = (0..301)
        .map(|i| {
            let a = char::from(b'A' + u8::try_from(i / 26 % 26).expect("small"));
            let b = char::from(b'A' + u8::try_from(i % 26).expect("small"));
            format!("{a}{b}")
        })
        .collect();
    let m = messages(&with_countries(true, serde_json::json!({"deny": many})));
    assert!(m.iter().any(|x| x.contains("more than 300")), "{m:?}");

    let mut relative = with_countries(true, serde_json::json!({"deny": ["IN"]}));
    relative.geoip = Some(GeoIp {
        database: Some("country.mmdb".into()),
        asn_database: None,
    });
    assert!(
        messages(&relative)
            .iter()
            .any(|x| x.contains("geoip.database"))
    );
    assert!(GatewayConfig::from_json(br#"{"version":1,"geoip":{"database":"/a","x":1}}"#).is_err());
}

#[test]
fn unknown_country_default_follows_allow() {
    let c = |v: serde_json::Value| -> Countries { serde_json::from_value(v).expect("parses") };
    assert!(!c(serde_json::json!({"allow": ["IT"]})).unknown_allowed());
    assert!(c(serde_json::json!({"deny": ["IN"]})).unknown_allowed());
    assert!(c(serde_json::json!({"allow": ["IT"], "unknown": "allow"})).unknown_allowed());
    assert!(!c(serde_json::json!({"deny": ["IN"], "unknown": "deny"})).unknown_allowed());
}

mod modules {
    use super::*;
    use crate::modules::{Availability, ModuleUse, describe_users};

    fn with_modules(mut c: GatewayConfig, m: serde_json::Value) -> GatewayConfig {
        c.modules = serde_json::from_value(m).expect("modules parse");
        c
    }

    /// The three ways a document can use the AI Gateway, each alone.
    #[cfg(not(feature = "ai-gateway"))]
    #[test]
    fn a_build_without_the_ai_gateway_refuses_every_use_with_one_message() {
        const MSG: &str = "the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)";
        assert_eq!(crate::modules::AI_GATEWAY_NOT_BUILT, MSG);
        assert!(!ModuleId::AiGateway.built());
        assert!(
            ModuleId::ALL
                .into_iter()
                .all(|m| m.built() || m == ModuleId::AiGateway)
        );
        let doc = |edit: &dyn Fn(&mut serde_json::Value)| -> GatewayConfig {
            let mut v = serde_json::to_value(base()).expect("json");
            edit(&mut v);
            serde_json::from_value(v).expect("the document still parses")
        };
        let section = serde_json::json!({
            "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
            "models": [{"name": "chat", "capabilities": ["chat"],
                        "targets": [{"provider": "local", "model": "m"}]}]
        });

        // A top-level section.
        let c = doc(&|v| v["ai_gateway"] = section.clone());
        assert_eq!(messages(&c), vec![format!("ai_gateway: {MSG}")]);
        // A route with the `ai` action (no section: still the one message,
        // not a hint to add the section).
        let c = doc(&|v| v["routes"][1]["action"] = serde_json::json!({"type": "ai"}));
        assert_eq!(messages(&c), vec![format!("routes[1].action: {MSG}")]);
        // The module switched on.
        let c = with_modules(base(), serde_json::json!({"ai_gateway": {"enabled": true}}));
        assert_eq!(
            messages(&c),
            vec![format!("modules.ai_gateway.enabled: {MSG}")]
        );
        // All three: one message at each place and nothing else, also when
        // the section's own content would be refused or the module is off.
        for switch in [true, false] {
            let c = doc(&|v| {
                v["ai_gateway"] = serde_json::json!({"models": [{"name": "chat", "capabilities": ["chat"], "targets": [{"provider": "ghost", "model": "m"}]}]});
                v["routes"][0]["action"] = serde_json::json!({"type": "ai", "models": ["nope"]});
                v["modules"] = serde_json::json!({"ai_gateway": {"enabled": switch}});
            });
            let mut want = vec![
                format!("ai_gateway: {MSG}"),
                format!("routes[0].action: {MSG}"),
            ];
            if switch {
                want.insert(0, format!("modules.ai_gateway.enabled: {MSG}"));
            }
            assert_eq!(messages(&c), want);
        }
        // Switching it off, or not naming it, is accepted.
        let off = with_modules(
            base(),
            serde_json::json!({"ai_gateway": {"enabled": false}}),
        );
        assert_eq!(messages(&off), Vec::<String>::new());
        assert_eq!(messages(&base()), Vec::<String>::new());
    }

    /// A valid document that uses the AI Gateway in all three ways (the
    /// section, a route, the switch) next to two ordinary routes.
    fn stored_with_ai() -> Vec<u8> {
        let mut v = serde_json::to_value(base()).expect("json");
        v["routes"].as_array_mut().expect("routes").insert(
            1,
            serde_json::json!({
                "id": "llm", "tenant": "org-a", "listeners": ["web"], "hosts": ["ai.example.com"],
                "middlewares": {"api_key": {}}, "action": {"type": "ai", "models": ["chat"]}
            }),
        );
        v["api_gateway"] = serde_json::json!({"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
            {"id": "0123456789abcdef", "hash": format!("sha256:{}", "a".repeat(64))}]}]});
        v["ai_gateway"] = serde_json::json!({
            "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
            "models": [{"name": "chat", "capabilities": ["chat"],
                        "targets": [{"provider": "local", "model": "m"}]}]
        });
        v["modules"] = serde_json::json!({"ai_gateway": {"enabled": true}});
        serde_json::to_vec_pretty(&v).expect("json")
    }

    #[cfg(not(feature = "ai-gateway"))]
    #[test]
    fn a_stored_document_loads_without_the_parts_this_build_lacks() {
        let bytes = stored_with_ai();
        // Sent as a new write it is refused as before.
        assert!(GatewayConfig::from_json(&bytes).is_err());

        let (c, left_out) = GatewayConfig::from_stored_json(&bytes).expect("loads");
        assert_eq!(
            left_out,
            vec![
                ModuleUse {
                    path: "ai_gateway".into(),
                    what: "1 providers, 1 models, 0 budgets".into()
                },
                ModuleUse {
                    path: "routes[1].action".into(),
                    what: "route 'llm'".into()
                },
                ModuleUse {
                    path: "modules.ai_gateway.enabled".into(),
                    what: "the module's switch".into()
                },
            ]
        );
        // Every route, in order: the one whose action is left out stays
        // in its place and refuses what it matches.
        let ids: Vec<&str> = c.routes.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["r-a", "llm", "r-b"]);
        assert_eq!(c.routes[1].action, unbuilt_action());
        assert!(c.routes[1].middlewares.is_empty());
        assert!(c.ai_gateway.is_none());
        assert!(c.modules.is_empty());
        assert!(c.api_gateway.is_some());
        assert_eq!(c.upstreams.len(), 2);
        assert_eq!(messages(&c), Vec::<String>::new());

        // A section under a switch that is off: the section goes, the
        // switch (which this build accepts) stays.
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        v["routes"].as_array_mut().expect("routes").remove(1);
        v["modules"] = serde_json::json!({"ai_gateway": {"enabled": false}});
        let dormant = serde_json::to_vec(&v).expect("json");
        assert!(GatewayConfig::from_json(&dormant).is_err());
        let (c, left_out) = GatewayConfig::from_stored_json(&dormant).expect("loads");
        assert_eq!(left_out.len(), 1);
        assert_eq!(left_out[0].path, "ai_gateway");
        assert!(!c.module_enabled(ModuleId::AiGateway));

        // Nothing to leave out: the same answer as an ordinary read, and
        // other mistakes are still refused.
        let plain = serde_json::to_vec(&base()).expect("json");
        let (c, left_out) = GatewayConfig::from_stored_json(&plain).expect("loads");
        assert_eq!((c, left_out), (base(), vec![]));
        assert!(GatewayConfig::from_stored_json(br#"{"version":2}"#).is_err());
    }

    #[cfg(not(feature = "ai-gateway"))]
    fn unbuilt_action() -> RouteAction {
        RouteAction::Respond {
            status: 503,
            body: Some("this route needs a module that is not in this build\n".into()),
        }
    }

    /// An `ai` route with every matcher and everything a route can carry,
    /// beside a broader route of the same host and another tenant's
    /// catch-all.
    #[cfg(not(feature = "ai-gateway"))]
    fn stored_with_a_guarded_ai_route() -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(&stored_with_ai()).expect("json");
        v["routes"] = serde_json::json!([
            {"id": "llm", "tenant": "org-a", "listeners": ["web"], "hosts": ["a.example.com", "ai.example.com"],
             "path_prefix": "/v1", "priority": 7, "methods": ["POST"],
             "headers": [{"name": "x-api", "value": "1"}],
             "middlewares": {"api_key": {}, "ip_allowlist": ["10.0.0.0/8"],
                             "login_guard": {"paths": ["/v1/login"]},
                             "rate_limit": {"average": 5, "burst": 10, "key": "api_key"},
                             "quota": {"per_minute": 10},
                             "response_headers": {"x-served-by": "gw"},
                             "order": ["ip_allowlist"], "disabled": ["quota"]},
             "limits": {"max_in_flight": 4},
             "action": {"type": "ai", "models": ["chat"]}},
            {"id": "site", "tenant": "org-a", "listeners": ["web"], "hosts": ["a.example.com"],
             "action": {"type": "forward", "upstream": "u-a"}},
            {"id": "rest", "tenant": "org-b", "listeners": ["web"], "hosts": ["*"],
             "action": {"type": "forward", "upstream": "u-b"}}
        ]);
        serde_json::to_vec(&v).expect("json")
    }

    #[cfg(not(feature = "ai-gateway"))]
    #[test]
    fn a_route_whose_action_is_left_out_keeps_its_place_and_refuses() {
        let bytes = stored_with_a_guarded_ai_route();
        let whole: GatewayConfig = serde_json::from_slice(&bytes).expect("parses");
        let (c, left_out) = GatewayConfig::from_stored_json(&bytes).expect("loads");
        assert!(
            left_out
                .iter()
                .any(|u| u.path == "routes[0].action" && u.what == "route 'llm'"),
            "{left_out:?}"
        );
        // Neither the broader route of its host nor the other tenant's
        // catch-all is given its requests: it is still there, matching
        // exactly what it matched.
        assert_eq!(c.routes.len(), 3);
        let (was, now) = (&whole.routes[0], &c.routes[0]);
        assert_eq!(
            (&now.id, &now.tenant, &now.listeners, &now.hosts),
            (&was.id, &was.tenant, &was.listeners, &was.hosts)
        );
        assert_eq!(
            (&now.path_prefix, now.path_exact, now.priority),
            (&was.path_prefix, was.path_exact, was.priority)
        );
        assert_eq!((&now.headers, &now.methods), (&was.headers, &was.methods));
        assert_eq!(now.methods, ["POST"]);
        assert_eq!(now.headers.len(), 1);
        // It answers 503 behind the same access rules, and carries
        // nothing a `respond` route cannot.
        assert_eq!(now.action, unbuilt_action());
        let m = &now.middlewares;
        assert_eq!(m.ip_allowlist, ["10.0.0.0/8"]);
        assert_eq!(m.login_guard, was.middlewares.login_guard);
        assert_eq!(m.response_headers, was.middlewares.response_headers);
        assert_eq!(m.order, [crate::AccessStep::IpAllowlist]);
        assert!(m.api_key.is_none() && m.quota.is_none() && m.rate_limit.is_none());
        assert!(m.disabled.is_empty(), "quota went, so did its switch");
        assert!(now.limits.is_none() && now.waf.is_none());
        assert!(now.retry.is_none() && now.mirror.is_none());
        assert_eq!(c.routes[1..], whole.routes[1..]);
        assert_eq!(messages(&c), Vec::<String>::new());
    }

    #[cfg(not(feature = "ai-gateway"))]
    #[test]
    fn removing_the_parts_this_build_lacks_leaves_an_ordinary_document() {
        let bytes = stored_with_a_guarded_ai_route();
        let mut c: GatewayConfig = serde_json::from_slice(&bytes).expect("parses");
        let removed = c.remove_unbuilt();
        let paths: Vec<&str> = removed.iter().map(|u| u.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "ai_gateway",
                "routes[0].action",
                "modules.ai_gateway.enabled"
            ]
        );
        // The route stays, answering 503 with no body behind its access
        // rules: deleted, its requests would go to the broader `site` of
        // the same host or to the other tenant's catch-all.
        let ids: Vec<&str> = c.routes.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["llm", "site", "rest"]);
        assert_eq!(
            c.routes[0].action,
            RouteAction::Respond {
                status: 503,
                body: None
            }
        );
        assert_eq!(c.routes[0].hosts, ["a.example.com", "ai.example.com"]);
        assert_eq!(
            (&c.routes[0].path_prefix, c.routes[0].priority),
            (&"/v1".to_owned(), 7)
        );
        assert_eq!(c.routes[0].middlewares.ip_allowlist, ["10.0.0.0/8"]);
        assert!(c.ai_gateway.is_none() && c.modules.is_empty());
        // Accepted as a new write, and nothing more to remove.
        let again = serde_json::to_vec(&c).expect("json");
        let mut c = GatewayConfig::from_json(&again).expect("an ordinary document");
        assert_eq!(c.remove_unbuilt(), vec![]);
    }

    #[test]
    fn rules_that_ask_the_same_are_equal() {
        let rules = |m: serde_json::Value, waf: serde_json::Value| {
            let r: crate::Route = serde_json::from_value(serde_json::json!({
                "id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                "middlewares": m, "waf": waf,
                "action": {"type": "forward", "upstream": "u"}
            }))
            .expect("parses");
            r.access_rules()
        };
        let none = serde_json::Value::Null;
        let list = |l: [&str; 2]| serde_json::json!({"ip_allowlist": l, "countries": {"allow": ["DE", "AT"]}});
        let a = rules(list(["10.0.0.0/8", "192.0.2.0/24"]), none.clone());
        let mut other = list(["192.0.2.0/24", "10.0.0.0/8"]);
        other["countries"]["allow"] = serde_json::json!(["AT", "DE"]);
        assert_eq!((a.len(), &a), (2, &rules(other, none.clone())));
        assert_ne!(a, rules(list(["192.0.2.0/24", "11.0.0.0/8"]), none));
        // A stricter level holds every rule of a lower one.
        let waf = |level: u8, mode: &str| {
            rules(
                serde_json::json!({}),
                serde_json::json!({"mode": mode, "paranoia": level}),
            )
        };
        let (low, high) = (waf(1, "block"), waf(3, "block"));
        assert!(!low.is_empty() && low.iter().all(|r| high.contains(r)));
        assert!(!high.iter().all(|r| low.contains(r)));
        assert!(waf(3, "detect").is_empty());
    }

    /// Every middleware a `respond` route may carry stays; API
    /// authentication and what needs it or an upstream goes.
    #[test]
    fn a_route_that_answers_unavailable_keeps_its_access_rules() {
        let mut r: crate::Route = serde_json::from_value(serde_json::json!({
            "id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
            "middlewares": {
                "ip_allowlist": ["10.0.0.0/8"], "countries": {"allow": ["DE"]},
                "login_guard": {"paths": ["/login"]}, "redirect": {"to": "https://b.test"},
                "basic_auth": [{"username": "u", "hash": "h"}],
                "request_headers": {"x-a": "1"}, "response_headers": {"x-b": "2"},
                "security_headers": {"profile": "standard"}, "errors": {"pages": {"503": "down"}},
                "compress": true, "cache": {}, "browser_cache": {},
                "api_key": {}, "jwt": {"provider": "p"}, "introspection": {"provider": "p"},
                "oidc": {"client": "c"}, "quota": {"per_minute": 1},
                "forward_auth": {"upstream": "u", "path": "/check"},
                "rate_limit": {"average": 1, "burst": 1, "key": "consumer"},
                "order": ["countries", "ip_allowlist"],
                "disabled": ["countries", "cache", "jwt"]
            },
            "limits": {"max_in_flight": 4},
            "action": {"type": "ai", "models": ["chat"]}
        }))
        .expect("parses");
        let was = r.middlewares.clone();
        r.answer_unavailable(None);
        assert_eq!(
            r.action,
            RouteAction::Respond {
                status: 503,
                body: None
            }
        );
        let m = &r.middlewares;
        for k in [
            MiddlewareKind::IpAllowlist,
            MiddlewareKind::Countries,
            MiddlewareKind::LoginGuard,
            MiddlewareKind::Redirect,
            MiddlewareKind::BasicAuth,
            MiddlewareKind::RequestHeaders,
            MiddlewareKind::ResponseHeaders,
            MiddlewareKind::SecurityHeaders,
            MiddlewareKind::Errors,
        ] {
            assert!(m.has(k), "{k:?} stays");
        }
        for k in [
            MiddlewareKind::ApiKey,
            MiddlewareKind::Jwt,
            MiddlewareKind::Introspection,
            MiddlewareKind::Oidc,
            MiddlewareKind::ForwardAuth,
            MiddlewareKind::Quota,
            MiddlewareKind::Cache,
            MiddlewareKind::BrowserCache,
            MiddlewareKind::Compress,
            MiddlewareKind::RateLimit,
        ] {
            assert!(!m.has(k), "{k:?} goes");
        }
        assert_eq!(
            (&m.ip_allowlist, &m.countries),
            (&was.ip_allowlist, &was.countries)
        );
        assert_eq!(m.basic_auth, was.basic_auth);
        assert_eq!(m.order, was.order);
        // A switched-off check stays switched off.
        assert_eq!(m.disabled, [MiddlewareKind::Countries]);
        assert!(r.limits.is_none());

        // A rate limit by address is an access rule and stays.
        let mut r: crate::Route = serde_json::from_value(serde_json::json!({
            "id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
            "middlewares": {"api_key": {}, "rate_limit": {"average": 1, "burst": 1}},
            "action": {"type": "ai", "models": ["chat"]}
        }))
        .expect("parses");
        r.answer_unavailable(Some("x"));
        assert!(r.middlewares.rate_limit.is_some());
        assert!(r.middlewares.api_key.is_none());
    }

    #[cfg(feature = "ai-gateway")]
    #[test]
    fn a_stored_document_is_loaded_whole_in_a_build_with_every_module() {
        let bytes = stored_with_ai();
        let whole = GatewayConfig::from_json(&bytes).expect("valid");
        let (c, left_out) = GatewayConfig::from_stored_json(&bytes).expect("loads");
        assert_eq!(left_out, vec![]);
        assert_eq!(c, whole);
        assert_eq!(c.routes.len(), 3);
        assert!(c.ai_gateway.is_some());
        let mut again = whole.clone();
        assert_eq!(again.leave_out_unbuilt(), vec![]);
        assert_eq!(again.remove_unbuilt(), vec![]);
        assert_eq!(again, whole);
    }

    #[cfg(feature = "ai-gateway")]
    #[test]
    fn a_build_with_the_ai_gateway_has_every_module() {
        assert!(ModuleId::ALL.into_iter().all(ModuleId::built));
        let on = with_modules(base(), serde_json::json!({"ai_gateway": {"enabled": true}}));
        assert_eq!(messages(&on), Vec::<String>::new());
    }

    #[test]
    fn documents_without_modules_keep_every_available_module_on() {
        let c = base();
        assert_eq!(c.enabled_modules(), ModuleSet::defaults());
        for m in ModuleId::ALL {
            let on = c.module_enabled(m);
            match m.info().availability {
                Availability::Planned => assert!(!on, "{m}"),
                _ => assert!(on, "{m}"),
            }
        }
        // An empty section is not written back.
        let v = serde_json::to_value(&c).expect("json");
        assert!(v.get("modules").is_none(), "{v}");
    }

    #[test]
    fn names_round_trip_and_the_registry_is_complete() {
        for m in ModuleId::ALL {
            assert_eq!(ModuleId::parse(m.name()), Some(m));
            let info = m.info();
            assert_eq!(info.id, m);
            assert!(!info.title.is_empty() && !info.description.is_empty());
            assert!(!info.navigation.is_empty(), "{m} has no navigation hint");
            for d in info.depends_on {
                assert_ne!(*d, m, "{m} depends on itself");
                assert_ne!(
                    d.info().availability,
                    Availability::Required,
                    "{m}: required modules need not be listed"
                );
            }
            assert_eq!(
                info.planned.is_some(),
                info.availability == Availability::Planned
            );
        }
        assert_eq!(ModuleId::parse("cache"), None);
    }

    #[test]
    fn unknown_modules_are_refused_with_the_known_names() {
        let c = with_modules(base(), serde_json::json!({"cdn": {"enabled": false}}));
        let m = messages(&c);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(m[0].starts_with("modules: unknown module 'cdn'"), "{m:?}");
        assert!(
            m[0].contains("http_cache") && m[0].contains("core_proxy"),
            "{m:?}"
        );
        // Unknown fields of a switch are refused by the parser.
        assert!(
            serde_json::from_value::<crate::Modules>(
                serde_json::json!({"http_cache": {"enabled": false, "x": 1}})
            )
            .is_err()
        );
        // A hostile name is shortened and escaped in the message.
        let long = format!("{}\n", "x".repeat(500));
        let c = with_modules(base(), serde_json::json!({ long: {"enabled": true} }));
        let m = messages(&c);
        assert!(m[0].len() < 400 && !m[0].contains('\n'), "{m:?}");
        // The section is bounded.
        let many: serde_json::Map<String, serde_json::Value> = (0..40)
            .map(|i| (format!("m{i}"), serde_json::json!({"enabled": true})))
            .collect();
        let c = with_modules(base(), serde_json::Value::Object(many));
        assert_eq!(
            messages(&c),
            vec!["modules: 40 entries; there are only 13 modules"]
        );
    }

    #[test]
    fn required_modules_cannot_be_disabled_nor_planned_ones_enabled() {
        let c = with_modules(
            base(),
            serde_json::json!({
                "core_proxy": {"enabled": false},
                "admin": {"enabled": false},
                "request_debugging": {"enabled": true},
                "mcp_gateway": {"enabled": true}
            }),
        );
        let m = messages(&c);
        assert!(
            m.contains(
                &"modules.core_proxy.enabled: core_proxy is required and cannot be disabled"
                    .to_owned()
            ),
            "{m:?}"
        );
        assert!(
            m.contains(
                &"modules.admin.enabled: admin is required and cannot be disabled".to_owned()
            ),
            "{m:?}"
        );
        assert!(m.iter().any(|e| e.starts_with("modules.request_debugging.enabled: request_debugging is not available in this version (planned for a later release")), "{m:?}");
        assert!(
            m.iter()
                .any(|e| e.starts_with("modules.mcp_gateway.enabled: mcp_gateway is not available")),
            "{m:?}"
        );
        assert_eq!(m.len(), 4, "{m:?}");
        let ok = with_modules(
            base(),
            serde_json::json!({"core_proxy": {"enabled": true}, "request_debugging": {"enabled": false}}),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
    }

    #[test]
    fn disabling_a_module_the_document_uses_names_every_user() {
        let mut c = serde_json::to_value(base()).expect("json");
        c["cache"] = serde_json::json!({});
        c["routes"][1]["middlewares"] = serde_json::json!({"cache": {"default_ttl_seconds": 60}});
        c["modules"] = serde_json::json!({"http_cache": {"enabled": false}});
        let c: GatewayConfig = serde_json::from_value(c).expect("doc");
        assert_eq!(
            messages(&c),
            vec![
                "modules.http_cache: http_cache is disabled but the configuration uses it: cache (the cache settings), routes[1].middlewares.cache (route 'r-b'); remove these settings or enable the module"
            ]
        );
        // Without those settings the same switch is valid.
        let ok = with_modules(
            base(),
            serde_json::json!({"http_cache": {"enabled": false}}),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
        assert!(!ok.module_enabled(ModuleId::HttpCache));
    }

    #[test]
    fn every_optional_module_lists_its_users() {
        let c: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
            "upstreams": [
                {"id": "lb", "tenant": "t", "balancing": "least_connections",
                 "targets": [{"address": "10.0.0.1:80"}, {"address": "10.0.0.2:80"}],
                 "health_check": {"path": "/h"}, "passive_health": {}, "fallback": "one"},
                {"id": "one", "tenant": "t", "targets": [{"address": "app.internal:8080"}]}
            ],
            "routes": [
                {"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                 "middlewares": {
                    "basic_auth": [{"username": "u", "hash": "$2b$04$abcdefghijklmnopqrstuuJmD9kzpdNkTVvJbqS9pWjJ0oJiqbnWS"}],
                    "login_guard": {"paths": ["/login"]}
                 },
                 "action": {"type": "forward", "upstream": "lb"}}
            ],
            "cluster": {"challenge_peers": ["10.0.0.9:80"]}
        }))
        .expect("doc");
        let paths = |m| -> Vec<String> {
            c.module_users(m)
                .into_iter()
                .map(|u: ModuleUse| u.path)
                .collect()
        };
        assert_eq!(
            paths(ModuleId::LoadBalancing),
            [
                "upstreams[0].targets",
                "upstreams[0].balancing",
                "upstreams[0].health_check",
                "upstreams[0].passive_health",
                "upstreams[0].fallback"
            ]
        );
        assert_eq!(
            paths(ModuleId::ServiceDiscovery),
            ["upstreams[1].targets[0].address"]
        );
        assert_eq!(
            paths(ModuleId::AdvancedAuth),
            [
                "routes[0].middlewares.basic_auth",
                "routes[0].middlewares.login_guard"
            ]
        );
        assert_eq!(paths(ModuleId::Cluster), ["cluster"]);
        assert!(paths(ModuleId::HttpCache).is_empty());
        assert!(paths(ModuleId::Observability).is_empty());
        assert!(paths(ModuleId::CoreProxy).is_empty());

        // Disabling all four at once reports each, and nothing else.
        let mut off = c.clone();
        for m in [
            ModuleId::LoadBalancing,
            ModuleId::ServiceDiscovery,
            ModuleId::AdvancedAuth,
            ModuleId::Cluster,
        ] {
            off.modules.set(m, false);
        }
        let m = messages(&off);
        assert_eq!(m.len(), 4, "{m:?}");
        for name in [
            "load_balancing",
            "service_discovery",
            "advanced_auth",
            "cluster",
        ] {
            assert!(
                m.iter()
                    .any(|e| e.starts_with(&format!("modules.{name}: {name} is disabled but"))),
                "{name}: {m:?}"
            );
        }
    }

    #[test]
    fn dependencies_must_stay_enabled() {
        // service_discovery needs load_balancing: switched on explicitly
        // while load_balancing is off, it is refused.
        let c = with_modules(
            base(),
            serde_json::json!({"load_balancing": {"enabled": false},
                               "service_discovery": {"enabled": true}}),
        );
        assert_eq!(
            messages(&c),
            vec![
                "modules.load_balancing: service_discovery needs load_balancing: disable service_discovery too, or keep load_balancing enabled"
            ]
        );
        // Left at its default, a module follows its dependencies: off
        // with them, so the document stays valid.
        let follows = with_modules(
            base(),
            serde_json::json!({"load_balancing": {"enabled": false}}),
        );
        assert_eq!(messages(&follows), Vec::<String>::new());
        assert!(!follows.module_enabled(ModuleId::ServiceDiscovery));
        let follows = with_modules(
            base(),
            serde_json::json!({"api_gateway": {"enabled": false}}),
        );
        assert_eq!(messages(&follows), Vec::<String>::new());
        assert!(!follows.module_enabled(ModuleId::AiGateway));
        assert!(base().module_enabled(ModuleId::AiGateway));
        // Switching it on with `set` keeps the switch while the
        // dependency is off (it would not be on by default).
        let mut m = crate::Modules::default();
        m.set(ModuleId::ApiGateway, false);
        m.set(ModuleId::AiGateway, true);
        assert!(m.0.contains_key("ai_gateway"));
        m.set(ModuleId::ApiGateway, true);
        m.set(ModuleId::AiGateway, true);
        assert!(!m.0.contains_key("ai_gateway"));
        let ok = with_modules(
            base(),
            serde_json::json!({
                "load_balancing": {"enabled": false},
                "service_discovery": {"enabled": false}
            }),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
        // Planned modules are off, so their dependencies do not bind:
        // request_debugging needs observability, which may be disabled.
        let ok = with_modules(
            base(),
            serde_json::json!({"observability": {"enabled": false}}),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
    }

    #[test]
    fn set_writes_only_what_differs_from_the_default() {
        let mut m = crate::Modules::default();
        m.set(ModuleId::HttpCache, false);
        assert_eq!(
            serde_json::to_value(&m).expect("json"),
            serde_json::json!({"http_cache": {"enabled": false}})
        );
        m.set(ModuleId::HttpCache, true);
        assert!(m.is_empty());
        let c =
            GatewayConfig::from_json(br#"{"version":1,"modules":{"cluster":{"enabled":false}}}"#)
                .expect("valid");
        assert!(!c.module_enabled(ModuleId::Cluster));
        let back = serde_json::to_value(&c).expect("json");
        assert_eq!(
            back["modules"],
            serde_json::json!({"cluster": {"enabled": false}})
        );
    }

    #[test]
    fn long_user_lists_are_cut_and_counted() {
        let users: Vec<ModuleUse> = (0..25)
            .map(|i| ModuleUse {
                path: format!("routes[{i}].middlewares.cache"),
                what: format!("route 'r{i}'"),
            })
            .collect();
        let s = describe_users(&users);
        assert!(s.ends_with(" and 15 more"), "{s}");
        assert_eq!(s.matches("routes[").count(), 10);
    }

    #[test]
    fn a_module_check_is_a_bit_test_on_a_copy_value() {
        // The type a request would read: two bytes, no destructor, and a
        // `contains` the compiler evaluates in a constant.
        assert_eq!(std::mem::size_of::<ModuleSet>(), 2);
        assert!(!std::mem::needs_drop::<ModuleSet>());
        const ON: bool = ModuleSet::defaults().contains(ModuleId::HttpCache);
        const OFF: bool = ModuleSet::defaults()
            .without(ModuleId::HttpCache)
            .contains(ModuleId::HttpCache);
        const { assert!(ON && !OFF) };
        assert_eq!(
            ModuleSet::defaults().iter().count(),
            ModuleId::ALL
                .iter()
                .filter(|m| m.info().availability != Availability::Planned)
                .count()
        );
    }

    proptest! {
        /// Any combination of switches validates without panicking, and a
        /// document that passes has exactly the modules it asked for.
        #[test]
        fn any_switches_validate_consistently(bits in 0u16..(1 << 13)) {
            let mut c = base();
            for (i, m) in ModuleId::ALL.into_iter().enumerate() {
                c.modules.0.insert(m.name().into(), crate::modules::ModuleSwitch { enabled: bits & (1 << i) != 0 });
            }
            if c.validate().is_ok() {
                for (i, m) in ModuleId::ALL.into_iter().enumerate() {
                    prop_assert_eq!(c.module_enabled(m), bits & (1 << i) != 0);
                }
            }
        }
    }
}

mod api_gateway {
    use super::*;
    use crate::api_gateway::{JwtAlgorithm, check_https_url, parse_api_key_hash, split_api_key};

    const HASH: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn with_api(api: serde_json::Value, middlewares: serde_json::Value) -> GatewayConfig {
        let mut c = serde_json::to_value(base()).expect("json");
        c["api_gateway"] = api;
        c["routes"][0]["middlewares"] = middlewares;
        serde_json::from_value(c).expect("doc")
    }

    fn provider() -> serde_json::Value {
        serde_json::json!({"id": "idp", "issuer": "https://idp.example.com/realms/x",
            "audiences": ["api"], "jwks_url": "https://idp.example.com/realms/x/certs"})
    }

    fn consumers() -> serde_json::Value {
        serde_json::json!([{"id": "acme", "name": "Acme Ltd", "tags": ["partner"],
            "api_keys": [{"id": "0123456789abcdef", "hash": HASH, "scopes": ["orders:read"]}],
            "jwt_subjects": [{"provider": "idp", "subject": "svc-acme"}]}])
    }

    #[test]
    fn a_complete_section_is_valid_with_defaults() {
        let c = with_api(
            serde_json::json!({"consumers": consumers(), "jwt_providers": [provider()]}),
            serde_json::json!({"api_key": {"scopes": ["orders:read"], "consumer_header": "X-Consumer-Id"}}),
        );
        assert_eq!(messages(&c), Vec::<String>::new());
        let a = c.api_gateway.as_ref().expect("section");
        let p = &a.jwt_providers[0];
        assert_eq!(p.algorithms, [JwtAlgorithm::RS256]);
        assert_eq!(
            (p.leeway_seconds, p.refresh_seconds, p.max_stale_seconds),
            (30, 3600, 86400)
        );
        assert!(a.consumers[0].enabled);
        // Defaults are not written back.
        let v = serde_json::to_value(a).expect("json");
        assert!(v["consumers"][0].get("enabled").is_none(), "{v}");
        // The key digest is not in Debug output.
        assert!(!format!("{:?}", a.consumers[0].api_keys[0]).contains("0011223344"));
    }

    #[test]
    fn tenants_bind_providers_to_routes_and_ids_cannot_look_like_jwt_identities() {
        let mw = serde_json::json!({"jwt": {"provider": "idp"}});
        let mut p = provider();
        p["tenant"] = "org-a".into();
        let ok = with_api(
            serde_json::json!({"jwt_providers": [p.clone()]}),
            mw.clone(),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
        p["tenant"] = "org-b".into();
        let other = with_api(serde_json::json!({"jwt_providers": [p]}), mw);
        assert_eq!(
            messages(&other),
            ["routes[0].middlewares.jwt.provider: provider 'idp' belongs to another tenant"]
        );
        // A consumer id is never `jwt:...` (the gateway's form for tokens of
        // no consumer), and a tenant is an id.
        let mut cons = consumers();
        cons[0]["id"] = "jwt:idp:x".into();
        cons[0]["tenant"] = "Bad Tenant".into();
        let c = with_api(
            serde_json::json!({"consumers": cons, "jwt_providers": [provider()]}),
            serde_json::json!({}),
        );
        let m = messages(&c);
        assert!(
            m.iter()
                .any(|m| m.starts_with("api_gateway.consumers[0].id:")),
            "{m:?}"
        );
        assert!(
            m.iter()
                .any(|m| m.starts_with("api_gateway.consumers[0].tenant:")),
            "{m:?}"
        );
    }

    #[test]
    fn hmac_and_none_algorithms_do_not_exist() {
        for alg in ["HS256", "none", "rs256"] {
            let mut p = provider();
            p["algorithms"] = serde_json::json!([alg]);
            let doc = serde_json::json!({"jwt_providers": [p]});
            assert!(
                serde_json::from_value::<crate::ApiGatewaySettings>(doc).is_err(),
                "{alg}"
            );
        }
    }

    #[test]
    fn settings_are_bounded_and_checked() {
        let mut p = provider();
        p["jwks_url"] = "http://idp.example.com/certs".into();
        p["audiences"] = serde_json::json!([]);
        p["leeway_seconds"] = 301.into();
        p["max_stale_seconds"] = 60.into();
        p["algorithms"] = serde_json::json!(["ES256", "ES256"]);
        let mut cons = consumers();
        cons[0]["api_keys"][0]["id"] = "XYZ".into();
        cons[0]["api_keys"][0]["hash"] = "md5:abc".into();
        cons[0]["api_keys"][0]["scopes"] = serde_json::json!(["a b"]);
        cons[0]["jwt_subjects"][0]["provider"] = "other".into();
        let c = with_api(
            serde_json::json!({"consumers": cons, "jwt_providers": [p]}),
            serde_json::json!({"jwt": {"provider": "nope"}}),
        );
        let m = messages(&c);
        for expected in [
            "api_gateway.jwt_providers[0].jwks_url: must start with https://",
            "api_gateway.jwt_providers[0].audiences: must list 1-16 audiences",
            "api_gateway.jwt_providers[0].leeway_seconds: must be at most 300",
            "api_gateway.jwt_providers[0].max_stale_seconds: must be 60-604800 and at least refresh_seconds",
            "api_gateway.jwt_providers[0].algorithms: must list at least one algorithm, each once",
            "api_gateway.consumers[0].api_keys[0].id: must be 16 lower-case hex characters",
            "api_gateway.consumers[0].api_keys[0].hash: must be 'sha256:' and 64 lower-case hex characters",
            "api_gateway.consumers[0].jwt_subjects[0].provider: no jwt_providers, introspection_providers, oidc_clients or ldap_directories entry 'other'",
            "routes[0].middlewares.jwt.provider: no jwt_providers entry 'nope'",
        ] {
            assert!(
                m.iter().any(|x| x == expected),
                "missing {expected}: {m:#?}"
            );
        }
        assert!(
            m.iter()
                .any(|x| x.starts_with("api_gateway.consumers[0].api_keys[0].scopes[0]")),
            "{m:#?}"
        );
    }

    #[test]
    fn duplicates_across_consumers_are_refused() {
        let mut cons = consumers();
        let mut second = cons[0].clone();
        second["id"] = "beta".into();
        cons.as_array_mut().unwrap().push(second);
        let c = with_api(
            serde_json::json!({"consumers": cons, "jwt_providers": [provider()]}),
            serde_json::json!({}),
        );
        let m = messages(&c);
        assert!(
            m.iter()
                .any(|x| x.contains("key id '0123456789abcdef' is also used by consumer 'acme'")),
            "{m:?}"
        );
        assert!(
            m.iter()
                .any(|x| x.contains("this subject already belongs to consumer 'acme'")),
            "{m:?}"
        );
    }

    #[test]
    fn route_middlewares_need_the_section_and_fit_the_route() {
        let m = messages(&with_api(
            serde_json::Value::Null,
            serde_json::json!({"api_key": {}}),
        ));
        assert_eq!(
            m,
            ["routes[0].middlewares.api_key: needs the top-level 'api_gateway' section"]
        );
        let api = serde_json::json!({"jwt_providers": [provider()]});
        let m = messages(&with_api(
            api.clone(),
            serde_json::json!({"api_key": {}, "jwt": {"provider": "idp"}}),
        ));
        assert!(
            m.iter()
                .any(|x| x.contains("only one of api_key, jwt, introspection, oidc and ldap")),
            "{m:?}"
        );
        let mut c = with_api(api.clone(), serde_json::json!({"api_key": {}, "cache": {}}));
        c.cache = Some(CacheSettings::default());
        assert!(
            messages(&c)
                .iter()
                .any(|x| x.starts_with("routes[0].middlewares.cache: a cached response"))
        );
        for (field, value, expected) in [
            ("header", "Host", "'host' cannot carry an API key"),
            ("header", "Cookie", "'cookie' cannot carry an API key"),
            ("header", "bad header", "must be an HTTP header name"),
            (
                "consumer_header",
                "Authorization",
                "'authorization' cannot be the consumer header",
            ),
            ("query_parameter", "a&b", "must be 1-64 characters"),
        ] {
            let m = messages(&with_api(
                api.clone(),
                serde_json::json!({"api_key": {field: value}}),
            ));
            assert!(
                m.iter().any(|x| x.contains(expected)),
                "{field}={value}: {m:?}"
            );
        }
        // The same key header cannot also be the consumer header.
        let m = messages(&with_api(
            api,
            serde_json::json!({"api_key": {"header": "X-Key", "consumer_header": "x-key"}}),
        ));
        assert!(
            m.iter()
                .any(|x| x.contains("cannot be the consumer header")),
            "{m:?}"
        );
        // Checked on their own too (control planes that store middlewares).
        let only = Middlewares {
            api_key: Some(Box::new(crate::ApiKeyAuth {
                header: Some("Host".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert!(GatewayConfig::validate_middlewares(&only).is_err());
    }

    #[test]
    fn disabling_the_module_names_every_user() {
        let mut c = with_api(
            serde_json::json!({"consumers": consumers(), "jwt_providers": [provider()]}),
            serde_json::json!({"jwt": {"provider": "idp"}}),
        );
        c.routes[1].middlewares.api_key = Some(Default::default());
        assert_eq!(messages(&c), Vec::<String>::new());
        c.modules.set(ModuleId::ApiGateway, false);
        assert_eq!(
            messages(&c),
            [
                "modules.api_gateway: api_gateway is disabled but the configuration uses it: api_gateway (1 consumers, 1 JWT providers), routes[0].middlewares.jwt (route 'r-a'), routes[1].middlewares.api_key (route 'r-b'); remove these settings or enable the module"
            ]
        );
        // advanced_auth can still be disabled on its own (no dependency).
        let mut ok = base();
        ok.modules.set(ModuleId::AdvancedAuth, false);
        assert_eq!(messages(&ok), Vec::<String>::new());
        assert!(ok.module_enabled(ModuleId::ApiGateway));
    }

    #[test]
    fn key_shapes_and_urls() {
        let key =
            "pgk_0123456789abcdef_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert_eq!(
            split_api_key(key).map(|(id, _)| id),
            Some("0123456789abcdef")
        );
        for bad in [
            &key[1..],
            &key[..key.len() - 1],
            "pgk_0123456789abcdeF_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "pgk_0123456789abcdef-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "",
        ] {
            assert_eq!(split_api_key(bad), None, "{bad}");
        }
        assert_eq!(parse_api_key_hash(HASH).map(|d| d[1]), Some(0x11));
        assert_eq!(parse_api_key_hash("sha256:00"), None);
        assert!(check_https_url("https://login.example.com/t/discovery/v2.0/keys?appid=x").is_ok());
        assert!(check_https_url("https://[2001:db8::1]:8443/jwks").is_ok());
        for bad in [
            "https://user@idp.example.com/jwks",
            "https://idp.example.com/jwks#x",
            "https://IDP.example.com/",
            "https://idp.example.com/a b",
            "https://idp.example.com:0/",
            "https://",
            "ftp://idp.example.com/",
        ] {
            assert!(check_https_url(bad).is_err(), "{bad}");
        }
    }

    proptest! {
        #[test]
        fn key_splitting_never_panics(s in "\\PC{0,100}") {
            let _ = split_api_key(&s);
            let _ = parse_api_key_hash(&s);
            let _ = check_https_url(&s);
        }
    }

    /// The messages of `c` that start with `path`.
    fn at<'a>(m: &'a [String], path: &str) -> Vec<&'a String> {
        m.iter().filter(|m| m.starts_with(path)).collect()
    }

    fn introspection() -> serde_json::Value {
        serde_json::json!({"id": "as", "introspection_url": "https://as.example.com/introspect",
            "client_id": "gw", "client_secret_file": "/etc/ployrix/as.secret",
            "audiences": ["orders"]})
    }

    fn oidc() -> serde_json::Value {
        serde_json::json!({"id": "web", "issuer": "https://idp.example.com/realms/x",
            "client_id": "gw-web", "client_secret_file": "/etc/ployrix/web.secret"})
    }

    #[test]
    fn quotas_and_keyed_rate_limits_need_api_authentication() {
        let api = serde_json::json!({"consumers": consumers(), "jwt_providers": [provider()]});
        for mw in [
            serde_json::json!({"quota": {"per_day": 5}}),
            serde_json::json!({"rate_limit": {"average": 1, "burst": 1, "key": "consumer"}}),
        ] {
            let m = messages(&with_api(api.clone(), mw.clone()));
            assert!(!at(&m, "routes[0].middlewares").is_empty(), "{mw}: {m:?}");
        }
        // By API key only where keys are used; by subject not with keys.
        let m = messages(&with_api(
            api.clone(),
            serde_json::json!({"jwt": {"provider": "idp"},
                               "rate_limit": {"average": 1, "burst": 1, "key": "api_key"}}),
        ));
        assert!(!at(&m, "routes[0].middlewares").is_empty(), "{m:?}");
        let m = messages(&with_api(
            api.clone(),
            serde_json::json!({"api_key": {},
                               "rate_limit": {"average": 1, "burst": 1, "key": "subject"}}),
        ));
        assert!(!at(&m, "routes[0].middlewares").is_empty(), "{m:?}");
        // One authentication per route.
        let m = messages(&with_api(
            api.clone(),
            serde_json::json!({"api_key": {}, "jwt": {"provider": "idp"}}),
        ));
        assert!(!at(&m, "routes[0].middlewares").is_empty(), "{m:?}");
        // The good forms, and an empty route quota (exempt).
        for mw in [
            serde_json::json!({"api_key": {}, "quota": {"per_minute": 10, "per_month": 1000},
                               "rate_limit": {"average": 5, "burst": 10, "key": "api_key"}}),
            serde_json::json!({"jwt": {"provider": "idp"}, "quota": {},
                               "rate_limit": {"average": 5, "burst": 10, "key": "subject"}}),
        ] {
            assert_eq!(
                messages(&with_api(api.clone(), mw.clone())),
                Vec::<String>::new(),
                "{mw}"
            );
        }
        // A keyed rate limit is written back with its key; by IP without.
        let c = with_api(
            api,
            serde_json::json!({"api_key": {}, "rate_limit": {"average": 5, "burst": 10}}),
        );
        let v = serde_json::to_value(&c.routes[0].middlewares).expect("json");
        assert!(v["rate_limit"].get("key").is_none(), "{v}");
    }

    #[test]
    fn consumer_and_key_quotas_and_limits_are_checked() {
        let mut cons = consumers();
        cons[0]["quota"] = serde_json::json!({"per_hour": 100});
        cons[0]["rate_limit"] = serde_json::json!({"average": 10, "burst": 20});
        cons[0]["api_keys"][0]["quota"] = serde_json::json!({"per_day": 1000});
        let ok = with_api(
            serde_json::json!({"consumers": cons.clone(), "jwt_providers": [provider()]}),
            serde_json::json!({}),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
        let mut bad = cons;
        bad[0]["quota"] = serde_json::json!({"per_hour": 0});
        bad[0]["rate_limit"] = serde_json::json!({"average": 10, "burst": 20, "key": "consumer"});
        bad[0]["api_keys"][0]["quota"] = serde_json::json!({"per_day": 2_000_000_000_000u64});
        let m = messages(&with_api(
            serde_json::json!({"consumers": bad, "jwt_providers": [provider()]}),
            serde_json::json!({}),
        ));
        assert!(
            !at(&m, "api_gateway.consumers[0].quota").is_empty(),
            "{m:?}"
        );
        assert!(
            !at(&m, "api_gateway.consumers[0].rate_limit").is_empty(),
            "{m:?}"
        );
        assert!(
            !at(&m, "api_gateway.consumers[0].api_keys[0].quota").is_empty(),
            "{m:?}"
        );
        // Analytics and quota settings stay within their bounds.
        let m = messages(&with_api(
            serde_json::json!({"analytics": {"max_consumers": 1}, "quotas": {"flush_seconds": 1}}),
            serde_json::json!({}),
        ));
        assert!(
            !at(&m, "api_gateway.analytics.max_consumers").is_empty(),
            "{m:?}"
        );
        assert!(
            !at(&m, "api_gateway.quotas.flush_seconds").is_empty(),
            "{m:?}"
        );
    }

    #[test]
    fn introspection_providers_are_https_with_secret_files_and_their_own_kind() {
        let ok = with_api(
            serde_json::json!({"introspection_providers": [introspection()]}),
            serde_json::json!({"introspection": {"provider": "as", "scopes": ["orders:read"]}}),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
        let p = &ok.api_gateway.as_ref().unwrap().introspection_providers[0];
        assert_eq!(
            (p.cache_seconds, p.negative_cache_seconds, p.timeout_ms),
            (60, 5, 3000)
        );

        let mut bad = introspection();
        bad["introspection_url"] = "http://as.example.com/introspect".into();
        bad["client_secret_file"] = "relative/secret".into();
        bad["negative_cache_seconds"] = 300.into();
        let m = messages(&with_api(
            serde_json::json!({"introspection_providers": [bad]}),
            serde_json::json!({}),
        ));
        for f in [
            "introspection_url",
            "client_secret_file",
            "negative_cache_seconds",
        ] {
            assert!(
                !at(&m, &format!("api_gateway.introspection_providers[0].{f}")).is_empty(),
                "{f}: {m:?}"
            );
        }
        // A JWT route cannot name an introspection provider, and ids are
        // unique across providers and clients.
        let mut dup = introspection();
        dup["id"] = "idp".into();
        let m = messages(&with_api(
            serde_json::json!({"jwt_providers": [provider()], "introspection_providers": [dup]}),
            serde_json::json!({}),
        ));
        assert!(m.iter().any(|m| m.contains("duplicate")), "{m:?}");
        let m = messages(&with_api(
            serde_json::json!({"introspection_providers": [introspection()]}),
            serde_json::json!({"jwt": {"provider": "as"}}),
        ));
        assert!(
            !at(&m, "routes[0].middlewares.jwt.provider").is_empty(),
            "{m:?}"
        );
        // No secret in Debug output (only a path, but still).
        let p: crate::api_gateway::IntrospectionProvider =
            serde_json::from_value(introspection()).expect("provider");
        assert!(format!("{p:?}").contains("as.secret"));
    }

    #[test]
    fn introspection_routes_without_a_rate_limit_by_address_are_warned_about() {
        let api = serde_json::json!({"introspection_providers": [introspection()]});
        let auth = serde_json::json!({"provider": "as"});
        let c = with_api(api.clone(), serde_json::json!({"introspection": auth}));
        assert_eq!(messages(&c), Vec::<String>::new(), "valid all the same");
        let w = c.warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(w[0].path, "routes[0].middlewares.rate_limit");
        // A limit keyed by subject runs after the introspection call.
        let keyed = with_api(
            api.clone(),
            serde_json::json!({"introspection": auth,
                "rate_limit": {"average": 10, "burst": 20, "key": "subject"}}),
        );
        assert_eq!(keyed.warnings().len(), 1);
        let by_ip = with_api(
            api,
            serde_json::json!({"introspection": auth, "rate_limit": {"average": 10, "burst": 20}}),
        );
        assert!(by_ip.warnings().is_empty());
        assert!(base().warnings().is_empty());
    }

    #[test]
    fn oidc_sessions_per_subject_are_bounded() {
        let mut c = oidc();
        assert_eq!(
            serde_json::from_value::<crate::api_gateway::OidcClient>(c.clone())
                .expect("client")
                .max_sessions_per_subject,
            5
        );
        for bad in [0, 101] {
            c["max_sessions_per_subject"] = bad.into();
            let m = messages(&with_api(
                serde_json::json!({"oidc_clients": [c.clone()]}),
                serde_json::json!({}),
            ));
            assert!(
                !at(&m, "api_gateway.oidc_clients[0].max_sessions_per_subject").is_empty(),
                "{bad}: {m:?}"
            );
        }
    }

    #[test]
    fn introspection_providers_name_their_audiences_or_opt_out() {
        let doc = |p: serde_json::Value| {
            with_api(
                serde_json::json!({"introspection_providers": [p]}),
                serde_json::json!({}),
            )
        };
        let mut p = introspection();
        p.as_object_mut().expect("object").remove("audiences");
        let m = messages(&doc(p.clone()));
        assert!(
            !at(&m, "api_gateway.introspection_providers[0].audiences").is_empty(),
            "a token for any resource of the server would pass: {m:?}"
        );
        p["accept_any_audience"] = true.into();
        assert_eq!(messages(&doc(p.clone())), Vec::<String>::new());
        // Both at once is a contradiction.
        p["audiences"] = serde_json::json!(["orders"]);
        let m = messages(&doc(p));
        assert!(
            !at(
                &m,
                "api_gateway.introspection_providers[0].accept_any_audience"
            )
            .is_empty(),
            "{m:?}"
        );
    }

    #[test]
    fn jwt_providers_without_a_jwks_url_are_discovered_from_an_https_issuer() {
        let mut p = provider();
        p.as_object_mut().unwrap().remove("jwks_url");
        let ok = with_api(
            serde_json::json!({"jwt_providers": [p.clone()]}),
            serde_json::json!({}),
        );
        assert_eq!(messages(&ok), Vec::<String>::new());
        p["issuer"] = "http://idp.example.com".into();
        let m = messages(&with_api(
            serde_json::json!({"jwt_providers": [p.clone()]}),
            serde_json::json!({}),
        ));
        assert!(
            !at(&m, "api_gateway.jwt_providers[0].issuer").is_empty(),
            "{m:?}"
        );
        p["issuer"] = "https://idp.example.com/?realm=x".into();
        let m = messages(&with_api(
            serde_json::json!({"jwt_providers": [p]}),
            serde_json::json!({}),
        ));
        assert!(
            !at(&m, "api_gateway.jwt_providers[0].issuer").is_empty(),
            "{m:?}"
        );
    }

    #[test]
    fn oidc_clients_need_https_listeners_and_local_paths() {
        let mw = serde_json::json!({"oidc": {"client": "web", "consumer_header": "X-User"}});
        // The base document's listener is plain HTTP.
        let m = messages(&with_api(
            serde_json::json!({"oidc_clients": [oidc()]}),
            mw.clone(),
        ));
        assert!(m.iter().any(|m| m.contains("https")), "{m:?}");
        let mut https = serde_json::to_value(base()).expect("json");
        https["listeners"][0]["protocol"] = "https".into();
        https["certificates"] = serde_json::json!([{"name": "a", "hosts": ["a.example.com"],
            "cert_path": "/etc/ployrix/a.crt", "key_path": "/etc/ployrix/a.key"}]);
        https["api_gateway"] = serde_json::json!({"oidc_clients": [oidc()]});
        https["routes"][0]["middlewares"] = mw.clone();
        let ok: GatewayConfig = serde_json::from_value(https.clone()).expect("doc");
        assert_eq!(messages(&ok), Vec::<String>::new());
        let c = &ok.api_gateway.as_ref().unwrap().oidc_clients[0];
        assert_eq!(
            (
                c.redirect_path.as_str(),
                c.logout_path.as_str(),
                c.session_seconds
            ),
            ("/_oidc/callback", "/_oidc/logout", 28_800)
        );
        for (field, value) in [
            ("redirect_path", "//evil.example.com/cb"),
            ("logout_path", "https://evil.example.com/"),
            ("post_logout_path", "/\\evil.example.com"),
            ("issuer", "http://idp.example.com"),
            ("session_seconds", "10"),
            ("groups_claim", "my groups"),
            ("groups_claim", ""),
        ] {
            let mut d = https.clone();
            d["api_gateway"]["oidc_clients"][0][field] = match field {
                "session_seconds" => 10.into(),
                _ => value.into(),
            };
            let c: GatewayConfig = serde_json::from_value(d).expect("doc");
            let m = messages(&c);
            assert!(
                !at(&m, &format!("api_gateway.oidc_clients[0].{field}")).is_empty(),
                "{field}: {m:?}"
            );
        }
        assert!(c.provider_logout && c.groups_claim == "groups");
        for (field, value, path) in [
            ("groups", serde_json::json!([""]), "groups[0]"),
            ("groups", serde_json::json!(["ok", "a\nb"]), "groups[1]"),
            ("groups", serde_json::json!(["x".repeat(257)]), "groups[0]"),
            ("groups", serde_json::json!(vec!["x"; 65]), "groups"),
            (
                "groups_header",
                serde_json::json!("x-user"),
                "groups_header",
            ),
            ("groups_header", serde_json::json!("Host"), "groups_header"),
        ] {
            let mut d = https.clone();
            d["routes"][0]["middlewares"]["oidc"][field] = value.clone();
            let c: GatewayConfig = serde_json::from_value(d).expect("doc");
            let m = messages(&c);
            assert!(
                !at(&m, &format!("routes[0].middlewares.oidc.{path}")).is_empty(),
                "{field} {value}: {m:?}"
            );
        }
        assert!(crate::api_gateway::is_local_path("/app/x?y=1"));
        for bad in ["", "app", "//x", "/a#b", "/a\\b", "/a b"] {
            assert!(!crate::api_gateway::is_local_path(bad), "{bad}");
        }
    }
}

#[test]
fn idle_connection_timeout_defaults_on_and_is_bounded() {
    let c = base();
    assert_eq!(c.limits.idle_connection_timeout_ms, 75_000);
    for (value, ok) in [
        (0, true),
        (100, true),
        (86_400_000, true),
        (99, false),
        (86_400_001, false),
    ] {
        let mut c = base();
        c.limits.idle_connection_timeout_ms = value;
        let m = messages(&c);
        assert_eq!(m.is_empty(), ok, "{value}: {m:?}");
        if !ok {
            assert!(
                m[0].contains("limits.idle_connection_timeout_ms")
                    && m[0].contains("0 (off) or between 100 and 86400000"),
                "{m:?}"
            );
        }
    }
}

#[test]
fn response_body_idle_timeout_defaults_on_and_is_bounded() {
    let c = base();
    assert_eq!(c.upstreams[0].timeouts.response_body_idle_ms, 300_000);
    for (value, ok) in [
        (0, true),
        (10, true),
        (86_400_000, true),
        (9, false),
        (86_400_001, false),
    ] {
        let mut c = base();
        c.upstreams[0].timeouts.response_body_idle_ms = value;
        let m = messages(&c);
        assert_eq!(m.is_empty(), ok, "{value}: {m:?}");
        if !ok {
            assert!(
                m[0].contains("upstreams[0].timeouts.response_body_idle_ms")
                    && m[0].contains("0 (off) or between 10 and 86400000"),
                "{m:?}"
            );
        }
    }
}

#[test]
fn client_write_timeout_defaults_on_and_is_bounded() {
    let c = base();
    assert_eq!(c.limits.client_write_timeout_ms, 60_000);
    for (value, ok) in [
        (0, true),
        (100, true),
        (86_400_000, true),
        (99, false),
        (86_400_001, false),
    ] {
        let mut c = base();
        c.limits.client_write_timeout_ms = value;
        let m = messages(&c);
        assert_eq!(m.is_empty(), ok, "{value}: {m:?}");
        if !ok {
            assert!(
                m[0].contains("limits.client_write_timeout_ms")
                    && m[0].contains("0 (off) or between 100 and 86400000"),
                "{m:?}"
            );
        }
    }
}

#[test]
fn per_client_connection_limit_defaults_to_256_and_zero_is_off() {
    assert_eq!(base().limits.max_connections_per_client, 256);
    let off: GatewayConfig = serde_json::from_value(serde_json::json!({
        "version": 1, "limits": {"max_connections_per_client": 0}
    }))
    .expect("parses");
    assert_eq!(off.limits.max_connections_per_client, 0);
    assert_eq!(messages(&off), Vec::<String>::new());
}

#[test]
fn certificate_watch_interval_is_off_or_bounded() {
    let mut c = base();
    assert_eq!(c.certificate_watch_interval_ms, 10_000);
    assert!(
        !serde_json::to_string(&c)
            .unwrap()
            .contains("certificate_watch")
    );
    for (v, ok) in [
        (0, true),
        (999, false),
        (1_000, true),
        (3_600_000, true),
        (3_600_001, false),
    ] {
        c.certificate_watch_interval_ms = v;
        let m = messages(&c);
        assert_eq!(m.is_empty(), ok, "{v}: {m:?}");
        if !ok {
            assert!(m[0].contains("certificate_watch_interval_ms"), "{m:?}");
        }
    }
}

mod middleware_order {
    use super::*;

    fn with(middlewares: serde_json::Value) -> GatewayConfig {
        let mut c = serde_json::to_value(base()).expect("json");
        c["routes"][0]["middlewares"] = middlewares;
        serde_json::from_value(c).expect("doc")
    }

    fn steps(c: &GatewayConfig) -> Vec<String> {
        c.routes[0]
            .pipeline()
            .into_iter()
            .map(|s| {
                let off = if s.disabled { " (off)" } else { "" };
                format!("{}{off}", s.step)
            })
            .collect()
    }

    const RATE: &str = r#"{"average": 5, "burst": 5, "period_seconds": 1}"#;

    #[test]
    fn access_checks_follow_the_canonical_order_unless_ordered() {
        let rate: serde_json::Value = serde_json::from_str(RATE).expect("json");
        let m = serde_json::json!({"redirect": {"to": "https://e.example.com"},
            "rate_limit": rate, "ip_allowlist": ["10.0.0.0/8"]});
        let c = with(m.clone());
        assert_eq!(
            c.routes[0].middlewares.access_order(),
            [
                AccessStep::IpAllowlist,
                AccessStep::RateLimit,
                AccessStep::Redirect
            ]
        );
        let mut o = m;
        o["order"] = serde_json::json!(["rate_limit"]);
        let c = with(o);
        assert!(messages(&c).is_empty(), "{:?}", messages(&c));
        assert_eq!(
            c.routes[0].middlewares.access_order(),
            [
                AccessStep::RateLimit,
                AccessStep::IpAllowlist,
                AccessStep::Redirect
            ],
            "listed first, the rest canonical"
        );
    }

    #[test]
    fn the_pipeline_lists_every_phase_in_running_order() {
        let c = with(serde_json::json!({
            "compress": true, "request_headers": {"x-a": "1"},
            "response_headers": {"x-b": "2"}, "ip_allowlist": ["10.0.0.0/8"],
            "basic_auth": [{"username": "u", "hash": "$2b$04$abcdefghijklmnopqrstuuJ0jkn0nPpaHjS4V2m2nM4EF8yE7eQWy"}],
            "disabled": ["compress"]}));
        assert_eq!(
            steps(&c),
            [
                "request_limits",
                "ip_allowlist",
                "basic_auth",
                "request_headers",
                "forward",
                "response_headers",
                "compress (off)",
                "access_log"
            ]
        );
        let phases: Vec<Phase> = c.routes[0].pipeline().iter().map(|s| s.phase).collect();
        let mut sorted = phases.clone();
        sorted.sort();
        assert_eq!(phases, sorted, "phases never go backwards");
    }

    #[test]
    fn order_and_disabled_are_checked() {
        let rate: serde_json::Value = serde_json::from_str(RATE).expect("json");
        for (m, want) in [
            (
                serde_json::json!({"ip_allowlist": ["10.0.0.0/8"], "order": ["ip_allowlist", "ip_allowlist"]}),
                "order[1]: ip_allowlist is listed twice",
            ),
            (
                serde_json::json!({"order": ["countries"]}),
                "order[0]: countries is not set on this route",
            ),
            (
                serde_json::json!({"rate_limit": rate, "disabled": ["rate_limit"], "order": ["rate_limit"]}),
                "order[0]: rate_limit is disabled",
            ),
            (
                serde_json::json!({"disabled": ["jwt"]}),
                "disabled[0]: jwt is not set on this route",
            ),
            (
                serde_json::json!({"compress": true, "disabled": ["compress", "compress"]}),
                "disabled[1]: compress is listed twice",
            ),
        ] {
            let got = messages(&with(m.clone()));
            assert!(got.iter().any(|e| e.contains(want)), "{m}: {got:?}");
        }
        // Authentication, the cache and the WAF are not access checks.
        for name in ["basic_auth", "cache", "waf", "api_key"] {
            let mut c = serde_json::to_value(base()).expect("json");
            c["routes"][0]["middlewares"] = serde_json::json!({"order": [name]});
            assert!(
                serde_json::from_value::<GatewayConfig>(c).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn switching_off_must_leave_a_valid_route() {
        let mut c = serde_json::to_value(base()).expect("json");
        c["api_gateway"] = serde_json::json!({"consumers": [{"id": "acme", "name": "Acme",
            "api_keys": [{"id": "0123456789abcdef",
                "hash": "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}]}]});
        c["routes"][0]["middlewares"] =
            serde_json::json!({"api_key": {}, "quota": {"per_day": 10}});
        let ok: GatewayConfig = serde_json::from_value(c.clone()).expect("doc");
        assert!(messages(&ok).is_empty(), "{:?}", messages(&ok));
        c["routes"][0]["middlewares"]["disabled"] = serde_json::json!(["api_key"]);
        let off: GatewayConfig = serde_json::from_value(c).expect("doc");
        let got = messages(&off);
        assert!(
            got.iter()
                .any(|e| e.contains("quota")
                    && e.contains("with the disabled middlewares switched off")),
            "{got:?}"
        );
        // As written the route keeps its middleware; it runs without it.
        let eff = off.without_disabled();
        assert!(off.routes[0].middlewares.api_key.is_some());
        assert!(eff.routes[0].middlewares.api_key.is_none());
        assert!(eff.routes[0].middlewares.disabled.is_empty());
    }

    #[test]
    fn a_redirect_that_hides_other_middlewares_is_a_warning() {
        let c = with(
            serde_json::json!({"redirect": {"to": "https://e.example.com"},
            "ip_allowlist": ["10.0.0.0/8"], "order": ["redirect"], "compress": true}),
        );
        assert!(messages(&c).is_empty());
        let w: Vec<String> = c.warnings().into_iter().map(|e| e.to_string()).collect();
        assert!(
            w.iter()
                .any(|e| e.contains("redirect runs before ip_allowlist")),
            "{w:?}"
        );
        assert!(w.iter().any(|e| e.contains("compress never runs")), "{w:?}");
        let quiet = with(
            serde_json::json!({"redirect": {"to": "https://e.example.com"},
            "ip_allowlist": ["10.0.0.0/8"]}),
        );
        assert!(
            quiet.warnings().is_empty(),
            "the canonical order hides nothing"
        );
    }

    #[test]
    fn order_and_disabled_round_trip() {
        let c = with(
            serde_json::json!({"compress": true, "ip_allowlist": ["10.0.0.0/8"],
            "order": ["ip_allowlist"], "disabled": ["compress"]}),
        );
        let back = serde_json::to_value(&c).expect("json");
        assert_eq!(
            back["routes"][0]["middlewares"]["order"],
            serde_json::json!(["ip_allowlist"])
        );
        assert_eq!(
            back["routes"][0]["middlewares"]["disabled"],
            serde_json::json!(["compress"])
        );
        let plain = serde_json::to_value(base()).expect("json");
        assert!(
            plain["routes"][0]
                .get("middlewares")
                .is_none_or(|m| m.get("order").is_none())
        );
    }
}

#[test]
fn static_and_php_roots_have_no_dot_parts() {
    for (action, bad) in [
        (
            serde_json::json!({"type": "static", "root": "/srv/sites/blog"}),
            false,
        ),
        (
            serde_json::json!({"type": "static", "root": "/srv/sites/.well-known"}),
            false,
        ),
        (
            serde_json::json!({"type": "static", "root": "/srv/other/../sites/blog"}),
            true,
        ),
        (
            serde_json::json!({"type": "static", "root": "/srv/sites/./blog"}),
            true,
        ),
        (
            serde_json::json!({"type": "static", "root": "/srv/sites/blog/.."}),
            true,
        ),
        (
            serde_json::json!({"type": "php", "root": "/srv/app/../sites/x", "fpm": "127.0.0.1:9000"}),
            true,
        ),
        (
            serde_json::json!({"type": "php", "root": "/srv/app", "fpm": "127.0.0.1:9000"}),
            false,
        ),
    ] {
        let mut v = serde_json::to_value(base()).expect("json");
        v["routes"][0]["action"] = action.clone();
        let c: GatewayConfig = serde_json::from_value(v).expect("parses");
        let m = messages(&c);
        let refused = m.iter().any(|e| e.contains("'.' or '..'"));
        assert_eq!(refused, bad, "{action}: {m:?}");
    }
}

#[test]
fn module_texts_name_no_internal_planning_documents() {
    use crate::modules::ModuleId;
    for m in ModuleId::ALL {
        let i = m.info();
        for text in [i.title, i.description, i.resources, i.planned.unwrap_or("")] {
            for internal in ["ROADMAP", "ADR ", "ADR-", "G00", "phase "] {
                assert!(!text.contains(internal), "{m}: {text:?} names {internal:?}");
            }
        }
    }
}

#[test]
fn cors_and_deny_lists_are_checked() {
    let cfg = |mw: serde_json::Value| -> GatewayConfig {
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:80", "protocol": "http"},
                          {"name": "lb", "address": "127.0.0.1:81", "protocol": "http"}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web", "lb"], "hosts": ["a.test"],
                        "middlewares": mw, "action": {"type": "respond", "status": 200}}]
        }))
        .expect("schema")
    };
    let problems = |mw: serde_json::Value| -> String {
        match cfg(mw).validate() {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        }
    };
    let ok = serde_json::json!({
        "ip_denylist": ["203.0.113.0/24", "2001:db8::1"], "ip_allowlist": ["203.0.0.0/8"],
        "order": ["ip_denylist"],
        "cors": {"allow_origins": ["https://a.test", "https://*.b.test"], "allow_methods": ["PUT"],
                 "allow_headers": ["Authorization"], "allow_credentials": true}});
    assert_eq!(problems(ok.clone()), "");
    let mut c = cfg(ok);
    assert!(c.warnings().is_empty());
    c.listeners[1].client_address_unknown = true;
    assert_eq!(
        c.routes[0]
            .middlewares
            .cors
            .as_ref()
            .expect("cors")
            .max_age_seconds,
        600
    );
    let warned: Vec<String> = c.warnings().iter().map(|w| w.path.clone()).collect();
    assert_eq!(
        warned,
        ["routes[0].middlewares.ip_denylist"],
        "the balancer hides its clients"
    );
    let any = serde_json::json!({"cors": {"allow_origins": ["*"], "allow_methods": ["*"], "allow_headers": ["*"]}});
    assert_eq!(problems(any), "");
    for (mw, want) in [
        (serde_json::json!({"ip_denylist": ["x"]}), "ip_denylist[0]"),
        (
            serde_json::json!({"cors": {"allow_origins": []}}),
            "allow_origins",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["*"], "allow_credentials": true}}),
            "every website could act",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["*", "https://a.test"]}}),
            "list it alone",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test", "https://A.test"]}}),
            "allow_origins[1]",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["null"]}}),
            "sandboxed",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"], "allow_methods": ["put"]}}),
            "allow_methods[0]",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"], "allow_methods": ["TRACE"]}}),
            "never allowed",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"], "allow_methods": ["*"], "allow_credentials": true}}),
            "allow_methods[0]",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"], "allow_headers": ["*"], "allow_credentials": true}}),
            "allow_headers[0]",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"], "expose_headers": ["a b"]}}),
            "expose_headers[0]",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"], "max_age_seconds": 86401}}),
            "max_age_seconds",
        ),
        (
            serde_json::json!({"cors": {"allow_origins": ["https://a.test"]},
                               "response_headers": {"Access-Control-Allow-Origin": "*"}}),
            "response_headers.Access-Control-Allow-Origin",
        ),
    ] {
        let got = problems(mw.clone());
        assert!(got.contains(want), "{mw}: {got}");
    }
    let http = cfg(
        serde_json::json!({"cors": {"allow_origins": ["http://localhost:1", "http://a.test"], "allow_credentials": true}}),
    );
    assert!(
        http.warnings()
            .iter()
            .any(|w| w.path.ends_with("cors.allow_origins[1]"))
    );
}

#[test]
fn query_conditions_are_checked_and_part_of_what_a_route_matches() {
    let doc = |q: serde_json::Value| {
        let route = |id: &str, q: serde_json::Value| {
            serde_json::json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                "query": q, "action": {"type": "respond", "status": 204}})
        };
        serde_json::json!({"version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:80", "protocol": "http"}],
            "routes": [route("one", q), route("two", serde_json::json!([]))]})
        .to_string()
    };
    let nine: Vec<_> = (0..9)
        .map(|i| serde_json::json!({"name": format!("n{i}")}))
        .collect();
    let ok = serde_json::json!([{"name": "v", "value": "ü b"}, {"name": "debug"}]);
    let c = GatewayConfig::from_json(doc(ok).as_bytes()).expect("valid");
    assert_eq!(c.routes[0].query[0].name, "debug", "in one order");
    for bad in [
        serde_json::json!([]),
        serde_json::json!([{"name": ""}]),
        serde_json::json!([{"name": "a"}, {"name": "a", "value": "2"}]),
        serde_json::json!([{"name": "a", "value": "x\n"}]),
        serde_json::json!([{"name": "a", "value": "x".repeat(257)}]),
        serde_json::json!(nine),
    ] {
        assert!(
            GatewayConfig::from_json(doc(bad.clone()).as_bytes()).is_err(),
            "{bad}"
        );
    }
}

fn with_json(patch: serde_json::Value, asn: Option<serde_json::Value>) -> GatewayConfig {
    let mut v = serde_json::to_value(base()).expect("serializes");
    for (k, x) in patch.as_object().expect("an object") {
        v[k] = x.clone();
    }
    if let Some(a) = asn {
        v["routes"][0]["middlewares"]["asn"] = a;
    }
    serde_json::from_value(v).expect("parses")
}

/// AS numbers need their own database, not the country one.
#[test]
fn network_operators_are_validated() {
    use serde_json::json;
    let db = json!({"geoip": {"asn_database": "/var/lib/x/asn.mmdb"}});
    let ok = with_json(db.clone(), Some(json!({"allow": [64496], "deny": [64497]})));
    assert_eq!(messages(&ok), Vec::<String>::new());
    assert!(ok.uses_asns());
    for (patch, rule, want) in [
        (json!({}), json!({"deny": [64496]}), "geoip.asn_database"),
        (
            json!({"geoip": {"database": "/var/lib/x/country.mmdb"}}),
            json!({"deny": [64496]}),
            "geoip.asn_database",
        ),
        (db.clone(), json!({}), "at least one AS number"),
        (db.clone(), json!({"deny": [0]}), "must not be 0"),
        (db.clone(), json!({"deny": [7, 7]}), "duplicate 7"),
        (
            db.clone(),
            json!({"allow": [7], "deny": [7]}),
            "in allow as well",
        ),
    ] {
        let m = messages(&with_json(patch, Some(rule.clone())));
        assert!(m.iter().any(|x| x.contains(want)), "{rule}: {m:?}");
    }
    let empty = messages(&with_json(json!({"geoip": {}}), None));
    assert!(
        empty.iter().any(|x| x.contains("database or asn_database")),
        "{empty:?}"
    );
}

/// A disabled rule does not cost the memory of the database.
#[test]
fn a_disabled_network_rule_does_not_ask_for_the_database() {
    use serde_json::json;
    let mut c = with_json(
        json!({"geoip": {"asn_database": "/var/lib/x/asn.mmdb"}}),
        Some(json!({"deny": [64496]})),
    );
    c.routes[0].middlewares.disabled = vec![MiddlewareKind::Asn];
    assert!(!c.uses_asns());
}

#[test]
fn the_blocklist_is_validated() {
    use serde_json::json;
    let ok = json!({"blocklist": {
        "sources": ["spamhaus-drop", "https://lists.example.com/bad.txt", "/etc/gateway/bad.txt"],
        "addresses": ["203.0.113.0/24", "2001:db8::/32"],
        "except": ["203.0.113.7"],
    }});
    assert_eq!(messages(&with_json(ok, None)), Vec::<String>::new());
    for (list, want) in [
        (json!({}), "at least one of"),
        (json!({"except": ["203.0.113.7"]}), "at least one of"),
        (
            json!({"sources": ["http://lists.example.com/bad.txt"]}),
            "https://",
        ),
        (
            json!({"sources": ["https://u:p@lists.example.com/x"]}),
            "user information",
        ),
        (json!({"sources": ["bad.txt"]}), "absolute path"),
        (json!({"sources": ["/a", "/a"]}), "duplicate"),
        (json!({"addresses": ["203.0.113.0/33"]}), "prefix"),
        (json!({"asns": [64496]}), "geoip.asn_database"),
        (json!({"asns": [0]}), "must not be 0"),
    ] {
        let m = messages(&with_json(json!({"blocklist": list.clone()}), None));
        assert!(m.iter().any(|x| x.contains(want)), "{list}: {m:?}");
    }
}

/// The largest documents are checked in a time that grows with their size,
/// and one that is refused takes no more: whoever may read can send one.
#[test]
fn large_documents_are_checked_soon() {
    use serde_json::{Value, json};
    let began = std::time::Instant::now();
    let names = |what: &str, n: usize| -> Vec<String> {
        (0..n).map(|i| format!("{what}{i}.example.com")).collect()
    };
    let doc = |routes: Vec<Value>, upstreams: usize| {
        let ups = (0..upstreams).map(|i| {
            json!({"id": format!("u{i}"), "tenant": "t", "sticky": {},
                "targets": [{"address": "10.0.0.1:80"}]})
        });
        let doc = json!({"version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
            "waf": {"address": "127.0.0.1:18080", "health_port": 18081},
            "upstreams": ups.collect::<Vec<_>>(), "routes": routes});
        GatewayConfig::from_json(doc.to_string().as_bytes())
    };
    let route = |i: usize, hosts: Value, listeners: Value| {
        json!({"id": format!("r{i}"), "tenant": "t", "hosts": hosts, "listeners": listeners,
            "action": {"type": "forward", "upstream": "u0"}})
    };

    // Each looks up applications.
    let n = 20_000;
    let every = (0..n).map(|i| {
        let mut r = route(i, json!([format!("h{i}.example.com")]), json!(["web"]));
        let other = format!("u{}", n - 1 - i);
        r["action"]["upstream"] = json!(format!("u{i}"));
        match i % 3 {
            0 => r["mirror"] = json!({"upstream": other, "percent": 10}),
            1 => r["middlewares"] = json!({"forward_auth": {"upstream": other, "path": "/a"}}),
            _ => r["waf"] = json!({"mode": "block"}),
        }
        r
    });
    let cfg = doc(every.collect(), n).expect("valid");
    assert_eq!(cfg.with_waf_hops().upstreams.len(), n + n / 3);
    assert!(cfg.warnings().len() >= n / 3);

    // Small, with a product that is not.
    let (hosts, listeners) = (names("h", 8_000), names("l", 8_000));
    let e = doc(vec![route(0, json!(hosts), json!(listeners))], 1).expect_err("too long");
    let e = e.to_string();
    assert!(
        e.contains("routes[0].hosts") && e.contains("routes[0].listeners"),
        "{e}"
    );
    let wide = |i| route(i, json!(&hosts[..256]), json!(&listeners[..64]));
    let e = doc((0..62).map(wide).collect(), 1).expect_err("too many places");
    assert!(e.to_string().contains("at most 1000000"), "{e}");

    // The same mistake over and over, with a long text in each message.
    let mut same = route(0, json!(vec!["a.example.com"; 256]), json!(["web"]));
    same["path_prefix"] = json!(format!("/{}", "x".repeat(1 << 20)));
    let ParseError::Invalid(e) = doc(vec![same; 8], 1).expect_err("the same") else {
        panic!("not read");
    };
    assert_eq!(e.0.len(), MAX_ERRORS);
    assert!(e.0.iter().all(|e| e.message.len() <= MAX_ERROR_LEN + 3));
    let took = began.elapsed();
    assert!(took < std::time::Duration::from_secs(40), "{took:?}");
}
