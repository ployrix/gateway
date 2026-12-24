//! Middleware sets through the management API against a real gateway:
//! saved, planned on the running version, applied with `base`, recognised
//! on the routes that carry them, refused when they hold credentials.

use super::*;

#[actix_web::test]
async fn a_set_is_saved_applied_to_routes_and_recognised() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;

    // Two routes, one already protected by basic auth (kept by the set).
    let (_, cur) = b.get("/api/v1/config").await;
    let base = cur["version"].as_i64().expect("version");
    let mut d = doc("a.test");
    d["routes"]
        .as_array_mut()
        .expect("routes")
        .push(json!({"id": "r2", "tenant": "t", "listeners": ["web"], "hosts": ["b.test"],
                     "action": {"type": "forward", "upstream": "u"},
                     "middlewares": {"basic_auth": [{"username": "x", "hash": "$2b$12$abcdefghijklmnopqrstuuJ3k0Zl6x8n7p4q2r1s0t9u8v7w6x5y4"}]}}));
    let (s, v) = b
        .put("/api/v1/config", json!({"document": d, "base": base}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let base = v["version"].as_i64().expect("version");

    // Credentials and unknown fields are refused; a valid set is saved.
    for bad in [
        json!({"middlewares": {"basic_auth": []}}),
        json!({"middlewares": {"oidc": {}}}),
        json!({"middlewares": {"ldap": {"directory": "corp"}}}),
        json!({"middlewares": {"compres": true}}),
        json!({"middlewares": {}}),
    ] {
        let (s, v) = b.put("/api/v1/middleware-sets/strict", bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} -> {v}");
    }
    let (s, v) = b
        .put(
            "/api/v1/middleware-sets/Bad%20Name",
            json!({"middlewares": {"compress": true}}),
        )
        .await;
    assert!(
        s == StatusCode::BAD_REQUEST || s == StatusCode::NOT_FOUND,
        "{v}"
    );
    let set = json!({"description": "Strict headers", "middlewares": {
        "compress": true,
        "response_headers": {"x-frame-options": "DENY"},
        "request_headers": {"x-upstream-key": "s3cret-value"},
        "rate_limit": {"average": 50, "burst": 100}
    }});
    let (s, v) = b.put("/api/v1/middleware-sets/strict", set).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["middlewares"]["rate_limit"]["average"], 50);

    let (s, v) = b.get("/api/v1/middleware-sets").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["sets"][0]["name"], "strict");
    assert_eq!(v["sets"][0]["used_by"], json!([]));
    assert!(v["fields"].as_array().is_some_and(|f| f.len() == 14), "{v}");

    // Planned on the running version, nothing applied yet.
    let (s, plan) = b
        .post(
            "/api/v1/middleware-sets/strict/plan",
            json!({"routes": ["r", "r2"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{plan}");
    assert_eq!(plan["version"].as_i64(), Some(base), "{plan}");
    assert!(
        env.gw.snapshot().config.routes[0]
            .middlewares
            .rate_limit
            .is_none()
    );

    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": plan["document"], "base": plan["version"], "note": "set strict"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let running = env.gw.snapshot().config.clone();
    for r in &running.routes {
        assert!(r.middlewares.compress, "{}", r.id);
        assert_eq!(
            r.middlewares
                .response_headers
                .get("x-frame-options")
                .map(String::as_str),
            Some("DENY")
        );
    }
    assert_eq!(running.routes[1].middlewares.basic_auth.len(), 1, "kept");

    let (_, v) = b.get("/api/v1/middleware-sets").await;
    assert_eq!(v["sets"][0]["used_by"], json!(["r", "r2"]), "{v}");

    // Unknown routes and sets.
    let (s, _) = b
        .post(
            "/api/v1/middleware-sets/strict/plan",
            json!({"routes": ["nope"]}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = b
        .post(
            "/api/v1/middleware-sets/missing/plan",
            json!({"routes": ["r"]}),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A read-only token lists sets but changes none.
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ro", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut t = Browser::new(env.addr);
    t.bearer = v["token"].as_str().map(str::to_owned);
    let (s, v) = t.get("/api/v1/middleware-sets").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v["sets"][0]["middlewares"]["request_headers"]["x-upstream-key"], "(redacted)",
        "{v}"
    );
    assert!(!v.to_string().contains("s3cret-value"));
    let (s, _) = t
        .put(
            "/api/v1/middleware-sets/x",
            json!({"middlewares": {"compress": true}}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t
        .post(
            "/api/v1/middleware-sets/strict/plan",
            json!({"routes": ["r"]}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Deleting the set leaves the routes as they are; both are audited.
    let (s, _, _) = b
        .call(Method::DELETE, "/api/v1/middleware-sets/strict", None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(env.gw.snapshot().config.routes[0].middlewares.compress);
    let (_, audit) = b.get("/api/v1/audit").await;
    let actions: Vec<&str> = audit
        .as_array()
        .expect("audit")
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(actions.contains(&"middleware_set.save"), "{actions:?}");
    assert!(actions.contains(&"middleware_set.delete"), "{actions:?}");
}

#[actix_web::test]
async fn the_cli_saves_applies_and_deletes_a_set() {
    use std::os::unix::fs::PermissionsExt as _;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "cli", "scopes": ["read", "config_write"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let dir = tmpdir("cli-sets");
    let token_file = dir.join("token");
    std::fs::write(&token_file, v["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let set_file = dir.join("set.json");
    std::fs::write(
        &set_file,
        json!({"description": "gzip", "middlewares": {"compress": true}}).to_string(),
    )
    .expect("set");
    let url = format!("http://{}", env.addr);
    let run = |args: Vec<String>| {
        let (url, token_file) = (url.clone(), token_file.clone());
        tokio::task::spawn_blocking(move || {
            crate::cli_output(
                std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                    .args(&args)
                    .arg("--url")
                    .arg(&url)
                    .arg("--token-file")
                    .arg(&token_file)
                    .env_remove("PLOYRIX_GATEWAY_TOKEN"),
            )
        })
    };
    let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let ok = |o: &std::process::Output| {
        assert!(
            o.status.success(),
            "{} {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };

    let set_path = set_file.to_str().expect("path");
    ok(&run(args(&["middleware", "save", "gzip", set_path]))
        .await
        .expect("join"));
    let out = ok(
        &run(args(&["middleware", "apply", "gzip", "r", "--dry-run"]))
            .await
            .expect("join"),
    );
    assert!(out.contains("dry run"), "{out}");
    assert!(!env.gw.snapshot().config.routes[0].middlewares.compress);
    let out = ok(&run(args(&["middleware", "apply", "gzip", "r"]))
        .await
        .expect("join"));
    assert!(out.contains("applied"), "{out}");
    assert!(env.gw.snapshot().config.routes[0].middlewares.compress);
    let out = ok(&run(args(&["middleware", "list"])).await.expect("join"));
    assert!(
        out.lines()
            .any(|l| l.starts_with("gzip") && l.trim_end().ends_with('r')),
        "{out}"
    );
    // A name that is not an identifier never reaches the URL.
    let o = run(args(&["middleware", "apply", "../config", "r"]))
        .await
        .expect("join");
    assert_eq!(o.status.code(), Some(2));
    let o = run(args(&["middleware", "delete", "gzip"]))
        .await
        .expect("join");
    assert_eq!(o.status.code(), Some(2), "needs --yes");
    ok(&run(args(&["middleware", "delete", "gzip", "--yes"]))
        .await
        .expect("join"));
    let (_, v) = b.get("/api/v1/middleware-sets").await;
    assert_eq!(v["sets"], json!([]));
}
