//! Route Inspector through the management API against a real gateway.

use super::*;

#[actix_web::test]
async fn the_inspector_names_the_route_and_its_rivals() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, cur) = b.get("/api/v1/config").await;
    let mut d = doc("a.test");
    d["routes"].as_array_mut().expect("routes").push(json!({
        "id": "r-api", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
        "path_prefix": "/api", "headers": [{"name": "x-key", "value": "s3cret"}],
        "action": {"type": "forward", "upstream": "u"}}));
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": d, "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, v) = b
        .post(
            "/api/v1/inspect",
            json!({"host": "A.test:443", "path": "/api/x",
                                       "headers": {"x-key": "s3cret"}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let l = &v["listeners"][0];
    assert_eq!(l["route"], "r-api", "{v}");
    assert_eq!(l["chosen"]["path_prefix"], "/api");
    assert_eq!(l["candidates"].as_array().map(Vec::len), Some(2));
    assert_eq!(v["host"], "a.test");
    let (_, v) = b
        .post(
            "/api/v1/inspect",
            json!({"host": "a.test", "path": "/api/x"}),
        )
        .await;
    assert_eq!(v["listeners"][0]["route"], "r", "without the header: {v}");
    let (_, v) = b
        .post(
            "/api/v1/inspect",
            json!({"host": "nobody.test", "path": "/"}),
        )
        .await;
    assert_eq!(v["listeners"][0]["route"], Value::Null);
    // Header values never come back (they can be shared secrets).
    assert!(!v.to_string().contains("s3cret"));

    let (s, v) = b
        .post("/api/v1/inspect", json!({"host": "a.test", "path": "nope"}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = b
        .post(
            "/api/v1/inspect",
            json!({"host": "a.test", "path": "/", "extra": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A read-only token may inspect.
    let (_, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ro", "scopes": ["read"], "days": 1}),
        )
        .await;
    let ro = v["token"].as_str().expect("token").to_owned();
    let mut t = Browser::new(env.addr);
    t.bearer = Some(ro.clone());
    let (s, _) = t
        .post("/api/v1/inspect", json!({"host": "a.test", "path": "/"}))
        .await;
    assert_eq!(s, StatusCode::OK);

    // The command line, with the same read-only token.
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("cli-explain");
    let token_file = dir.join("token");
    std::fs::write(&token_file, &ro).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let url = format!("http://{}", env.addr);
    let o = tokio::task::spawn_blocking(move || {
        crate::cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .args([
                    "route",
                    "explain",
                    "a.test",
                    "/api/x",
                    "--header",
                    "x-key=s3cret",
                ])
                .arg("--url")
                .arg(&url)
                .arg("--token-file")
                .arg(&token_file)
                .env_remove("PLOYRIX_GATEWAY_TOKEN"),
        )
    })
    .await
    .expect("join");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("web: route r-api -> forward u"), "{out}");
    assert!(out.contains("not r: prefix /"), "{out}");
}
