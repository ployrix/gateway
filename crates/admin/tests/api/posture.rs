//! Security Center: the panel's own posture.

use super::*;

#[actix_web::test]
async fn the_posture_names_what_to_fix_and_only_admins_see_it() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    // A wrong password is counted.
    let mut x = Browser::new(env.addr);
    let (s, _) = x
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": "wrong-password-123"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, v) = b.get("/api/v1/security/posture").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let check = |id: &str| {
        v["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|c| c["id"] == id)
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(
        check("ACC-001")["level"],
        "ok",
        "the owner has a second factor: {v}"
    );
    assert_eq!(check("ACC-003")["level"], "recommendation", "one owner");
    assert!(
        check("SGN-001")["detail"]
            .as_str()
            .expect("detail")
            .starts_with('1'),
        "{v}"
    );
    assert_eq!(check("PNL-004")["level"], "ok");

    // A token with write access, then a read-only one: neither may read it.
    for scopes in [json!(["read"]), json!(["config_write"])] {
        let (_, t) = b
            .post(
                "/api/v1/tokens",
                json!({"name": "t", "scopes": scopes, "days": 3}),
            )
            .await;
        let mut c = Browser::new(env.addr);
        c.bearer = t["token"].as_str().map(str::to_owned);
        let (s, _) = c.get("/api/v1/security/posture").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    let (_, v) = b.get("/api/v1/security/posture").await;
    let exp = v["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == "TOK-002")
        .cloned();
    assert!(
        exp.is_some_and(|c| c["detail"]
            .as_str()
            .unwrap_or("")
            .contains("t of o@example.com")),
        "{v}"
    );

    // The command line, with a token that has users and audit.
    let (_, t) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "sec", "scopes": ["users", "audit"], "days": 30}),
        )
        .await;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("cli-posture");
    let token_file = dir.join("token");
    std::fs::write(&token_file, t["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let url = format!("http://{}", env.addr);
    let o = tokio::task::spawn_blocking(move || {
        crate::cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .args(["security", "posture", "--url", &url])
                .arg("--token-file")
                .arg(&token_file)
                .env_remove("PLOYRIX_GATEWAY_TOKEN"),
        )
    })
    .await
    .expect("join");
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{out} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        out.contains("ACC-003") && out.contains("fix: Keep the owner's recovery codes"),
        "{out}"
    );
}
