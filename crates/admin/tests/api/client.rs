//! The shared management client (`ployrix_gateway_admin::client`, used by
//! the CLI and `ployrix-gateway manage`) against a real panel with a scoped
//! API token: every read the terminal screens make, validation, an apply
//! with `base`, the conflict on a stale `base`, rollback, and the limits of
//! a read-only token.

use super::*;
use ployrix_gateway_admin::client::{Client, Target};
use zeroize::Zeroizing;

fn client(env: &Env, token: &str) -> Client {
    Client::new(&Target {
        url: format!("http://{}", env.addr),
        token: Zeroizing::new(token.to_owned()),
        ca_file: None,
    })
    .expect("client")
}

async fn token(b: &mut Browser, scopes: Value) -> String {
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "terminal", "scopes": scopes, "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().expect("token").to_owned()
}

/// The reads of `installer/src/manage.rs` (`Screen::sources`); kept in step
/// with that list.
const SCREEN_READS: &[&str] = &[
    "/api/v1/gateway/status",
    "/api/v1/config",
    "/api/v1/cache/stats",
    "/api/v1/config/versions",
    "/api/v1/certificates",
    "/api/v1/containers",
    "/api/v1/middleware-sets",
    "/api/v1/waf",
    "/api/v1/audit?limit=100",
    "/api/v1/system",
    "/api/v1/modules",
    "/api/v1/users",
    "/api/v1/tokens",
    "/api/v1/security/posture",
    "/api/v1/traffic/routes",
];

#[actix_web::test]
async fn terminal_and_cli_calls_work_through_a_scoped_token() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let full = client(
        &env,
        &token(
            &mut b,
            json!(["read", "config_write", "audit", "users", "settings"]),
        )
        .await,
    );

    for path in SCREEN_READS {
        let a = full.get(path).await.expect("reachable");
        assert!(
            a.status.is_success(),
            "{path}: {} {}",
            a.status,
            String::from_utf8_lossy(&a.body)
        );
        a.json().expect("JSON");
    }
    let doctor = full
        .ok(Method::POST, "/api/v1/doctor/run", Some(&json!({})))
        .await
        .expect("doctor");
    assert!(doctor["report"]["findings"].is_array(), "{doctor}");

    // Validation is the API's.
    let v = full
        .ok(
            Method::POST,
            "/api/v1/config/validate",
            Some(&json!({"routes": "not a list"})),
        )
        .await
        .expect("validate");
    assert_eq!(v["valid"], false);
    assert!(v["error"].is_string());

    // An edit applied with the version it started from.
    let cur = full
        .ok(Method::GET, "/api/v1/config", None)
        .await
        .expect("config");
    let v1 = cur["version"].as_i64().expect("version");
    let mut edited = cur["document"].clone();
    edited["routes"][0]["hosts"] = json!(["a.test", "www.a.test"]);
    assert_eq!(
        full.ok(Method::POST, "/api/v1/config/validate", Some(&edited))
            .await
            .expect("validate")["valid"],
        true
    );
    let applied = full
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": &edited, "base": v1, "note": "terminal: edit route r"})),
        )
        .await
        .expect("apply");
    let v2 = applied["version"].as_i64().expect("version");
    assert!(v2 > v1);
    assert_eq!(env.gw.status().await.routes, 1);

    // The same base again is a conflict: someone (this edit) applied since.
    edited["routes"][0]["hosts"] = json!(["a.test", "b.a.test"]);
    let e = full
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": edited, "base": v1, "note": "stale"})),
        )
        .await
        .expect_err("stale base");
    assert_eq!(e.status(), Some(409), "{e}");

    // Rollback to the first version, with the version the preview saw.
    let back = full
        .ok(
            Method::POST,
            &format!("/api/v1/config/versions/{v1}/rollback"),
            Some(&json!({"base": v2})),
        )
        .await
        .expect("rollback");
    assert!(back["version"].as_i64().expect("version") > v2);
    let now = full
        .ok(Method::GET, "/api/v1/config", None)
        .await
        .expect("config");
    assert_eq!(now["document"]["routes"][0]["hosts"], json!(["a.test"]));

    // The audit log names the token's change and its note.
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(audit.to_string().contains("terminal"), "{audit}");

    // A read-only token reads the screens it may and changes nothing; the
    // sections it may not read answer 403, which the terminal shows as such.
    let read = client(&env, &token(&mut b, json!(["read"])).await);
    assert!(
        read.get("/api/v1/gateway/status")
            .await
            .expect("status")
            .status
            .is_success()
    );
    for path in ["/api/v1/audit?limit=100", "/api/v1/users"] {
        assert_eq!(
            read.get(path).await.expect("reachable").status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let e = read
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": now["document"], "base": null})),
        )
        .await
        .expect_err("read-only");
    assert_eq!(e.status(), Some(403), "{e}");

    // A wrong token is a 401, not an empty screen.
    let e = client(&env, "not-a-token")
        .ok(Method::GET, "/api/v1/gateway/status", None)
        .await
        .expect_err("unknown token");
    assert_eq!(e.status(), Some(401), "{e}");
}

/// Raw HTTP/1.1 GET to a gateway listener; the answer's head.
async fn raw_get(addr: SocketAddr, host: &str, target: &str, extra: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[actix_web::test]
async fn the_domain_wizard_plan_applies_and_redirects_in_one_hop() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let c = client(&env, &token(&mut b, json!(["read", "config_write"])).await);
    // The test gateway has a plain HTTP listener only.
    let plan = c
        .ok(
            Method::POST,
            "/api/v1/domains/plan",
            Some(
                &json!({"domain": "example.com", "canonical": "www", "https": false,
                         "upstream": "u"}),
            ),
        )
        .await
        .expect("plan");
    assert_eq!(plan["valid"], true, "{plan}");
    assert!(plan["changes"].as_array().is_some_and(|c| !c.is_empty()));
    let base = plan["version"].as_i64().expect("version");
    // Nothing applied by planning.
    assert_eq!(env.gw.status().await.routes, 1);
    c.ok(
        Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": plan["document"], "base": base, "note": "domain example.com"})),
    )
    .await
    .expect("apply");
    assert_eq!(env.gw.status().await.routes, 3);

    let addr = env.gw.status().await.listeners[0].address;
    // The alias goes to the canonical name in one hop, path and query kept;
    // forwarded-host headers do not steer the destination.
    let head = raw_get(
        addr,
        "example.com",
        "/shop/item?id=7&x=%2F",
        "X-Forwarded-Host: evil.example\r\n",
    )
    .await;
    // The default status is 308: permanent, method and body kept.
    assert!(head.starts_with("HTTP/1.1 308"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("location: http://www.example.com/shop/item?id=7&x=%2f"),
        "{head}"
    );
    // A host the configuration does not name gets no redirect.
    let head = raw_get(addr, "evil.example", "/", "").await;
    assert!(!head.to_ascii_lowercase().contains("location:"), "{head}");

    // A domain served by another route is refused, not overwritten.
    let e = c
        .ok(
            Method::POST,
            "/api/v1/domains/plan",
            Some(
                &json!({"domain": "a.test", "canonical": "none", "https": false,
                         "upstream": "u"}),
            ),
        )
        .await
        .expect_err("taken");
    assert_eq!(e.status(), Some(400), "{e}");
    // HTTPS planning needs the Certificates permission too.
    let e = c
        .ok(
            Method::POST,
            "/api/v1/domains/plan",
            Some(
                &json!({"domain": "example.org", "canonical": "www", "https": true,
                         "upstream": "u"}),
            ),
        )
        .await
        .expect_err("needs certificates");
    assert_eq!(e.status(), Some(403), "{e}");
}

#[actix_web::test]
async fn the_cli_adds_a_domain_through_the_plan_api() {
    use std::os::unix::fs::PermissionsExt;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-domain");
    let token_file = dir.join("token");
    std::fs::write(
        &token_file,
        token(&mut b, json!(["read", "config_write"])).await,
    )
    .expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let url = format!("http://{}", env.addr);
    let run = |extra: &'static [&'static str]| {
        let (url, token_file) = (url.clone(), token_file.clone());
        tokio::task::spawn_blocking(move || {
            crate::cli_output(
                std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                    .args([
                        "domain",
                        "add",
                        "example.net",
                        "--upstream",
                        "u",
                        "--no-https",
                    ])
                    .args(extra)
                    .arg("--url")
                    .arg(&url)
                    .arg("--token-file")
                    .arg(&token_file)
                    .env_remove("PLOYRIX_GATEWAY_TOKEN"),
            )
        })
    };
    let o = run(&["--dry-run"]).await.expect("join");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("http://www.example.net/"), "{out}");
    assert!(out.contains("dry run"), "{out}");
    assert_eq!(env.gw.status().await.routes, 1, "dry run applies nothing");
    let o = run(&[]).await.expect("join");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("applied"), "{out}");
    assert_eq!(env.gw.status().await.routes, 3);
    // Running it again changes nothing.
    let o = run(&["--json"]).await.expect("join");
    let v: Value = serde_json::from_slice(&o.stdout).expect("json");
    assert_eq!(v["changes"], 0, "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}
