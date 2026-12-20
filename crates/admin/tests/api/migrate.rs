//! Migration assistant: another proxy's configuration becomes routes that
//! real traffic follows; what is not converted is reported.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn get(addr: SocketAddr, host: &str, path: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[actix_web::test]
async fn an_nginx_configuration_becomes_working_routes() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let app = super::rollout_e2e::named("app").await;
    let api = super::rollout_e2e::named("api").await;
    let conf = format!(
        r#"
upstream app_servers {{ server {app}; server 127.0.0.1:9 backup; }}
server {{
    listen 80;
    server_name shop.test www.shop.test;
    location / {{ proxy_pass http://app_servers; proxy_set_header Host $host; }}
    location /api/ {{ proxy_pass http://{api}/; add_header X-Imported "yes"; }}
    location = /health {{ return 204; }}
    location ~ \.php$ {{ fastcgi_pass unix:/run/php.sock; }}
}}
server {{ listen 80; server_name old.test; return 301 http://shop.test$request_uri; }}
server {{ listen 80; server_name a.test; location / {{ proxy_pass http://127.0.0.1:9; }} }}
"#
    );
    let (s, plan) = b
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "nginx", "text": conf}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{plan}");
    assert_eq!(plan["valid"], true, "{plan}");
    let report = plan["report"].to_string();
    assert!(report.contains("location ~ \\\\.php$"), "{report}");
    assert!(report.contains("backup"), "{report}");
    // a.test is the harness's own route: reported, not taken.
    assert!(report.contains("already served by route r"), "{report}");
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": plan["document"], "base": plan["version"], "note": "import"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let web = env.gw.listener_addr("web").await.expect("listener");
    let (s, body) = get(web, "www.shop.test", "/").await;
    assert_eq!(s, 200, "{body}");
    assert!(body.ends_with("app"), "{body}");
    let (_, body) = get(web, "shop.test", "/api/orders").await;
    assert!(
        body.ends_with("api") && body.to_ascii_lowercase().contains("x-imported: yes"),
        "{body}"
    );
    assert_eq!(get(web, "shop.test", "/health").await.0, 204);
    let (s, body) = get(web, "old.test", "/a?b=1").await;
    assert_eq!(s, 301, "{body}");
    assert!(
        body.to_ascii_lowercase()
            .contains("location: http://shop.test/a?b=1"),
        "{body}"
    );

    // Importing again changes nothing.
    let (_, again) = b
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "nginx", "text": conf}),
        )
        .await;
    assert_eq!(again["changes"], json!([]), "{again}");

    // Traefik and Caddy JSON plan too; text that is not theirs is refused.
    let traefik = json!({"http": {"routers": {"t": {"rule": "Host(`t.test`)", "service": "s"}},
                                  "services": {"s": {"loadBalancer": {"servers": [{"url": format!("http://{app}")}]}}}}});
    let (s, p) = b
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "traefik", "text": traefik.to_string()}),
        )
        .await;
    assert_eq!((s, &p["valid"]), (StatusCode::OK, &json!(true)), "{p}");
    let caddy = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
        {"match": [{"host": ["c.test"]}], "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": app.to_string()}]}]}]}}}}});
    let (s, p) = b
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "caddy", "text": caddy.to_string()}),
        )
        .await;
    assert_eq!((s, &p["valid"]), (StatusCode::OK, &json!(true)), "{p}");
    let (s, v) = b
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "caddy", "text": "c.test {\n reverse_proxy app:80\n}"}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("caddy adapt"), "{v}");
    let (s, _) = b
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "nginx", "text": "x".repeat(300 * 1024)}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Read tokens may not plan.
    let (_, t) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ro", "scopes": ["read"], "days": 1}),
        )
        .await;
    let mut r = Browser::new(env.addr);
    r.bearer = t["token"].as_str().map(str::to_owned);
    let (s, _) = r
        .post(
            "/api/v1/migrate/plan",
            json!({"source": "nginx", "text": conf}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // The command line: the report, then a dry run.
    let (_, t) = b
        .post(
            "/api/v1/tokens",
            // The targets are on this machine: only an owner's token with
            // `settings` may name them, and a dry run is held to that too.
            json!({"name": "cli", "scopes": ["read", "config_write", "settings"], "days": 1}),
        )
        .await;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("cli-migrate");
    let token_file = dir.join("token");
    std::fs::write(&token_file, t["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let conf_file = dir.join("site.conf");
    std::fs::write(&conf_file, "server { listen 80; server_name cli.test; location / { proxy_pass http://127.0.0.1:9; } if ($x) { set $y 1; } }").expect("conf");
    let url = format!("http://{}", env.addr);
    let o = tokio::task::spawn_blocking(move || {
        crate::cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .args(["migrate", "nginx"])
                .arg(&conf_file)
                .args(["--dry-run", "--url", &url, "--token-file"])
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
    assert!(
        out.contains("1 route(s) and 1 upstream(s) converted"),
        "{out}"
    );
    assert!(out.contains("not converted: if ($x)"), "{out}");
    assert!(
        out.contains("http://cli.test/ → upstream import-127-0-0-1-9"),
        "{out}"
    );
    assert!(out.contains("dry run"), "{out}");
}

#[actix_web::test]
async fn documents_larger_than_64_kib_are_applied() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let mut d = doc("a.test");
    let routes: Vec<Value> = (0..600)
        .map(|i| {
            json!({"id": format!("bulk-{i}"), "tenant": "t", "listeners": ["web"],
                   "hosts": [format!("site-{i}.bulk.test")],
                   "action": {"type": "forward", "upstream": "u"}})
        })
        .collect();
    d["routes"] = Value::Array(routes);
    assert!(d.to_string().len() > 64 * 1024);
    let (s, v) = b.post("/api/v1/config/validate", d.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, cur) = b.get("/api/v1/config").await;
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": d, "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Without a session: refused before the body is read.
    let mut anon = Browser::new(env.addr);
    let (s, _) = anon.put("/api/v1/config", json!({"document": d})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A viewer may still check a document; nobody sends more than 16 MiB.
    let mut viewer = member(
        &env,
        "docs-viewer@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    viewer.me().await;
    let (s, v) = viewer.post("/api/v1/config/validate", d.clone()).await;
    assert_eq!((s, &v["valid"]), (StatusCode::OK, &json!(true)), "{v}");
    let (s, _) = viewer.put("/api/v1/config", json!({"document": d})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let huge = json!({"document": {"pad": "x".repeat(17 << 20)}});
    let (s, v) = b.put("/api/v1/config", huge).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
}

/// Sends only the headers of a large POST and reads the answer: the panel
/// must refuse an unauthenticated caller without waiting for the body.
async fn headers_only(addr: SocketAddr, path: &str) -> u16 {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 500000\r\n\r\n{{\"source\":\"nginx\",\"text\":\""
        )
        .as_bytes(),
    )
    .await
    .expect("send");
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("answered without waiting for the body")
        .expect("read");
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    text.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[actix_web::test]
async fn large_bodies_are_read_only_for_authorized_callers() {
    let env = start().await;
    for path in [
        "/api/v1/migrate/plan",
        "/api/v1/certificates/import",
        "/api/v1/error-pages/preview",
        "/api/v1/config/validate",
    ] {
        assert_eq!(headers_only(env.addr, path).await, 401, "{path}");
    }
}
