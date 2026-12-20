//! Application presets through the management API against a real gateway:
//! planned on the running version, applied with `base`, served.

use super::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

async fn get(addr: SocketAddr, host: &str, path: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[actix_web::test]
async fn a_single_page_app_preset_is_planned_applied_and_served() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "presets", "scopes": ["read", "config_write", "settings"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let c = ployrix_gateway_admin::client::Client::new(&ployrix_gateway_admin::client::Target {
        url: format!("http://{}", env.addr),
        token: zeroize::Zeroizing::new(v["token"].as_str().expect("token").to_owned()),
        ca_file: None,
    })
    .expect("client");

    let root = tmpdir("spa");
    std::fs::write(root.join("index.html"), "<p>app shell</p>").expect("index");
    let plan = c
        .ok(
            Method::POST,
            "/api/v1/presets/plan",
            Some(&json!({"route": "r", "app": "spa", "root": root})),
        )
        .await
        .expect("plan");
    assert_eq!(plan["valid"], true, "{plan}");
    assert!(plan["notes"].to_string().contains("index.html"), "{plan}");
    let addr = env.gw.status().await.listeners[0].address;
    // Planning applies nothing: still proxied to the dead upstream.
    assert!(
        !get(addr, "a.test", "/settings/profile")
            .await
            .contains("app shell")
    );

    c.ok(
        Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": plan["document"], "base": plan["version"], "note": "spa"})),
    )
    .await
    .expect("apply");
    // A client-side route answers the app shell.
    let page = get(addr, "a.test", "/settings/profile").await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(page.contains("app shell"), "{page}");

    let e = c
        .ok(
            Method::POST,
            "/api/v1/presets/plan",
            Some(&json!({"route": "r", "app": "wordpress", "root": "/srv"})),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400), "{e}");
    assert!(e.to_string().contains("PHP-FPM"), "{e}");
}
