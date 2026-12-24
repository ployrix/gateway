//! Alerts: a problem is told by mail and to the webhook without anyone
//! asking, and who is told is an owner's to decide.

use super::*;
use std::time::Duration;

/// A webhook on loopback: the path it was asked for and the body.
async fn hook() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<(String, Value)>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!(
        "http://{}/hook/secret-part?key=1",
        l.local_addr().expect("addr")
    );
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut got = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let n = s.read(&mut buf).await.unwrap_or(0);
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n")
                    && let Ok(v) = serde_json::from_str(body)
                {
                    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                    let _ = tx.send((path, v));
                    break;
                }
                if n == 0 {
                    break;
                }
            }
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                .await;
        }
    });
    (url, rx)
}

/// The document with an application whose health check fails at once.
fn failing(port: u16) -> Value {
    let mut d = doc("a.test");
    d["upstreams"][0]["targets"][0]["address"] = json!(format!("127.0.0.1:{port}"));
    d["upstreams"][0]["health_check"] = json!({"path": "/", "interval_ms": 1000, "timeout_ms": 500,
        "healthy_threshold": 1, "unhealthy_threshold": 1});
    d
}

async fn apply(env: &Env, d: &Value) {
    env.gw
        .apply(
            ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
                .expect("doc"),
        )
        .await
        .expect("apply");
}

#[actix_web::test]
async fn a_dead_application_is_told_by_mail_and_webhook_without_settings_of_its_own() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, v) = b.get("/api/v1/alerts").await;
    assert_eq!(v["enabled"], true, "on without being asked for: {v}");
    assert_eq!(v["told"], false, "and says that nobody hears of it: {v}");

    let (port, mut mails) = mail_sink().await;
    let (s, v) = b
        .put(
            "/api/v1/settings/email",
            json!({"host": "127.0.0.1", "port": port, "security": "none", "username": "",
                "from": "gw@example.com"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (url, mut hooked) = hook().await;
    let (s, v) = b
        .put(
            "/api/v1/settings/alerts",
            // The disk of the machine the test runs on is not its business.
            json!({"muted": ["disk"], "webhook": {"format": "json", "url": url}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // A port nothing listens on, held so that nobody else gets it.
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let dead = held.local_addr().expect("addr").port();
    apply(&env, &failing(dead)).await;
    let watching = actix_web::rt::spawn(ployrix_gateway_admin::alerts::run(
        env.state.clone(),
        Duration::from_millis(200),
    ));
    let mail = next_mail(&mut mails, 30_000).await.expect("a mail");
    assert!(
        mail.contains("CRITICAL: No server of \"u\" answers")
            && mail.contains("/#/settings/alerts"),
        "{mail}"
    );
    let (path, v) = tokio::time::timeout(Duration::from_secs(10), hooked.recv())
        .await
        .expect("in time")
        .expect("a call");
    assert_eq!(path, "/hook/secret-part?key=1");
    assert_eq!(v["alerts"][0]["kind"], "targets", "{v}");
    let (_, v) = b.get("/api/v1/alerts").await;
    assert_eq!(v["open"][0]["critical"], true, "{v}");
    assert_eq!(v["told"], true, "{v}");
    // Told once, however often it is seen.
    assert_eq!(next_mail(&mut mails, 1500).await, None);

    // The application is back: the alert ends by itself.
    let mut fixed = failing(dead);
    fixed["upstreams"][0]
        .as_object_mut()
        .expect("upstream")
        .remove("health_check");
    apply(&env, &fixed).await;
    let mut v = Value::Null;
    for _ in 0..100 {
        v = b.get("/api/v1/alerts").await.1;
        if v["open"].as_array().is_some_and(Vec::is_empty) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(v["open"], json!([]), "{v}");
    assert_eq!(v["ended"][0]["kind"], "targets", "{v}");
    watching.abort();
}

#[actix_web::test]
async fn only_an_owner_decides_who_is_told_and_nobody_reads_the_webhooks_url() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let (url, mut hooked) = hook().await;
    // Without a URL there is nothing to send to.
    let (s, v) = o
        .put(
            "/api/v1/settings/alerts",
            json!({"webhook": {"format": "slack"}}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = o.post("/api/v1/settings/alerts/test", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "nobody to tell: {v}");
    let set = json!({"recipients": ["ops@example.com"], "muted": ["disk"],
        "webhook": {"format": "slack", "url": url}});
    let (s, v) = o.put("/api/v1/settings/alerts", set.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut adm = member(
        &env,
        "adm@example.com",
        ployrix_gateway_admin::rbac::Role::Administrator,
    )
    .await;
    for b in [&mut o, &mut adm] {
        let (s, v) = b.get("/api/v1/settings/alerts").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["webhook_host"], "127.0.0.1", "{v}");
        assert_eq!(v["sent_to"], json!(["ops@example.com"]), "{v}");
        assert!(!v.to_string().contains("secret-part"), "{v}");
    }
    let (s, v) = adm.put("/api/v1/settings/alerts", set).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = adm.post("/api/v1/settings/alerts/test", json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // The URL is kept when the rest changes, and the test goes there.
    let (s, v) = o
        .put(
            "/api/v1/settings/alerts",
            json!({"webhook": {"format": "discord"}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = o.post("/api/v1/settings/alerts/test", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["webhook"]["sent"], true, "{v}");
    let (path, body) = hooked.recv().await.expect("a call");
    assert_eq!(path, "/hook/secret-part?key=1");
    assert!(
        body["content"]
            .as_str()
            .expect("text")
            .contains("Test of the alerts"),
        "{body}"
    );
    // Its URL is in no audit entry and not in the database in clear.
    let (_, v) = o.get("/api/v1/audit").await;
    assert!(!v.to_string().contains("secret-part"), "{v}");
    let row: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'alerts_webhook'")
        .fetch_one(&env.state.store.pool)
        .await
        .expect("sealed");
    assert!(!row.contains("secret-part"), "{row}");
}
