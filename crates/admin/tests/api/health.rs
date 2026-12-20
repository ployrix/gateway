use super::*;

async fn wait_for_action(env: &Env, action: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE action = ?")
                .bind(action)
                .fetch_one(&env.state.store.pool)
                .await
                .expect("audit");
            if count > 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("expected a health audit row");
}

#[actix_web::test]
async fn health_window_reverts_a_broken_route_as_a_new_audited_version() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, current) = b.get("/api/v1/config").await;
    let base = current["version"].as_i64().expect("version");
    let mut body = json!({"base":base, "document":doc("broken.test"),
        "health_rollback":{"window_seconds":0, "min_requests":1, "error_percent":50}});
    assert_eq!(
        b.put("/api/v1/config", body.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.state.store.current_version().await.expect("current"),
        Some(base)
    );
    body["health_rollback"]["window_seconds"] = json!(2);
    let (s, applied) = b.put("/api/v1/config", body).await;
    assert_eq!(s, StatusCode::OK, "{applied}");
    let addr = env.gw.listener_addr("web").await.expect("listener");
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(conn);
    let req = http::Request::builder()
        .uri("/")
        .header("host", "broken.test")
        .body(Full::new(Bytes::new()))
        .expect("request");
    let resp = send.send_request(req).await.expect("response");
    assert!(resp.status().is_server_error(), "{}", resp.status());
    wait_for_action(&env, "config.health_rollback").await;
    assert_eq!(env.gw.snapshot().config.routes[0].hosts, ["a.test"]);
    assert_eq!(
        env.state.store.current_version().await.expect("current"),
        Some(base + 2)
    );
}

#[actix_web::test]
async fn health_window_never_overwrites_a_later_external_change() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, current) = b.get("/api/v1/config").await;
    let body = json!({"base":current["version"], "document":doc("broken.test"),
        "health_rollback":{"window_seconds":1, "min_requests":1, "error_percent":50}});
    let (s, applied) = b.put("/api/v1/config", body).await;
    assert_eq!(s, StatusCode::OK, "{applied}");
    env.gw
        .metrics()
        .route("web", "r")
        .observe(StatusCode::BAD_GATEWAY, 0.01);
    env.gw
        .apply(
            ployrix_gateway_config::GatewayConfig::from_json(
                doc("outside.test").to_string().as_bytes(),
            )
            .expect("doc"),
        )
        .await
        .expect("apply");
    wait_for_action(&env, "config.health_unavailable").await;
    assert_eq!(env.gw.snapshot().config.routes[0].hosts, ["outside.test"]);
}
