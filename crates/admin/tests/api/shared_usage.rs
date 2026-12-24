//! Rate limits and quotas count over the primary gateway and its nodes
//! together, without a setting (ADR G0020).

use super::nodes_e2e::node;
use super::*;
use std::time::Duration;

const KEY: &str =
    "pgk_00000000000000aa_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// A route limited by address and one with a consumer's quota; the
/// application is not there, so what passes is answered 502 or 503.
fn limited() -> Value {
    let digest = ring::digest::digest(&ring::digest::SHA256, KEY.as_bytes());
    let mut d = doc("a.test");
    d["routes"][0]["middlewares"] =
        json!({"rate_limit": {"average": 6, "burst": 6, "period_seconds": 60}});
    d["routes"].as_array_mut().expect("routes").push(json!({
        "id": "api", "tenant": "t", "listeners": ["web"], "hosts": ["api.test"],
        "middlewares": {"api_key": {}},
        "action": {"type": "forward", "upstream": "u"}
    }));
    d["api_gateway"] = json!({"consumers": [{"id": "acme", "name": "Acme", "quota": {"per_month": 10},
        "api_keys": [{"id": "00000000000000aa", "hash": format!("sha256:{}", hex::encode(digest))}]}]});
    d
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// How many of `n` requests for `host` get past the gateway's checks.
async fn passed(gw: &Gateway, host: &str, n: usize) -> usize {
    let addr = gw.listener_addr("web").await.expect("listener");
    let mut passed = 0;
    for _ in 0..n {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let req = http::Request::get("/")
            .header("host", host)
            .header("x-api-key", KEY)
            .body(Full::new(Bytes::new()))
            .expect("req");
        let status = send.send_request(req).await.expect("answer").status();
        passed += usize::from(status != StatusCode::TOO_MANY_REQUESTS);
    }
    passed
}

async fn eventually(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not within 10 s: {what}");
}

#[actix_web::test]
async fn limits_and_quotas_count_over_all_gateways() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (gw_b, addr_b, token_b) = node("shared-b").await;
    let token_b = token_b.to_str().expect("utf-8").to_owned();
    env.state
        .store
        .put_node("b-edge", &addr_b.to_string(), &token_b)
        .await
        .expect("node");
    let tick = Duration::from_millis(100);
    let task = tokio::spawn(ployrix_gateway_admin::shared_usage::run(
        env.state.clone(),
        tick,
        tick,
    ));

    // Nothing to count: nothing is exchanged and nothing is said about it.
    let put = async |b: &mut Browser, d: Value| {
        let (_, cur) = b.get("/api/v1/config").await;
        let (s, v) = b
            .put(
                "/api/v1/config",
                json!({"document": d, "base": cur["version"]}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    };
    put(&mut b, doc("a.test")).await;
    tokio::time::sleep(tick * 4).await;
    assert_eq!(gw_b.usage_shared_since(), None);
    let (_, n) = b.get("/api/v1/nodes").await;
    assert!(n["nodes"][0].get("limits").is_none(), "{n}");

    put(&mut b, limited()).await;
    eventually("counts are exchanged", async || {
        env.gw.usage_shared_since().is_some() && gw_b.usage_shared_since().is_some()
    })
    .await;
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(n["nodes"][0]["limits"], json!({"shared": true}), "{n}");

    // The address used its burst up on one gateway: the other refuses it.
    assert_eq!(passed(&env.gw, "a.test", 8).await, 6);
    tokio::time::sleep(tick * 5).await;
    assert_eq!(passed(&gw_b, "a.test", 5).await, 0);

    // The consumer's quota of ten, over both.
    assert_eq!(passed(&env.gw, "api.test", 6).await, 6);
    eventually("the node knows of six", async || {
        gw_b.api_shared().quotas.used("c:acme", now_unix())[3] == 6
    })
    .await;
    assert_eq!(passed(&gw_b, "api.test", 9).await, 4);
    eventually("the primary knows of ten", async || {
        env.gw.api_shared().quotas.used("c:acme", now_unix())[3] == 10
    })
    .await;
    assert_eq!(passed(&env.gw, "api.test", 3).await, 0);

    // The panel starts again: it learns the sum, a node added then too.
    task.abort();
    let (gw_c, addr_c, token_c) = node("shared-c").await;
    env.state
        .store
        .put_node(
            "c-edge",
            &addr_c.to_string(),
            token_c.to_str().expect("utf-8"),
        )
        .await
        .expect("node");
    let (s, _) = b.post("/api/v1/nodes/sync", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let task = tokio::spawn(ployrix_gateway_admin::shared_usage::run(
        env.state.clone(),
        tick,
        tick,
    ));
    eventually("the new node knows of ten", async || {
        gw_c.api_shared().quotas.used("c:acme", now_unix())[3] == 10
    })
    .await;
    assert_eq!(passed(&gw_c, "api.test", 2).await, 0);

    // A node that cannot be reached says so, and the others go on.
    env.state
        .store
        .put_node("c-edge", "127.0.0.1:9", &token_b)
        .await
        .expect("node");
    eventually("the problem is shown", async || {
        let (_, n) = b.get("/api/v1/nodes").await;
        n["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .any(|n| n["name"] == "c-edge" && n["limits"]["shared"] == false)
            && n["nodes"][0]["limits"]["shared"] == true
    })
    .await;
    task.abort();
}

/// The exchange takes the token like everything else of the admin API, and
/// refuses what is not its message.
#[actix_web::test]
async fn the_exchange_needs_the_token_and_a_message() {
    let (_gw, addr, token) = node("shared-x").await;
    let call = async |auth: Option<&str>, body: &str| {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let mut req = http::Request::post("/shared-usage").header("host", "localhost");
        if let Some(t) = auth {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let req = req
            .body(Full::new(Bytes::from(body.to_owned())))
            .expect("req");
        send.send_request(req).await.expect("answer").status()
    };
    let token = std::fs::read_to_string(token).expect("token");
    let good = r#"{"panel":"p","over_ms":1000}"#;
    assert_eq!(call(None, good).await, StatusCode::UNAUTHORIZED);
    assert_eq!(call(Some("wrong"), good).await, StatusCode::UNAUTHORIZED);
    assert_eq!(call(Some(&token), good).await, StatusCode::OK);
    for bad in [
        "",
        "[]",
        r#"{"panel":"","over_ms":1}"#,
        r#"{"panel":"p","over_ms":-1}"#,
        r#"{"panel":"p","over_ms":1,"quotas":[["s",1,[1,2,3]]]}"#,
    ] {
        assert_eq!(
            call(Some(&token), bad).await,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    // The largest numbers are no panic.
    let max = u64::MAX;
    let big = format!(
        r#"{{"panel":"q","over_ms":{0},"quotas":[["c:a",{max},[{max},{max},{max},{max}]]],"rates":[["t\u0000r","192.0.2.1",{0}]]}}"#,
        u32::MAX
    );
    assert_eq!(call(Some(&token), &big).await, StatusCode::OK);
}
