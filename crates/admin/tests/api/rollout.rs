//! Canary rollout: planned weights reach real traffic; promote and abort.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A backend that answers every request with its name.
pub(crate) async fn named(name: &'static str) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let body = name.as_bytes();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body).await;
            });
        }
    });
    addr
}

async fn body_of(addr: SocketAddr) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    let text = String::from_utf8_lossy(&out).into_owned();
    text.rsplit("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// How many of `n` requests reached the canary.
async fn canary_hits(env: &Env, n: usize) -> usize {
    let web = env.gw.listener_addr("web").await.expect("listener");
    let mut hits = 0;
    for _ in 0..n {
        if body_of(web).await == "canary" {
            hits += 1;
        }
    }
    hits
}

async fn step(b: &mut Browser, canary: &str, percent: u8) -> Value {
    let (s, plan) = b
        .post(
            "/api/v1/rollouts/plan",
            json!({"upstream": "u", "canary": [canary], "percent": percent}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{plan}");
    assert_eq!(plan["valid"], true, "{plan}");
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": plan["document"], "base": plan["version"], "note": format!("canary {percent}")}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    plan
}

#[actix_web::test]
async fn a_canary_takes_its_share_of_real_traffic() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let stable = named("stable").await;
    let canary = named("canary").await.to_string();
    let mut d = doc("a.test");
    d["upstreams"][0]["targets"] = json!([{"address": stable.to_string()}]);
    let (_, cur) = b.get("/api/v1/config").await;
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": d, "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(canary_hits(&env, 10).await, 0);

    // 25 %, which a target that was just added reaches within half a
    // minute: never more, and some from the first moment.
    let plan = step(&mut b, &canary, 25).await;
    assert_eq!(plan["share"], 25.0, "{plan}");
    assert!(
        plan["notes"].to_string().contains("added to upstream u"),
        "{plan}"
    );
    assert!(
        plan["notes"].to_string().contains("no health check"),
        "{plan}"
    );
    assert!(
        plan["notes"].to_string().contains("within 30 seconds"),
        "{plan}"
    );
    let hits = canary_hits(&env, 200).await;
    assert!((1..=50).contains(&hits), "{hits} of 200");

    step(&mut b, &canary, 50).await;
    let hits = canary_hits(&env, 200).await;
    assert!((1..=100).contains(&hits), "{hits} of 200");

    // Abort: only the stable target is left.
    let (s, plan) = b
        .post(
            "/api/v1/rollouts/plan",
            json!({"upstream": "u", "canary": [canary], "percent": 0}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        plan["document"]["upstreams"][0]["targets"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    // Promote: only the canary is left.
    step(&mut b, &canary, 100).await;
    assert_eq!(canary_hits(&env, 10).await, 10);

    // Refusals; read-only tokens may not plan.
    let (s, v) = b
        .post(
            "/api/v1/rollouts/plan",
            json!({"upstream": "nope", "canary": ["a:1"], "percent": 5}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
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
            "/api/v1/rollouts/plan",
            json!({"upstream": "u", "canary": ["a:1"], "percent": 5}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // The audit names each step.
    let (_, a) = b.get("/api/v1/audit?limit=20").await;
    assert!(a.to_string().contains("canary 25"), "{a}");

    // The command line: a dry run plans only; a missing --canary is a usage error.
    let (_, t) = b
        .post(
            "/api/v1/tokens",
            // The targets are on this machine: only an owner's token with
            // `settings` may name them, and a dry run is held to that too.
            json!({"name": "cli", "scopes": ["read", "config_write", "settings"], "days": 1}),
        )
        .await;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("cli-rollout");
    let token_file = dir.join("token");
    std::fs::write(&token_file, t["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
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
    let stable_addr = stable.to_string();
    let o = run(vec![
        "rollout".into(),
        "set".into(),
        "u".into(),
        "20%".into(),
        "--canary".into(),
        stable_addr.clone(),
        "--dry-run".into(),
    ])
    .await
    .expect("join");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        out.contains("canary share 20%") && out.contains("dry run"),
        "{out}"
    );
    assert_eq!(canary_hits(&env, 4).await, 4, "a dry run changes nothing");
    let o = run(vec!["rollout".into(), "promote".into(), "u".into()])
        .await
        .expect("join");
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = run(vec![
        "rollout".into(),
        "set".into(),
        "u".into(),
        "150".into(),
        "--canary".into(),
        stable_addr,
    ])
    .await
    .expect("join");
    assert_eq!(o.status.code(), Some(2));
}
