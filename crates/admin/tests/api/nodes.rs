//! Further gateway nodes: each applied version reaches them one at a time;
//! drift is visible and synced; nodes off this host are refused.

use super::*;
use std::os::unix::fs::PermissionsExt as _;

/// Another real gateway with its admin API on loopback; its token file.
pub(super) async fn node(tag: &str) -> (Arc<Gateway>, SocketAddr, PathBuf) {
    let gw = Gateway::new(Some(tmpdir(&format!("{tag}-state"))));
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc("node.test").to_string().as_bytes())
            .expect("doc"),
    )
    .await
    .expect("apply");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(GW_TOKEN).expect("token")),
    ));
    let token = tmpdir(&format!("{tag}-token")).join("token");
    std::fs::write(&token, GW_TOKEN).expect("token");
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    (gw, addr, token)
}

async fn host_cmd(env: &Env, args: &[&str]) -> std::process::Output {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let dir = env.store_dir.clone();
    tokio::task::spawn_blocking(move || {
        crate::cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .args(&args)
                .arg("--data-dir")
                .arg(&dir),
        )
    })
    .await
    .expect("join")
}

async fn revision(gw: &Gateway) -> Option<String> {
    gw.status().await.revision
}

#[actix_web::test]
async fn versions_roll_out_to_nodes_and_drift_is_synced() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (gw_b, addr_b, token_b) = node("node-b").await;
    let (_gw_c, addr_c, token_c) = node("node-c").await;

    // Added on the host; checked first; off-host addresses refused.
    let o = host_cmd(
        &env,
        &[
            "node",
            "add",
            "b-edge",
            "--address",
            &addr_b.to_string(),
            "--gateway-token-file",
            token_b.to_str().expect("utf-8"),
        ],
    )
    .await;
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = host_cmd(
        &env,
        &[
            "node",
            "add",
            "far",
            "--address",
            "10.0.0.2:9901",
            "--gateway-token-file",
            token_b.to_str().expect("utf-8"),
        ],
    )
    .await;
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("loopback only"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = host_cmd(
        &env,
        &[
            "node",
            "add",
            "dead",
            "--address",
            "127.0.0.1:9",
            "--gateway-token-file",
            token_b.to_str().expect("utf-8"),
        ],
    )
    .await;
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("did not answer"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // A first version: the node takes it after the primary.
    let (_, cur) = b.get("/api/v1/config").await;
    let mut d = doc("one.test");
    d["routes"][0]["id"] = json!("one");
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": d, "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let want = format!("admin-{}", v["version"]);
    assert_eq!(revision(&gw_b).await.as_deref(), Some(want.as_str()));
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(n["nodes"][0]["in_sync"], true, "{n}");

    // A node added later drifts until synced.
    let o = host_cmd(
        &env,
        &[
            "node",
            "add",
            "c-edge",
            "--address",
            &addr_c.to_string(),
            "--gateway-token-file",
            token_c.to_str().expect("utf-8"),
        ],
    )
    .await;
    assert!(o.status.success());
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(
        (&n["nodes"][1]["name"], &n["nodes"][1]["in_sync"]),
        (&json!("c-edge"), &json!(false)),
        "{n}"
    );
    let mut viewer = member(
        &env,
        "nodes-viewer@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    viewer.me().await;
    let (s, v) = viewer.get("/api/v1/nodes").await;
    assert_eq!(s, StatusCode::OK);
    // Where this server's admin APIs are is for owners.
    assert_eq!(v["nodes"][0]["address"], "on this server", "{v}");
    assert_eq!(v["nodes"][0]["in_sync"], n["nodes"][0]["in_sync"], "{v}");
    let at = n["nodes"][0]["address"].as_str().expect("address");
    assert!(
        at.starts_with("127.0.0.1:") && !v.to_string().contains(at),
        "{v}"
    );
    let (s, _) = viewer.post("/api/v1/nodes/sync", json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Nor in what is said about one that does not answer.
    let mut operator = member(
        &env,
        "nodes-operator@example.com",
        ployrix_gateway_admin::rbac::Role::Operator,
    )
    .await;
    operator.me().await;
    let place = tmpdir("no-node").join("admin.sock").display().to_string();
    let store = &env.state.store;
    let (gone, token) = (format!("unix:{place}"), token_c.display().to_string());
    assert!(store.put_node("a-gone", &gone, &token).await.expect("node"));
    let (_, seen) = viewer.get("/api/v1/nodes").await;
    let (s, steps) = operator.post("/api/v1/nodes/sync", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{steps}");
    let (_, all) = b.get("/api/v1/nodes").await;
    let why = steps["steps"][0]["error"].as_str().unwrap_or_default();
    assert!(why.contains("on the server"), "{steps}");
    for said in [&seen, &steps] {
        assert!(!said.to_string().contains(&place), "{said}");
    }
    assert!(all.to_string().contains(&place), "{all}");
    assert!(store.delete_node("a-gone").await.expect("deleted"));
    let (s, v) = b.post("/api/v1/nodes/sync", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["steps"],
        json!([{"name": "b-edge", "outcome": "in_sync", "error": null, "attempts": 1},
                                  {"name": "c-edge", "outcome": "applied", "error": null, "attempts": 1}]),
        "{v}"
    );

    // A node that fails stops the rollout; the ones after it are not tried.
    let mut s_b = env.state.store.nodes().await.expect("nodes");
    s_b.retain(|n| n.name == "b-edge");
    env.state
        .store
        .put_node("b-edge", "127.0.0.1:9", &s_b[0].token_file)
        .await
        .expect("put");
    let mut d2 = d.clone();
    d2["routes"][0]["hosts"] = json!(["two.test"]);
    let base = v_version(&mut b).await;
    let (s, v) = b
        .put("/api/v1/config", json!({"document": d2, "base": base}))
        .await;
    assert_eq!(s, StatusCode::OK, "the primary took it: {v}");
    let (_, a) = b.get("/api/v1/audit?limit=5").await;
    let steps = a.to_string();
    assert!(
        steps.contains("\\\"failed\\\"") || steps.contains("\"failed\""),
        "{a}"
    );
    assert!(steps.contains("not_tried"), "{a}");

    // Fixed: the sync brings both back.
    env.state
        .store
        .put_node("b-edge", &addr_b.to_string(), &s_b[0].token_file)
        .await
        .expect("put");
    let (_, v) = b.post("/api/v1/nodes/sync", json!({})).await;
    assert!(
        v["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .all(|s| s["outcome"] == "applied"),
        "{v}"
    );
    let (_, n) = b.get("/api/v1/nodes").await;
    assert!(
        n["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .all(|n| n["in_sync"] == true),
        "{n}"
    );

    // Removed on the host; the node keeps serving.
    let o = host_cmd(&env, &["node", "remove", "c-edge"]).await;
    assert!(o.status.success());
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(n["nodes"].as_array().map(Vec::len), Some(1));
}

async fn v_version(b: &mut Browser) -> Value {
    b.get("/api/v1/config").await.1["version"].clone()
}

/// A remote node: invited by an admin, enrolled with its own key over
/// plain HTTP (nothing secret crosses), fed over mutual TLS, renewed, and
/// revoked by removal.
#[actix_web::test]
async fn remote_nodes_enroll_over_mutual_tls_renew_and_are_revoked() {
    use ployrix_gateway::admin_tls::{AdminTls, AdminTlsFiles};
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let panel = format!("http://{}/", env.addr);
    let dir = tmpdir("remote-node").join("node");

    // Only admins invite; the code is shown once, never listed.
    let mut viewer = member(
        &env,
        "remote-viewer@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    viewer.me().await;
    let (s, _) = viewer
        .post(
            "/api/v1/nodes/invites",
            json!({"name": "edge-r", "address": addr.to_string()}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = b
        .post(
            "/api/v1/nodes/invites",
            json!({"name": "Edge_R", "address": addr.to_string()}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "remote names are DNS labels: {v}"
    );
    let (s, v) = b
        .post(
            "/api/v1/nodes/invites",
            json!({"name": "edge-r", "address": addr.to_string()}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let code = v["code"].as_str().expect("code").to_owned();
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(n["invites"][0]["name"], "edge-r", "{n}");
    let mut viewer = member(
        &env,
        "nodes-view@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    let (_, seen) = viewer.get("/api/v1/nodes").await;
    assert_eq!(seen["invites"], json!([]), "{seen}");
    assert!(
        !n.to_string().contains(&code[7..]),
        "the code is never listed"
    );

    // A forged invite (right name, wrong secret) is refused and nothing
    // is written; the real one works once.
    let forged = format!("edge-r.{}", "A".repeat(43));
    let e = ployrix_gateway_admin::enroll::enroll(&panel, &forged, &dir, None)
        .await
        .expect_err("forged");
    assert!(e.contains("403"), "{e}");
    assert!(!dir.join("admin-tls.crt").exists());
    let r = ployrix_gateway_admin::enroll::enroll(&panel, &code, &dir, None)
        .await
        .expect("enroll");
    let e = ployrix_gateway_admin::enroll::enroll(&panel, &code, &tmpdir("again"), None)
        .await
        .expect_err("single use");
    assert!(e.contains("403"), "{e}");
    for (f, mode) in [
        ("admin-tls.key", 0o600),
        ("admin-token", 0o600),
        ("renew.secret", 0o600),
        ("admin-tls.crt", 0o644),
    ] {
        let m = std::fs::metadata(dir.join(f)).expect(f);
        assert_eq!(m.permissions().mode() & 0o777, mode, "{f}");
    }
    assert!(r.flags().contains("--admin-client-ca"));

    // The node's gateway serves its admin API over mutual TLS only.
    let gw = Gateway::new(Some(tmpdir("remote-node-state")));
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc("remote.test").to_string().as_bytes())
            .expect("doc"),
    )
    .await
    .expect("apply");
    let token = std::fs::read_to_string(dir.join("admin-token")).expect("token");
    let tls = std::sync::Arc::new(
        AdminTls::load(AdminTlsFiles {
            cert: dir.join("admin-tls.crt"),
            key: dir.join("admin-tls.key"),
            client_ca: dir.join("client-ca.crt"),
        })
        .expect("tls"),
    );
    tokio::spawn(ployrix_gateway::admin_tls::serve(
        l,
        tls,
        gw.clone(),
        Some(AdminToken::new(&token).expect("token")),
    ));
    // Without a client certificate (plain HTTP here) nothing answers.
    let plain_token = tmpdir("remote-plain").join("t");
    std::fs::write(&plain_token, &token).expect("write");
    std::fs::set_permissions(&plain_token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let plain = ployrix_gateway_admin::gateway::GatewayApi::new(addr, plain_token).expect("api");
    assert!(
        !plain
            .get("/status")
            .await
            .is_ok_and(|a| a.status.is_success()),
        "the mTLS port must not answer plain HTTP"
    );

    // An applied version reaches the remote node, with its sequence and digest.
    let (_, cur) = b.get("/api/v1/config").await;
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": doc("remote-one.test"), "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let st = gw.status().await;
    assert_eq!(st.revision, Some(format!("admin-{}", v["version"])));
    assert_eq!(st.sequence, v["version"].as_u64());
    assert!(
        st.config_digest
            .as_deref()
            .is_some_and(|d| d.starts_with("sha256:"))
    );
    let (_, n) = b.get("/api/v1/nodes").await;
    let node = &n["nodes"][0];
    assert_eq!(
        (&node["kind"], &node["in_sync"], &node["reachable"]),
        (&json!("remote"), &json!(true), &json!(true)),
        "{n}"
    );
    assert!(
        node["cert_not_after"].as_i64().unwrap_or(0) > 80 * 86_400,
        "{n}"
    );
    assert!(!n.to_string().contains("token"), "{n}");

    // An older sequence and a body that does not match its digest are refused.
    let stored = env
        .state
        .store
        .node("edge-r")
        .await
        .expect("db")
        .expect("node");
    let api = ployrix_gateway_admin::nodes::api(&env.state.store, &stored)
        .await
        .expect("api");
    let body = serde_json::to_vec(&doc("stale.test")).expect("json");
    let g = st.generation.to_string();
    let a = api
        .call_with(
            http::Method::PUT,
            "/config",
            Some(body.clone()),
            &[
                ("x-expected-generation", g.clone()),
                ("x-config-sequence", "1".into()),
            ],
        )
        .await
        .expect("put");
    assert_eq!(a.status, StatusCode::CONFLICT, "{}", a.text());
    assert!(a.text().contains("sequence"), "{}", a.text());
    let a = api
        .call_with(
            http::Method::PUT,
            "/config",
            Some(body),
            &[("x-config-digest", "sha256:00".into())],
        )
        .await
        .expect("put");
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    assert_eq!(
        gw.status().await.generation,
        st.generation,
        "nothing applied"
    );

    // Renewal: a new key and certificate; the gateway uses them for new
    // connections and the panel accepts the new one.
    let before = std::fs::read_to_string(dir.join("admin-tls.crt")).expect("cert");
    ployrix_gateway_admin::enroll::renew(&dir, None)
        .await
        .expect("renew");
    assert_ne!(
        std::fs::read_to_string(dir.join("admin-tls.crt")).expect("cert"),
        before
    );
    let (_, v) = b.post("/api/v1/nodes/sync", json!({})).await;
    assert_eq!(v["steps"][0]["outcome"], "in_sync", "{v}");

    // Removal revokes: the panel no longer reaches it, renewal is refused,
    // and the node keeps serving its last configuration.
    let (s, _, _) = viewer
        .call(Method::DELETE, "/api/v1/nodes/edge-r", None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = b.call(Method::DELETE, "/api/v1/nodes/edge-r", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let revoked: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM node_revoked WHERE name = 'edge-r'")
            .fetch_one(&env.state.store.pool)
            .await
            .expect("count");
    assert_eq!(revoked, 2, "current and previous certificates");
    let e = ployrix_gateway_admin::enroll::renew(&dir, None)
        .await
        .expect_err("revoked");
    assert!(e.contains("403"), "{e}");
    assert_eq!(
        gw.status().await.generation,
        st.generation,
        "the node keeps its last configuration"
    );
    // A client pinned to the certificate before the renewal is refused:
    // the panel accepts only the serials it issued last.
    let e = api
        .get("/status")
        .await
        .expect_err("pinned to the old serial");
    assert!(e.contains("revoked or replaced"), "{e}");
}

/// An invite is used up by the enrollment it grants, not by wrong
/// guesses: someone who knows a node's name cannot take its invite away.
/// A renewal request is good once: sent again it issues nothing and
/// revokes nothing.
#[actix_web::test]
async fn an_invite_survives_wrong_proofs_and_a_renewal_is_good_once() {
    use ployrix_gateway_admin::nodes::{EnrollError, request_parts};
    use ployrix_gateway_admin::pki;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let store = &env.state.store;
    let (s, v) = b
        .post(
            "/api/v1/nodes/invites",
            json!({"name": "edge-k", "address": "203.0.113.20:9901"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let code = v["code"].as_str().expect("code").to_owned();

    // More wrong proofs than an invite used to survive.
    let (_, csr) = pki::node_request("edge-k").expect("request");
    for i in 0..8 {
        let nonce = format!("wrong-proof-nonce-{i:02}-0123456789");
        let e = store
            .enroll_node("edge-k", &nonce, &csr, &"0".repeat(64))
            .await
            .expect_err("a wrong proof");
        assert!(matches!(e, EnrollError::Denied), "{e}");
    }
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(
        n["invites"][0]["name"], "edge-k",
        "the invite is still there: {n}"
    );

    // The holder of the code enrolls; then the invite is gone.
    let panel = format!("http://{}/", env.addr);
    let dir = tmpdir("node-k").join("node");
    ployrix_gateway_admin::enroll::enroll(&panel, &code, &dir, None)
        .await
        .expect("the real invite still works");
    let e = ployrix_gateway_admin::enroll::enroll(&panel, &code, &tmpdir("node-k2"), None)
        .await
        .expect_err("single use");
    assert!(e.contains("403"), "{e}");

    // A renewal as the node sends it, kept by someone on the path.
    let secret = hex::decode(
        std::fs::read_to_string(dir.join("renew.secret"))
            .expect("secret")
            .trim(),
    )
    .expect("hex");
    let (_, csr) = pki::node_request("edge-k").expect("request");
    let nonce = "a-renewal-nonce-0123456789abcdef";
    let proof = hex::encode(pki::mac(
        &secret,
        &request_parts("renew", "edge-k", nonce, &csr),
    ));
    let serials = || async {
        let n = store.node("edge-k").await.expect("db").expect("node");
        (n.cert_serial, n.prev_serial)
    };
    let enrolled = serials().await;
    store
        .renew_node("edge-k", nonce, &csr, &proof)
        .await
        .expect("the first time");
    let renewed = serials().await;
    assert_ne!(renewed.0, enrolled.0);
    assert_eq!(
        renewed.1, enrolled.0,
        "the previous certificate is still accepted"
    );
    for _ in 0..3 {
        let e = store
            .renew_node("edge-k", nonce, &csr, &proof)
            .await
            .expect_err("the same request again");
        assert!(matches!(e, EnrollError::Denied), "{e}");
    }
    assert_eq!(
        serials().await,
        renewed,
        "a repeated request changed nothing"
    );
    let revoked: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM node_revoked WHERE name = 'edge-k'")
            .fetch_one(&store.pool)
            .await
            .expect("count");
    assert_eq!(revoked, 0, "and revoked nothing");
    // The node's own next renewal (a new nonce) goes through.
    ployrix_gateway_admin::enroll::renew(&dir, None)
        .await
        .expect("the node renews");
}
