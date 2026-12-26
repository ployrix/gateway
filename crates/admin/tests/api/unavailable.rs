//! A running version saved by a build that had a module this build lacks
//! (the AI Gateway): the panel keeps the stored version, holds the nodes,
//! refuses edits naming the way out, and removes those parts on request.

use super::traffic_e2e::cli;
use super::*;

const NOT_BUILT: &str = "the AI gateway is not included in this build";
const PARTS: [&str; 3] = [
    "ai_gateway",
    "routes[1].action",
    "modules.ai_gateway.enabled",
];

/// `doc("a.test")` with the AI Gateway used in all three ways.
fn doc_with_ai() -> Value {
    let mut d = doc("a.test");
    d["routes"].as_array_mut().expect("routes").push(json!({
        "id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
        "middlewares": {"api_key": {}}, "action": {"type": "ai", "models": ["chat"]}
    }));
    d["api_gateway"] = json!({"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
        {"id": "0123456789abcdef", "hash": format!("sha256:{}", "a".repeat(64))}]}]});
    d["ai_gateway"] = json!({
        "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
        "models": [{"name": "chat", "capabilities": ["chat"],
                    "targets": [{"provider": "local", "model": "m"}]}]
    });
    d["modules"] = json!({"ai_gateway": {"enabled": true}});
    d
}

/// The state after an upgrade to a build without the module: the panel's
/// running version holds the AI parts, and the gateway serves its stored
/// document without them, under `revision` (the panel's own revision for
/// that version when `None`). The version's id.
async fn upgraded(env: &Env, revision: Option<&str>) -> i64 {
    let text = serde_json::to_string_pretty(&doc_with_ai()).expect("json");
    let id: i64 = sqlx::query_scalar("INSERT INTO config_versions (document, author, note, created_at, applied) VALUES (?, 'owner', 'with the AI gateway', 1, 1) RETURNING id")
        .bind(&text)
        .fetch_one(&env.state.store.pool)
        .await
        .expect("insert");
    let (mut config, left_out) =
        ployrix_gateway_config::GatewayConfig::from_stored_json(text.as_bytes()).expect("loads");
    assert_eq!(left_out.len(), 3);
    config.revision = Some(revision.map_or_else(|| format!("admin-{id}"), str::to_owned));
    env.gw
        .apply_stored(ployrix_gateway::control::StoredConfig { config, left_out })
        .await
        .expect("the gateway serves the rest");
    id
}

async fn version_count(env: &Env) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM config_versions")
        .fetch_one(&env.state.store.pool)
        .await
        .expect("count")
}

/// The gateway answers with its reduced document. The panel must not take
/// that for a change made outside it and record it as the running version:
/// the stored version, with the parts a fuller build serves, stays current.
#[actix_web::test]
async fn the_reduced_running_document_is_not_adopted_over_the_stored_version() {
    if ModuleId::AiGateway.built() {
        return;
    }
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    // A revision the panel does not know: the documents are compared.
    let id = upgraded(&env, Some("restored-from-disk")).await;
    let before = version_count(&env).await;
    for _ in 0..2 {
        let (s, v) = o.get("/api/v1/config").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["version"].as_i64(), Some(id), "{v}");
        assert!(v["document"]["ai_gateway"].is_object(), "{v}");
    }
    assert_eq!(version_count(&env).await, before, "no version was recorded");

    // Also when the stored version is not what the gateway reduced (the
    // panel's history moved on some other way): a reduced document is
    // never recorded while the gateway reports parts it leaves out.
    let other = serde_json::to_string(&doc("z.test")).expect("json");
    let newer: i64 = sqlx::query_scalar("INSERT INTO config_versions (document, author, note, created_at, applied) VALUES (?, 'owner', '', 2, 1) RETURNING id")
        .bind(&other)
        .fetch_one(&env.state.store.pool)
        .await
        .expect("insert");
    let (s, v) = o.get("/api/v1/config").await;
    assert_eq!(
        (s, v["version"].as_i64()),
        (StatusCode::OK, Some(newer)),
        "{v}"
    );
    assert_eq!(version_count(&env).await, before + 1);
}

/// While the running version has parts this build leaves out, nothing is
/// pushed to the nodes (one built with the module would lose them), and
/// each node's state and sync step say why.
#[actix_web::test]
async fn nodes_are_not_sent_a_version_with_parts_left_out() {
    if ModuleId::AiGateway.built() {
        return;
    }
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let (node_gw, addr, token) = super::nodes_e2e::node("held").await;
    env.state
        .store
        .put_node("edge", &addr.to_string(), &token.to_string_lossy())
        .await
        .expect("node");
    let ran = node_gw.status().await;
    upgraded(&env, None).await;

    let (s, v) = o.post("/api/v1/nodes/sync", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["steps"][0]["outcome"], "held", "{v}");
    let why = v["steps"][0]["error"].as_str().unwrap_or_default();
    assert!(
        why.contains("Nothing is sent to this node") && why.contains("route 'llm'"),
        "{v}"
    );
    let now = node_gw.status().await;
    assert_eq!(
        (now.generation, now.revision),
        (ran.generation, ran.revision),
        "the node keeps what it ran"
    );
    let (_, n) = o.get("/api/v1/nodes").await;
    let warnings = n["nodes"][0]["warnings"].to_string();
    assert!(
        warnings.contains("config remove-unavailable")
            && warnings.contains("this build leaves out"),
        "{n}"
    );

    // With the parts removed the node gets the new version as usual.
    let (s, v) = o.post("/api/v1/config/remove-unavailable", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let want = format!("admin-{}", v["version"]);
    assert_eq!(
        node_gw.status().await.revision.as_deref(),
        Some(want.as_str())
    );
}

/// Every edit of such a version is refused, because the edited document
/// still holds the parts; the refusal names the one step out, which lists
/// the parts, removes exactly those and lets ordinary edits work again.
#[actix_web::test]
async fn unavailable_parts_block_edits_until_the_operator_removes_them() {
    if ModuleId::AiGateway.built() {
        return;
    }
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let dir = tmpdir("cli-unavailable");
    let writer = super::cli_e2e::token(
        &mut o,
        &dir,
        "writer",
        &["read", "config_write", "settings"],
    )
    .await;
    let reader = super::cli_e2e::token(&mut o, &dir, "reader", &["read"]).await;
    let id = upgraded(&env, None).await;

    // An ordinary edit (another host for the site) of the running document.
    let (_, v) = o.get("/api/v1/config").await;
    assert_eq!(v["version"].as_i64(), Some(id));
    let mut edited = v["document"].clone();
    edited["routes"][0]["hosts"] = json!(["b.test"]);
    let (s, v) = o
        .put("/api/v1/config", json!({"document": edited, "base": id}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let e = v["error"].as_str().unwrap_or_default();
    assert!(e.contains(NOT_BUILT), "{v}");
    assert!(
        e.contains("ployrix-gateway config remove-unavailable"),
        "{v}"
    );
    let (_, v) = o.post("/api/v1/config/validate", edited.clone()).await;
    assert!(
        v["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("config remove-unavailable"),
        "{v}"
    );
    let route = dir.join("route.json");
    std::fs::write(&route, edited["routes"][0].to_string()).expect("route");
    let (code, out) = cli(
        &env,
        &writer,
        &["route", "put", "r", &route.to_string_lossy()],
    )
    .await;
    assert_eq!(code, Some(3), "{out}");
    assert!(out.contains("config remove-unavailable"), "{out}");

    // Listing changes nothing; readers may not ask.
    let (code, out) = cli(
        &env,
        &reader,
        &["config", "remove-unavailable", "--dry-run"],
    )
    .await;
    assert_eq!(code, Some(6), "{out}");
    for args in [
        &["config", "remove-unavailable", "--dry-run"][..],
        &["config", "remove-unavailable"][..],
    ] {
        let (code, out) = cli(&env, &writer, args).await;
        assert_eq!(code, Some(0), "{out}");
        for part in PARTS {
            assert!(out.contains(part), "{part}: {out}");
        }
        assert!(out.contains("route 'llm'"), "{out}");
        assert!(
            out.contains("route 'llm' will answer 503; delete it yourself if you want its requests to go to another route"),
            "{out}"
        );
    }
    let (s, v) = o
        .post(
            "/api/v1/config/remove-unavailable",
            json!({"dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], false, "{v}");
    let listed: Vec<&str> = v["removed"]
        .as_array()
        .expect("removed")
        .iter()
        .filter_map(|p| p["path"].as_str())
        .collect();
    assert_eq!(listed, PARTS);
    assert_eq!(v["routes_answering_503"], json!(["llm"]), "{v}");
    assert_eq!(
        env.state.store.current_version().await.expect("v"),
        Some(id)
    );
    assert_eq!(env.gw.status().await.left_out_total, 3);

    // A stale base is a conflict, not a removal.
    let (s, _) = o
        .post("/api/v1/config/remove-unavailable", json!({"base": id - 1}))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Removed: a new version without exactly those parts, the gateway
    // serves a whole document again, and the step is in the audit log.
    let (code, out) = cli(&env, &writer, &["config", "remove-unavailable", "--yes"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("removed 3 part(s)"), "{out}");
    assert!(out.contains("route 'llm' answers 503"), "{out}");
    let (_, v) = o.get("/api/v1/config").await;
    let new = v["version"].as_i64().expect("version");
    assert!(new > id, "{v}");
    // The AI route stays in its place and answers 503 with no body; only
    // it, the section and the switch changed.
    let mut want = doc_with_ai();
    want.as_object_mut().expect("object").remove("ai_gateway");
    want.as_object_mut().expect("object").remove("modules");
    want["routes"][1] = json!({
        "id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
        "path_prefix": "/", "priority": 0, "action": {"type": "respond", "status": 503}
    });
    assert_eq!(v["document"], want);
    assert_eq!(env.gw.status().await.left_out_total, 0);
    assert_eq!(env.gw.snapshot().config.routes.len(), 2);
    let stored = env.state.store.version_document(id).await.expect("reads");
    assert!(
        stored.unwrap_or_default().contains("ai_gateway"),
        "the old version is kept"
    );
    let audited: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE action = 'config.remove_unavailable'")
            .fetch_one(&env.state.store.pool)
            .await
            .expect("audit");
    assert_eq!(audited, 1);

    // Nothing more to remove, and ordinary edits work.
    let (code, out) = cli(&env, &writer, &["config", "remove-unavailable", "--yes"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("nothing to remove"), "{out}");
    let (code, out) = cli(
        &env,
        &writer,
        &["route", "put", "r", &route.to_string_lossy()],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("applied"), "{out}");
}

/// The module's switch is not everybody's to change. Who may not remove it
/// still sees the parts, and a dry run ends as the removal does.
#[actix_web::test]
async fn a_dry_run_is_refused_where_the_removal_is() {
    if ModuleId::AiGateway.built() {
        return;
    }
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let dir = tmpdir("cli-unavailable-refused");
    let operator = super::cli_e2e::token(&mut o, &dir, "operator", &["read", "config_write"]).await;
    let scopes = ["read", "config_write", "settings"];
    let full = super::cli_e2e::token(&mut o, &dir, "full", &scopes).await;
    let id = upgraded(&env, None).await;
    let command =
        |more: &[&'static str]| -> Vec<&str> { [&["config", "remove-unavailable"], more].concat() };
    let why = "changing `modules` (capability switches) needs the Settings permission";
    for (more, code) in [
        (&["--yes"][..], 6),
        (&["--dry-run"][..], 6),
        (&["--dry-run", "--yes"][..], 6),
        (&[][..], 0),
    ] {
        let (got, out) = cli(&env, &operator, &command(more)).await;
        assert_eq!(got, Some(code), "{more:?}: {out}");
        assert!(out.contains(why), "{more:?}: {out}");
        assert!(!out.contains("add --yes"), "{more:?}: {out}");
        for part in PARTS {
            assert!(out.contains(part), "{more:?}: {part}: {out}");
        }
    }
    let (code, out) = cli(&env, &operator, &command(&["--dry-run", "--json"])).await;
    let v: Value = serde_json::from_str(&out).expect(&out);
    assert_eq!(
        (code, &v["exit"], &v["ok"]),
        (Some(6), &json!(6), &json!(false))
    );
    let (code, out) = cli(&env, &operator, &command(&["--json"])).await;
    let v: Value = serde_json::from_str(&out).expect(&out);
    assert_eq!((code, &v["applied"]), (Some(0), &json!(false)), "{v}");
    assert_eq!(v["refused"], why, "{v}");
    assert_eq!(v["removed"].as_array().map(Vec::len), Some(3), "{v}");

    // One that may remove them is told what only the removal finds out.
    let (code, out) = cli(&env, &full, &command(&["--dry-run"])).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("only the real apply finds out"), "{out}");
    let (code, out) = cli(&env, &full, &command(&["--dry-run", "--json"])).await;
    let v: Value = serde_json::from_str(&out).expect(&out);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["permissions_checked"], true, "{v}");
    assert_eq!(v["not_checked"], json!(["gateway_activation"]), "{v}");
    assert_eq!(v["warnings"], json!([]), "{v}");
    assert_eq!(v.get("refused"), None, "{v}");
    assert_eq!(
        env.state.store.current_version().await.expect("v"),
        Some(id)
    );
}

/// A document the gateway refuses is recorded before it is sent, so it is
/// in the history: marked as refused with the reason, never as applied,
/// and never the current version.
#[actix_web::test]
async fn a_refused_apply_is_listed_as_refused() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let dir = tmpdir("cli-refused");
    let reader = super::cli_e2e::token(&mut o, &dir, "reader", &["read"]).await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    // Valid as a document; the gateway cannot bind a taken port.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut d = doc("a.test");
    d["listeners"][0]["address"] = json!(taken.local_addr().expect("addr").to_string());
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": d, "base": v1, "note": "moves the port"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    let (_, v) = o.get("/api/v1/config/versions").await;
    assert_eq!(v["current"].as_i64(), Some(v1), "{v}");
    let refused = &v["versions"][0];
    assert_eq!(refused["applied"], false, "{v}");
    assert!(
        refused["error"].as_str().is_some_and(|e| !e.is_empty()),
        "{v}"
    );
    let (code, out) = cli(&env, &reader, &["config", "history"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("STATE"), "{out}");
    let line = |id: i64| {
        out.lines()
            .find(|l| l.split_whitespace().any(|w| w == id.to_string()))
            .unwrap_or_else(|| panic!("version {id}: {out}"))
            .to_owned()
    };
    let bad = line(refused["id"].as_i64().expect("id"));
    assert!(
        bad.contains("refused") && bad.contains("moves the port"),
        "{bad}"
    );
    assert!(!bad.trim_start().starts_with('*'), "{bad}");
    let good = line(v1);
    assert!(
        good.contains("applied") && good.trim_start().starts_with('*'),
        "{good}"
    );
}

/// A stand-in for the gateway's admin API: `/config` answers `config`,
/// `/status` the generation and `left_out_total`. With `bump`, every
/// `/config` read is followed by an apply (the generation moves on), as
/// when another writer changes the gateway between the panel's two reads.
async fn moving_gateway(config: Value, bump: bool) -> SocketAddr {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let generation = Arc::new(AtomicU64::new(1));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let (generation, config) = (generation.clone(), config.clone());
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&req);
                let body = if line.starts_with("GET /config ") {
                    if bump {
                        generation.fetch_add(1, Ordering::SeqCst);
                    }
                    config.to_string()
                } else {
                    json!({"generation": generation.load(Ordering::SeqCst), "left_out_total": 0})
                        .to_string()
                };
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(answer.as_bytes()).await;
            });
        }
    });
    addr
}

/// The panel decides whether to record the gateway's document as a new
/// version from the document and the gateway's left-out state. Read while
/// the gateway changes, the two do not belong together (a reduced document
/// beside a status that no longer reports left-out parts), so nothing is
/// recorded; read at one generation, the document is adopted as usual.
#[actix_web::test]
async fn the_running_document_is_adopted_only_from_one_consistent_answer() {
    let env = start().await;
    // The panel's running version, which the gateway's document differs
    // from.
    let text = serde_json::to_string_pretty(&doc("b.test")).expect("json");
    sqlx::query("INSERT INTO config_versions (document, author, note, created_at, applied) VALUES (?, 'owner', 'running', 1, 1)")
        .bind(&text)
        .execute(&env.state.store.pool)
        .await
        .expect("insert");
    let dir = tmpdir("adopt-race");
    let token = dir.join("token");
    std::fs::write(&token, GW_TOKEN).expect("token");
    let mut reduced = doc("a.test");
    reduced["revision"] = json!("outside");

    let changing =
        GatewayApi::new(moving_gateway(reduced.clone(), true).await, token.clone()).expect("api");
    let before = version_count(&env).await;
    let r = ployrix_gateway_admin::versions::adopt_running(&env.state.store, &changing).await;
    assert!(r.is_err(), "{r:?}");
    assert_eq!(version_count(&env).await, before, "nothing recorded");

    let steady = GatewayApi::new(moving_gateway(reduced, false).await, token).expect("api");
    let r = ployrix_gateway_admin::versions::adopt_running(&env.state.store, &steady).await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(version_count(&env).await, before + 1, "adopted");
}

/// Why an apply was refused is in the history for everybody who may read
/// it, but not where this machine keeps things.
#[actix_web::test]
async fn the_history_names_no_places_of_this_machine() {
    use ployrix_gateway_admin::rbac;
    use std::os::unix::fs::PermissionsExt as _;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let mut operator = member(&env, "op@example.com", rbac::Role::Operator).await;
    let mut viewer = member(&env, "viewer@example.com", rbac::Role::Viewer).await;
    let mut admin = member(&env, "admin@example.com", rbac::Role::Administrator).await;
    let (_, v) = o.get("/api/v1/config").await;
    let dir = tmpdir("key-too-short");
    let key = dir.join("cookie.key");
    std::fs::write(&key, "short").expect("written");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let mut d = v["document"].clone();
    d["api_gateway"] = json!({"oidc_clients": [{"id": "web", "tenant": "t",
        "issuer": "https://idp.test", "client_id": "gw", "cookie_key_file": key}]});
    let change = json!({"document": d, "base": v["version"]});
    let (s, v) = o.put("/api/v1/config", change).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let said = v.to_string();
    assert!(
        said.contains("cookie_key_file") && said.contains("needs 32"),
        "{v}"
    );
    assert!(!said.contains("cookie.key"), "{v}");

    let newest = |v: &Value| v["versions"][0]["error"].as_str().expect("why").to_owned();
    let (_, v) = o.get("/api/v1/config/versions").await;
    assert!(newest(&v).contains("needs 32"), "{v}");
    assert!(!newest(&v).contains("cookie.key"), "{v}");
    for (place, why) in [
        ("127.0.0.1:9901", "no answer in 15 s"),
        ("/run/ployrix-gateway/admin.sock", "no answer in 15 s"),
        ("/run/ployrix-waf/admin.sock", "permission denied"),
    ] {
        let kept = format!("gateway admin API {place}: {why}");
        sqlx::query("UPDATE config_versions SET error = ? WHERE applied = 0")
            .bind(&kept)
            .execute(&env.state.store.pool)
            .await
            .expect("stored");
        let (_, v) = o.get("/api/v1/config/versions").await;
        assert_eq!(newest(&v), kept);
        for b in [&mut operator, &mut viewer] {
            let (_, v) = b.get("/api/v1/config/versions").await;
            let shown = newest(&v);
            assert!(shown.ends_with(why) && !shown.contains(place), "{shown}");
        }
    }

    // The log of actions tells an administrator what failed, and an owner
    // where.
    let place = "/run/ployrix-gateway-2/admin.sock";
    let detail = json!({"steps": [{"node": "b", "outcome": "failed",
        "error": format!("gateway admin API {place}: no answer")}]});
    (env.state.store)
        .audit("o@example.com", "node.sync", "b", detail, "192.0.2.1")
        .await
        .expect("written");
    let row = |v: &Value| {
        v[0]["detail"]["steps"][0]["error"]
            .as_str()
            .map(str::to_owned)
    };
    let (_, v) = o.get("/api/v1/audit").await;
    assert!(row(&v).expect("an error").contains(place), "{v}");
    let (s, v) = admin.get("/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let shown = row(&v).expect("an error");
    assert!(
        shown.ends_with("no answer") && !v.to_string().contains(place),
        "{v}"
    );
    let refused = |why: &str| json!({"status": 403, "reason": why});
    let place = "/api_gateway/oidc_clients/[web]/cookie_key_file";
    for (action, detail, field, shown) in [
        (
            "config.apply_refused",
            refused(&format!(
                "{place}: /srv/x.key (resolves to /etc/y.key) is protected"
            )),
            "reason",
            format!(
                "{place}: (a path on the server) (resolves to (a path on the server)) is protected"
            ),
        ),
        (
            "site.release_refused",
            refused("/srv/sites/a: no room"),
            "reason",
            "(a path on the server): no room".to_owned(),
        ),
        (
            "nodes.add",
            json!({"address": "unix:/run/b.sock"}),
            "address",
            "on this server".to_owned(),
        ),
    ] {
        let kept = detail[field].clone();
        (env.state.store)
            .audit("cli", action, "b", detail, "")
            .await
            .expect("written");
        let (_, v) = o.get("/api/v1/audit").await;
        assert_eq!(v[0]["detail"][field], kept, "{v}");
        let (_, v) = admin.get("/api/v1/audit").await;
        assert_eq!(v[0]["detail"][field], shown, "{v}");
    }
}
