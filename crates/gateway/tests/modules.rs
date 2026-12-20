//! Capability modules at run time: a disabled module's tasks, clients and
//! storage are gone (asserted from the handles the gateway holds, never by
//! timing), its admin endpoints are closed, a document that still uses it
//! or a process flag that runs it keeps it on, and disabling a module never
//! silently drops a protection a route has.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use ployrix_gateway::config::ModuleId;
use ployrix_gateway::resolve::Lookup;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;

const TOKEN: &str = "modules-test-admin-token-0123456789abcdef";

fn doc(target: SocketAddr) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

/// The document with `modules` switched off.
fn without(mut d: Value, modules: &[&str]) -> Value {
    for m in modules {
        d["modules"][*m] = json!({"enabled": false});
    }
    d
}

async fn apply(gw: &Gateway, v: Value) -> Result<(), String> {
    gw.apply(config(v))
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// A gateway with its admin API on a loopback port.
async fn gateway_with_admin(lookup: Option<Lookup>) -> (Arc<Gateway>, HttpClient) {
    let gw = match lookup {
        Some(l) => Gateway::with_lookup(None, l),
        None => Gateway::new(None),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind admin");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(TOKEN).expect("token")),
    ));
    (gw, HttpClient::new(addr))
}

async fn admin_get(a: &HttpClient, path: &str) -> (StatusCode, Value) {
    let auth = format!("Bearer {TOKEN}");
    let (code, body, _) = a
        .send(
            "admin",
            Method::GET,
            path,
            Bytes::new(),
            &[("authorization", auth.as_str())],
        )
        .await;
    (code, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// The report of one module from `GET /modules`.
async fn module(a: &HttpClient, id: &str) -> Value {
    let (code, v) = admin_get(a, "/modules").await;
    assert_eq!(code, StatusCode::OK, "{v}");
    v["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .find(|m| m["id"] == id)
        .cloned()
        .expect("module listed")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_list_needs_the_token_and_describes_every_module() {
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    apply(&gw, doc(app.addr)).await.expect("apply");

    let (code, _, _) = a.get("admin", "/modules").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, v) = admin_get(&a, "/modules").await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["generation"], 1);
    let list = v["modules"].as_array().expect("list");
    let ids: Vec<&str> = list.iter().filter_map(|m| m["id"].as_str()).collect();
    assert_eq!(
        ids,
        ModuleId::ALL.map(ModuleId::name),
        "every module, in registry order"
    );
    for m in list {
        for field in [
            "title",
            "description",
            "availability",
            "depends_on",
            "resources",
            "docs",
            "navigation",
            "compiled",
            "enabled",
            "state",
            "health",
            "used_by",
            "process_users",
            "required_by",
            "runtime",
            "version",
        ] {
            assert!(m.get(field).is_some(), "{} lacks {field}: {m}", m["id"]);
        }
    }
    let core = module(&a, "core_proxy").await;
    assert_eq!(core["state"], "enabled");
    assert_eq!(core["health"]["status"], "ok", "{core}");
    // One accept loop for the one listener.
    assert_eq!(core["runtime"]["tasks"], 1, "{core}");
    let waf = module(&a, "waf").await;
    assert_eq!(waf["state"], "enabled");
    assert_eq!(waf["enabled"], true);
    assert_eq!(waf["health"]["status"], "idle", "{waf}");
    assert_eq!(waf["navigation"][0]["path"], "/security/waf");
    assert_eq!(waf["depends_on"], json!(["load_balancing"]));
    let mcp = module(&a, "mcp_gateway").await;
    assert_eq!(mcp["state"], "planned");
    assert_eq!(mcp["health"]["status"], "unavailable");
    // Enabled and unused: idle, nothing running.
    let lb = module(&a, "load_balancing").await;
    assert_eq!(lb["health"]["status"], "idle", "{lb}");
    assert_eq!(
        lb["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );
    assert_eq!(lb["required_by"], json!(["waf", "service_discovery"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_load_balancing_stops_health_checks_and_their_client() {
    let (a1, a2) = (upstream("a1").await, upstream("a2").await);
    let (gw, a) = gateway_with_admin(None).await;
    let mut d = doc(a1.addr);
    d["upstreams"][0]["targets"] = json!([
        {"address": a1.addr.to_string()}, {"address": a2.addr.to_string()}
    ]);
    d["upstreams"][0]["health_check"] =
        json!({"path": "/health", "interval_ms": 200, "timeout_ms": 100});
    apply(&gw, d.clone()).await.expect("apply");
    let lb = module(&a, "load_balancing").await;
    assert_eq!(lb["runtime"]["tasks"], 2, "one checker per target: {lb}");
    assert_eq!(lb["runtime"]["clients"], 1, "{lb}");
    assert_eq!(lb["health"]["status"], "ok", "{lb}");
    assert_eq!(lb["used_by_total"], 2, "{lb}");

    // Refused while the document still uses it, naming each use; the
    // checks keep running.
    let err = apply(&gw, without(d, &["load_balancing", "service_discovery"]))
        .await
        .expect_err("refused");
    assert!(
        err.contains(
            "load_balancing is disabled but the configuration uses it: upstreams[0].targets"
        ) && err.contains("upstreams[0].health_check"),
        "{err}"
    );
    assert_eq!(module(&a, "load_balancing").await["runtime"]["tasks"], 2);

    apply(
        &gw,
        without(doc(a1.addr), &["load_balancing", "service_discovery"]),
    )
    .await
    .expect("apply");
    let lb = module(&a, "load_balancing").await;
    assert_eq!(lb["state"], "disabled");
    assert_eq!(lb["health"]["status"], "disabled");
    assert_eq!(
        lb["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []}),
        "no checker task and no check client: {lb}"
    );
    // Traffic still flows to the single target.
    let addr = gw.listener_addr("web").await.expect("addr");
    let (code, body, _) = HttpClient::new(addr).get("h.test", "/").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "a1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_service_discovery_stops_the_resolver_task_and_respects_process_flags() {
    let app = upstream("app").await;
    let target = app.addr;
    let lookup = Lookup::new(move |_host, _port| Box::pin(async move { Ok(vec![target]) }));
    let (gw, a) = gateway_with_admin(Some(lookup)).await;
    let mut d = doc(app.addr);
    d["upstreams"][0]["targets"] =
        json!([{"address": format!("app.internal:{}", app.addr.port())}]);
    apply(&gw, d).await.expect("apply");
    let sd = module(&a, "service_discovery").await;
    assert_eq!(sd["runtime"]["tasks"], 1, "the re-resolving task: {sd}");
    assert_eq!(sd["health"]["status"], "ok", "{sd}");

    apply(&gw, without(doc(app.addr), &["service_discovery"]))
        .await
        .expect("apply");
    let sd = module(&a, "service_discovery").await;
    assert_eq!(sd["state"], "disabled");
    assert_eq!(sd["runtime"]["tasks"], 0, "resolver task stopped: {sd}");

    // A label source started by a flag keeps the module on.
    apply(&gw, doc(app.addr)).await.expect("apply");
    gw.add_process_user(ModuleId::ServiceDiscovery, "--docker");
    let err = apply(&gw, without(doc(app.addr), &["service_discovery"]))
        .await
        .expect_err("refused");
    assert!(
        err.contains("modules.service_discovery: service_discovery is disabled but this gateway runs it because of --docker"),
        "{err}"
    );
    let sd = module(&a, "service_discovery").await;
    assert_eq!(sd["state"], "enabled");
    assert_eq!(sd["process_users"], json!(["--docker"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_observability_closes_metrics_and_flags_keep_it_on() {
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    apply(&gw, doc(app.addr)).await.expect("apply");
    let (code, _, _) = a.get("admin", "/metrics").await;
    assert_eq!(code, StatusCode::OK);

    apply(&gw, without(doc(app.addr), &["observability"]))
        .await
        .expect("apply");
    let (code, body, _) = a.get("admin", "/metrics").await;
    assert_eq!(code, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body.contains("the observability module is disabled"),
        "{body}"
    );
    let o = module(&a, "observability").await;
    assert_eq!(
        o["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );

    apply(&gw, doc(app.addr)).await.expect("apply");
    let (code, _, _) = a.get("admin", "/metrics").await;
    assert_eq!(code, StatusCode::OK);

    gw.add_process_user(ModuleId::Observability, "--access-log-file");
    let err = apply(&gw, without(doc(app.addr), &["observability"]))
        .await
        .expect_err("refused");
    assert!(err.contains("because of --access-log-file"), "{err}");
    let o = module(&a, "observability").await;
    assert_eq!(o["runtime"]["storage"], json!(["access log file"]));
}

#[cfg(feature = "cache")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_the_cache_stops_its_tasks_drops_its_storage_and_closes_its_endpoints() {
    let app = upstream("app").await;
    let dir = TempDir::new("modules-cache");
    let (gw, a) = gateway_with_admin(None).await;
    // Nothing is made before a document asks for a cache.
    let c = module(&a, "http_cache").await;
    assert_eq!(
        c["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );

    let mut d = doc(app.addr);
    d["cache"] = json!({"disk": {"path": dir.path().join("c"), "max_bytes": 16777216}});
    d["routes"][0]["middlewares"] = json!({"cache": {"default_ttl_seconds": 60}});
    apply(&gw, d.clone()).await.expect("apply");
    let c = module(&a, "http_cache").await;
    assert!(
        c["runtime"]["tasks"].as_u64().unwrap_or(0) >= 2,
        "refresh worker and scheduler: {c}"
    );
    let storage = c["runtime"]["storage"].to_string();
    assert!(
        storage.contains("memory") && storage.contains("disk"),
        "{c}"
    );
    let (code, _) = admin_get(&a, "/cache/stats").await;
    assert_eq!(code, StatusCode::OK);

    let err = apply(&gw, without(d, &["http_cache"]))
        .await
        .expect_err("refused");
    assert!(
        err.contains("cache (the cache settings), routes[0].middlewares.cache (route 'r')"),
        "{err}"
    );

    apply(&gw, without(doc(app.addr), &["http_cache"]))
        .await
        .expect("apply");
    let c = module(&a, "http_cache").await;
    assert_eq!(c["state"], "disabled");
    assert_eq!(
        c["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []}),
        "background stopped, memory and the disk handle dropped: {c}"
    );
    assert!(gw.snapshot().cache.is_none());
    for p in ["/cache/stats", "/cache/paths?tenant=t&host=h.test"] {
        let (code, v) = admin_get(&a, p).await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{p}: {v}");
        assert_eq!(v["module"], "http_cache", "{p}: {v}");
    }
    let auth = format!("Bearer {TOKEN}");
    let (code, _, _) = a
        .send(
            "admin",
            Method::POST,
            "/cache/purge",
            Bytes::from_static(br#"{"tenant":"t"}"#),
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    // The purge endpoint still needs the token first.
    let (code, _, _) = a
        .send("admin", Method::POST, "/cache/purge", Bytes::new(), &[])
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);

    // Enabled again, a new cache and new tasks are made on demand.
    let mut d = doc(app.addr);
    d["cache"] = json!({});
    apply(&gw, d).await.expect("apply");
    let c = module(&a, "http_cache").await;
    assert!(c["runtime"]["tasks"].as_u64().unwrap_or(0) >= 2, "{c}");
}

#[cfg(feature = "acme")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_the_cluster_module_closes_certificate_export() {
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    apply(&gw, doc(app.addr)).await.expect("apply");
    let (code, v) = admin_get(&a, "/acme/certificates/site").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(
        v.get("module").is_none(),
        "an unknown name, not a closed module: {v}"
    );

    let mut d = doc(app.addr);
    d["cluster"] = json!({"challenge_peers": ["127.0.0.1:9"]});
    assert!(
        apply(&gw, without(d, &["cluster"]))
            .await
            .expect_err("refused")
            .contains("cluster is disabled but the configuration uses it: cluster")
    );
    apply(&gw, without(doc(app.addr), &["cluster"]))
        .await
        .expect("apply");
    let (code, v) = admin_get(&a, "/acme/certificates/site").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert_eq!(v["module"], "cluster", "{v}");
}

/// Security regression: switching authentication off can never leave a
/// protected route open. The document that would do it is refused, and
/// the route keeps asking for credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_authentication_never_opens_a_protected_route() {
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    let hash = bcrypt::hash("s3cret", 4).expect("hash");
    let mut d = doc(app.addr);
    d["routes"][0]["middlewares"] = json!({
        "basic_auth": [{"username": "u", "hash": hash}],
        "login_guard": {"paths": ["/login"], "max_failures": 3}
    });
    apply(&gw, d.clone()).await.expect("apply");
    let auth = module(&a, "advanced_auth").await;
    assert_eq!(auth["used_by_total"], 2, "{auth}");
    assert_eq!(
        auth["runtime"]["storage"],
        json!(["memory: login-guard counts for 1 routes"]),
        "{auth}"
    );

    let err = apply(&gw, without(d, &["advanced_auth"]))
        .await
        .expect_err("refused");
    assert!(
        err.contains("routes[0].middlewares.basic_auth")
            && err.contains("routes[0].middlewares.login_guard"),
        "{err}"
    );
    let addr = gw.listener_addr("web").await.expect("addr");
    let c = HttpClient::new(addr);
    let (code, _, _) = c.get("h.test", "/").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED, "still protected");

    // Without the protections the module can go, and its counters with it.
    apply(&gw, without(doc(app.addr), &["advanced_auth"]))
        .await
        .expect("apply");
    let auth = module(&a, "advanced_auth").await;
    assert_eq!(auth["state"], "disabled");
    assert_eq!(
        auth["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_snapshot_carries_the_module_set_and_disabled_modules_compile_to_nothing() {
    let app = upstream("app").await;
    let gw = Gateway::new(None);
    apply(&gw, doc(app.addr)).await.expect("apply");
    let snap = gw.snapshot();
    assert_eq!(snap.modules, ployrix_gateway::config::ModuleSet::defaults());
    let off = [
        "load_balancing",
        "service_discovery",
        "http_cache",
        "advanced_auth",
        "cluster",
        "observability",
    ];
    apply(&gw, without(doc(app.addr), &off))
        .await
        .expect("apply");
    let snap = gw.snapshot();
    for m in off {
        assert!(
            !snap.modules.contains(ModuleId::parse(m).expect("known")),
            "{m}"
        );
    }
    assert!(snap.modules.contains(ModuleId::CoreProxy));
    #[cfg(feature = "cache")]
    assert!(snap.cache.is_none());
    // The plain proxy path is unchanged: requests are served as before.
    let addr = gw.listener_addr("web").await.expect("addr");
    let (code, body, _) = HttpClient::new(addr).get("h.test", "/").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "app"));
}

async fn admin_put_config(
    a: &HttpClient,
    doc: &Value,
    expected: Option<&str>,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {TOKEN}");
    let mut headers = vec![
        ("authorization", auth.as_str()),
        ("content-type", "application/json"),
    ];
    if let Some(e) = expected {
        headers.push(("x-expected-generation", e));
    }
    let (code, body, _) = a
        .send(
            "admin",
            Method::PUT,
            "/config",
            Bytes::from(doc.to_string()),
            &headers,
        )
        .await;
    (code, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// `PUT /config` with `X-Expected-Generation` is a compare-and-swap: a
/// writer that read an older generation is refused (409) and nothing
/// changes; callers that send no header keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_config_refuses_a_writer_that_read_an_older_generation() {
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    apply(&gw, doc(app.addr)).await.expect("apply");
    let (_, status) = admin_get(&a, "/status").await;
    let g = status["generation"].as_u64().expect("generation");

    // The first writer with generation g wins ...
    let mut first = doc(app.addr);
    first["revision"] = json!("first");
    let (code, v) = admin_put_config(&a, &first, Some(&g.to_string())).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    // ... the second one, with the same expectation, loses and changes nothing.
    let mut second = doc(app.addr);
    second["revision"] = json!("second");
    let (code, v) = admin_put_config(&a, &second, Some(&g.to_string())).await;
    assert_eq!(code, StatusCode::CONFLICT, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("changed")));
    let (_, status) = admin_get(&a, "/status").await;
    assert_eq!(status["revision"], "first");
    // A malformed expectation is a client error, not ignored.
    let (code, _) = admin_put_config(&a, &second, Some("abc")).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // No header: no precondition.
    let (code, v) = admin_put_config(&a, &second, None).await;
    assert_eq!(code, StatusCode::OK, "{v}");
}

#[cfg(feature = "api-gateway")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_gateway_endpoints_need_the_token_hide_digests_and_close_with_the_module() {
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    let mut d = doc(app.addr);
    d["api_gateway"] = json!({"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
        {"id": "0123456789abcdef", "scopes": ["read"],
         "hash": "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}]}]});
    d["routes"][0]["middlewares"] = json!({"api_key": {}});
    apply(&gw, d).await.expect("apply");

    let (code, _, _) = a.get("admin", "/api-gateway/consumers").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, v) = admin_get(&a, "/api-gateway/consumers").await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert_eq!(v["consumers"][0]["api_keys"][0]["state"], "active", "{v}");
    assert!(!v.to_string().contains("sha256:"), "{v}");
    let (code, v) = admin_get(&a, "/api-gateway/jwt-providers").await;
    assert_eq!((code, v), (StatusCode::OK, json!({"providers": []})));
    let m = module(&a, "api_gateway").await;
    assert_eq!(m["health"]["status"], "ok", "{m}");
    assert_eq!(
        m["used_by"][1]["path"], "routes[0].middlewares.api_key",
        "{m}"
    );

    apply(&gw, without(doc(app.addr), &["api_gateway"]))
        .await
        .expect("apply");
    for p in ["/api-gateway/consumers", "/api-gateway/jwt-providers"] {
        let (code, v) = admin_get(&a, p).await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{p}: {v}");
        assert_eq!(v["module"], "api_gateway", "{p}: {v}");
    }
}

/// The default build has no AI Gateway: the module report says so, its
/// admin endpoints are closed and every use in a document is refused.
#[cfg(not(feature = "ai-gateway"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_without_the_ai_gateway_reports_it_and_refuses_its_configuration() {
    const MSG: &str = "the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)";
    let app = upstream("app").await;
    let (gw, a) = gateway_with_admin(None).await;
    apply(&gw, doc(app.addr)).await.expect("apply");

    let ai = module(&a, "ai_gateway").await;
    assert_eq!(ai["compiled"], false, "{ai}");
    assert_eq!(ai["state"], "not_compiled", "{ai}");
    assert_eq!(ai["health"]["status"], "unavailable", "{ai}");
    assert_eq!(ai["cargo_feature"], "ai-gateway");
    assert_eq!(ai["navigation"], json!([{"path": "/ai-gateway"}]));
    assert_eq!(
        ai["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );
    // The API Gateway is in the build and unaffected.
    let api = module(&a, "api_gateway").await;
    assert_eq!(
        (&api["compiled"], &api["state"]),
        (&json!(true), &json!("enabled"))
    );

    let (code, v) = admin_get(&a, "/ai-gateway/providers").await;
    assert_eq!(code, StatusCode::NOT_FOUND, "{v}");

    let mut section = doc(app.addr);
    section["ai_gateway"] = json!({
        "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}]
    });
    let mut route = doc(app.addr);
    route["routes"][0]["action"] = json!({"type": "ai"});
    let mut switch = doc(app.addr);
    switch["modules"] = json!({"ai_gateway": {"enabled": true}});
    for (d, path) in [
        (section, "ai_gateway"),
        (route, "routes[0].action"),
        (switch, "modules.ai_gateway.enabled"),
    ] {
        let e = apply(&gw, d).await.expect_err("refused");
        assert!(e.contains(&format!("{path}: {MSG}")), "{e}");
        assert_eq!(e.matches("not included in this build").count(), 1, "{e}");
    }
    // Nothing was applied, and switching the module off is accepted.
    assert_eq!(gw.snapshot().generation, 1);
    apply(&gw, without(doc(app.addr), &["ai_gateway"]))
        .await
        .expect("disabled is accepted");
    let ai = module(&a, "ai_gateway").await;
    assert_eq!(
        (&ai["compiled"], &ai["state"]),
        (&json!(false), &json!("disabled"))
    );
}
