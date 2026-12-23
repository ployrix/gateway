//! Consul and Nomad as label sources, against miniatures of their HTTP
//! APIs (the documented paths and fields): tagged services are routed, the
//! instances of one service share the traffic, untagged services are not
//! looked at, the ACL token is sent, and a change in the catalog moves the
//! route at the next read (every 10 s).

#![cfg(feature = "docker")]

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use ployrix_gateway::docker::{catalog, client, merge, provider};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Answer = Arc<dyn Fn(&str, &str) -> (u16, String) + Send + Sync>;

/// An HTTP server answering `GET path` with `answer(path_and_query, token)`.
async fn fake(answer: Answer, token_header: &'static str) -> String {
    use http_body_util::Full;
    use hyper::service::service_fn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup");
    let addr = listener.local_addr().expect("test setup");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let answer = answer.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let answer = answer.clone();
                    async move {
                        assert_eq!(req.method(), http::Method::GET, "only GET is sent");
                        let pq = req
                            .uri()
                            .path_and_query()
                            .expect("test setup")
                            .as_str()
                            .to_owned();
                        let token = req
                            .headers()
                            .get(token_header)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let (code, body) = answer(&pq, &token);
                        let mut r = http::Response::new(Full::new(bytes::Bytes::from(body)));
                        *r.status_mut() = http::StatusCode::from_u16(code).expect("test setup");
                        Ok::<_, std::convert::Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

fn settings(state: &TempDir) -> merge::Settings {
    merge::Settings {
        network: None,
        constraints: Vec::new(),
        bind: "127.0.0.1".parse().expect("test setup"),
        acme_directory: "https://acme.invalid/directory".into(),
        acme_email: None,
        acme_ca_bundle: None,
        state_dir: state.path().to_path_buf(),
        allow_hosts: Vec::new(),
    }
}

/// Starts the gateway with the provider; its HTTP client.
async fn gateway(
    kind: catalog::Kind,
    url: &str,
    token: Option<std::path::PathBuf>,
    state: &TempDir,
) -> (
    std::sync::Arc<Gateway>,
    HttpClient,
    tokio::task::JoinHandle<()>,
) {
    let web = free_port();
    let base = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}]
    });
    let gw = Gateway::new(None);
    gw.apply(config(base.clone())).await.expect("base");
    let (_tx, rx) = tokio::sync::watch::channel(base);
    std::mem::forget(_tx);
    let task = tokio::spawn(provider::run(
        provider::Provider {
            endpoint: client::http_endpoint(url, None).expect("endpoint"),
            settings: settings(state),
            base: rx,
            stored_base: None,
            stored_left_out: Vec::new(),
            swarm: false,
            catalog: Some(catalog::Catalog {
                kind,
                token_file: token,
                // The miniature upstreams listen on loopback.
                allow_loopback: true,
            }),
        },
        gw.clone(),
    ));
    (gw, HttpClient::new(web), task)
}

async fn served(c: &HttpClient, host: &str, want: &str, gw: &Gateway) {
    for _ in 0..150 {
        let (code, body, _) = c.get(host, "/").await;
        if code == StatusCode::OK && body == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{host} never answered {want}: {}", gw.provider_reports());
}

fn tags(host: &str) -> Value {
    json!([
        "ployrix.gateway.enable=true",
        format!("ployrix.gateway.hosts={host}"),
        "ployrix.gateway.tls=off",
        "v1"
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consul_services_are_routed_from_their_tags() {
    let (a, b) = (upstream("a").await, upstream("b").await);
    // Healthy instances of `web`, changed by the test.
    let healthy: Arc<Mutex<Vec<(String, std::net::SocketAddr)>>> = Arc::new(Mutex::new(vec![
        ("web-1".into(), a.addr),
        ("web-2".into(), b.addr),
        // A registrant may not point a route at a cloud metadata service.
        ("web-3".into(), "169.254.169.254:80".parse().unwrap()),
    ]));
    let h = healthy.clone();
    let answer: Answer = Arc::new(move |pq, token| {
        if token != "consul-acl" {
            return (403, "ACL not found".into());
        }
        match pq {
            "/v1/catalog/services" => (
                200,
                json!({"web": tags("web.lan"), "db": ["primary"], "consul": []}).to_string(),
            ),
            "/v1/health/service/web?passing=true" => {
                let list: Vec<Value> = h
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(id, addr)| {
                        json!({
                            "Node": {"Node": "node-1", "Address": "192.0.2.9"},
                            "Service": {"ID": id, "Service": "web", "Address": addr.ip().to_string(),
                                        "Port": addr.port(), "Tags": tags("web.lan"), "CreateIndex": 5}
                        })
                    })
                    .collect();
                (200, json!(list).to_string())
            }
            other => panic!("Consul asked for {other}"),
        }
    });
    let url = fake(answer, "x-consul-token").await;
    let state = TempDir::new("consul-provider");
    let token = state.path().join("token");
    std::fs::write(&token, "consul-acl\n").unwrap();
    let (gw, c, task) = gateway(catalog::Kind::Consul, &url, Some(token), &state).await;

    served(&c, "web.lan", "a", &gw).await;
    // (One that was slow to answer the first time is passed over for some
    // seconds, so a few requests in a row may go to the other.)
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..300 {
        seen.insert(c.get("web.lan", "/").await.1);
        if seen.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["a", "b"],
        "instances share web.lan"
    );
    let report = gw.provider_reports();
    assert_eq!(report["docker"]["mode"], "consul");
    assert!(
        !report.to_string().contains("169.254.169.254"),
        "the metadata address became a target: {report}"
    );
    assert_eq!(
        report["docker"]["containers"].as_array().map(Vec::len),
        Some(2),
        "{report}"
    );
    assert_eq!(report["docker"]["connected"], true);

    // web-1 fails its checks: only b answers after the next read.
    healthy.lock().unwrap().retain(|(id, _)| id != "web-1");
    let mut only_b = false;
    for _ in 0..150 {
        let all: Vec<String> = futures_all(&c).await;
        if all.iter().all(|x| x == "b") {
            only_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(only_b, "the unhealthy instance kept traffic");
    task.abort();
}

async fn futures_all(c: &HttpClient) -> Vec<String> {
    let mut out = Vec::new();
    for _ in 0..4 {
        out.push(c.get("web.lan", "/").await.1);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_token_keeps_nothing_routed_and_is_reported() {
    let answer: Answer = Arc::new(|_pq, _token| (403, "Permission denied".into()));
    let url = fake(answer, "x-consul-token").await;
    let state = TempDir::new("consul-denied");
    let (gw, c, task) = gateway(catalog::Kind::Consul, &url, None, &state).await;
    let mut reported = false;
    for _ in 0..100 {
        let r = gw.provider_reports();
        if r["docker"]["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("403"))
        {
            reported = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(reported, "{}", gw.provider_reports());
    assert_eq!(c.get("web.lan", "/").await.0, StatusCode::NOT_FOUND);
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nomad_services_are_routed_across_namespaces() {
    let (a, b) = (upstream("a").await, upstream("b").await);
    let answer: Answer = Arc::new(move |pq, token| {
        if token != "nomad-acl" {
            return (403, "Permission denied".into());
        }
        let reg = |id: &str, addr: std::net::SocketAddr, host: &str| {
            json!({"ID": id, "ServiceName": "x", "Address": addr.ip().to_string(),
                   "Port": addr.port(), "Tags": tags(host), "CreateIndex": 7})
        };
        match pq {
            "/v1/services?namespace=*" => (
                200,
                json!([
                    {"Namespace": "default", "Services": [
                        {"ServiceName": "api", "Tags": tags("api.lan")},
                        {"ServiceName": "hidden", "Tags": ["internal"]}
                    ]},
                    {"Namespace": "shop", "Services": [{"ServiceName": "front", "Tags": tags("shop.lan")}]}
                ])
                .to_string(),
            ),
            "/v1/service/api?namespace=default" => (200, json!([reg("_nomad-task-1", a.addr, "api.lan")]).to_string()),
            "/v1/service/front?namespace=shop" => (200, json!([reg("_nomad-task-2", b.addr, "shop.lan")]).to_string()),
            other => panic!("Nomad asked for {other}"),
        }
    });
    let url = fake(answer, "x-nomad-token").await;
    let state = TempDir::new("nomad-provider");
    let token = state.path().join("token");
    std::fs::write(&token, "nomad-acl").unwrap();
    let (gw, c, task) = gateway(catalog::Kind::Nomad, &url, Some(token), &state).await;
    served(&c, "api.lan", "a", &gw).await;
    served(&c, "shop.lan", "b", &gw).await;
    assert_eq!(gw.provider_reports()["docker"]["mode"], "nomad");
    task.abort();
}

/// A base that is the last known good document and holds what only a
/// stored document may (a route named `none`): the services are still
/// routed on top of it, and the base's own route keeps answering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn services_are_routed_on_a_stored_base_that_new_writes_would_refuse() {
    let a = upstream("a").await;
    let answer: Answer = Arc::new(move |pq, _token| match pq {
        "/v1/catalog/services" => (200, json!({"web": tags("web.lan")}).to_string()),
        "/v1/health/service/web?passing=true" => (
            200,
            json!([{
                "Node": {"Node": "node-1", "Address": "192.0.2.9"},
                "Service": {"ID": "web-1", "Service": "web", "Address": a.addr.ip().to_string(),
                            "Port": a.addr.port(), "Tags": tags("web.lan"), "CreateIndex": 5}
            }])
            .to_string(),
        ),
        other => panic!("Consul asked for {other}"),
    });
    let url = fake(answer, "x-consul-token").await;
    let state = TempDir::new("consul-stored-base");
    let web = free_port();
    let base = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}],
        "routes": [{"id": "none", "tenant": "file", "listeners": ["web"], "hosts": ["old.lan"],
                    "action": {"type": "respond", "status": 200, "body": "old"}}]
    });
    let base_cfg = config(base.clone());
    assert!(base_cfg.validate().is_err(), "a new write would be refused");
    let gw = Gateway::new(None);
    gw.apply_stored(ployrix_gateway::control::StoredConfig {
        config: base_cfg,
        left_out: Vec::new(),
    })
    .await
    .expect("the stored base loads");
    let (tx, rx) = tokio::sync::watch::channel(base.clone());
    let task = tokio::spawn(provider::run(
        provider::Provider {
            endpoint: client::http_endpoint(&url, None).expect("endpoint"),
            settings: settings(&state),
            base: rx,
            stored_base: Some(base),
            stored_left_out: Vec::new(),
            swarm: false,
            catalog: Some(catalog::Catalog {
                kind: catalog::Kind::Consul,
                token_file: None,
                allow_loopback: true,
            }),
        },
        gw.clone(),
    ));
    let c = HttpClient::new(web);
    served(&c, "web.lan", "a", &gw).await;
    assert_eq!(c.get("old.lan", "/").await.1, "old");
    assert!(
        gw.provider_reports()["docker"]["last_error"].is_null(),
        "{}",
        gw.provider_reports()
    );
    drop(tx);
    task.abort();
}

/// A base read from the last known good document, which had a part left
/// out (a listener that trusted every peer as a proxy): the documents
/// built on it keep reporting that part, and the stored file is not
/// rewritten without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_base_keeps_its_left_out_parts_while_services_are_routed() {
    let a = upstream("a").await;
    let answer: Answer = Arc::new(move |pq, _token| match pq {
        "/v1/catalog/services" => (200, json!({"web": tags("web.lan")}).to_string()),
        "/v1/health/service/web?passing=true" => (
            200,
            json!([{
                "Node": {"Node": "node-1", "Address": "192.0.2.9"},
                "Service": {"ID": "web-1", "Service": "web", "Address": a.addr.ip().to_string(),
                            "Port": a.addr.port(), "Tags": tags("web.lan"), "CreateIndex": 5}
            }])
            .to_string(),
        ),
        other => panic!("Consul asked for {other}"),
    });
    let url = fake(answer, "x-consul-token").await;
    let state = TempDir::new("consul-stored-left-out");
    let web = free_port();
    let stored = serde_json::to_vec(&json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http",
                       "trusted_proxies": ["0.0.0.0/1", "128.0.0.0/1"]}],
        "routes": [{"id": "old", "tenant": "file", "listeners": ["web"], "hosts": ["old.lan"],
                    "action": {"type": "respond", "status": 200, "body": "old"}}]
    }))
    .expect("json");
    let lkg = state.path().join("last-known-good.json");
    std::fs::write(&lkg, &stored).expect("write");
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    let read = gw.read_lkg().expect("stored").expect("loads");
    let left_out = read.left_out.clone();
    assert_eq!(left_out.len(), 1, "{left_out:?}");
    let base = serde_json::to_value(&read.config).expect("json");
    gw.apply_stored(read).await.expect("applies");
    let (tx, rx) = tokio::sync::watch::channel(base.clone());
    let task = tokio::spawn(provider::run(
        provider::Provider {
            endpoint: client::http_endpoint(&url, None).expect("endpoint"),
            settings: settings(&state),
            base: rx,
            stored_base: Some(base),
            stored_left_out: left_out,
            swarm: false,
            catalog: Some(catalog::Catalog {
                kind: catalog::Kind::Consul,
                token_file: None,
                allow_loopback: true,
            }),
        },
        gw.clone(),
    ));
    let c = HttpClient::new(web);
    served(&c, "web.lan", "a", &gw).await;
    let status = serde_json::to_value(gw.status().await).expect("json");
    assert_eq!(status["left_out_total"], 1, "{status}");
    assert_eq!(
        std::fs::read(&lkg).expect("read"),
        stored,
        "the stored file is unchanged"
    );
    drop(tx);
    task.abort();
}

/// The stored base is replaced by the operator's document (SIGHUP re-read
/// the file) holding exactly the stored document without its left-out
/// parts: nothing is reported as left out any more, also after the
/// catalog changes, and the document plus the services are served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_base_drops_the_left_out_parts_of_the_stored_one() {
    let (a, b) = (upstream("a").await, upstream("b").await);
    let target = Arc::new(Mutex::new(a.addr));
    let t = target.clone();
    let answer: Answer = Arc::new(move |pq, _token| match pq {
        "/v1/catalog/services" => (200, json!({"web": tags("web.lan")}).to_string()),
        "/v1/health/service/web?passing=true" => {
            let addr = *t.lock().unwrap();
            (
                200,
                json!([{
                    "Node": {"Node": "node-1", "Address": "192.0.2.9"},
                    "Service": {"ID": "web-1", "Service": "web", "Address": addr.ip().to_string(),
                                "Port": addr.port(), "Tags": tags("web.lan"), "CreateIndex": 5}
                }])
                .to_string(),
            )
        }
        other => panic!("Consul asked for {other}"),
    });
    let url = fake(answer, "x-consul-token").await;
    let state = TempDir::new("consul-new-base");
    let web = free_port();
    let stored = serde_json::to_vec(&json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http",
                       "trusted_proxies": ["0.0.0.0/1", "128.0.0.0/1"]}],
        "routes": [{"id": "old", "tenant": "file", "listeners": ["web"], "hosts": ["old.lan"],
                    "action": {"type": "respond", "status": 200, "body": "old"}}]
    }))
    .expect("json");
    std::fs::write(state.path().join("last-known-good.json"), &stored).expect("write");
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    let read = gw.read_lkg().expect("stored").expect("loads");
    let left_out = read.left_out.clone();
    let base = serde_json::to_value(&read.config).expect("json");
    gw.apply_stored(read).await.expect("applies");
    let (tx, rx) = tokio::sync::watch::channel(base.clone());
    let task = tokio::spawn(provider::run(
        provider::Provider {
            endpoint: client::http_endpoint(&url, None).expect("endpoint"),
            settings: settings(&state),
            base: rx,
            stored_base: Some(base.clone()),
            stored_left_out: left_out,
            swarm: false,
            catalog: Some(catalog::Catalog {
                kind: catalog::Kind::Consul,
                token_file: None,
                allow_loopback: true,
            }),
        },
        gw.clone(),
    ));
    let c = HttpClient::new(web);
    served(&c, "web.lan", "a", &gw).await;
    let status = serde_json::to_value(gw.status().await).expect("json");
    assert_eq!(status["left_out_total"], 1, "{status}");

    // What `config remove-unavailable` leaves: the same document without
    // the over-wide trusted_proxies.
    tx.send(base).expect("provider follows the base");
    // The catalog changes after that.
    *target.lock().unwrap() = b.addr;
    served(&c, "web.lan", "b", &gw).await;
    served(&c, "old.lan", "old", &gw).await;
    let status = serde_json::to_value(gw.status().await).expect("json");
    assert!(
        status.get("left_out_total").is_none(),
        "nothing left out: {status}"
    );
    drop(tx);
    task.abort();
}
