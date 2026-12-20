//! The WAF hop compiled from a route's `waf` policy (ADR G0009), against
//! stand-ins for the WAF (an echo upstream) and its health listener: the
//! site header is set by the gateway whatever the client sends, blocking
//! answers 503 while the WAF is down, detection and fail-open go to the
//! application, and a route without a policy is untouched. The real
//! Coraza container is exercised by the admin crate's Docker test.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;

fn doc(waf: &Upstream, health_port: u16, app: &Upstream, policy: Value) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [
            {"id": "shop", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"],
             "action": {"type": "forward", "upstream": "app"}, "waf": policy},
            {"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.test"],
             "action": {"type": "forward", "upstream": "app"}}
        ],
        "waf": {"address": waf.addr.to_string(), "health_port": health_port,
                "check_interval_ms": 500}
    })
}

const SPOOFED: [(&str, &str); 4] = [
    ("x-ployrix-waf-site", "plain"),
    ("X_Ployrix_Waf_Site", "plain"),
    ("x-ployrix_waf-site", "plain"),
    ("x_ployrix-waf_site", "plain"),
];

/// Waits until `host` answers `want` (the health check settles).
async fn until(c: &HttpClient, host: &str, want: (StatusCode, &str)) -> (StatusCode, String) {
    let mut last = (StatusCode::IM_A_TEAPOT, String::new());
    for _ in 0..300 {
        let (code, body, _) = c.send(host, Method::GET, "/", Bytes::new(), &[]).await;
        last = (code, body);
        if last.0 == want.0 && last.1 == want.1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    last
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_site_header_is_the_gateways_whatever_the_client_sends() {
    let (waf, hc, app) = (
        upstream("waf").await,
        upstream("hc").await,
        upstream("app").await,
    );
    let gw = ployrix_gateway::Gateway::new(None);
    gw.apply(config(doc(
        &waf,
        hc.addr.port(),
        &app,
        json!({"mode": "block"}),
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("web"));
    let (code, body) = until(&c, "shop.test", (StatusCode::OK, "waf")).await;
    assert_eq!(
        (code, body.as_str()),
        (StatusCode::OK, "waf"),
        "protected routes reach the WAF"
    );

    let (code, body, _) = c
        .send("shop.test", Method::GET, "/headers", Bytes::new(), &SPOOFED)
        .await;
    assert_eq!(code, StatusCode::OK);
    let site: Vec<&str> = body
        .lines()
        .filter(|l| {
            let name = l.split(':').next().unwrap_or("").replace('_', "-");
            name.eq_ignore_ascii_case("x-ployrix-waf-site")
        })
        .collect();
    assert_eq!(site, ["x-ployrix-waf-site: shop"], "{body}");

    // The route without a policy is untouched: straight to the app, and
    // the gateway adds nothing (the header is the client's business there).
    let (code, body, _) = c
        .send(
            "plain.test",
            Method::GET,
            "/headers",
            Bytes::new(),
            &SPOOFED[..1],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-ployrix-waf-site: plain"), "{body}");
    assert_eq!(app.hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Readback shows the document as written; the hop is a live upstream.
    let snap = gw.snapshot();
    assert!(snap.config.upstreams.iter().all(|u| !u.id.contains('~')));
    assert!(snap.upstreams.contains_key("app~waf"));
    assert!(gw.upstream_status("app~waf").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_down_waf_blocks_in_block_mode_and_falls_back_otherwise() {
    let (waf, app) = (upstream("waf").await, upstream("app").await);
    let hc = upstream("hc").await;
    let health = hc.addr.port();
    let gw = ployrix_gateway::Gateway::new(None);
    gw.apply(config(doc(&waf, health, &app, json!({"mode": "detect"}))))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("web"));
    assert_eq!(
        until(&c, "shop.test", (StatusCode::OK, "waf")).await.1,
        "waf"
    );

    // The WAF's health listener goes away.
    drop(hc);
    let got = until(&c, "shop.test", (StatusCode::OK, "app")).await;
    assert_eq!(got, (StatusCode::OK, "app".into()), "detection fails open");

    gw.apply(config(doc(&waf, health, &app, json!({"mode": "block"}))))
        .await
        .expect("apply");
    let got = until(&c, "shop.test", (StatusCode::SERVICE_UNAVAILABLE, "")).await;
    assert_eq!(
        got.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "block fails closed: {got:?}"
    );

    gw.apply(config(doc(
        &waf,
        health,
        &app,
        json!({"mode": "block", "fail_mode": "open"}),
    )))
    .await
    .expect("apply");
    let got = until(&c, "shop.test", (StatusCode::OK, "app")).await;
    assert_eq!(got, (StatusCode::OK, "app".into()), "fail_mode open");

    // The unprotected route never depended on the WAF.
    let before = waf.hits.load(std::sync::atomic::Ordering::SeqCst);
    let (code, body, _) = c
        .send("plain.test", Method::GET, "/", Bytes::new(), &[])
        .await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "app"));
    assert_eq!(waf.hits.load(std::sync::atomic::Ordering::SeqCst), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_module_refuses_policies_and_compiles_nothing() {
    let (waf, hc, app) = (
        upstream("waf").await,
        upstream("hc").await,
        upstream("app").await,
    );
    let gw = ployrix_gateway::Gateway::new(None);
    let mut d = doc(&waf, hc.addr.port(), &app, json!({"mode": "block"}));
    d["modules"] = json!({"waf": {"enabled": false}});
    let e = gw.apply(config(d.clone())).await.expect_err("refused");
    assert!(
        e.to_string()
            .contains("waf is disabled but the configuration uses it")
            || format!("{:?}", e.details())
                .contains("waf is disabled but the configuration uses it"),
        "{e}"
    );
    // Without the section and the policy, nothing of the hop exists.
    d.as_object_mut().unwrap().remove("waf");
    d["routes"][0].as_object_mut().unwrap().remove("waf");
    gw.apply(config(d)).await.expect("apply");
    let snap = gw.snapshot();
    assert_eq!(snap.upstreams.len(), 1);
    assert!(
        !snap
            .modules
            .contains(ployrix_gateway::config::ModuleId::Waf)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_encoded_path_cannot_pick_the_weaker_policy_on_the_same_host() {
    let (waf, hc, app) = (
        upstream("waf").await,
        upstream("hc").await,
        upstream("app").await,
    );
    let gw = ployrix_gateway::Gateway::new(None);
    let mut d = doc(&waf, hc.addr.port(), &app, json!({"mode": "detect"}));
    // The stricter policy on a path of the same host as the lenient one.
    d["routes"].as_array_mut().unwrap().push(json!({
        "id": "strict", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"],
        "path_prefix": "/headers",
        "action": {"type": "forward", "upstream": "app"},
        "waf": {"mode": "block", "paranoia": 3}
    }));
    gw.apply(config(d)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("web"));
    until(&c, "shop.test", (StatusCode::OK, "waf")).await;

    let site = |body: &str| {
        body.lines()
            .find_map(|l| l.strip_prefix("x-ployrix-waf-site: "))
            .map(str::to_owned)
    };
    let (code, body, _) = c
        .send("shop.test", Method::GET, "/headers", Bytes::new(), &[])
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(site(&body).as_deref(), Some("strict"), "{body}");

    // `%68` is `h`: the application would serve /headers, under the
    // lenient policy if the gateway routed the raw path.
    let before = waf.hits.load(std::sync::atomic::Ordering::SeqCst);
    for path in ["/%68eaders", "/%68%65aders?id=1", "/x/..;/headers"] {
        let (code, body, _) = c
            .send("shop.test", Method::GET, path, Bytes::new(), &[])
            .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{path}: {body}");
    }
    assert_eq!(
        waf.hits.load(std::sync::atomic::Ordering::SeqCst),
        before,
        "refused before the hop"
    );
    // Other encodings are untouched and routed as before.
    let (code, body, _) = c
        .send("shop.test", Method::GET, "/a%20b", Bytes::new(), &[])
        .await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "waf"));
}
