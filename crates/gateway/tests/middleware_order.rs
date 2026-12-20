//! Middleware ordering (`middlewares.order`) and switching middlewares off
//! (`middlewares.disabled`) on a real gateway: the access checks run in
//! the order given, nothing can be moved in front of authentication, and a
//! cached answer is never handed to a caller that authentication refuses.

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::sync::Arc;

/// A gateway with one forward route to `up` carrying `middlewares`.
async fn gateway(up: &Upstream, middlewares: Value, extra: Value) -> (Arc<Gateway>, HttpClient) {
    let mut doc = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
            "middlewares": middlewares, "action": {"type": "forward", "upstream": "u"}}]
    });
    for (k, v) in extra.as_object().expect("object") {
        doc[k] = v.clone();
    }
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(addr))
}

/// The test client connects from 127.0.0.1, which this list leaves out.
fn blocked() -> Value {
    json!(["10.9.9.0/24"])
}

fn redirect() -> Value {
    json!({"to": "https://elsewhere.test", "status": 302})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_checks_run_in_the_canonical_order_by_default() {
    let up = upstream("app").await;
    let (_gw, c) = gateway(
        &up,
        json!({"ip_allowlist": blocked(), "redirect": redirect()}),
        json!({}),
    )
    .await;
    let (st, _, h) = c.get("h.test", "/x").await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "the allow list refuses before the redirect"
    );
    assert!(h.get("location").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_order_changes_which_check_answers() {
    let up = upstream("app").await;
    let (_gw, c) = gateway(
        &up,
        json!({"ip_allowlist": blocked(), "redirect": redirect(),
               "order": ["redirect", "ip_allowlist"]}),
        json!({}),
    )
    .await;
    let (st, _, h) = c.get("h.test", "/x?a=1").await;
    assert_eq!(st, StatusCode::FOUND, "the redirect now answers first");
    assert_eq!(
        h.get("location").and_then(|v| v.to_str().ok()),
        Some("https://elsewhere.test/x?a=1")
    );
    assert_eq!(up.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rate_limit_ordered_first_refuses_before_the_allow_list() {
    let up = upstream("app").await;
    let (_gw, c) = gateway(
        &up,
        json!({"ip_allowlist": blocked(),
               "rate_limit": {"average": 1, "burst": 1, "period_seconds": 60},
               "order": ["rate_limit"]}),
        json!({}),
    )
    .await;
    let (first, _, _) = c.get("h.test", "/").await;
    let (second, _, _) = c.get("h.test", "/").await;
    assert_eq!(
        first,
        StatusCode::FORBIDDEN,
        "the token passed, the allow list refused"
    );
    assert_eq!(
        second,
        StatusCode::TOO_MANY_REQUESTS,
        "the limiter answers first"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_middleware_does_not_run_and_enabling_it_restores_it() {
    let up = upstream("app").await;
    let hash = bcrypt::hash("right", 4).expect("hash");
    let auth = json!([{"username": "ops", "hash": hash}]);
    let (gw, c) = gateway(
        &up,
        json!({"basic_auth": auth, "disabled": ["basic_auth"]}),
        json!({}),
    )
    .await;
    let (st, body, _) = c.get("h.test", "/").await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "app"), "switched off");

    let readback = serde_json::to_value(&*gw.snapshot().config).expect("json");
    assert_eq!(
        readback["routes"][0]["middlewares"]["disabled"],
        json!(["basic_auth"]),
        "the document is kept as written"
    );
    assert!(readback["routes"][0]["middlewares"]["basic_auth"].is_array());

    let mut doc = readback;
    doc["routes"][0]["middlewares"]
        .as_object_mut()
        .expect("object")
        .remove("disabled");
    gw.apply(config(doc)).await.expect("apply");
    let (st, _, _) = c.get("h.test", "/").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "enabled again");
}

#[tokio::test]
async fn authentication_cannot_be_ordered_among_the_access_checks() {
    let hash = bcrypt::hash("right", 4).expect("hash");
    let doc = |order: Value| {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                "middlewares": {"basic_auth": [{"username": "ops", "hash": hash}],
                                "redirect": {"to": "https://e.test", "status": 302},
                                "order": order},
                "action": {"type": "forward", "upstream": "u"}}]
        })
    };
    for order in [
        json!(["basic_auth", "redirect"]),
        json!(["waf"]),
        json!(["cache"]),
    ] {
        let parsed = ployrix_gateway_config::GatewayConfig::from_json(
            doc(order.clone()).to_string().as_bytes(),
        );
        assert!(parsed.is_err(), "{order} must not parse");
    }
    // A step that is not set, or that is switched off, cannot be ordered.
    let mut d = doc(json!(["countries"]));
    let err = ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
        .expect_err("refused")
        .to_string();
    assert!(err.contains("countries is not set on this route"), "{err}");
    d["routes"][0]["middlewares"]["order"] = json!(["redirect"]);
    d["routes"][0]["middlewares"]["disabled"] = json!(["redirect"]);
    let err = ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
        .expect_err("refused")
        .to_string();
    assert!(err.contains("redirect is disabled"), "{err}");
}

#[cfg(feature = "cache")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cached_answer_is_never_given_to_a_caller_authentication_refuses() {
    let up = upstream("app").await;
    let hash = bcrypt::hash("right", 4).expect("hash");
    let (_gw, c) = gateway(
        &up,
        json!({"basic_auth": [{"username": "ops", "hash": hash}],
               "ip_allowlist": ["127.0.0.0/8"],
               "order": ["ip_allowlist"],
               "cache": {"default_ttl_seconds": 60}}),
        json!({"cache": {"memory_bytes": 1048576, "max_object_bytes": 65536}}),
    )
    .await;
    let good = format!("Basic {}", b64("ops:right"));
    for _ in 0..2 {
        let (st, body, _) = c
            .send(
                "h.test",
                http::Method::GET,
                "/page",
                bytes::Bytes::new(),
                &[("authorization", &good)],
            )
            .await;
        assert_eq!((st, body.as_str()), (StatusCode::OK, "app"));
    }
    let (st, body, _) = c.get("h.test", "/page").await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "authentication runs before the cache"
    );
    assert_ne!(body, "app");
    let (st, _, _) = c
        .send(
            "h.test",
            http::Method::GET,
            "/page",
            bytes::Bytes::new(),
            &[("authorization", "Basic b3BzOndyb25n")],
        )
        .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "a wrong password gets nothing cached either"
    );
}

#[cfg(feature = "cache")]
fn b64(s: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
