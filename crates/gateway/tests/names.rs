//! Target names (`container:port`) resolved by the control path.

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use ployrix_gateway::resolve::Lookup;
use ployrix_gateway_config::GatewayConfig;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A resolver whose answers the test changes, like Docker's DNS when a
/// container is replaced. It answers full socket addresses, so a name can
/// move between local test servers that differ only in port.
#[derive(Clone, Default)]
struct Dns(Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>);

impl Dns {
    fn set(&self, host: &str, addrs: &[SocketAddr]) {
        self.0
            .lock()
            .expect("lock")
            .insert(host.to_owned(), addrs.to_vec());
    }

    fn remove(&self, host: &str) {
        self.0.lock().expect("lock").remove(host);
    }

    fn lookup(&self) -> Lookup {
        let table = self.0.clone();
        Lookup::new(move |host, _port| {
            let answer = table.lock().expect("lock").get(&host).cloned();
            Box::pin(async move { answer.ok_or_else(|| std::io::Error::other("no such host")) })
        })
    }
}

fn doc(target: &str, refresh_ms: u64) -> serde_json::Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target}],
            "health_check": {"path": "/health", "interval_ms": 200, "timeout_ms": 100}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}],
        "resolver": {"refresh_ms": refresh_ms, "timeout_ms": 500}
    })
}

async fn start(dns: &Dns, value: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::with_lookup(None, dns.lookup());
    gw.apply(config(value)).await.expect("apply");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, HttpClient::new(addr))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_container_name_target_is_served() {
    let app = upstream("app").await;
    let dns = Dns::default();
    dns.set("web-1", &[app.addr]);
    let (gw, c) = start(&dns, doc("Web-1:8080", 60_000)).await;
    assert_eq!(c.get("h.test", "/").await.1, "app");

    let status = gw.status().await;
    let t = &status.upstreams[0].targets[0];
    assert_eq!(t.address.tcp(), Some(app.addr));
    assert_eq!(
        t.name.as_deref(),
        Some("web-1:8080"),
        "names are normalized"
    );
    assert!(t.healthy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_moves_traffic_when_a_name_changes_address() {
    let (blue, green) = (upstream("blue").await, upstream("green").await);
    let dns = Dns::default();
    dns.set("app", &[blue.addr]);
    let (gw, c) = start(&dns, doc("app:80", 500)).await;
    assert_eq!(c.get("h.test", "/").await.1, "blue");
    let generation = gw.status().await.generation;

    // The container behind the name is replaced. No new document is sent:
    // the periodic refresh alone moves traffic, and the new address passed
    // its first health check before the swap, so no request fails.
    dns.set("app", &[green.addr]);
    let mut saw_green = false;
    for _ in 0..100 {
        let (code, body, _) = c.get("h.test", "/").await;
        assert_eq!(code, StatusCode::OK);
        if body == "green" {
            saw_green = true;
            break;
        }
        assert_eq!(body, "blue");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_green, "refresh did not pick up the new address");
    for _ in 0..10 {
        assert_eq!(c.get("h.test", "/").await.1, "green");
    }
    assert_eq!(gw.status().await.generation, generation, "same document");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_failure_keeps_the_previous_addresses() {
    let app = upstream("app").await;
    let dns = Dns::default();
    dns.set("app", &[app.addr]);
    let (gw, c) = start(&dns, doc("app:80", 60_000)).await;
    dns.remove("app");
    assert!(!gw.refresh_targets().await, "nothing changed");
    assert_eq!(c.get("h.test", "/").await.1, "app");
    // A later document with the name still unresolvable keeps it too.
    let applied = gw
        .apply(config(doc("app:80", 60_000)))
        .await
        .expect("apply");
    assert!(
        applied.notices[0].contains("keeping its previous addresses"),
        "{:?}",
        applied.notices
    );
    assert_eq!(c.get("h.test", "/").await.1, "app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unresolvable_name_is_reported_and_admitted_once_it_resolves() {
    let app = upstream("app").await;
    let dns = Dns::default();
    let gw = Gateway::with_lookup(None, dns.lookup());
    let applied = gw
        .apply(config(doc("late:80", 60_000)))
        .await
        .expect("a name that does not resolve does not reject the document");
    assert!(
        applied.notices.iter().any(|n| n.contains("late:80")),
        "{:?}",
        applied.notices
    );
    let c = HttpClient::new(gw.listener_addr("web").await.expect("listener"));
    assert_eq!(
        c.get("h.test", "/").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    dns.set("late", &[app.addr]);
    assert!(gw.refresh_targets().await);
    assert_eq!(c.get("h.test", "/").await.1, "app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_the_last_name_stops_refreshing_and_ip_targets_still_work() {
    let app = upstream("app").await;
    let dns = Dns::default();
    dns.set("app", &[app.addr]);
    let (gw, c) = start(&dns, doc("app:80", 500)).await;
    gw.apply(config(doc(&app.addr.to_string(), 500)))
        .await
        .expect("apply");
    assert!(!gw.refresh_targets().await, "no names left to resolve");
    assert_eq!(c.get("h.test", "/").await.1, "app");
    assert_eq!(gw.status().await.upstreams[0].targets[0].name, None);
}

#[tokio::test]
async fn invalid_target_names_are_rejected() {
    let gw = Gateway::with_lookup(None, Dns::default().lookup());
    for bad in ["-bad:80", "a..b:80", "*.x:80", "x:0", "bad name:80"] {
        let err = gw.apply(config(doc(bad, 60_000))).await.expect_err(bad);
        assert!(
            err.to_string().contains("targets[0].address"),
            "{bad}: {err}"
        );
    }
    for unparsable in ["x", "x:99999", "x:port", "[::1:80", "::1:80"] {
        let parsed: Result<GatewayConfig, _> = serde_json::from_value(doc(unparsable, 60_000));
        assert!(parsed.is_err(), "{unparsable} parsed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_that_keeps_failing_loses_its_old_address() {
    // A container that is gone must not keep its IP in the routing table:
    // Docker may give that IP to another container.
    let app = upstream("app").await;
    let dns = Dns::default();
    dns.set("app", &[app.addr]);
    let (gw, c) = start(&dns, doc("app:80", 60_000)).await;
    dns.remove("app");
    let max = ployrix_gateway::resolve::MAX_STALE_PASSES;
    for _ in 1..max {
        assert!(!gw.refresh_targets().await);
        assert_eq!(c.get("h.test", "/").await.1, "app");
    }
    assert!(gw.refresh_targets().await, "address dropped");
    assert_eq!(
        c.get("h.test", "/").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // It comes back as soon as the name resolves again.
    dns.set("app", &[app.addr]);
    assert!(gw.refresh_targets().await);
    assert_eq!(c.get("h.test", "/").await.1, "app");
}
