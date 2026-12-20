//! The default per-client connection limit (G-SEC-05): one client (an
//! IPv4 address or an IPv6 /64) holds at most 256 connections unless the
//! operator says otherwise; `0` turns the limit off; trusted proxies are
//! not counted, the clients they name in a PROXY header are.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DEFAULT_LIMIT: usize = 256;

fn cfg(target: SocketAddr, limits: Option<Value>, listener: Value) -> Value {
    let mut c = json!({
        "version": 1,
        "listeners": [listener],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    });
    if let Some(l) = limits {
        c["limits"] = l;
    }
    c
}

fn plain() -> Value {
    json!({"name": "web", "address": "127.0.0.1:0", "protocol": "http"})
}

async fn start(cfg: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, addr)
}

/// Opens a connection (after an optional PROXY header) and sends one
/// keep-alive request: the open connection if it was answered, `None` if
/// the gateway closed it without an answer.
async fn served(addr: SocketAddr, proxy: Option<&str>) -> Option<TcpStream> {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut req = proxy.unwrap_or_default().to_owned();
    req.push_str("GET / HTTP/1.1\r\nHost: h.test\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 && buf.starts_with(b"HTTP/1.1 200") => Some(s),
        Ok(_) => None,
        Err(_) => panic!("neither answered nor closed"),
    }
}

fn limited_connections(gw: &Gateway) -> String {
    let text = gw.metrics().encode();
    text.lines()
        .find(|l| l.starts_with("gateway_client_limit_rejections_total{kind=\"connections\"}"))
        .unwrap_or("none")
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_default_one_client_holds_at_most_256_connections() {
    let one = upstream("one").await;
    let (gw, addr) = start(cfg(one.addr, None, plain())).await;
    let mut held = Vec::new();
    for i in 0..DEFAULT_LIMIT {
        held.push(
            served(addr, None)
                .await
                .unwrap_or_else(|| panic!("connection {i} refused")),
        );
    }
    assert!(
        served(addr, None).await.is_none(),
        "connection 257 was served"
    );
    assert!(
        limited_connections(&gw).ends_with(" 1"),
        "{}",
        limited_connections(&gw)
    );
    // A freed slot is reused.
    drop(held.pop());
    let mut ok = false;
    for _ in 0..20 {
        if served(addr, None).await.is_some() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "the freed slot was not reused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_turns_the_connection_limit_off() {
    let one = upstream("one").await;
    let (_gw, addr) = start(cfg(
        one.addr,
        Some(json!({"max_connections_per_client": 0})),
        plain(),
    ))
    .await;
    let mut held = Vec::new();
    for i in 0..DEFAULT_LIMIT + 44 {
        held.push(
            served(addr, None)
                .await
                .unwrap_or_else(|| panic!("connection {i} refused")),
        );
    }
}

/// Behind a trusted balancer the limit applies to the real clients: the
/// balancer's own connections are not counted, and with the PROXY protocol
/// each connection counts against the client it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusted_proxies_are_exempt_and_proxy_protocol_clients_are_counted() {
    let one = upstream("one").await;
    let limits = Some(json!({"max_connections_per_client": 3}));
    let trusted = json!({"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                         "trusted_proxies": ["127.0.0.0/8"]});
    let (_gw, addr) = start(cfg(one.addr, limits.clone(), trusted)).await;
    let mut held = Vec::new();
    for i in 0..10 {
        held.push(
            served(addr, None)
                .await
                .unwrap_or_else(|| panic!("trusted proxy connection {i} refused")),
        );
    }

    let with_pp = json!({"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                         "trusted_proxies": ["127.0.0.0/8"], "proxy_protocol": true});
    let (_gw2, addr) = start(cfg(one.addr, limits, with_pp)).await;
    let a = "PROXY TCP4 203.0.113.9 10.0.0.1 40000 80\r\n";
    let b = "PROXY TCP4 198.51.100.4 10.0.0.1 40000 80\r\n";
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(
            served(addr, Some(a))
                .await
                .expect("client a within its limit"),
        );
    }
    assert!(
        served(addr, Some(a)).await.is_none(),
        "client a over its limit"
    );
    held.push(
        served(addr, Some(b))
            .await
            .expect("client b has its own count"),
    );
}

/// A client the balancer names in a PROXY header is never trusted itself,
/// even when its address is in a trusted range (clients behind the
/// balancer may share its private network): it is counted, and its
/// `X-Forwarded-For` is not believed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_named_in_a_proxy_header_is_not_a_trusted_proxy() {
    let one = upstream("one").await;
    let listener = json!({"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                          "trusted_proxies": ["127.0.0.0/8", "10.0.0.0/8"],
                          "proxy_protocol": true});
    let (_gw, addr) = start(cfg(
        one.addr,
        Some(json!({"max_connections_per_client": 1})),
        listener,
    ))
    .await;
    let named = "PROXY TCP4 10.1.2.3 10.0.0.1 40000 80\r\n";
    let _held = served(addr, Some(named))
        .await
        .expect("first connection served");
    assert!(
        served(addr, Some(named)).await.is_none(),
        "the named client is counted, not exempt as a trusted proxy"
    );
    // Its forwarding headers are not believed: the upstream sees the named
    // address, not the one it claims.
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let other = "PROXY TCP4 10.9.9.9 10.0.0.1 40000 80\r\n";
    let req = format!(
        "{other}GET /headers HTTP/1.1\r\nHost: h.test\r\nX-Forwarded-For: 192.0.2.77\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.expect("write");
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out))
        .await
        .expect("answered")
        .expect("read");
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        !out.contains("192.0.2.77"),
        "a spoofed client was believed: {out}"
    );
    assert!(out.contains("x-forwarded-for: 10.9.9.9"), "{out}");
}
