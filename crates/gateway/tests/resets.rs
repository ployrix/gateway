//! HTTP/2 clients that ask and take it back at once (rapid reset,
//! CVE-2023-44487): the connection is closed, others are not affected.

mod common;

use bytes::Bytes;
use common::*;
use http_body_util::Empty;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Sender = hyper::client::conn::http2::SendRequest<Empty<Bytes>>;

/// Answers `/quick` at once and nothing else ever.
async fn app() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    if buf.starts_with(b"GET /quick ") {
                        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        if s.write_all(answer).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn h2(addr: SocketAddr) -> Sender {
    let io = tokio::net::TcpStream::connect(addr).await.expect("connect");
    // As every HTTP/2 client: otherwise Linux may hold back the requests
    // until they are sent together with their resets, which h2 itself ends.
    io.set_nodelay(true).expect("nodelay");
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send
}

fn get(path: &str) -> http::Request<Empty<Bytes>> {
    http::Request::get(format!("http://h.test{path}"))
        .body(Empty::new())
        .expect("request")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_takes_back_all_it_asks_loses_its_connection() {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app().await.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");

    let mut steady = h2(addr).await;
    // Also one that has as many answered in between.
    for between in [0, 60] {
        let mut attacker = h2(addr).await;
        let mut sent = 0;
        while !attacker.is_closed() && sent < 5_000 {
            let mut asked = Vec::new();
            for _ in 0..50 {
                if attacker.ready().await.is_err() {
                    break;
                }
                asked.push(tokio::spawn(attacker.send_request(get("/never"))));
            }
            sent += asked.len();
            for _ in 0..between {
                if attacker.ready().await.is_err() {
                    break;
                }
                let _ = attacker.send_request(get("/quick")).await;
            }
            // Long enough to reach the gateway, far too short for an answer.
            tokio::time::sleep(Duration::from_millis(20)).await;
            for a in asked {
                a.abort();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            let answer = steady.send_request(get("/quick")).await.expect("answer");
            assert_eq!(answer.status(), 200);
        }
        assert!(attacker.is_closed(), "still open after {sent} requests");
        assert!((200..1_500).contains(&sent), "closed after {sent} requests");
    }
    assert!(
        gw.metrics()
            .encode()
            .contains("gateway_client_limit_rejections_total{kind=\"rapid_resets\"}"),
        "counted"
    );
}
