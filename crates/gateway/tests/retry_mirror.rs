//! Route retry policies and traffic mirroring against real backends:
//! which requests are retried and how often, the budget, and that a mirror
//! gets a sanitized copy without slowing the primary answer.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What a scripted backend does with its n-th request (from 0).
#[derive(Clone, Copy, Debug)]
enum Reply {
    Status(u16),
    /// Closes without a byte.
    Reset,
    /// Never answers.
    Hang,
}

/// A request as the backend received it.
#[derive(Clone, Debug)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn line(&self) -> &str {
        self.head.lines().next().unwrap_or_default()
    }
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    }
}

struct Backend {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    count: Arc<AtomicUsize>,
}

/// A backend that answers its n-th request with `script(n)`, one request
/// per connection.
async fn backend(script: fn(usize) -> Reply) -> Backend {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let count = Arc::new(AtomicUsize::new(0));
    let (s2, c2) = (seen.clone(), count.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            let (seen, count) = (s2.clone(), c2.clone());
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = vec![0u8; 8192];
                let head_end = loop {
                    if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&got[..head_end]).into_owned();
                let len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while got.len() < head_end + len {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let body = got[head_end..].to_vec();
                let n = count.fetch_add(1, Ordering::SeqCst);
                seen.lock().expect("seen").push(Seen { head, body });
                match script(n) {
                    Reply::Status(code) => {
                        let r = format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nn{}",
                            n % 10
                        );
                        let _ = s.write_all(r.as_bytes()).await;
                        let _ = s.shutdown().await;
                    }
                    Reply::Reset => {}
                    Reply::Hang => tokio::time::sleep(Duration::from_secs(30)).await,
                }
            });
        }
    });
    Backend { addr, seen, count }
}

async fn gateway(
    primary: SocketAddr,
    mirror_to: Option<SocketAddr>,
    route_extra: serde_json::Value,
) -> (Arc<Gateway>, HttpClient) {
    let mut upstreams = vec![json!({"id": "u", "tenant": "t",
        "targets": [{"address": primary.to_string()}],
        "timeouts": {"response_header_ms": 2000}})];
    if let Some(m) = mirror_to {
        upstreams.push(json!({"id": "shadow", "tenant": "t",
            "targets": [{"address": m.to_string()}]}));
    }
    let mut route = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
        "action": {"type": "forward", "upstream": "u"}});
    for (k, v) in route_extra.as_object().expect("object") {
        route[k] = v.clone();
    }
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": upstreams,
        "routes": [route]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(addr))
}

fn metric(gw: &Gateway, needle: &str) -> u64 {
    gw.metrics()
        .encode()
        .lines()
        .find(|l| l.starts_with(needle))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse::<f64>().ok())
        .map_or(0, |v| v as u64)
}

fn first_503(n: usize) -> Reply {
    if n == 0 {
        Reply::Status(503)
    } else {
        Reply::Status(200)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_status_is_retried_for_idempotent_bodyless_requests_only() {
    let b = backend(first_503).await;
    let (gw, c) = gateway(
        b.addr,
        None,
        json!({"retry": {"statuses": [503], "backoff_ms": 0, "max_backoff_ms": 0}}),
    )
    .await;
    let (st, _, _) = c.get("h.test", "/a").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b.count.load(Ordering::SeqCst), 2, "one retry");
    assert_eq!(
        metric(&gw, "gateway_retries_total{route=\"r\",outcome=\"status\"}"),
        1
    );

    // A write is never retried, whatever the status.
    let b = backend(first_503).await;
    let (_gw, c) = gateway(b.addr, None, json!({"retry": {"statuses": [503]}})).await;
    let (st, _, _) = c
        .send("h.test", Method::POST, "/a", Bytes::from_static(b"{}"), &[])
        .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.count.load(Ordering::SeqCst), 1);

    // A GET with a body is not replayed either.
    let b = backend(first_503).await;
    let (_gw, c) = gateway(b.addr, None, json!({"retry": {"statuses": [503]}})).await;
    let (st, _, _) = c
        .send("h.test", Method::GET, "/a", Bytes::from_static(b"q"), &[])
        .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.count.load(Ordering::SeqCst), 1);

    // Without a policy the status passes through untouched.
    let b = backend(first_503).await;
    let (_gw, c) = gateway(b.addr, None, json!({})).await;
    let (st, _, _) = c.get("h.test", "/a").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.count.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempts_are_bounded_and_the_last_answer_is_returned() {
    let b = backend(|_| Reply::Status(502)).await;
    let (_gw, c) = gateway(
        b.addr,
        None,
        json!({"retry": {"attempts": 3, "statuses": [502], "backoff_ms": 1, "max_backoff_ms": 2}}),
    )
    .await;
    let (st, body, _) = c.get("h.test", "/").await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(body, "n2", "the third attempt's own answer");
    assert_eq!(b.count.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_closed_before_an_answer_is_retried() {
    let b = backend(|n| {
        if n == 0 {
            Reply::Reset
        } else {
            Reply::Status(200)
        }
    })
    .await;
    let (_gw, c) = gateway(
        b.addr,
        None,
        json!({"retry": {"backoff_ms": 0, "max_backoff_ms": 0}}),
    )
    .await;
    let (st, _, _) = c.get("h.test", "/").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b.count.load(Ordering::SeqCst), 2);

    let b = backend(|n| {
        if n == 0 {
            Reply::Reset
        } else {
            Reply::Status(200)
        }
    })
    .await;
    let (_gw, c) = gateway(
        b.addr,
        None,
        json!({"retry": {"on_connect_failure": false, "statuses": [500]}}),
    )
    .await;
    let (st, _, _) = c.get("h.test", "/").await;
    assert_eq!(st, StatusCode::BAD_GATEWAY, "not enabled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_attempt_is_retried_after_its_own_timeout() {
    let b = backend(|n| {
        if n == 0 {
            Reply::Hang
        } else {
            Reply::Status(200)
        }
    })
    .await;
    let (_gw, c) = gateway(
        b.addr,
        None,
        json!({"retry": {"on_timeout": true, "per_try_timeout_ms": 200, "backoff_ms": 0, "max_backoff_ms": 0}}),
    )
    .await;
    let started = Instant::now();
    let (st, _, _) = c.get("h.test", "/").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(b.count.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_budget_stops_retry_storms() {
    let b = backend(|_| Reply::Status(503)).await;
    let (gw, c) = gateway(
        b.addr,
        None,
        json!({"retry": {"statuses": [503], "budget_percent": 10, "min_retries_per_second": 0, "backoff_ms": 0, "max_backoff_ms": 0}}),
    )
    .await;
    for _ in 0..40 {
        let (st, _, _) = c.get("h.test", "/").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    }
    let sent = b.count.load(Ordering::SeqCst);
    // 10 % of the requests seen so far, never one retry per request.
    assert!(
        (40..=44).contains(&sent),
        "{sent} backend requests for 40 client requests"
    );
    assert!(
        metric(
            &gw,
            "gateway_retries_total{route=\"r\",outcome=\"budget_exhausted\"}"
        ) >= 36
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mirror_gets_a_sanitized_copy_and_never_slows_the_primary() {
    let primary = backend(|_| Reply::Status(200)).await;
    let shadow = backend(|_| Reply::Hang).await;
    let (gw, c) = gateway(
        primary.addr,
        Some(shadow.addr),
        json!({"mirror": {"upstream": "shadow", "percent": 100, "timeout_ms": 300}}),
    )
    .await;
    let started = Instant::now();
    let (st, _, _) = c
        .send(
            "h.test",
            Method::GET,
            "/p?token=secret",
            Bytes::new(),
            &[
                ("authorization", "Bearer x"),
                ("cookie", "s=1"),
                ("x-api-key", "k"),
                ("x-trace", "t1"),
                ("x-forwarded-for", "6.6.6.6"),
                ("x-real-ip", "6.6.6.6"),
                ("x_forwarded_host", "evil.test"),
            ],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "the hanging mirror did not hold the primary"
    );
    assert!(
        eventually(Duration::from_secs(2), || shadow
            .count
            .load(Ordering::SeqCst)
            == 1)
        .await
    );
    let copy = shadow.seen.lock().expect("seen")[0].clone();
    assert_eq!(copy.line(), "GET /p HTTP/1.1", "no query by default");
    assert_eq!(copy.header("x-ployrix-mirror").as_deref(), Some("1"));
    assert_eq!(copy.header("x-trace").as_deref(), Some("t1"));
    for secret in ["authorization", "cookie", "x-api-key"] {
        assert!(copy.header(secret).is_none(), "{secret} was copied");
    }
    // The client's identity as the gateway knows it, never as claimed.
    assert_eq!(copy.header("x-forwarded-for").as_deref(), Some("127.0.0.1"));
    assert_eq!(copy.header("x-real-ip").as_deref(), Some("127.0.0.1"));
    assert!(copy.header("x_forwarded_host").is_none());
    let original = primary.seen.lock().expect("seen")[0].clone();
    assert_eq!(original.line(), "GET /p?token=secret HTTP/1.1");
    assert_eq!(
        original.header("authorization").as_deref(),
        Some("Bearer x")
    );
    assert!(original.header("x-ployrix-mirror").is_none());
    assert!(
        eventually(Duration::from_secs(2), || metric(
            &gw,
            "gateway_mirror_requests_total{route=\"r\",outcome=\"timeout\"}"
        ) == 1)
        .await
    );

    // Writes are not copied by default, and a copy is never copied again.
    let (st, _, _) = c
        .send("h.test", Method::POST, "/w", Bytes::from_static(b"x"), &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = c
        .send(
            "h.test",
            Method::GET,
            "/loop",
            Bytes::new(),
            &[("x-ployrix-mirror", "1")],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(shadow.count.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mirrored_writes_carry_their_body_when_allowed() {
    let primary = backend(|_| Reply::Status(201)).await;
    let shadow = backend(|_| Reply::Status(200)).await;
    let (_gw, c) = gateway(
        primary.addr,
        Some(shadow.addr),
        json!({"mirror": {"upstream": "shadow", "percent": 100, "methods": ["POST"],
                          "allow_writes": true, "body": true, "max_body_bytes": 16}}),
    )
    .await;
    let (st, _, _) = c
        .send(
            "h.test",
            Method::POST,
            "/w",
            Bytes::from_static(b"hello"),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(
        eventually(Duration::from_secs(2), || shadow
            .count
            .load(Ordering::SeqCst)
            == 1)
        .await
    );
    assert_eq!(shadow.seen.lock().expect("seen")[0].body, b"hello");
    assert_eq!(primary.seen.lock().expect("seen")[0].body, b"hello");

    // Over the limit: the primary still gets it, the mirror does not.
    let (st, _, _) = c
        .send(
            "h.test",
            Method::POST,
            "/w",
            Bytes::from_static(b"0123456789abcdefXYZ"),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(shadow.count.load(Ordering::SeqCst), 1);
    assert_eq!(primary.count.load(Ordering::SeqCst), 2);
}

#[test]
fn unsafe_policies_are_refused() {
    let doc = |route: serde_json::Value| {
        let mut r = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
            "action": {"type": "forward", "upstream": "u"}});
        for (k, v) in route.as_object().expect("object") {
            r[k] = v.clone();
        }
        config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [
                {"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:1"}]},
                {"id": "other", "tenant": "o", "targets": [{"address": "127.0.0.1:2"}]}
            ],
            "routes": [r]
        }))
        .validate()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
    };
    assert!(doc(json!({"retry": {"methods": ["POST"]}})).contains("idempotent"));
    assert!(doc(json!({"retry": {"attempts": 9}})).contains("attempts"));
    assert!(doc(json!({"retry": {"statuses": [404]}})).contains("429"));
    assert!(doc(json!({"retry": {"on_timeout": true}})).contains("per_try_timeout_ms"));
    assert!(doc(json!({"mirror": {"upstream": "u", "percent": 10}})).contains("differ"));
    assert!(
        doc(json!({"mirror": {"upstream": "other", "percent": 10}})).contains("another tenant")
    );
    assert!(
        doc(json!({"mirror": {"upstream": "nope", "percent": 10}})).contains("unknown upstream")
    );
    assert!(
        doc(json!({"mirror": {"upstream": "other", "percent": 10, "methods": ["POST"]}}))
            .contains("allow_writes")
    );
    assert_eq!(doc(json!({"retry": {}})), "");
}
