//! Overload protection (G-PROT-*): per-route in-flight limits
//! with a bounded queue, and the 503 + `Retry-After` they answer with.

mod common;

use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// A backend whose `/hold` requests wait until the test releases them
/// (one permit per request); anything else answers at once. Counts what
/// it has in flight and the most it ever had.
struct Held {
    addr: SocketAddr,
    release: Arc<Semaphore>,
    in_flight: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release.close();
        self.task.abort();
    }
}

impl Held {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let release = Arc::new(Semaphore::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (r, f, p) = (release.clone(), in_flight.clone(), peak.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    continue;
                };
                let (r, f, p) = (r.clone(), f.clone(), p.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let (r, f, p) = (r.clone(), f.clone(), p.clone());
                        async move {
                            if req.uri().path() == "/hold" {
                                let n = f.fetch_add(1, Ordering::SeqCst) + 1;
                                p.fetch_max(n, Ordering::SeqCst);
                                if let Ok(permit) = r.acquire().await {
                                    permit.forget();
                                }
                                f.fetch_sub(1, Ordering::SeqCst);
                            }
                            Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from("done"))))
                        }
                    });
                    // HTTP/1.1, or HTTP/2 for an `h2c` upstream (which the
                    // gateway sends over one connection: room for every
                    // held stream).
                    let mut b = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    b.http2().max_concurrent_streams(1_024);
                    let _ = b.serve_connection(TokioIo::new(s), svc).await;
                });
            }
        });
        Self {
            addr,
            release,
            in_flight,
            peak,
            task,
        }
    }

    /// Waits until the backend holds `n` requests.
    async fn holding(&self, n: usize) {
        assert!(
            eventually(Duration::from_secs(5), || self
                .in_flight
                .load(Ordering::SeqCst)
                == n)
            .await,
            "backend holds {} requests, expected {n}",
            self.in_flight.load(Ordering::SeqCst)
        );
    }
}

async fn start(cfg: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, addr)
}

fn metric(gw: &Gateway, kind: &str) -> u64 {
    let prefix = format!("gateway_overload_rejections_total{{kind=\"{kind}\"}} ");
    gw.metrics()
        .encode()
        .lines()
        .find_map(|l| l.strip_prefix(&prefix)?.parse().ok())
        .unwrap_or(0)
}

/// Two routes on one backend; `limited` has `limits`, `free` none.
fn two_routes(backend: SocketAddr, limits: Value) -> Value {
    json!({
        "version": 1,
        "limits": {"max_connections_per_client": 0},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": backend.to_string()}]}],
        "routes": [
            {"id": "limited", "tenant": "t", "listeners": ["web"], "hosts": ["limited.test"],
             "action": {"type": "forward", "upstream": "u"}, "limits": limits},
            {"id": "free", "tenant": "t", "listeners": ["web"], "hosts": ["free.test"],
             "action": {"type": "forward", "upstream": "u"}}
        ]
    })
}

fn spawn_get(
    client: &HttpClient,
    host: &'static str,
    path: &'static str,
) -> tokio::task::JoinHandle<(http::StatusCode, http::HeaderMap, Duration)> {
    let c = client.clone();
    tokio::spawn(async move {
        let t = Instant::now();
        let (code, _, headers) = c.get(host, path).await;
        (code, headers, t.elapsed())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_in_flight_limit_queues_then_refuses_with_retry_after() {
    let backend = Held::start().await;
    let (gw, addr) = start(two_routes(
        backend.addr,
        json!({"max_in_flight": 2, "max_queue": 1, "queue_timeout_ms": 400}),
    ))
    .await;
    let client = HttpClient::new(addr);

    let a = spawn_get(&client, "limited.test", "/hold");
    let b = spawn_get(&client, "limited.test", "/hold");
    backend.holding(2).await;
    // The third waits in the queue; the fourth finds the queue full.
    let queued = spawn_get(&client, "limited.test", "/hold");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (code, _, headers) = client.get("limited.test", "/hold").await;
    assert_eq!(code, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[http::header::RETRY_AFTER], "1");
    assert_eq!(metric(&gw, "route_in_flight"), 1);

    // Another route on the same backend is not affected.
    let free = spawn_get(&client, "free.test", "/hold");
    backend.holding(3).await;

    // The queued request gives up after its timeout, with Retry-After.
    let (code, headers, waited) = queued.await.expect("task");
    assert_eq!(code, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[http::header::RETRY_AFTER], "1");
    assert!(waited >= Duration::from_millis(350), "{waited:?}");
    assert_eq!(metric(&gw, "route_queue_timeout"), 1);
    assert_eq!(
        backend.peak.load(Ordering::SeqCst),
        3,
        "limited route held 2, free 1"
    );

    backend.release.add_permits(3);
    for t in [a, b, free] {
        assert_eq!(t.await.expect("task").0, http::StatusCode::OK);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freed_place_goes_to_the_queue() {
    let backend = Held::start().await;
    let (_gw, addr) = start(two_routes(
        backend.addr,
        json!({"max_in_flight": 1, "max_queue": 4, "queue_timeout_ms": 10000}),
    ))
    .await;
    let client = HttpClient::new(addr);
    let first = spawn_get(&client, "limited.test", "/hold");
    backend.holding(1).await;
    let second = spawn_get(&client, "limited.test", "/hold");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Still one at the backend: the second waits at the gateway.
    assert_eq!(backend.in_flight.load(Ordering::SeqCst), 1);
    backend.release.add_permits(1);
    assert_eq!(first.await.expect("task").0, http::StatusCode::OK);
    backend.holding(1).await;
    backend.release.add_permits(1);
    let (code, _, waited) = second.await.expect("task");
    assert_eq!(code, http::StatusCode::OK);
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    assert_eq!(backend.peak.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_queue_the_limit_refuses_at_once() {
    let backend = Held::start().await;
    let (gw, addr) = start(two_routes(backend.addr, json!({"max_in_flight": 1}))).await;
    let client = HttpClient::new(addr);
    let first = spawn_get(&client, "limited.test", "/hold");
    backend.holding(1).await;
    let t = Instant::now();
    let (code, _, _) = client.get("limited.test", "/").await;
    assert_eq!(code, http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(t.elapsed() < Duration::from_millis(300));
    assert_eq!(metric(&gw, "route_in_flight"), 1);
    backend.release.add_permits(1);
    assert_eq!(first.await.expect("task").0, http::StatusCode::OK);
    // The place came back.
    assert_eq!(
        client.get("limited.test", "/").await.0,
        http::StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_keeps_what_is_in_flight_and_applies_the_new_limit() {
    let backend = Held::start().await;
    let cfg = |max: u32| two_routes(backend.addr, json!({"max_in_flight": max}));
    let (gw, addr) = start(cfg(2)).await;
    let client = HttpClient::new(addr);
    let a = spawn_get(&client, "limited.test", "/hold");
    let b = spawn_get(&client, "limited.test", "/hold");
    backend.holding(2).await;
    // Lowered to 1 with 2 in flight: nobody new until both have left.
    gw.apply(config(cfg(1))).await.expect("reload");
    assert_eq!(
        client.get("limited.test", "/").await.0,
        http::StatusCode::SERVICE_UNAVAILABLE
    );
    // Raised to 3: one more fits beside the two.
    gw.apply(config(cfg(3))).await.expect("reload");
    assert_eq!(
        client.get("limited.test", "/").await.0,
        http::StatusCode::OK
    );
    backend.release.add_permits(2);
    for t in [a, b] {
        assert_eq!(t.await.expect("task").0, http::StatusCode::OK);
    }
}

#[test]
fn route_limits_are_validated() {
    let bad = |limits: Value| {
        let doc = two_routes("127.0.0.1:1".parse().expect("addr"), limits);
        let cfg: ployrix_gateway::config::GatewayConfig =
            serde_json::from_value(doc).expect("schema");
        cfg.validate().expect_err("refused").to_string()
    };
    assert!(
        bad(json!({"max_queue": 5})).contains("routes[0].limits.max_queue: needs max_in_flight")
    );
    assert!(
        bad(json!({"max_in_flight": 2, "queue_timeout_ms": 0}))
            .contains("routes[0].limits.queue_timeout_ms")
    );
    assert!(bad(json!({"max_in_flight": 2_000_000})).contains("routes[0].limits.max_in_flight"));
}

/// Opens a connection and sends one keep-alive request: the connection if
/// it was answered within `wait`, `None` if not (not accepted yet).
async fn served_within(addr: SocketAddr, wait: Duration) -> (tokio::net::TcpStream, bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: free.test\r\n\r\n")
        .await
        .expect("write");
    let mut buf = [0u8; 512];
    let ok = matches!(
        tokio::time::timeout(wait, s.read(&mut buf)).await,
        Ok(Ok(n)) if n > 0 && buf.starts_with(b"HTTP/1.1 200")
    );
    (s, ok)
}

/// Reads the answer of a connection that was waiting in the backlog.
async fn answered(s: &mut tokio::net::TcpStream, wait: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 512];
    matches!(
        tokio::time::timeout(wait, s.read(&mut buf)).await,
        Ok(Ok(n)) if n > 0 && buf.starts_with(b"HTTP/1.1 200")
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_listener_limit_applies_to_the_running_listener() {
    let one = upstream("one").await;
    let cfg = |max: u32| {
        let mut c = two_routes(one.addr, json!({}));
        c["limits"]["max_connections_per_listener"] = json!(max);
        c
    };
    let (gw, addr) = start(cfg(3)).await;
    let short = Duration::from_millis(400);
    let (a, ok) = served_within(addr, short).await;
    assert!(ok);
    let (b, ok) = served_within(addr, short).await;
    assert!(ok);
    // Lowered to 2 with 2 open: the third waits in the backlog, no restart.
    gw.apply(config(cfg(2))).await.expect("reload");
    assert_eq!(gw.listener_addr("web").await, Some(addr), "same listener");
    let (mut c, ok) = served_within(addr, short).await;
    assert!(!ok, "served over the lowered limit");
    drop(a);
    assert!(
        answered(&mut c, Duration::from_secs(3)).await,
        "a freed slot lets it in"
    );
    // Raised to 4: two more at once.
    gw.apply(config(cfg(4))).await.expect("reload");
    let (_d, ok) = served_within(addr, short).await;
    assert!(ok, "raised limit not applied");
    drop((b, c));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_total_connection_limit_spans_listeners() {
    let one = upstream("one").await;
    let mut c = two_routes(one.addr, json!({}));
    c["listeners"] = json!([
        {"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
        {"name": "alt", "address": "127.0.0.1:0", "protocol": "http"}
    ]);
    c["routes"][1]["listeners"] = json!(["web", "alt"]);
    c["limits"]["max_connections"] = json!(2);
    let (gw, web) = start(c.clone()).await;
    let alt = gw.listener_addr("alt").await.expect("alt");
    let short = Duration::from_millis(400);
    let (a, ok) = served_within(web, short).await;
    assert!(ok);
    let (_b, ok) = served_within(alt, short).await;
    assert!(ok);
    // Both listeners are under their own limit, the total is reached.
    let (mut third, ok) = served_within(alt, short).await;
    assert!(!ok, "served over the total");
    drop(a);
    assert!(answered(&mut third, Duration::from_secs(3)).await);
    // Turned off by a reload: no total any more.
    c["limits"]["max_connections"] = json!(0);
    gw.apply(config(c)).await.expect("reload");
    let (_e, ok) = served_within(web, short).await;
    assert!(ok, "total still applied after it was turned off");
}

fn upstream_errors(gw: &Gateway, kind: &str) -> u64 {
    let needle = format!("kind=\"{kind}\"");
    gw.metrics()
        .encode()
        .lines()
        .filter(|l| l.starts_with("gateway_upstream_errors_total{") && l.contains(&needle))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
        .sum()
}

/// A route whose upstream has `targets` and `timeouts`.
fn timed(targets: &[SocketAddr], timeouts: Value) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "balancing": "round_robin",
                       "targets": targets.iter().map(|t| json!({"address": t.to_string()})).collect::<Vec<_>>(),
                       "timeouts": timeouts}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_total_budget_ends_a_slow_request_across_attempts() {
    let backend = Held::start().await;
    // A target that refuses connections makes the gateway try the next
    // one; the second attempt then waits for headers that never come.
    let refused = {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        l.local_addr().expect("addr")
    };
    let (gw, addr) = start(timed(
        &[refused, backend.addr],
        json!({"response_header_ms": 5000, "total_ms": 400}),
    ))
    .await;
    let client = HttpClient::new(addr);
    for _ in 0..2 {
        let t = Instant::now();
        let (code, _, _) = client.get("h.test", "/hold").await;
        let took = t.elapsed();
        assert_eq!(code, http::StatusCode::GATEWAY_TIMEOUT);
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_millis(2_000),
            "{took:?}"
        );
    }
    assert_eq!(upstream_errors(&gw, "total_timeout"), 2);
    backend.release.add_permits(10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_total_budget_each_attempt_keeps_its_own_timeout() {
    let backend = Held::start().await;
    let (gw, addr) = start(timed(&[backend.addr], json!({"response_header_ms": 600}))).await;
    let client = HttpClient::new(addr);
    let t = Instant::now();
    assert_eq!(
        client.get("h.test", "/hold").await.0,
        http::StatusCode::GATEWAY_TIMEOUT
    );
    assert!(
        t.elapsed() >= Duration::from_millis(550),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(upstream_errors(&gw, "total_timeout"), 0);
    assert_eq!(upstream_errors(&gw, "timeout"), 1);
    // A request under the budget is untouched by it.
    let (gw2, addr2) = start(timed(&[backend.addr], json!({"total_ms": 5000}))).await;
    assert_eq!(
        HttpClient::new(addr2).get("h.test", "/").await.0,
        http::StatusCode::OK
    );
    assert_eq!(upstream_errors(&gw2, "total_timeout"), 0);
    backend.release.add_permits(10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_upstream_limit_holds_under_ten_times_the_load_and_isolates_backends() {
    let slow = Held::start().await;
    let other = Held::start().await;
    let cfg = json!({
        "version": 1,
        "limits": {"max_connections_per_client": 0},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "slow", "tenant": "t", "targets": [{"address": slow.addr.to_string()}],
             "limits": {"max_connections": 3, "max_queue": 40, "queue_timeout_ms": 500}},
            {"id": "other", "tenant": "t", "targets": [{"address": other.addr.to_string()}]}
        ],
        "routes": [
            {"id": "a", "tenant": "t", "listeners": ["web"], "hosts": ["slow.test"],
             "action": {"type": "forward", "upstream": "slow"}},
            {"id": "b", "tenant": "t", "listeners": ["web"], "hosts": ["other.test"],
             "action": {"type": "forward", "upstream": "other"}}
        ]
    });
    let (gw, addr) = start(cfg).await;
    let client = HttpClient::new(addr);
    let load: Vec<_> = (0..30)
        .map(|_| spawn_get(&client, "slow.test", "/hold"))
        .collect();
    slow.holding(3).await;
    // The other upstream still gets its requests through.
    let b = spawn_get(&client, "other.test", "/hold");
    other.holding(1).await;
    // Everything over the limit waited, then got 503 with Retry-After.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(slow.peak.load(Ordering::SeqCst), 3);
    assert_eq!(metric(&gw, "upstream_queue_timeout"), 27);
    slow.release.add_permits(3);
    other.release.add_permits(1);
    let mut ok = 0;
    for t in load {
        let (code, headers, _) = t.await.expect("task");
        match code {
            http::StatusCode::OK => ok += 1,
            http::StatusCode::SERVICE_UNAVAILABLE => {
                assert_eq!(headers[http::header::RETRY_AFTER], "1");
            }
            c => panic!("unexpected {c}"),
        }
    }
    assert_eq!(ok, 3);
    assert_eq!(b.await.expect("task").0, http::StatusCode::OK);
    assert_eq!(
        slow.peak.load(Ordering::SeqCst),
        3,
        "never more than the limit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_request_gets_the_upstream_place_when_one_frees() {
    let slow = Held::start().await;
    let mut cfg = timed(&[slow.addr], json!({}));
    cfg["upstreams"][0]["limits"] =
        json!({"max_connections": 1, "max_queue": 1, "queue_timeout_ms": 10000});
    let (gw, addr) = start(cfg).await;
    let client = HttpClient::new(addr);
    let first = spawn_get(&client, "h.test", "/hold");
    slow.holding(1).await;
    let second = spawn_get(&client, "h.test", "/hold");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The queue holds one: a third is refused at once.
    assert_eq!(
        client.get("h.test", "/").await.0,
        http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(metric(&gw, "upstream_connections"), 1);
    slow.release.add_permits(1);
    assert_eq!(first.await.expect("task").0, http::StatusCode::OK);
    slow.holding(1).await;
    slow.release.add_permits(1);
    assert_eq!(second.await.expect("task").0, http::StatusCode::OK);
    assert_eq!(slow.peak.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saturated_tenant_cannot_raise_another_tenants_error_rate() {
    let busy = Held::start().await;
    let quiet = upstream("quiet").await;
    let cfg = |limits: Value| {
        json!({
            "version": 1,
            "limits": limits,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [
                {"id": "a", "tenant": "alpha", "targets": [{"address": busy.addr.to_string()}]},
                {"id": "b", "tenant": "beta", "targets": [{"address": quiet.addr.to_string()}]}
            ],
            "routes": [
                {"id": "a1", "tenant": "alpha", "listeners": ["web"], "hosts": ["one.alpha.test"],
                 "action": {"type": "forward", "upstream": "a"}},
                {"id": "a2", "tenant": "alpha", "listeners": ["web"], "hosts": ["two.alpha.test"],
                 "action": {"type": "forward", "upstream": "a"}},
                {"id": "b1", "tenant": "beta", "listeners": ["web"], "hosts": ["beta.test"],
                 "action": {"type": "forward", "upstream": "b"}}
            ]
        })
    };
    let (gw, addr) = start(cfg(json!({
        "max_connections_per_client": 0,
        "max_in_flight_per_tenant": 4
    })))
    .await;
    let client = HttpClient::new(addr);
    // Alpha floods both of its domains: four requests are held, the rest
    // are refused at once, whichever domain they are for.
    let mut flood = Vec::new();
    for i in 0..20 {
        let host = if i % 2 == 0 {
            "one.alpha.test"
        } else {
            "two.alpha.test"
        };
        flood.push(spawn_get(&client, host, "/hold"));
    }
    busy.holding(4).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(metric(&gw, "tenant_in_flight"), 16);
    // Beta meanwhile: every request answered.
    for _ in 0..50 {
        assert_eq!(client.get("beta.test", "/").await.0, http::StatusCode::OK);
    }
    busy.release.add_permits(4);
    let codes: Vec<_> = futures_codes(flood).await;
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 4);
    assert_eq!(codes.iter().filter(|c| **c == 503).count(), 16);
    assert_eq!(busy.peak.load(Ordering::SeqCst), 4);

    // An exception lifts the limit for one tenant.
    gw.apply(config(cfg(json!({
        "max_connections_per_client": 0,
        "max_in_flight_per_tenant": 4,
        "tenant_in_flight": {"alpha": 0}
    }))))
    .await
    .expect("reload");
    let more: Vec<_> = (0..6)
        .map(|_| spawn_get(&client, "one.alpha.test", "/hold"))
        .collect();
    busy.holding(6).await;
    busy.release.add_permits(6);
    assert!(futures_codes(more).await.iter().all(|c| *c == 200));
}

async fn futures_codes(
    tasks: Vec<tokio::task::JoinHandle<(http::StatusCode, http::HeaderMap, Duration)>>,
) -> Vec<u16> {
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.expect("task").0.as_u16());
    }
    out
}

#[test]
fn tenant_limits_are_validated() {
    let doc = |limits: Value| {
        let mut d = two_routes("127.0.0.1:1".parse().expect("addr"), json!({}));
        d["limits"] = limits;
        let cfg: ployrix_gateway::config::GatewayConfig =
            serde_json::from_value(d).expect("schema");
        cfg.validate().map_err(|e| e.to_string())
    };
    assert!(
        doc(json!({"tenant_in_flight": {"Bad Tenant": 3}}))
            .expect_err("refused")
            .contains("limits.tenant_in_flight.Bad Tenant")
    );
    assert!(
        doc(json!({"max_in_flight_per_tenant": 2_000_000}))
            .expect_err("refused")
            .contains("limits.max_in_flight_per_tenant")
    );
    assert!(doc(json!({"max_in_flight_per_tenant": 10, "tenant_in_flight": {"t": 0}})).is_ok());
}

/// A cluster peer that knows one ACME challenge (the gateway asks it for
/// tokens it does not hold itself), and the number of questions it got.
async fn challenge_peer(
    token: &'static str,
    answer: &'static str,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let counter = counter.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let mut r =
                            http::Response::new(Full::new(Bytes::from_static(answer.as_bytes())));
                        if req.uri().path() != format!("/.well-known/acme-challenge/{token}") {
                            *r.status_mut() = http::StatusCode::NOT_FOUND;
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, asked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_pressure_sheds_requests_but_not_acme_challenges() {
    const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    // A key authorization: the token, a dot and a 43-character thumbprint.
    const ANSWER: &str =
        "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
    let one = upstream("one").await;
    let (peer, asked) = challenge_peer(TOKEN, ANSWER).await;
    let mut cfg = timed(&[one.addr], json!({}));
    // A long interval: the sampler reads the real process once at start,
    // then the test's readings rule.
    cfg["limits"] = json!({"memory_shedding": {"interval_ms": 60000, "limit_bytes": 1u64 << 50}});
    cfg["cluster"] = json!({"challenge_peers": [peer]});
    let (gw, addr) = start(cfg.clone()).await;
    let client = HttpClient::new(addr);
    let pressure = gw.memory_pressure().clone();
    let reading = |used| ployrix_gateway::memory::Reading {
        used,
        limit: 1000,
        source: "cgroup",
    };
    assert_eq!(client.get("h.test", "/").await.0, http::StatusCode::OK);

    pressure.observe(reading(950), 90, 80);
    let (code, _, headers) = client.get("h.test", "/").await;
    assert_eq!(code, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[http::header::RETRY_AFTER], "1");
    assert_eq!(metric(&gw, "memory"), 1);
    // ACME challenges are not shed, but while memory is short only tokens
    // held here are answered: the peers are not asked (a made-up token
    // per request would be outbound work on demand).
    let (code, _, _) = client
        .get("h.test", &format!("/.well-known/acme-challenge/{TOKEN}"))
        .await;
    // Not held here: it goes on to the route, which is shedding.
    assert_eq!(code, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "a peer was asked while shedding"
    );
    // Between the watermarks: still shedding (no flapping).
    pressure.observe(reading(850), 90, 80);
    assert_eq!(
        client.get("h.test", "/").await.0,
        http::StatusCode::SERVICE_UNAVAILABLE
    );
    // At the low watermark: serving again, and the peers are asked again.
    pressure.observe(reading(800), 90, 80);
    assert_eq!(client.get("h.test", "/").await.0, http::StatusCode::OK);
    let (code, body, _) = client
        .get("h.test", &format!("/.well-known/acme-challenge/{TOKEN}"))
        .await;
    assert_eq!((code, body.as_str()), (http::StatusCode::OK, ANSWER));
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // Turned off in the document: the state is cleared and never looked at.
    pressure.observe(reading(990), 90, 80);
    cfg["limits"] = json!({});
    gw.apply(config(cfg)).await.expect("reload");
    assert!(!pressure.shedding());
    assert_eq!(client.get("h.test", "/").await.0, http::StatusCode::OK);
}

#[test]
fn memory_shedding_settings_are_validated() {
    let doc = |m: Value| {
        let mut d = two_routes("127.0.0.1:1".parse().expect("addr"), json!({}));
        d["limits"] = json!({"memory_shedding": m});
        let cfg: ployrix_gateway::config::GatewayConfig =
            serde_json::from_value(d).expect("schema");
        cfg.validate().map_err(|e| e.to_string())
    };
    assert!(doc(json!({})).is_ok());
    assert!(
        doc(json!({"high_percent": 80, "low_percent": 80}))
            .expect_err("refused")
            .contains("limits.memory_shedding.low_percent")
    );
    assert!(
        doc(json!({"high_percent": 100}))
            .expect_err("refused")
            .contains("limits.memory_shedding.high_percent")
    );
    assert!(
        doc(json!({"interval_ms": 10}))
            .expect_err("refused")
            .contains("limits.memory_shedding.interval_ms")
    );
    assert!(
        doc(json!({"limit_bytes": 1024}))
            .expect_err("refused")
            .contains("limits.memory_shedding.limit_bytes")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_protection_profile_fills_the_fields_a_route_leaves_unset() {
    let backend = Held::start().await;
    let mut doc = two_routes(backend.addr, json!({"max_in_flight": 1}));
    doc["limits"]["protection"] = json!("standard");
    let (gw, addr) = start(doc).await;
    let client = HttpClient::new(addr);
    let first = spawn_get(&client, "limited.test", "/hold");
    backend.holding(1).await;
    // The route set only its limit; the profile's queue holds the second
    // request until the first is done, where without a profile it would
    // get 503 at once.
    let second = spawn_get(&client, "limited.test", "/");
    tokio::time::sleep(Duration::from_millis(100)).await;
    backend.release.add_permits(1);
    assert_eq!(first.await.expect("task").0, http::StatusCode::OK);
    assert_eq!(second.await.expect("task").0, http::StatusCode::OK);
    assert_eq!(metric(&gw, "route_in_flight"), 0);
    // The free route got the profile's limit too, far above this load.
    assert_eq!(client.get("free.test", "/").await.0, http::StatusCode::OK);
}

/// Asks for an upgrade (the test upstream switches and echoes): the
/// connection and the status line of the answer.
async fn upgrade(addr: SocketAddr, host: &str) -> (tokio::net::TcpStream, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req =
        format!("GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => head.extend_from_slice(&buf[..n]),
            other => panic!("no answer to the upgrade: {other:?}"),
        }
    }
    let line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    (s, line)
}

/// The tunnel still echoes.
async fn echoes(s: &mut tokio::net::TcpStream) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if s.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut got = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut got)).await,
        Ok(Ok(_)) if &got == b"ping"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_tunnel_keeps_its_upstream_place() {
    let one = upstream("one").await;
    let mut c = two_routes(one.addr, json!({}));
    c["upstreams"][0]["limits"] = json!({"max_connections": 2, "max_queue": 0});
    let (gw, addr) = start(c).await;
    let (mut a, line) = upgrade(addr, "free.test").await;
    assert!(line.starts_with("HTTP/1.1 101"), "{line}");
    let (mut b, line) = upgrade(addr, "free.test").await;
    assert!(line.starts_with("HTTP/1.1 101"), "{line}");
    assert!(echoes(&mut a).await && echoes(&mut b).await);
    let (_c, line) = upgrade(addr, "free.test").await;
    assert!(line.starts_with("HTTP/1.1 503"), "third tunnel: {line}");
    assert_eq!(metric(&gw, "upstream_connections"), 1);
    // A closed tunnel gives its place back.
    drop(a);
    let mut ok = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if upgrade(addr, "free.test")
            .await
            .1
            .starts_with("HTTP/1.1 101")
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "the closed tunnel's place was not given back");
    drop(b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_tunnels_count_against_the_total_connection_limit() {
    let one = upstream("one").await;
    let mut c = two_routes(one.addr, json!({}));
    c["limits"]["max_connections"] = json!(4);
    let (_gw, addr) = start(c).await;
    let mut tunnels = Vec::new();
    for _ in 0..4 {
        let (s, line) = upgrade(addr, "free.test").await;
        assert!(line.starts_with("HTTP/1.1 101"), "{line}");
        tunnels.push(s);
    }
    for t in &mut tunnels {
        assert!(echoes(t).await);
    }
    let (mut fifth, ok) = served_within(addr, Duration::from_millis(500)).await;
    assert!(!ok, "a fifth connection was served beside four tunnels");
    drop(tunnels.pop());
    assert!(
        answered(&mut fifth, Duration::from_secs(3)).await,
        "a closed tunnel lets the waiting connection in"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_tunnel_keeps_its_route_place() {
    let one = upstream("one").await;
    let (gw, addr) = start(two_routes(
        one.addr,
        json!({"max_in_flight": 1, "max_queue": 0}),
    ))
    .await;
    let (mut t, line) = upgrade(addr, "limited.test").await;
    assert!(line.starts_with("HTTP/1.1 101"), "{line}");
    assert!(echoes(&mut t).await);
    let client = HttpClient::new(addr);
    let (code, _, _) = client.get("limited.test", "/").await;
    assert_eq!(
        code,
        http::StatusCode::SERVICE_UNAVAILABLE,
        "the tunnel holds the route's place"
    );
    assert_eq!(metric(&gw, "route_in_flight"), 1);
    drop(t);
    let mut ok = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if client.get("limited.test", "/").await.0 == http::StatusCode::OK {
            ok = true;
            break;
        }
    }
    assert!(ok, "the closed tunnel's route place was not given back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_tunnel_is_closed_and_gives_its_places_back() {
    let one = upstream("one").await;
    let mut c = two_routes(one.addr, json!({"max_in_flight": 1, "max_queue": 0}));
    c["limits"]["tunnel_idle_timeout_ms"] = json!(1000);
    let (_gw, addr) = start(c).await;
    let (mut t, line) = upgrade(addr, "limited.test").await;
    assert!(line.starts_with("HTTP/1.1 101"), "{line}");
    let started = Instant::now();
    // Traffic keeps it open past the timeout.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(echoes(&mut t).await, "a busy tunnel was closed");
    }
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(3), t.read(&mut buf)).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    assert!(started.elapsed() >= Duration::from_millis(2_400));
    let client = HttpClient::new(addr);
    assert_eq!(
        client.get("limited.test", "/").await.0,
        http::StatusCode::OK
    );
}

/// An HTTP/2 connection (prior knowledge) whose first bytes are a PROXY
/// header naming `client`.
async fn h2_as(
    addr: SocketAddr,
    client: &str,
) -> hyper::client::conn::http2::SendRequest<http_body_util::Empty<Bytes>> {
    use tokio::io::AsyncWriteExt;
    let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    tcp.write_all(format!("PROXY TCP4 {client} 192.0.2.1 40000 80\r\n").as_bytes())
        .await
        .expect("proxy header");
    let (send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_a_profile_one_client_cannot_fill_a_shared_route() {
    let backend = Held::start().await;
    // A route sized between the profile's per-client share (256) and what
    // one client could hold over a few HTTP/2 connections (4 x 100).
    let mut c = two_routes(backend.addr, json!({"max_in_flight": 300, "max_queue": 0}));
    c["limits"]["protection"] = json!("standard");
    c["listeners"][0]["trusted_proxies"] = json!(["127.0.0.0/8"]);
    c["listeners"][0]["proxy_protocol"] = json!(true);
    // Multiplexed to the backend: 256 held requests over HTTP/1.1 would be
    // 256 simultaneous connects, more than a busy host's listen queue
    // takes (128 on macOS), and a reset connect fails the request with 502
    // and frees its client slot. This test is about the client's share,
    // not the backend's accept queue.
    c["upstreams"][0]["protocol"] = json!("h2c");
    let (_gw, addr) = start(c).await;
    let mut a = Vec::new();
    for _ in 0..4 {
        let send = h2_as(addr, "203.0.113.10").await;
        for _ in 0..100 {
            let mut s = send.clone();
            a.push(tokio::spawn(async move {
                let req = http::Request::get("http://limited.test/hold")
                    .body(http_body_util::Empty::new())
                    .expect("request");
                match s.send_request(req).await {
                    Ok(r) => r.status(),
                    Err(e) => panic!("stream failed: {e}"),
                }
            }));
        }
    }
    backend.holding(256).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(backend.in_flight.load(Ordering::SeqCst), 256);
    // Another client still gets through.
    let out = raw(
        addr,
        b"PROXY TCP4 198.51.100.20 192.0.2.1 40000 80\r\nGET / HTTP/1.1\r\nHost: limited.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "client b: {out}");
    backend.release.add_permits(1_000);
    let mut codes = std::collections::BTreeMap::new();
    for t in a {
        *codes.entry(t.await.expect("task").as_u16()).or_insert(0) += 1;
    }
    assert_eq!(
        codes,
        std::collections::BTreeMap::from([(200, 256), (429, 144)])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_connection_carries_at_most_100_streams() {
    let backend = Held::start().await;
    let mut c = two_routes(backend.addr, json!({}));
    c["listeners"][0]["trusted_proxies"] = json!(["127.0.0.0/8"]);
    c["listeners"][0]["proxy_protocol"] = json!(true);
    let (_gw, addr) = start(c).await;
    let send = h2_as(addr, "203.0.113.11").await;
    let mut tasks = Vec::new();
    for _ in 0..150 {
        let mut s = send.clone();
        tasks.push(tokio::spawn(async move {
            let req = http::Request::get("http://limited.test/hold")
                .body(http_body_util::Empty::new())
                .expect("request");
            s.send_request(req).await.map(|r| r.status())
        }));
    }
    backend.holding(100).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(backend.in_flight.load(Ordering::SeqCst), 100);
    backend.release.add_permits(1_000);
    for t in tasks {
        assert_eq!(
            t.await.expect("task").expect("stream"),
            http::StatusCode::OK
        );
    }
}
