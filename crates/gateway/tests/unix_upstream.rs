//! HTTP upstream targets on Unix domain sockets, over real sockets.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::UnixListener;

/// A short directory under /tmp (`sun_path` is 104 bytes on macOS), removed
/// on drop with every socket in it.
struct SockDir(PathBuf);

impl SockDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = PathBuf::from(format!(
            "/tmp/pgw-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("socket dir");
        Self(p)
    }

    fn sock(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for SockDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shared test backend, listening on a Unix socket. Dropping it stops
/// the server and removes the socket file.
struct UnixBackend {
    path: PathBuf,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UnixBackend {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

fn serve(name: &'static str, path: &Path, h2: bool) -> UnixBackend {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).expect("bind unix upstream");
    let hits = Arc::new(AtomicUsize::new(0));
    let healthy = Arc::new(AtomicBool::new(true));
    let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
    let h = hits.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                continue;
            };
            let (h, he, p) = (h.clone(), healthy.clone(), paths.clone());
            tokio::spawn(async move {
                let svc =
                    service_fn(move |req| backend(name, req, h.clone(), he.clone(), p.clone()));
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .with_upgrades()
                        .await;
                }
            });
        }
    });
    UnixBackend {
        path: path.to_path_buf(),
        hits,
        task,
    }
}

fn doc(targets: &[&Path], extra: serde_json::Value) -> serde_json::Value {
    let targets: Vec<_> = targets
        .iter()
        .map(|p| json!({"address": format!("unix:{}", p.display())}))
        .collect();
    let mut up = json!({"id": "u", "tenant": "t", "targets": targets});
    for (k, v) in extra.as_object().into_iter().flatten() {
        up[k] = v.clone();
    }
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [up],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

async fn start(cfg: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("web listener");
    (gw, HttpClient::new(addr))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_unix_socket_target_is_proxied_with_the_clients_address_in_the_forwarding_headers() {
    let dir = SockDir::new();
    let app = serve("app", &dir.sock("app.sock"), false);
    let (gw, c) = start(doc(&[&app.path], json!({}))).await;

    let (status, body, headers) = c.get("h.test", "/").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "app"));
    assert_eq!(headers["x-upstream"], "app");
    assert_eq!(app.hits.load(Ordering::SeqCst), 1);

    // A request body goes through, and forwarding headers a client sends
    // are replaced, never trusted, exactly as for a TCP target.
    let (status, body, _) = c
        .send(
            "h.test",
            Method::GET,
            "/headers",
            Bytes::new(),
            &[("x-forwarded-for", "6.6.6.6"), ("x-real-ip", "6.6.6.6")],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
    assert!(body.contains("x-real-ip: 127.0.0.1\n"), "{body}");
    assert!(body.contains("host: h.test\n"), "{body}");
    assert!(
        !body.contains("6.6.6.6") && !body.contains(".sock"),
        "{body}"
    );
    let (status, _, _) = c
        .send(
            "h.test",
            Method::POST,
            "/p",
            Bytes::from_static(b"data"),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Status readback and metrics name the target `unix:/path`.
    let want = format!("unix:{}", app.path.display());
    let readback = serde_json::to_value(gw.upstream_status("u").expect("u")).expect("json");
    assert_eq!(readback["targets"][0]["address"], want, "{readback}");
    assert!(readback["targets"][0]["responses"]["2xx"].as_u64() >= Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_are_balanced_across_unix_sockets_by_weight() {
    let dir = SockDir::new();
    let one = serve("one", &dir.sock("one.sock"), false);
    let two = serve("two", &dir.sock("two.sock"), false);
    let mut cfg = doc(&[&one.path, &two.path], json!({}));
    cfg["upstreams"][0]["targets"][0]["weight"] = json!(3);
    let (_gw, c) = start(cfg).await;
    for _ in 0..40 {
        assert_eq!(c.get("h.test", "/").await.0, StatusCode::OK);
    }
    assert_eq!(one.hits.load(Ordering::SeqCst), 30);
    assert_eq!(two.hits.load(Ordering::SeqCst), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_health_check_marks_a_removed_socket_down_and_back_up() {
    let dir = SockDir::new();
    let one = serve("one", &dir.sock("one.sock"), false);
    let two_path = dir.sock("two.sock");
    let two = serve("two", &two_path, false);
    let check = json!({"health_check": {"path": "/health", "interval_ms": 100,
        "timeout_ms": 80, "healthy_threshold": 1, "unhealthy_threshold": 1}});
    let (gw, c) = start(doc(&[&one.path, &two_path], check)).await;
    let all_healthy = |want: bool| {
        let gw = gw.clone();
        async move {
            for _ in 0..150 {
                let s = gw.status().await;
                if s.upstreams[0].targets.iter().all(|t| t.healthy) == want
                    || (!want && s.upstreams[0].targets.iter().any(|t| !t.healthy))
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        }
    };
    assert!(all_healthy(true).await);

    // The socket disappears: the check fails, traffic goes to the other.
    drop(two);
    assert!(!two_path.exists());
    assert!(all_healthy(false).await, "marked down");
    for _ in 0..20 {
        assert_eq!(c.get("h.test", "/").await.1, "one");
    }
    let metrics = gw.metrics().encode();
    assert!(
        metrics.contains(&format!("target=\"unix:{}\"", two_path.display())),
        "{metrics}"
    );

    // It comes back.
    let two = serve("two", &two_path, false);
    assert!(all_healthy(true).await, "healthy again");
    // (With a small part of the traffic at first.)
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..200 {
        seen.insert(c.get("h.test", "/").await.1);
    }
    assert!(seen.contains("two"), "{seen:?}");
    drop(two);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_socket_answers_like_a_refused_tcp_target_and_recovers() {
    let dir = SockDir::new();
    let path = dir.sock("late.sock");
    let (gw, c) = start(doc(&[&path], json!({}))).await;
    // The same status a closed TCP port gives (the retry finds no other
    // target), and a request with a body is not replayed: 502.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let tcp = {
        let cfg = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": closed.to_string()}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        start(cfg).await
    };
    let status = c.get("h.test", "/").await.0;
    assert_eq!(status, tcp.1.get("h.test", "/").await.0);
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::BAD_GATEWAY);
    let post = |c: &HttpClient| {
        let c = c.clone();
        async move {
            c.send("h.test", Method::POST, "/", Bytes::from_static(b"x"), &[])
                .await
                .0
        }
    };
    assert_eq!(post(&c).await, StatusCode::BAD_GATEWAY);
    assert_eq!(post(&tcp.1).await, StatusCode::BAD_GATEWAY);
    drop(tcp);

    // A stale socket file nobody listens on behaves the same.
    std::fs::write(&path, b"").expect("plain file");
    assert_eq!(post(&c).await, StatusCode::BAD_GATEWAY);
    std::fs::remove_file(&path).expect("remove");
    let late = serve("late", &path, false);
    assert_eq!(c.get("h.test", "/").await.1, "late");
    assert!(gw.status().await.upstreams[0].targets[0].healthy);
    drop(late);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_unix_socket_serves_h2c_upstreams() {
    let dir = SockDir::new();
    let app = serve("grpc", &dir.sock("h2.sock"), true);
    let (_gw, c) = start(doc(&[&app.path], json!({"protocol": "h2c"}))).await;
    for _ in 0..3 {
        let (status, body, _) = c.get("h.test", "/").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "grpc"));
    }
    assert_eq!(app.hits.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_routes_refuse_an_upstream_with_a_unix_socket() {
    let dir = SockDir::new();
    let mut cfg = doc(&[&dir.sock("x.sock")], json!({}));
    cfg["listeners"]
        .as_array_mut()
        .expect("listeners")
        .push(json!({"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"}));
    cfg["tcp_routes"] = json!([{"id": "t", "tenant": "t", "listeners": ["raw"], "upstream": "u"}]);
    let err = ployrix_gateway::config::GatewayConfig::from_json(cfg.to_string().as_bytes())
        .expect_err("refused");
    assert!(err.to_string().contains("unix socket target"), "{err}");
}
