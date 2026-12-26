//! The Gateway API controller against a real cluster.
//!
//! Needs a cluster with the Gateway API CRDs: run through
//! `scripts/k8s-e2e.sh`, which starts a disposable K3s in Docker and sets
//! `PGW_TEST_KUBECONFIG`. Everything the test creates carries its run id
//! and is deleted at the end.
#![cfg(feature = "kubernetes")]

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use ployrix_gateway::kubernetes::{self as k8s, ControllerSettings, Options};
use ployrix_gateway_kubernetes::controller::kube::{
    self,
    api::{Api, DeleteParams, DynamicObject, Patch, PatchParams},
    core::{ApiResource, GroupVersionKind},
};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(60);

/// The backend `scripts/k8s-e2e.sh` starts in a container: it answers
/// `backend host=<host> path=<path>`. Its address is reachable from this
/// machine but is not loopback (EndpointSlices may not name loopback).
fn backend() -> SocketAddr {
    std::env::var("PGW_TEST_BACKEND")
        .expect("PGW_TEST_BACKEND (ip:port)")
        .parse()
        .expect("PGW_TEST_BACKEND is ip:port")
}

fn gw_api(version: &str, kind: &str) -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(
        "gateway.networking.k8s.io",
        version,
        kind,
    ))
}

fn core_api(group: &str, version: &str, kind: &str) -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind))
}

struct Cluster {
    client: kube::Client,
}

impl Cluster {
    fn api(&self, ar: &ApiResource, ns: Option<&str>) -> Api<DynamicObject> {
        match ns {
            Some(ns) => Api::namespaced_with(self.client.clone(), ns, ar),
            None => Api::all_with(self.client.clone(), ar),
        }
    }

    /// Creates or updates an object (server-side apply).
    async fn apply(&self, ar: &ApiResource, ns: Option<&str>, obj: Value) {
        let name = obj["metadata"]["name"].as_str().expect("name").to_owned();
        let mut obj = obj;
        obj["apiVersion"] = json!(ar.api_version);
        obj["kind"] = json!(ar.kind);
        self.api(ar, ns)
            .patch(
                &name,
                &PatchParams::apply("pgw-test").force(),
                &Patch::Apply(&obj),
            )
            .await
            .unwrap_or_else(|e| panic!("apply {} {name}: {e}", ar.kind));
    }

    async fn get(&self, ar: &ApiResource, ns: Option<&str>, name: &str) -> Value {
        let o = self.api(ar, ns).get(name).await.expect("get");
        serde_json::to_value(o).expect("json")
    }

    async fn delete(&self, ar: &ApiResource, ns: Option<&str>, name: &str) {
        let _ = self
            .api(ar, ns)
            .delete(name, &DeleteParams::default())
            .await;
    }
}

/// Polls `f` until it returns Some or the wait is over.
async fn until<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The cluster client is built before any gateway exists here; the binary
/// installs the process's TLS provider first (`Gateway::new`), and with both
/// ring and aws-lc-rs linked rustls cannot choose one by itself.
async fn cluster_client(kubeconfig: &str) -> kube::Client {
    let _ = rustls::crypto::CryptoProvider::install_default(std::sync::Arc::unwrap_or_clone(
        ployrix_gateway::tls::provider(),
    ));
    k8s::client_from(std::path::Path::new(kubeconfig))
        .await
        .expect("client")
}

fn condition<'a>(list: &'a Value, kind: &str) -> Option<&'a Value> {
    list.as_array()?.iter().find(|c| c["type"] == kind)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a cluster: scripts/k8s-e2e.sh"]
async fn gateway_api_objects_are_served_and_get_status() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let kubeconfig = std::env::var("PGW_TEST_KUBECONFIG").expect("PGW_TEST_KUBECONFIG");
    let client = cluster_client(&kubeconfig).await;
    let k = Cluster {
        client: client.clone(),
    };
    let run = format!("pgw-{}", std::process::id());
    let ns = run.clone();
    let class = run.clone();
    let controller = format!("ployrix.dev/gateway-test-{run}");

    let ns_ar = core_api("", "v1", "Namespace");
    let svc_ar = core_api("", "v1", "Service");
    let slice_ar = core_api("discovery.k8s.io", "v1", "EndpointSlice");
    let secret_ar = core_api("", "v1", "Secret");
    let class_ar = gw_api("v1", "GatewayClass");
    let gw_ar = gw_api("v1", "Gateway");
    let route_ar = gw_api("v1", "HTTPRoute");

    let be = backend();
    let ip = be.ip();
    let (http_port, https_port) = (free_port().port(), free_port().port());
    let dir = TempDir::new("k8s");
    let cert = self_signed(dir.path(), "wild", &["*.pgw.test"]);

    k.apply(
        &ns_ar,
        None,
        json!({ "metadata": { "name": ns, "labels": { "pgw-run": run } } }),
    )
    .await;
    k.apply(
        &secret_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "wild" },
            "type": "kubernetes.io/tls",
            "stringData": {
                "tls.crt": std::fs::read_to_string(&cert.cert_path).unwrap(),
                "tls.key": std::fs::read_to_string(&cert.key_path).unwrap(),
            }
        }),
    )
    .await;
    k.apply(
        &svc_ar,
        Some(&ns),
        json!({ "metadata": { "name": "web" }, "spec": { "ports": [{ "name": "http", "port": 80 }] } }),
    )
    .await;
    let slice = |ready: bool| {
        json!({
            "metadata": { "name": "web-1", "labels": {
                "kubernetes.io/service-name": "web",
                "endpointslice.kubernetes.io/managed-by": "pgw-test" } },
            "addressType": if ip.is_ipv4() { "IPv4" } else { "IPv6" },
            "ports": [{ "name": "http", "port": be.port() }],
            "endpoints": [{ "addresses": [ip.to_string()], "conditions": { "ready": ready } }]
        })
    };
    k.apply(&slice_ar, Some(&ns), slice(true)).await;
    k.apply(
        &class_ar,
        None,
        json!({ "metadata": { "name": class }, "spec": { "controllerName": controller } }),
    )
    .await;
    k.apply(
        &gw_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "gw" },
            "spec": {
                "gatewayClassName": class,
                "listeners": [
                    { "name": "http", "port": http_port, "protocol": "HTTP" },
                    { "name": "https", "port": https_port, "protocol": "HTTPS", "hostname": "*.pgw.test",
                      "tls": { "certificateRefs": [{ "name": "wild" }] } }
                ]
            }
        }),
    )
    .await;
    k.apply(
        &route_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "app" },
            "spec": {
                "parentRefs": [{ "name": "gw" }],
                "hostnames": ["app.pgw.test"],
                "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                            "backendRefs": [{ "name": "web", "port": 80 }] }]
            }
        }),
    )
    .await;

    // A Gateway of another controller: its Secret must never be written.
    k.apply(
        &class_ar,
        None,
        json!({ "metadata": { "name": format!("{class}-other") },
                "spec": { "controllerName": "example.com/someone-else" } }),
    )
    .await;
    k.apply(
        &secret_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "foreign" },
            "type": "kubernetes.io/tls",
            "stringData": {
                "tls.crt": std::fs::read_to_string(&cert.cert_path).unwrap(),
                "tls.key": std::fs::read_to_string(&cert.key_path).unwrap(),
            }
        }),
    )
    .await;
    k.apply(
        &gw_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "foreign" },
            "spec": {
                "gatewayClassName": format!("{class}-other"),
                "listeners": [{ "name": "https", "port": 443, "protocol": "HTTPS",
                                "tls": { "certificateRefs": [{ "name": "foreign" }] } }]
            }
        }),
    )
    .await;

    // The gateway, driven by the controller.
    let state = TempDir::new("k8s-state");
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    let settings = ControllerSettings {
        options: Options {
            controller_name: controller.clone(),
            bind: IpAddr::from([127, 0, 0, 1]),
            template: config(json!({ "version": 1 })),
            reserved_ports: Default::default(),
            own_ips: Vec::new(),
            memory: 512 << 20,
        },
        state_dir: state.path().to_path_buf(),
        write_status: true,
        addresses: Vec::new(),
        start_limit: ployrix_gateway::kubernetes::START_LIMIT,
        look_again: ployrix_gateway::kubernetes::LOOK_AGAIN,
    };
    let task = tokio::spawn(k8s::run(client.clone(), settings, gw.clone()));

    // HTTP reaches the backend through the Service's endpoints.
    let http = SocketAddr::from(([127, 0, 0, 1], http_port));
    let body = until("HTTP route", || async {
        // The listener opens once the controller has applied.
        tokio::net::TcpStream::connect(http).await.ok()?;
        let c = HttpClient::new(http);
        match tokio::time::timeout(Duration::from_secs(2), c.get("app.pgw.test", "/hello")).await {
            Ok((StatusCode::OK, body, _)) => Some(body),
            _ => None,
        }
    })
    .await;
    assert_eq!(body, "backend host=app.pgw.test path=/hello");

    // HTTPS with the Secret's certificate.
    let https = SocketAddr::from(([127, 0, 0, 1], https_port));
    let connector = tls_connector(&[&cert]);
    let (mut send, presented) = tls_conn(https, &connector, "app.pgw.test").await;
    assert_eq!(presented, cert.der);
    assert_eq!(
        tls_get(&mut send, "app.pgw.test", "/s").await,
        (StatusCode::OK, "backend host=app.pgw.test path=/s".into())
    );
    // Only our Gateway's key was written, for the owner only.
    let keys: Vec<_> = walk(&state.path().join("kubernetes-tls"))
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "key"))
        .collect();
    assert_eq!(keys.len(), 1);
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&keys[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Status on the class, the Gateway and the route.
    until("status", || async {
        let c = k.get(&class_ar, None, &class).await;
        let g = k.get(&gw_ar, Some(&ns), "gw").await;
        let r = k.get(&route_ar, Some(&ns), "app").await;
        let ok = condition(&c["status"]["conditions"], "Accepted")?["status"] == "True"
            && condition(&g["status"]["conditions"], "Programmed")?["status"] == "True"
            && g["status"]["listeners"]
                .as_array()?
                .iter()
                .all(|l| l["attachedRoutes"] == 1)
            && r["status"]["parents"][0]["controllerName"] == controller.as_str()
            && condition(&r["status"]["parents"][0]["conditions"], "Accepted")?["status"] == "True"
            && condition(&r["status"]["parents"][0]["conditions"], "ResolvedRefs")?["status"]
                == "True";
        ok.then_some(())
    })
    .await;

    // No ready endpoint: 503 from the gateway.
    k.apply(&slice_ar, Some(&ns), slice(false)).await;
    until("503 without endpoints", || async {
        let (code, _, _) = HttpClient::new(http).get("app.pgw.test", "/").await;
        (code == StatusCode::SERVICE_UNAVAILABLE).then_some(())
    })
    .await;
    k.apply(&slice_ar, Some(&ns), slice(true)).await;

    // A Secret that is not a certificate: the HTTPS listener goes, HTTP
    // stays, and the listener says why.
    k.apply(
        &secret_ar,
        Some(&ns),
        json!({ "metadata": { "name": "wild" }, "type": "kubernetes.io/tls",
                "stringData": { "tls.crt": "not a certificate", "tls.key": "not a key" } }),
    )
    .await;
    until("bad certificate left out", || async {
        let g = k.get(&gw_ar, Some(&ns), "gw").await;
        let l = g["status"]["listeners"]
            .as_array()?
            .iter()
            .find(|l| l["name"] == "https")?
            .clone();
        let refused = condition(&l["conditions"], "ResolvedRefs")?["status"] == "False";
        let https_closed = tokio::net::TcpStream::connect(https).await.is_err();
        let (code, _, _) = HttpClient::new(http).get("app.pgw.test", "/").await;
        (refused && https_closed && code == StatusCode::OK).then_some(())
    })
    .await;

    // The route goes: 404.
    k.delete(&route_ar, Some(&ns), "app").await;
    until("route removed", || async {
        let (code, _, _) = HttpClient::new(http).get("app.pgw.test", "/").await;
        (code == StatusCode::NOT_FOUND).then_some(())
    })
    .await;

    task.abort();
    k.delete(&class_ar, None, &class).await;
    k.delete(&class_ar, None, &format!("{class}-other")).await;
    k.delete(&ns_ar, None, &ns).await;
}

/// The experimental Gateway API kinds on a real cluster: a TCPRoute on a
/// TCP listener and a TLSRoute on a TLS passthrough listener, with their
/// statuses. `scripts/k8s-e2e.sh` installs the experimental CRDs and a TLS
/// backend (`PGW_TEST_TLS_BACKEND`, a certificate for `tls.pgw.test`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a cluster: scripts/k8s-e2e.sh"]
async fn tcp_and_tls_passthrough_routes_are_served_and_get_status() {
    let kubeconfig = std::env::var("PGW_TEST_KUBECONFIG").expect("PGW_TEST_KUBECONFIG");
    let tls_backend: SocketAddr = std::env::var("PGW_TEST_TLS_BACKEND")
        .expect("PGW_TEST_TLS_BACKEND (ip:port)")
        .parse()
        .expect("PGW_TEST_TLS_BACKEND is ip:port");
    let client = cluster_client(&kubeconfig).await;
    let k = Cluster {
        client: client.clone(),
    };
    let run = format!("pgw-x-{}", std::process::id());
    let ns = run.clone();
    let class = run.clone();
    let controller = format!("ployrix.dev/gateway-test-{run}");

    let ns_ar = core_api("", "v1", "Namespace");
    let svc_ar = core_api("", "v1", "Service");
    let slice_ar = core_api("discovery.k8s.io", "v1", "EndpointSlice");
    let class_ar = gw_api("v1", "GatewayClass");
    let gw_ar = gw_api("v1", "Gateway");
    let tcp_ar = gw_api("v1alpha2", "TCPRoute");
    let tls_ar = gw_api("v1alpha2", "TLSRoute");

    let be = backend();
    let (tcp_port, tls_port) = (free_port().port(), free_port().port());
    k.apply(
        &ns_ar,
        None,
        json!({ "metadata": { "name": ns, "labels": { "pgw-run": run } } }),
    )
    .await;
    for (name, port, target) in [("web", 80, be), ("secure", 443, tls_backend)] {
        k.apply(
            &svc_ar,
            Some(&ns),
            json!({ "metadata": { "name": name }, "spec": { "ports": [{ "name": "p", "port": port }] } }),
        )
        .await;
        k.apply(
            &slice_ar,
            Some(&ns),
            json!({
                "metadata": { "name": format!("{name}-1"), "labels": {
                    "kubernetes.io/service-name": name,
                    "endpointslice.kubernetes.io/managed-by": "pgw-test" } },
                "addressType": if target.is_ipv4() { "IPv4" } else { "IPv6" },
                "ports": [{ "name": "p", "port": target.port() }],
                "endpoints": [{ "addresses": [target.ip().to_string()], "conditions": { "ready": true } }]
            }),
        )
        .await;
    }
    k.apply(
        &class_ar,
        None,
        json!({ "metadata": { "name": class }, "spec": { "controllerName": controller } }),
    )
    .await;
    k.apply(
        &gw_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "gw" },
            "spec": {
                "gatewayClassName": class,
                "listeners": [
                    { "name": "tcp", "port": tcp_port, "protocol": "TCP" },
                    { "name": "tls", "port": tls_port, "protocol": "TLS", "hostname": "*.pgw.test",
                      "tls": { "mode": "Passthrough" } }
                ]
            }
        }),
    )
    .await;
    k.apply(
        &tcp_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "raw" },
            "spec": {
                "parentRefs": [{ "name": "gw", "sectionName": "tcp" }],
                "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }]
            }
        }),
    )
    .await;
    k.apply(
        &tls_ar,
        Some(&ns),
        json!({
            "metadata": { "name": "pass" },
            "spec": {
                "parentRefs": [{ "name": "gw", "sectionName": "tls" }],
                "hostnames": ["tls.pgw.test"],
                "rules": [{ "backendRefs": [{ "name": "secure", "port": 443 }] }]
            }
        }),
    )
    .await;

    let state = TempDir::new("k8s-x-state");
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    let settings = ControllerSettings {
        options: Options {
            controller_name: controller.clone(),
            bind: IpAddr::from([127, 0, 0, 1]),
            template: config(json!({ "version": 1 })),
            reserved_ports: Default::default(),
            own_ips: Vec::new(),
            memory: 512 << 20,
        },
        state_dir: state.path().to_path_buf(),
        write_status: true,
        addresses: Vec::new(),
        start_limit: ployrix_gateway::kubernetes::START_LIMIT,
        look_again: ployrix_gateway::kubernetes::LOOK_AGAIN,
    };
    let task = tokio::spawn(k8s::run(client.clone(), settings, gw.clone()));

    // TCP: bytes reach the backend as they are (a hand-written request).
    let tcp = SocketAddr::from(([127, 0, 0, 1], tcp_port));
    let answer = until("TCP route", || async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(tcp).await.ok()?;
        s.write_all(b"GET /raw HTTP/1.1\r\nHost: anything.test\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out))
            .await
            .ok()?
            .ok()?;
        let text = String::from_utf8_lossy(&out).into_owned();
        text.contains("backend host=anything.test path=/raw")
            .then_some(text)
    })
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    // TLS passthrough: the gateway holds no certificate for the name, so
    // the handshake and the answer can only come from the backend.
    let tls = SocketAddr::from(([127, 0, 0, 1], tls_port));
    let body = until("TLS passthrough route", || async {
        tokio::net::TcpStream::connect(tls).await.ok()?;
        let o = std::process::Command::new("curl")
            .args([
                "-sk",
                "-m",
                "3",
                "--resolve",
                &format!("tls.pgw.test:{tls_port}:127.0.0.1"),
                "-w",
                "\n%{ssl_verify_result}",
                &format!("https://tls.pgw.test:{tls_port}/pass"),
            ])
            .output()
            .ok()?;
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        out.contains("tls-backend").then_some(out)
    })
    .await;
    assert!(
        body.contains("tls-backend host=tls.pgw.test path=/pass"),
        "{body}"
    );
    // A name the route does not list gets no backend.
    let o = std::process::Command::new("curl")
        .args([
            "-sk",
            "-m",
            "3",
            "--resolve",
            &format!("other.pgw.test:{tls_port}:127.0.0.1"),
            &format!("https://other.pgw.test:{tls_port}/"),
        ])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("tls-backend"),
        "an unlisted name is not passed through"
    );

    // Statuses: both routes accepted with resolved references, one route
    // attached to each listener.
    until("status", || async {
        let g = k.get(&gw_ar, Some(&ns), "gw").await;
        let ok_route = |r: &Value| {
            r["status"]["parents"][0]["controllerName"] == controller.as_str()
                && condition(&r["status"]["parents"][0]["conditions"], "Accepted")
                    .is_some_and(|c| c["status"] == "True")
                && condition(&r["status"]["parents"][0]["conditions"], "ResolvedRefs")
                    .is_some_and(|c| c["status"] == "True")
        };
        let t = k.get(&tcp_ar, Some(&ns), "raw").await;
        let s = k.get(&tls_ar, Some(&ns), "pass").await;
        let ok = condition(&g["status"]["conditions"], "Programmed")?["status"] == "True"
            && g["status"]["listeners"]
                .as_array()?
                .iter()
                .all(|l| l["attachedRoutes"] == 1)
            && ok_route(&t)
            && ok_route(&s);
        ok.then_some(())
    })
    .await;

    task.abort();
    k.delete(&class_ar, None, &class).await;
    k.delete(&ns_ar, None, &ns).await;
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// Requests go to a Service over TLS as its BackendTLSPolicy says, and stop
/// when what it trusts goes: they never go on without TLS or unchecked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a cluster: scripts/k8s-e2e.sh"]
async fn a_backend_tls_policy_is_followed_and_gets_status() {
    let kubeconfig = std::env::var("PGW_TEST_KUBECONFIG").expect("PGW_TEST_KUBECONFIG");
    let secure: SocketAddr = std::env::var("PGW_TEST_TLS_BACKEND")
        .expect("PGW_TEST_TLS_BACKEND (ip:port)")
        .parse()
        .expect("PGW_TEST_TLS_BACKEND is ip:port");
    let ca = std::fs::read_to_string(std::env::var("PGW_TEST_TLS_CA").expect("PGW_TEST_TLS_CA"))
        .expect("authority");
    let client = cluster_client(&kubeconfig).await;
    let k = Cluster {
        client: client.clone(),
    };
    let run = format!("pgw-t-{}", std::process::id());
    let ns = run.clone();
    let controller = format!("ployrix.dev/gateway-test-{run}");
    let ns_ar = core_api("", "v1", "Namespace");
    let map_ar = core_api("", "v1", "ConfigMap");
    let class_ar = gw_api("v1", "GatewayClass");
    let gw_ar = gw_api("v1", "Gateway");
    let route_ar = gw_api("v1", "HTTPRoute");
    let policy_ar = gw_api("v1alpha3", "BackendTLSPolicy");
    let port = free_port().port();

    k.apply(
        &ns_ar,
        None,
        json!({ "metadata": { "name": ns, "labels": { "pgw-run": run } } }),
    )
    .await;
    k.apply(
        &core_api("", "v1", "Service"),
        Some(&ns),
        json!({ "metadata": { "name": "secure" }, "spec": { "ports": [{ "name": "p", "port": 443 }] } }),
    )
    .await;
    k.apply(
        &core_api("discovery.k8s.io", "v1", "EndpointSlice"),
        Some(&ns),
        json!({
            "metadata": { "name": "secure-1", "labels": {
                "kubernetes.io/service-name": "secure",
                "endpointslice.kubernetes.io/managed-by": "pgw-test" } },
            "addressType": if secure.is_ipv4() { "IPv4" } else { "IPv6" },
            "ports": [{ "name": "p", "port": secure.port() }],
            "endpoints": [{ "addresses": [secure.ip().to_string()], "conditions": { "ready": true } }]
        }),
    )
    .await;
    k.apply(
        &class_ar,
        None,
        json!({ "metadata": { "name": run }, "spec": { "controllerName": controller } }),
    )
    .await;
    k.apply(
        &gw_ar,
        Some(&ns),
        json!({ "metadata": { "name": "gw" }, "spec": { "gatewayClassName": run,
            "listeners": [{ "name": "http", "port": port, "protocol": "HTTP" }] } }),
    )
    .await;
    k.apply(
        &route_ar,
        Some(&ns),
        json!({ "metadata": { "name": "app" }, "spec": {
            "parentRefs": [{ "name": "gw" }], "hostnames": ["app.pgw.test"],
            "rules": [{ "timeouts": { "request": "10s", "backendRequest": "5s" },
                        "backendRefs": [{ "name": "secure", "port": 443 }] }] } }),
    )
    .await;
    let policy = |hostname: &str| {
        json!({ "metadata": { "name": "tls" }, "spec": {
            "targetRefs": [{ "group": "", "kind": "Service", "name": "secure" }],
            "validation": { "hostname": hostname,
                "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "authority" }] } } })
    };
    k.apply(&policy_ar, Some(&ns), policy("tls.pgw.test")).await;

    let state = TempDir::new("k8s-t-state");
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    let settings = ControllerSettings {
        options: Options {
            controller_name: controller.clone(),
            bind: IpAddr::from([127, 0, 0, 1]),
            template: config(json!({ "version": 1 })),
            reserved_ports: Default::default(),
            own_ips: Vec::new(),
            memory: 512 << 20,
        },
        state_dir: state.path().to_path_buf(),
        write_status: true,
        addresses: Vec::new(),
        start_limit: ployrix_gateway::kubernetes::START_LIMIT,
        look_again: ployrix_gateway::kubernetes::LOOK_AGAIN,
    };
    let task = tokio::spawn(k8s::run(client.clone(), settings, gw.clone()));
    let http = SocketAddr::from(([127, 0, 0, 1], port));
    let answers = |want: StatusCode| async move {
        tokio::net::TcpStream::connect(http).await.ok()?;
        let c = HttpClient::new(http);
        match tokio::time::timeout(Duration::from_secs(4), c.get("app.pgw.test", "/x")).await {
            Ok((code, body, _)) if code == want => Some(body),
            _ => None,
        }
    };
    let says = |kind: &'static str, reason: &'static str| {
        let (k, policy_ar, ns, controller) = (&k, &policy_ar, &ns, &controller);
        async move {
            let p = k.get(policy_ar, Some(ns), "tls").await;
            let a = p["status"]["ancestors"].as_array()?.first()?.clone();
            (a["controllerName"] == controller.as_str()
                && a["ancestorRef"]["name"] == "gw"
                && condition(&a["conditions"], kind)?["reason"] == reason)
                .then_some(())
        }
    };

    // The authority is not there yet: 500, and the policy says why.
    until("500 without the authority", || {
        answers(StatusCode::INTERNAL_SERVER_ERROR)
    })
    .await;
    until("status without the authority", || {
        says("ResolvedRefs", "InvalidCACertificateRef")
    })
    .await;
    // It comes, and requests arrive over TLS.
    let map =
        |text: &str| json!({ "metadata": { "name": "authority" }, "data": { "ca.crt": text } });
    k.apply(&map_ar, Some(&ns), map(&ca)).await;
    let body = until("answer over TLS", || answers(StatusCode::OK)).await;
    assert_eq!(body, "tls-backend host=app.pgw.test path=/x");
    until("status", || says("Accepted", "Accepted")).await;
    // A certificate for another name is not accepted.
    k.apply(&policy_ar, Some(&ns), policy("other.pgw.test"))
        .await;
    until("503 for another name", || {
        answers(StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    k.apply(&policy_ar, Some(&ns), policy("tls.pgw.test")).await;
    until("back again", || answers(StatusCode::OK)).await;
    // What is trusted turns into something that is no certificate.
    k.apply(&map_ar, Some(&ns), map("not a certificate")).await;
    until("500 for a broken authority", || {
        answers(StatusCode::INTERNAL_SERVER_ERROR)
    })
    .await;

    task.abort();
    k.delete(&class_ar, None, &run).await;
    k.delete(&ns_ar, None, &ns).await;
}
