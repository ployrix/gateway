//! Test upstreams, clients and certificate helpers. Everything binds to
//! 127.0.0.1 port 0 and lives only as long as the test.
#![allow(dead_code)]

pub mod ports;
#[allow(unused_imports)]
pub use ports::free_port;

#[allow(unused_imports)]
pub use ployrix_mmdb_test as mmdb;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::config::GatewayConfig;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A small HTTP/1.1 backend.
/// - `/health` answers 200 while `healthy`, else 500;
/// - `/slow` waits 500 ms;
/// - `/headers` returns the request headers, one `name: value` per line;
/// - an `Upgrade` request is switched and then echoes bytes;
/// - anything else returns the backend's name.
pub struct Upstream {
    pub name: &'static str,
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    pub healthy: Arc<AtomicBool>,
    pub paths: Arc<std::sync::Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn upstream(name: &'static str) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let healthy = Arc::new(AtomicBool::new(true));
    let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (h, he, p) = (hits.clone(), healthy.clone(), paths.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                continue;
            };
            let (h, he, p) = (h.clone(), he.clone(), p.clone());
            tokio::spawn(async move {
                let svc =
                    service_fn(move |req| backend(name, req, h.clone(), he.clone(), p.clone()));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    Upstream {
        name,
        addr,
        hits,
        healthy,
        paths,
        task,
    }
}

pub async fn backend(
    name: &'static str,
    mut req: Request<Incoming>,
    hits: Arc<AtomicUsize>,
    healthy: Arc<AtomicBool>,
    paths: Arc<std::sync::Mutex<Vec<String>>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    // `/health`, and `/app` for an application that is broken when it is not.
    if path == "/health" || path == "/app" {
        if path == "/app" {
            hits.fetch_add(1, Ordering::SeqCst);
        }
        let code = if healthy.load(Ordering::SeqCst) {
            StatusCode::OK
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return Ok(Response::builder()
            .status(code)
            .body(Full::new(Bytes::new()))
            .expect("resp"));
    }
    hits.fetch_add(1, Ordering::SeqCst);
    let seen = req
        .uri()
        .path_and_query()
        .map_or_else(|| path.clone(), |pq| pq.as_str().to_owned());
    paths.lock().expect("lock").push(seen);
    if req.headers().contains_key(http::header::UPGRADE) {
        let on = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(up) = on.await {
                let mut io = TokioIo::new(up);
                let mut buf = [0u8; 1024];
                while let Ok(n) = io.read(&mut buf).await {
                    if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "echo")
            .body(Full::new(Bytes::new()))
            .expect("resp"));
    }
    if path == "/slow" {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let body = if path == "/headers" {
        let mut s = String::new();
        for (k, v) in req.headers() {
            s.push_str(&format!("{}: {}\n", k, v.to_str().unwrap_or("?")));
        }
        s
    } else if path == "/size" {
        let sent = req.into_body().collect().await;
        sent.map_or(0, |b| b.to_bytes().len()).to_string()
    } else {
        // Drain any request body so keep-alive works.
        let _ = req.into_body().collect().await;
        name.to_owned()
    };
    Ok(Response::builder()
        .header("x-upstream", name)
        .body(Full::new(Bytes::from(body)))
        .expect("resp"))
}

/// A plain HTTP client that always connects to `gateway` and sets `Host`.
#[derive(Clone)]
pub struct HttpClient {
    client: Client<HttpConnector, Full<Bytes>>,
    gateway: SocketAddr,
}

impl HttpClient {
    pub fn new(gateway: SocketAddr) -> Self {
        Self {
            client: Client::builder(TokioExecutor::new()).build_http(),
            gateway,
        }
    }

    pub async fn get(&self, host: &str, path: &str) -> (StatusCode, String, http::HeaderMap) {
        self.send(host, http::Method::GET, path, Bytes::new(), &[])
            .await
    }

    pub async fn send(
        &self,
        host: &str,
        method: http::Method,
        path: &str,
        body: Bytes,
        headers: &[(&str, &str)],
    ) -> (StatusCode, String, http::HeaderMap) {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.gateway))
            .header(http::header::HOST, host);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = b.body(Full::new(body)).expect("request");
        let resp = self.client.request(req).await.expect("gateway answered");
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.expect("body").to_bytes();
        (
            parts.status,
            String::from_utf8_lossy(&bytes).into_owned(),
            parts.headers,
        )
    }
}

impl HttpClient {
    /// A GET whose body is returned as bytes.
    pub async fn send_bytes(
        &self,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Vec<u8>, http::HeaderMap) {
        let mut b = Request::builder()
            .uri(format!("http://{}{path}", self.gateway))
            .header(http::header::HOST, host);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = b.body(Full::new(Bytes::new())).expect("request");
        let resp = self.client.request(req).await.expect("gateway answered");
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.expect("body").to_bytes();
        (parts.status, bytes.to_vec(), parts.headers)
    }
}

/// Sends raw bytes on a fresh connection and returns everything read until
/// the peer closes or `wait` passes.
pub async fn raw(gateway: SocketAddr, request: &[u8], wait: Duration) -> String {
    let mut s = TcpStream::connect(gateway).await.expect("connect");
    s.write_all(request).await.expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(wait, s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

pub fn config(json: serde_json::Value) -> GatewayConfig {
    serde_json::from_value(json).expect("test config matches the schema")
}

/// A scratch directory removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "ployrix-gateway-test-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("temp dir");
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A self-signed certificate written to `dir/<name>.{crt,key}`.
pub struct TestCert {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub der: rustls::pki_types::CertificateDer<'static>,
}

pub fn self_signed(dir: &Path, name: &str, hosts: &[&str]) -> TestCert {
    // A distinct subject per certificate keeps client path building
    // unambiguous when a client trusts several of them.
    let mut params =
        rcgen::CertificateParams::new(hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>())
            .expect("certificate params");
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("ployrix-gateway-test-{name}"),
    );
    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed certificate");
    let cert_path = dir.join(format!("{name}.crt"));
    let key_path = dir.join(format!("{name}.key"));
    std::fs::write(&cert_path, cert.pem()).expect("write cert");
    std::fs::write(&key_path, key.serialize_pem()).expect("write key");
    TestCert {
        cert_path,
        key_path,
        der: cert.der().clone(),
    }
}

/// TLS client trusting exactly `roots`, offering HTTP/1.1.
pub fn tls_connector(roots: &[&TestCert]) -> tokio_rustls::TlsConnector {
    tls_connector_alpn(roots, &[b"http/1.1"])
}

/// TLS client trusting exactly `roots`, offering `alpn`.
pub fn tls_connector_alpn(roots: &[&TestCert], alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut store = rustls::RootCertStore::empty();
    for c in roots {
        store.add(c.der.clone()).expect("add root");
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// One TLS connection with an HTTP/1.1 client on it. Returns the sender and
/// the certificate the server presented.
pub async fn tls_conn(
    gateway: SocketAddr,
    connector: &tokio_rustls::TlsConnector,
    sni: &str,
) -> (
    hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
    rustls::pki_types::CertificateDer<'static>,
) {
    let tcp = TcpStream::connect(gateway).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("server name");
    let tls = connector.connect(name, tcp).await.expect("TLS handshake");
    let presented = tls.get_ref().1.peer_certificates().expect("peer certs")[0].clone();
    let (send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("http handshake");
    tokio::spawn(conn);
    (send, presented)
}

pub async fn tls_get(
    send: &mut hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
    host: &str,
    path: &str,
) -> (StatusCode, String) {
    let req = Request::get(path)
        .header(http::header::HOST, host)
        .body(Empty::new())
        .expect("request");
    // After an answer the connection task may not have said yet that it
    // takes the next request: asked too early, hyper refuses to send.
    send.ready().await.expect("connection ready");
    let resp = send.send_request(req).await.expect("response");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Waits until `f` is true or `limit` passes.
pub async fn eventually(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f()
}
