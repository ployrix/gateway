//! TCP routing and TLS passthrough: routes picked by the ClientHello's
//! server name, TLS terminated by the backend, PROXY headers to the
//! upstream, idle timeouts and half-close.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use rustls::pki_types::pem::PemObject;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A TLS backend that terminates TLS itself and answers `who` to any
/// bytes it receives.
async fn tls_backend(cert: &TestCert, who: &'static str) -> SocketAddr {
    let chain = vec![cert.der.clone()];
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cert.key_path).expect("key");
    #[allow(deprecated)]
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut buf = [0u8; 64];
                if tls.read(&mut buf).await.unwrap_or(0) > 0 {
                    let _ = tls.write_all(who.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

/// Reads the first line (the PROXY header) and reports it, then echoes
/// until the client half-closes, then says "bye".
async fn echo_backend() -> (SocketAddr, tokio::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() {
                    line.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&line).into_owned()).await;
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                let _ = s.write_all(b"bye").await;
            });
        }
    });
    (addr, rx)
}

async fn read_all(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_passthrough_routes_by_server_name() {
    let dir = TempDir::new("tcp");
    let ca = self_signed(dir.path(), "a", &["a.test"]);
    let cb = self_signed(dir.path(), "b", &["*.b.test"]);
    let a = tls_backend(&ca, "I am A").await;
    let b = tls_backend(&cb, "I am B").await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "pass", "address": "127.0.0.1:0", "protocol": "tcp"}],
        "upstreams": [
            {"id": "ua", "tenant": "ta", "targets": [{"address": a.to_string()}]},
            {"id": "ub", "tenant": "tb", "targets": [{"address": b.to_string()}]}
        ],
        "tcp_routes": [
            {"id": "ra", "tenant": "ta", "listeners": ["pass"], "sni": ["a.test"], "upstream": "ua"},
            {"id": "rb", "tenant": "tb", "listeners": ["pass"], "sni": ["*.b.test"], "upstream": "ub"}
        ]
    })))
    .await
    .expect("apply");
    let gw_addr = gw.listener_addr("pass").await.expect("addr");
    let connector = tls_connector(&[&ca, &cb]);

    for (sni, cert, want) in [("a.test", &ca, "I am A"), ("x.b.test", &cb, "I am B")] {
        let tcp = TcpStream::connect(gw_addr).await.expect("connect");
        let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
        // The backend's own certificate comes through: TLS is end to end.
        let mut tls = connector.connect(name, tcp).await.expect("handshake");
        assert_eq!(
            tls.get_ref().1.peer_certificates().expect("certs")[0],
            cert.der
        );
        tls.write_all(b"hello").await.expect("write");
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got).await;
        assert_eq!(String::from_utf8_lossy(&got), want);
    }

    // No route for the name, or not TLS at all: the connection is closed.
    let tcp = TcpStream::connect(gw_addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("c.test").expect("name");
    assert!(connector.connect(name, tcp).await.is_err());
    let mut s = TcpStream::connect(gw_addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .expect("write");
    assert!(read_all(&mut s).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raw_tcp_sends_a_proxy_header_half_closes_and_times_out() {
    let (echo, mut headers) = echo_backend().await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"}],
        "upstreams": [{"id": "e", "tenant": "t", "targets": [{"address": echo.to_string()}]}],
        "tcp_routes": [{"id": "any", "tenant": "t", "listeners": ["raw"], "upstream": "e",
                        "send_proxy_protocol": "v1", "idle_timeout_seconds": 1}]
    })))
    .await
    .expect("apply");
    let gw_addr = gw.listener_addr("raw").await.expect("addr");

    // Echo, then a half-close from the client still lets the reply through.
    let mut s = TcpStream::connect(gw_addr).await.expect("connect");
    let me = s.local_addr().expect("local");
    s.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.expect("echo");
    assert_eq!(&buf, b"ping");
    s.shutdown().await.expect("half-close");
    assert_eq!(read_all(&mut s).await, b"bye");
    let header = headers.recv().await.expect("header");
    assert_eq!(
        header,
        format!(
            "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
            me.port(),
            gw_addr.port()
        )
    );

    // Silence for longer than the idle timeout closes the connection.
    let mut s = TcpStream::connect(gw_addr).await.expect("connect");
    s.write_all(b"x").await.expect("write");
    s.read_exact(&mut [0u8; 1]).await.expect("echo");
    let started = Instant::now();
    let rest = read_all(&mut s).await;
    let waited = started.elapsed();
    assert!(rest.is_empty() || rest == b"bye", "{rest:?}");
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(4),
        "{waited:?}"
    );
}

#[cfg(not(feature = "http3"))]
#[tokio::test]
async fn http3_is_refused_by_builds_without_it() {
    let dir = TempDir::new("no-h3");
    let cert = self_signed(dir.path(), "c", &["a.test"]);
    let gw = Gateway::new(None);
    let err = gw
        .apply(config(json!({
            "version": 1,
            "listeners": [{"name": "s", "address": "127.0.0.1:0", "protocol": "https", "http3": {}}],
            "certificates": [{"name": "c", "hosts": ["a.test"], "cert_path": cert.cert_path, "key_path": cert.key_path}]
        })))
        .await
        .expect_err("refused");
    assert!(err.to_string().contains("without HTTP/3 support"), "{err}");
}

#[cfg(all(feature = "acme", not(feature = "dns-check")))]
#[tokio::test]
async fn the_dns_propagation_check_is_refused_by_builds_without_it() {
    let dir = TempDir::new("no-dns-check");
    let gw = Gateway::new(None);
    let err = gw
        .apply(config(json!({
            "version": 1,
            "listeners": [{"name": "w", "address": "127.0.0.1:0", "protocol": "http"}],
            "acme": {
                "directory_url": "https://ca.test/dir",
                "agree_to_terms": true,
                "storage_dir": dir.path().join("acme"),
                "dns_hook": {
                    "endpoint": "http://127.0.0.1:9/acme-dns",
                    "username": "gw",
                    "password_file": dir.path().join("pw"),
                    "propagation_check": {}
                },
                "certificates": [{"name": "w", "hosts": ["*.example.com"], "challenge": "dns-01"}]
            }
        })))
        .await
        .expect_err("refused");
    assert!(
        err.to_string()
            .contains("without the DNS propagation check"),
        "{err}"
    );
}
