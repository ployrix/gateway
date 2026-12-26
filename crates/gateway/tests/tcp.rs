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
    tls_backend_alpn(cert, who, &[]).await
}

async fn tls_backend_alpn(cert: &TestCert, who: &'static str, alpn: &[&[u8]]) -> SocketAddr {
    let chain = vec![cert.der.clone()];
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cert.key_path).expect("key");
    #[allow(deprecated)]
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .expect("server config");
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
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

/// Says what it first gets, then echoes until the client is done.
async fn plain_backend() -> (SocketAddr, tokio::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut first = true;
                while let Ok(n @ 1..) = s.read(&mut buf).await {
                    if std::mem::take(&mut first) {
                        let _ = tx.send(buf[..n].to_vec()).await;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
                let _ = s.write_all(b"bye").await;
            });
        }
    });
    (addr, rx)
}

/// A PostgreSQL server with TLS as far as its start goes: it answers the
/// request for TLS, then says which protocol was agreed on, and "ready".
async fn postgres_backend(cert: &TestCert, answer: u8) -> SocketAddr {
    let chain = vec![cert.der.clone()];
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cert.key_path).expect("key");
    #[allow(deprecated)]
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .expect("server config");
    cfg.alpn_protocols = vec![b"postgresql".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut request = [0u8; 8];
                if s.read_exact(&mut request).await.is_err() || request != POSTGRES_TLS {
                    return;
                }
                if s.write_all(&[answer]).await.is_err() || answer != b'S' {
                    return;
                }
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut buf = [0u8; 64];
                if tls.read(&mut buf).await.unwrap_or(0) > 0 {
                    let agreed = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    let agreed = String::from_utf8(agreed.unwrap_or_default()).expect("text");
                    let _ = tls.write_all(format!("{agreed} ready").as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

const POSTGRES_TLS: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const POSTGRES_GSSAPI: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];

fn name(sni: &str) -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name")
}

fn pem(c: &TestCert) -> String {
    std::fs::read_to_string(&c.cert_path).expect("certificate")
}

fn cert_entry(name: &str, hosts: &[&str], c: &TestCert) -> serde_json::Value {
    json!({"name": name, "hosts": hosts, "cert_path": c.cert_path, "key_path": c.key_path})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_ends_at_the_gateway_where_a_route_says_so() {
    let dir = TempDir::new("tcp-tls");
    let front = self_signed(dir.path(), "front", &["a.test", "b.test", "s.test"]);
    let back = self_signed(dir.path(), "back", &["back.test"]);
    let own = self_signed(dir.path(), "own", &["p.test"]);
    let (plain, mut first) = plain_backend().await;
    let secure = tls_backend(&back, "over TLS").await;
    let passed = tls_backend(&own, "end to end").await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "s", "address": "127.0.0.1:0", "protocol": "tcp"}],
        "certificates": [cert_entry("front", &["a.test", "b.test", "s.test"], &front)],
        "upstreams": [
            {"id": "plain", "tenant": "t", "targets": [{"address": plain.to_string()}]},
            {"id": "secure", "tenant": "t",
             "targets": [{"address": format!("https://{secure}")}],
             "tls": {"server_name": "back.test", "ca": pem(&back)}},
            {"id": "distrusted", "tenant": "t",
             "targets": [{"address": format!("https://{secure}")}],
             "tls": {"server_name": "other.test", "ca": pem(&back)}},
            {"id": "passed", "tenant": "t", "targets": [{"address": passed.to_string()}]}
        ],
        "tcp_routes": [
            {"id": "a", "tenant": "t", "listeners": ["s"], "sni": ["a.test"], "upstream": "plain",
             "tls": {"alpn": ["mqtt", "x"]}, "send_proxy_protocol": "v1"},
            {"id": "b", "tenant": "t", "listeners": ["s"], "sni": ["b.test"],
             "upstream": "distrusted", "tls": {}},
            {"id": "s", "tenant": "t", "listeners": ["s"], "sni": ["s.test"],
             "upstream": "secure", "tls": {}},
            {"id": "p", "tenant": "t", "listeners": ["s"], "sni": ["p.test"], "upstream": "passed"}
        ]
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("s").await.expect("addr");
    let connect = |sni: &'static str, alpn: &'static [&'static [u8]]| {
        let connector = tls_connector_alpn(&[&front, &own], alpn);
        async move {
            let tcp = TcpStream::connect(at).await.expect("connect");
            let me = tcp.local_addr().expect("local");
            (me, connector.connect(name(sni), tcp).await)
        }
    };

    // The gateway's certificate; the application sees plain bytes, and who
    // the client is. A half-close goes through TLS too.
    let (me, tls) = connect("a.test", &[b"x", b"mqtt"]).await;
    let mut tls = tls.expect("handshake");
    assert_eq!(
        tls.get_ref().1.peer_certificates().expect("certs")[0],
        front.der
    );
    // The route's order decides.
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"mqtt"[..]));
    tls.write_all(b"hello").await.expect("write");
    let header = format!(
        "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
        me.port(),
        at.port()
    );
    let mut got = vec![0u8; header.len() + 5];
    tls.read_exact(&mut got).await.expect("echo");
    assert_eq!(String::from_utf8_lossy(&got), format!("{header}hello"));
    assert!(first.recv().await.expect("first").starts_with(b"PROXY"));
    tls.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).await.expect("a clean end");
    assert_eq!(rest, b"bye");

    // Much data both ways arrives whole.
    let (_, tls) = connect("a.test", &[b"mqtt"]).await;
    let (mut r, mut w) = tokio::io::split(tls.expect("handshake"));
    let sent: Vec<u8> = (0..3_000_000_u32).map(|i| (i % 251) as u8).collect();
    let writer = tokio::spawn({
        let sent = sent.clone();
        async move {
            w.write_all(&sent).await.expect("write");
            w.shutdown().await.expect("shutdown");
        }
    });
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.expect("read");
    writer.await.expect("writer");
    let start = got.windows(2).position(|w| w == b"\r\n").expect("header") + 2;
    assert!(
        got[start..] == [&sent[..], b"bye"].concat(),
        "{}",
        got.len()
    );

    // Only other protocols are refused; none is served.
    assert!(connect("a.test", &[b"http/1.1"]).await.1.is_err());
    let (_, tls) = connect("a.test", &[]).await;
    assert_eq!(tls.expect("handshake").get_ref().1.alpn_protocol(), None);

    // TLS again toward a target that wants it, and is who it should be.
    let (_, tls) = connect("s.test", &[b"h2"]).await;
    let mut tls = tls.expect("handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
    tls.write_all(b"hi").await.expect("write");
    let mut got = Vec::new();
    tls.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"over TLS");
    let (_, tls) = connect("b.test", &[]).await;
    let mut tls = tls.expect("handshake");
    let _ = tls.write_all(b"hi").await;
    let mut got = Vec::new();
    let _ = tls.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{got:?}");

    // Beside them, TLS that is passed on as it is.
    let (_, tls) = connect("p.test", &[]).await;
    let mut tls = tls.expect("handshake");
    assert_eq!(
        tls.get_ref().1.peer_certificates().expect("certs")[0],
        own.der
    );
    tls.write_all(b"hi").await.expect("write");
    let mut got = Vec::new();
    let _ = tls.read_to_end(&mut got).await;
    assert_eq!(got, b"end to end");

    // A name without a route; no TLS at all.
    assert!(connect("none.test", &[]).await.1.is_err());
    let mut s = TcpStream::connect(at).await.expect("connect");
    s.write_all(b"plain text\r\n\r\n").await.expect("write");
    assert!(read_all(&mut s).await.is_empty());
    let metrics = gw.metrics().encode();
    for (route, outcome, n) in [
        ("a", "forwarded", 3),
        ("a", "tls_failed", 1),
        ("s", "forwarded", 1),
        ("b", "no_target", 1),
        ("none", "no_route", 1),
        ("none", "bad_hello", 1),
    ] {
        let line = format!("{{listener=\"s\",route=\"{route}\",outcome=\"{outcome}\"}} {n}");
        assert!(metrics.contains(&line), "{line}\n{metrics}");
    }
}

/// A handshake that stops halfway is ended by the handshake's own limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_never_ends_its_handshake_is_let_go() {
    let dir = TempDir::new("tcp-slow");
    let front = self_signed(dir.path(), "front", &["a.test"]);
    let (plain, _first) = plain_backend().await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "s", "address": "127.0.0.1:0", "protocol": "tcp"}],
        "limits": {"tls_handshake_timeout_ms": 1000},
        "certificates": [cert_entry("front", &["a.test"], &front)],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": plain.to_string()}]}],
        "tcp_routes": [{"id": "r", "tenant": "t", "listeners": ["s"], "upstream": "u", "tls": {}}]
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("s").await.expect("addr");
    #[allow(deprecated)]
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), name("a.test")).expect("client");
    let mut hello = Vec::new();
    c.write_tls(&mut hello).expect("hello");
    // The whole hello and no more; and only a part of it.
    for part in [&hello[..], &hello[..40]] {
        let mut s = TcpStream::connect(at).await.expect("connect");
        s.write_all(part).await.expect("write");
        let began = Instant::now();
        let _ = read_all(&mut s).await;
        let waited = began.elapsed();
        assert!(
            waited > Duration::from_millis(800) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgresql_gets_its_answer_before_tls() {
    let dir = TempDir::new("tcp-pg");
    let front = self_signed(dir.path(), "front", &["a.test", "s.test", "n.test"]);
    let back = self_signed(dir.path(), "back", &["back.test"]);
    let (plain, mut first) = plain_backend().await;
    let secure = postgres_backend(&back, b'S').await;
    let without = postgres_backend(&back, b'N').await;
    let trust = json!({"server_name": "back.test", "ca": pem(&back)});
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "pg", "address": "127.0.0.1:0", "protocol": "tcp"}],
        "certificates": [cert_entry("front", &["a.test", "s.test", "n.test"], &front)],
        "upstreams": [
            {"id": "plain", "tenant": "t", "targets": [{"address": plain.to_string()}]},
            {"id": "secure", "tenant": "t", "tls": trust,
             "targets": [{"address": format!("https://{secure}")}]},
            {"id": "without", "tenant": "t", "tls": trust,
             "targets": [{"address": format!("https://{without}")}]},
            {"id": "passed", "tenant": "t", "targets": [{"address": secure.to_string()}]}
        ],
        "tcp_routes": [
            {"id": "a", "tenant": "t", "listeners": ["pg"], "sni": ["a.test"],
             "upstream": "plain", "tls": {"alpn": ["postgresql"]}},
            {"id": "s", "tenant": "t", "listeners": ["pg"], "sni": ["s.test"],
             "upstream": "secure", "tls": {"alpn": ["postgresql"]}},
            {"id": "n", "tenant": "t", "listeners": ["pg"], "sni": ["n.test"],
             "upstream": "without", "tls": {}},
            {"id": "p", "tenant": "t", "listeners": ["pg"], "sni": ["back.test"],
             "upstream": "passed"}
        ]
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("pg").await.expect("addr");
    let connector = tls_connector_alpn(&[&front, &back], &[b"postgresql"]);
    let ask = |requests: &'static [([u8; 8], u8)]| async move {
        let mut s = TcpStream::connect(at).await.expect("connect");
        for (request, want) in requests {
            s.write_all(request).await.expect("write");
            assert_eq!(s.read_u8().await.expect("answer"), *want);
        }
        s
    };

    // The database speaks plainly behind the gateway: it sees nothing of
    // the request. With GSSAPI asked for first, as libpq may.
    let s = ask(&[(POSTGRES_GSSAPI, b'N'), (POSTGRES_TLS, b'S')]).await;
    let mut tls = connector.connect(name("a.test"), s).await.expect("tls");
    tls.write_all(b"startup").await.expect("write");
    let mut got = [0u8; 7];
    tls.read_exact(&mut got).await.expect("echo");
    assert_eq!(first.recv().await.expect("first"), b"startup");

    // One with TLS is asked for it; the same where TLS is passed on.
    for sni in ["s.test", "back.test"] {
        let s = ask(&[(POSTGRES_TLS, b'S')]).await;
        let mut tls = connector.connect(name(sni), s).await.expect("tls");
        tls.write_all(b"startup").await.expect("write");
        let mut got = Vec::new();
        tls.read_to_end(&mut got).await.expect("read");
        assert_eq!(String::from_utf8_lossy(&got), "postgresql ready", "{sni}");
    }

    // Never in the clear to a target that is meant to have TLS and says no.
    let s = ask(&[(POSTGRES_TLS, b'S')]).await;
    let mut tls = connector.connect(name("n.test"), s).await.expect("tls");
    let _ = tls.write_all(b"startup").await;
    let mut got = Vec::new();
    let _ = tls.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{got:?}");

    // Bytes put in after the request, before its answer, end it all
    // (CVE-2021-23214); so does a request that comes twice, or another.
    let mut s = TcpStream::connect(at).await.expect("connect");
    let early = [&POSTGRES_TLS[..], b"\0\0\0\x08early"].concat();
    s.write_all(&early).await.expect("write");
    assert!(read_all(&mut s).await.is_empty());
    let mut s = ask(&[(POSTGRES_TLS, b'S')]).await;
    s.write_all(&POSTGRES_TLS).await.expect("write");
    assert!(read_all(&mut s).await.is_empty());
    let mut s = TcpStream::connect(at).await.expect("connect");
    s.write_all(&[0, 0, 0, 8, 0, 3, 0, 0]).await.expect("write");
    assert!(read_all(&mut s).await.is_empty());
}

/// Whoever has a host name keeps it from the route for all the others: its
/// certificate would be shown for another tenant's application.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catch_all_does_not_answer_for_another_tenants_name() {
    let dir = TempDir::new("tcp-kept");
    let all = self_signed(
        dir.path(),
        "all",
        &["mine.test", "theirs.test", "free.test"],
    );
    let (plain, _first) = plain_backend().await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "exclusive_hosts": true,
        "listeners": [
            {"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"},
            {"name": "web", "address": "127.0.0.1:0", "protocol": "https"}
        ],
        "certificates": [cert_entry("all", &["mine.test", "theirs.test", "free.test"], &all)],
        "upstreams": [
            {"id": "u", "tenant": "t", "targets": [{"address": plain.to_string()}]},
            {"id": "o", "tenant": "other", "targets": [{"address": plain.to_string()}]}
        ],
        "routes": [
            {"id": "theirs", "tenant": "other", "listeners": ["web"], "hosts": ["theirs.test"],
             "action": {"type": "forward", "upstream": "o"}},
            {"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": ["mine.test"],
             "action": {"type": "forward", "upstream": "u"}}
        ],
        "tcp_routes": [
            {"id": "any", "tenant": "t", "listeners": ["raw"], "upstream": "u", "tls": {}}
        ]
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("raw").await.expect("addr");
    let connector = tls_connector_alpn(&[&all], &[]);
    for (sni, served) in [
        ("mine.test", true),
        ("free.test", true),
        ("theirs.test", false),
    ] {
        let tcp = TcpStream::connect(at).await.expect("connect");
        let tls = connector.connect(name(sni), tcp).await;
        assert_eq!(tls.is_ok(), served, "{sni}");
    }
}

/// Whoever answers a CA's validation of a name gets a certificate for it.
/// So a route that passes everything on gets none for another tenant's
/// name, also where the listener looks into no connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catch_all_does_not_validate_another_tenants_name() {
    let dir = TempDir::new("tcp-validated");
    let names = [
        "mine.test",
        "theirs.test",
        "a.wild.test",
        "free.test",
        // Addresses are validated by their reverse names.
        "7.0.0.10.in-addr.arpa",
        "8.0.0.10.in-addr.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
    ];
    let all = self_signed(dir.path(), "all", &names);
    let target = tls_backend_alpn(&all, "target", &[b"acme-tls/1", b"h2"]).await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [
            {"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"},
            {"name": "names", "address": "127.0.0.1:0", "protocol": "tcp"},
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"}
        ],
        "upstreams": [
            {"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]},
            {"id": "o", "tenant": "other", "targets": [{"address": target.to_string()}]}
        ],
        "routes": [
            {"id": "theirs", "tenant": "other", "listeners": ["web"],
             "hosts": ["theirs.test", "*.wild.test", "10.0.0.7", "[2001:db8::1]"],
             "action": {"type": "forward", "upstream": "o"}},
            {"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": ["mine.test"],
             "action": {"type": "forward", "upstream": "u"}}
        ],
        "tcp_routes": [
            {"id": "any", "tenant": "t", "listeners": ["raw", "names"], "upstream": "u"},
            {"id": "one", "tenant": "t", "listeners": ["names"], "sni": ["db.test"], "upstream": "u"}
        ]
    })))
    .await
    .expect("apply");
    for listener in ["raw", "names"] {
        let at = gw.listener_addr(listener).await.expect("addr");
        let asked = async |sni: &'static str, alpn: &'static [u8]| {
            let connector = tls_connector_alpn(&[&all], &[alpn]);
            let tcp = TcpStream::connect(at).await.expect("connect");
            connector.connect(name(sni), tcp).await.is_ok()
        };
        for sni in names {
            let own = ["mine.test", "free.test", "8.0.0.10.in-addr.arpa"].contains(&sni);
            assert_eq!(asked(sni, b"acme-tls/1").await, own, "{listener} {sni}");
            assert!(asked(sni, b"h2").await, "{listener} {sni}");
        }
    }
    // A hello in small pieces, and what is no TLS though it begins so.
    let at = gw.listener_addr("raw").await.expect("addr");
    let mut s = TcpStream::connect(at).await.expect("connect");
    s.set_nodelay(true).expect("nodelay");
    for piece in client_hello("theirs.test", b"acme-tls/1").chunks(40) {
        // (The end of it may find the connection closed.)
        if s.write_all(piece).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(read_all(&mut s).await.is_empty(), "no answer to it");
}

/// How a client that offers `alpn` begins, for `sni`.
fn client_hello(sni: &'static str, alpn: &[u8]) -> Vec<u8> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), name(sni)).expect("client");
    let mut hello = Vec::new();
    c.write_tls(&mut hello).expect("hello");
    hello
}

/// Bytes that only begin like TLS go on as they come.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protocol_that_begins_like_tls_is_not_held_up() {
    let (plain, mut first) = plain_backend().await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [
            {"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"},
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"}
        ],
        "upstreams": [
            {"id": "u", "tenant": "t", "targets": [{"address": plain.to_string()}]},
            {"id": "o", "tenant": "other", "targets": [{"address": plain.to_string()}]}
        ],
        "routes": [{"id": "theirs", "tenant": "other", "listeners": ["web"],
                    "hosts": ["theirs.test"], "action": {"type": "forward", "upstream": "o"}}],
        "tcp_routes": [{"id": "any", "tenant": "t", "listeners": ["raw"], "upstream": "u"}]
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("raw").await.expect("addr");
    for sent in [&b"\x16"[..], b"\x16\x03\x01", b"\x16nonsense", b"hello"] {
        let mut s = TcpStream::connect(at).await.expect("connect");
        s.write_all(sent).await.expect("send");
        let got = tokio::time::timeout(Duration::from_secs(5), first.recv()).await;
        assert_eq!(got.expect("in time").expect("bytes"), sent);
    }
}

/// New connections get a renewed certificate; open ones go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_certificate_is_shown_to_new_connections() {
    let dir = TempDir::new("tcp-renewed");
    let old = self_signed(dir.path(), "old", &["a.test"]);
    let new = self_signed(dir.path(), "new", &["a.test"]);
    let (plain, _first) = plain_backend().await;
    let document = |c: &TestCert| {
        config(json!({
            "version": 1,
            "listeners": [{"name": "s", "address": "127.0.0.1:0", "protocol": "tcp"}],
            "certificates": [cert_entry("c", &["a.test"], c)],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": plain.to_string()}]}],
            "tcp_routes": [{"id": "r", "tenant": "t", "listeners": ["s"], "upstream": "u",
                            "tls": {}}]
        }))
    };
    let gw = Gateway::new(None);
    gw.apply(document(&old)).await.expect("apply");
    let at = gw.listener_addr("s").await.expect("addr");
    let connector = tls_connector_alpn(&[&old, &new], &[]);
    let connect = || async {
        let tcp = TcpStream::connect(at).await.expect("connect");
        connector.connect(name("a.test"), tcp).await.expect("tls")
    };
    let mut open = connect().await;
    let shown = |c: &tokio_rustls::client::TlsStream<TcpStream>| {
        c.get_ref().1.peer_certificates().expect("certs")[0].clone()
    };
    assert_eq!(shown(&open), old.der);
    gw.apply(document(&new)).await.expect("apply");
    assert_eq!(shown(&connect().await), new.der);
    open.write_all(b"still").await.expect("write");
    let mut got = [0u8; 5];
    open.read_exact(&mut got).await.expect("echo");
    assert_eq!(&got, b"still");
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
