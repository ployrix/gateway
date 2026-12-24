//! HTTP/3 as a client may speak it: a gateway in this process, a QUIC
//! client with real encryption, and streams that carry whatever the input
//! says. The gateway stays up, every stream comes to an end, whatever
//! reaches the application is one well-formed request on the route's host,
//! and a proper request afterwards is answered.
//!
//! The input is a list of streams: one byte for the kind, one for the
//! length (in steps of four), then the bytes.
#![no_main]
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use libfuzzer_sys::fuzz_target;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// How long anything may take before it counts as stuck.
const STUCK: Duration = Duration::from_secs(20);

struct Lab {
    rt: tokio::runtime::Runtime,
    endpoint: quinn::Endpoint,
    gateway: SocketAddr,
    _gw: Arc<ployrix_gateway::Gateway>,
}

/// The application: hyper's server, which refuses what is no HTTP/1.1.
async fn application() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    |req: http::Request<hyper::body::Incoming>| async move {
                        let (p, body) = req.into_parts();
                        assert!(p.uri.path().starts_with('/') || p.uri == "*", "{:?}", p.uri);
                        let hosts: Vec<_> = p.headers.get_all("host").iter().collect();
                        assert_eq!(hosts, ["h3.test"], "{:?}", p.headers);
                        for name in ["te", "upgrade", "keep-alive", "proxy-connection"] {
                            assert!(
                                p.headers
                                    .get(name)
                                    .is_none_or(|v| name == "te" && v == "trailers"),
                                "{:?}",
                                p.headers
                            );
                        }
                        assert_eq!(p.headers.get_all("x-forwarded-for").iter().count(), 1);
                        assert_eq!(p.headers["x-forwarded-proto"], "https");
                        assert!(
                            !(p.headers.contains_key("content-length")
                                && p.headers.contains_key("transfer-encoding")),
                            "{:?}",
                            p.headers
                        );
                        let said: Option<usize> = p
                            .headers
                            .get("content-length")
                            .map(|v| v.to_str().expect("digits").parse().expect("a number"));
                        if let Ok(b) = body.collect().await
                            && let Some(n) = said
                        {
                            assert_eq!(b.to_bytes().len(), n);
                        }
                        Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        )))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

fn lab() -> &'static Lab {
    static LAB: OnceLock<Lab> = OnceLock::new();
    LAB.get_or_init(|| {
        // A panic in a task of the gateway is a finding, too.
        std::panic::set_hook(Box::new(|info| {
            eprintln!("{info}");
            std::process::abort();
        }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let dir = std::env::temp_dir().join(format!("pgw-fuzz-h3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["h3.test".to_owned()])
            .and_then(|p| p.self_signed(&key))
            .expect("certificate");
        let (cert_path, key_path) = (dir.join("a.crt"), dir.join("a.key"));
        std::fs::write(&cert_path, cert.pem()).expect("write");
        std::fs::write(&key_path, key.serialize_pem()).expect("write");
        let (gw, gateway, endpoint) = rt.block_on(async {
            let app = application().await;
            let doc = serde_json::json!({
                "version": 1,
                "listeners": [{"name": "secure", "address": "127.0.0.1:0", "protocol": "https", "http3": {}}],
                "certificates": [{"name": "site", "hosts": ["h3.test"], "cert_path": cert_path, "key_path": key_path}],
                "limits": {"request_header_timeout_ms": 1000, "request_body_idle_timeout_ms": 1000},
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.to_string()}]}],
                "routes": [{"id": "r", "tenant": "t", "listeners": ["secure"], "hosts": ["h3.test"],
                            "action": {"type": "forward", "upstream": "u"}}]
            });
            let gw = ployrix_gateway::Gateway::new(None);
            let doc = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes());
            gw.apply(doc.expect("document")).await.expect("apply");
            let addr = gw.http3_addr("secure").await.expect("HTTP/3 runs");
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).expect("root");
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic");
            let mut e = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("udp");
            e.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
            (gw, addr, e)
        });
        let _ = std::fs::remove_dir_all(&dir);
        Lab { rt, endpoint, gateway, _gw: gw }
    })
}

/// A QUIC variable-length integer.
fn varint(n: usize) -> Vec<u8> {
    if n < 64 {
        vec![n as u8]
    } else {
        (0x4000 | n as u16).to_be_bytes().to_vec()
    }
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(varint(payload.len()));
    out.extend_from_slice(payload);
    out
}

/// `GET https://h3.test/` in QPACK, static table and literals only.
fn proper_head() -> Vec<u8> {
    let mut h = vec![0, 0, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1, 0x50, 7];
    h.extend_from_slice(b"h3.test");
    h
}

/// The body in an answer: what its DATA frames hold. Other frames, the
/// reserved ones a server mixes in among them, are passed over.
fn body(mut answer: &[u8]) -> Vec<u8> {
    fn number(b: &mut &[u8]) -> Option<usize> {
        let (&first, _) = b.split_first()?;
        let (n, rest) = b.split_at_checked(1 << (first >> 6))?;
        *b = rest;
        let tail = n[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |v, &x| v << 8 | u64::from(x));
        usize::try_from(tail).ok()
    }
    let mut out = Vec::new();
    while let (Some(kind), Some(len)) = (number(&mut answer), number(&mut answer)) {
        let (payload, rest) = answer.split_at_checked(len).expect("a whole frame");
        answer = rest;
        if kind == 0 {
            out.extend_from_slice(payload);
        }
    }
    out
}

async fn connect(lab: &Lab) -> quinn::Connection {
    let c = tokio::time::timeout(STUCK, async {
        lab.endpoint
            .connect(lab.gateway, "h3.test")
            .expect("connect")
            .await
    });
    c.await.expect("the handshake is stuck").expect("handshake")
}

/// Sends `bytes` on a new request stream and waits for its end.
async fn ask(c: &quinn::Connection, bytes: &[u8]) -> Option<Vec<u8>> {
    let (mut tx, mut rx) = c.open_bi().await.ok()?;
    let _ = tx.write_all(bytes).await;
    let _ = tx.finish();
    rx.read_to_end(1 << 20).await.ok()
}

/// The control stream with empty settings.
///
/// To be kept: closing it is an error of the client.
async fn settings(c: &quinn::Connection) -> Option<quinn::SendStream> {
    let mut s = c.open_uni().await.ok()?;
    s.write_all(&[0, 4, 0]).await.ok()?;
    Some(s)
}

fuzz_target!(|data: &[u8]| {
    let lab = lab();
    lab.rt.block_on(async {
        let c = connect(lab).await;
        let mut rest = data;
        let mut control = None;
        let streams = async {
            for _ in 0..8 {
                let [kind, len, tail @ ..] = rest else { break };
                let (bytes, after) = tail.split_at(tail.len().min(usize::from(*len) * 4));
                rest = after;
                // Most inputs begin as a client does; some do not.
                if control.is_none() && kind & 0x80 == 0 {
                    control = settings(&c).await;
                }
                match kind & 7 {
                    // Raw bytes on a request stream.
                    0 => drop(ask(&c, bytes).await),
                    // Raw bytes on a stream of the client's own kind.
                    1 => {
                        if let Ok(mut s) = c.open_uni().await {
                            let _ = s.write_all(bytes).await;
                            let _ = s.finish();
                        }
                    }
                    // A field section as given.
                    2 => drop(ask(&c, &frame(1, bytes)).await),
                    // A proper head with fields as given behind it.
                    3 => {
                        let mut h = proper_head();
                        h.extend_from_slice(bytes);
                        drop(ask(&c, &frame(1, &h)).await);
                    }
                    // A proper head, then a body as given.
                    4 => {
                        let mut m = frame(1, &proper_head());
                        m.extend(frame(0, bytes));
                        drop(ask(&c, &m).await);
                    }
                    // A proper head, then frames as given.
                    5 => {
                        let mut m = frame(1, &proper_head());
                        m.extend_from_slice(bytes);
                        drop(ask(&c, &m).await);
                    }
                    // A request that is given up halfway.
                    6 => {
                        if let Ok((mut tx, mut rx)) = c.open_bi().await {
                            let mut m = frame(1, &proper_head());
                            m.extend_from_slice(bytes);
                            let _ = tx.write_all(&m).await;
                            let _ = tx.reset(0x10cu32.into());
                            let _ = rx.stop(0x10cu32.into());
                        }
                    }
                    // A trailer section as given.
                    _ => {
                        let mut m = frame(1, &proper_head());
                        m.extend(frame(0, b"x"));
                        m.extend(frame(1, bytes));
                        drop(ask(&c, &m).await);
                    }
                }
            }
        };
        tokio::time::timeout(STUCK, streams)
            .await
            .expect("a stream does not end");
        c.close(0x100u32.into(), b"");

        let c = connect(lab).await;
        let _control = settings(&c).await;
        let answer = tokio::time::timeout(STUCK, ask(&c, &frame(1, &proper_head())))
            .await
            .expect("a proper request is not answered");
        let answer = answer.expect("an answer");
        assert_eq!(body(&answer), b"ok", "{answer:?}");
        c.close(0x100u32.into(), b"");
    });
});
