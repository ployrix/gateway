//! Upstream responses: whatever bytes an upstream sends, the gateway
//! answers the client with a well-formed status line or closes, within a
//! bounded time, and never panics (a panic in any task aborts).
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::Gateway;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Harness {
    rt: tokio::runtime::Runtime,
    reply: Arc<Mutex<Vec<u8>>>,
    gateway: SocketAddr,
    _gw: Arc<Gateway>,
}

fn harness() -> &'static Harness {
    static H: OnceLock<Harness> = OnceLock::new();
    H.get_or_init(|| {
        std::panic::set_hook(Box::new(|info| {
            eprintln!("{info}");
            std::process::abort();
        }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let reply = Arc::new(Mutex::new(Vec::new()));
        let (gw, gateway) = rt.block_on(async {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let backend = l.local_addr().expect("addr");
            let r = reply.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = l.accept().await else { continue };
                    let r = r.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf).await;
                        let bytes = r.lock().map(|v| v.clone()).unwrap_or_default();
                        let _ = s.write_all(&bytes).await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            let doc = serde_json::json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": backend.to_string()}],
                               "timeouts": {"response_header_ms": 300}}],
                "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                            "action": {"type": "forward", "upstream": "u"}}]
            });
            let cfg = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes())
                .expect("config");
            let gw = Gateway::new(None);
            gw.apply(cfg).await.expect("apply");
            let addr = gw.listener_addr("web").await.expect("listener");
            (gw, addr)
        });
        Harness { rt, reply, gateway, _gw: gw }
    })
}

fuzz_target!(|data: &[u8]| {
    let h = harness();
    *h.reply.lock().expect("reply") = data.to_vec();
    let out = h.rt.block_on(async {
        let mut s = TcpStream::connect(h.gateway).await.expect("connect");
        s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut out = Vec::new();
        let done = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        assert!(done.is_ok(), "the gateway neither answered nor closed");
        out
    });
    if !out.is_empty() {
        assert!(out.starts_with(b"HTTP/1.1 "), "{:?}", String::from_utf8_lossy(&out));
        let head_end = out.windows(4).position(|w| w == b"\r\n\r\n");
        assert!(head_end.is_some(), "a complete response head");
    }
});
