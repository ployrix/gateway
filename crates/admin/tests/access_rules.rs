//! Sign-in, account and role rules of the panel, and what a configuration
//! change by a non-owner may reach, each driven through the real HTTP API
//! against a real gateway behind its real admin API.
//!
//! Self-contained harness (a focused copy of `api.rs`'s helpers) so the
//! `api` test target stays untouched. Everything runs on loopback with
//! throwaway accounts; no external host, no real mail, no docker.

#[path = "../../gateway/tests/common/ports.rs"]
mod ports;

use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use ployrix_gateway::resolve::Lookup;
use ployrix_gateway_admin::gateway::GatewayApi;
use ployrix_gateway_admin::rbac::Role;
use ployrix_gateway_admin::store::Store;
use ployrix_gateway_admin::web::{self, Panel, State};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

const GW_TOKEN: &str = "gateway-admin-token-for-tests-0123456789";
const PW: &str = "correct horse battery staple";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-access-{tag}-{}-{}",
        std::process::id(),
        ployrix_security::random_token().expect("rng")[..8].to_owned()
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

fn doc(host: &str) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": [host],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

struct Env {
    addr: SocketAddr,
    store_dir: PathBuf,
    gw: Arc<Gateway>,
    _srv: actix_web::dev::ServerHandle,
}

async fn start() -> Env {
    start_full(None, Default::default()).await
}

/// Start the panel + a real gateway behind its real admin API. `lookup`
/// lets a test control name resolution for the gateway, `resolver` for
/// the panel's check of new upstream targets.
async fn start_full(
    lookup: Option<Lookup>,
    resolver: ployrix_gateway_admin::guard::Resolver,
) -> Env {
    let state_dir = tmpdir("gw-state");
    let gw = match lookup {
        Some(l) => Gateway::with_lookup(Some(state_dir), l),
        None => Gateway::new(Some(state_dir)),
    };
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc("a.test").to_string().as_bytes())
            .expect("doc"),
    )
    .await
    .expect("apply");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let gw_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(GW_TOKEN).expect("token")),
    ));

    let dir = tmpdir("data");
    let token_file = dir.join("gw-token");
    std::fs::write(&token_file, GW_TOKEN).expect("token file");
    let store = Store::open(&dir.join("admin")).await.expect("store");
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let port = held.local_addr().expect("addr").port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let public_url = format!("http://127.0.0.1:{port}");
    let panel = Panel {
        public_url,
        allow: vec![],
        trusted_proxies: vec![],
        proxy_socket: None,
        browse_roots: vec![],
        sites: None,
        root_socket: None,
        tcp: true,
        own_ports: vec![],
        web: true,
    };
    let state = Arc::new(State {
        store,
        gateway: GatewayApi::new(gw_addr, token_file).expect("api"),
        panel,
        assets: None,
        passkeys: ployrix_gateway_admin::passkey::Passkeys::new(&format!(
            "http://127.0.0.1:{port}"
        )),
        breach: ployrix_gateway_admin::breached::Breach::off(),
        host: None,
        previews: Default::default(),
        geoip: ployrix_gateway_admin::geoip::Updater::off(),
        resolver,
        watching: Default::default(),
    });
    // The listener that chose the port is the one the server accepts on:
    // let go and bound again, another test's listener could be given it.
    let srv = web::server_listening(state.clone(), held, None).expect("server");
    let handle = srv.handle();
    actix_web::rt::spawn(srv);
    Env {
        addr,
        store_dir: dir.join("admin"),
        gw,
        _srv: handle,
    }
}

struct Browser {
    addr: SocketAddr,
    cookie: Option<String>,
    csrf: Option<String>,
    bearer: Option<String>,
    origin: Option<String>,
    raw: Vec<u8>,
}

impl Browser {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            cookie: None,
            csrf: None,
            bearer: None,
            origin: None,
            raw: Vec::new(),
        }
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let tcp = tokio::net::TcpStream::connect(self.addr)
            .await
            .expect("connect");
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let mut req = http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", self.addr.to_string());
        if let Some(c) = &self.cookie {
            req = req.header("cookie", c);
        }
        if let Some(t) = &self.csrf {
            req = req.header("x-csrf-token", t);
        }
        if let Some(b) = &self.bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        if let Some(o) = &self.origin {
            req = req.header("origin", o);
        }
        let bytes = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Bytes::from(v.to_string())
            }
            None => Bytes::new(),
        };
        let resp = send
            .send_request(req.body(Full::new(bytes)).expect("req"))
            .await
            .expect("send");
        let status = resp.status();
        let headers = resp.headers().clone();
        for v in headers.get_all("set-cookie") {
            let v = v.to_str().expect("cookie");
            let pair = v.split(';').next().expect("pair");
            if pair.ends_with('=') {
                self.cookie = None;
            } else {
                self.cookie = Some(pair.to_owned());
            }
        }
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        self.raw = body.to_vec();
        if let Some(t) = v.get("csrf").and_then(Value::as_str) {
            self.csrf = Some(t.to_owned());
        }
        (status, v)
    }

    async fn get(&mut self, p: &str) -> (StatusCode, Value) {
        self.call(Method::GET, p, None).await
    }
    async fn post(&mut self, p: &str, b: Value) -> (StatusCode, Value) {
        self.call(Method::POST, p, Some(b)).await
    }
    async fn put(&mut self, p: &str, b: Value) -> (StatusCode, Value) {
        self.call(Method::PUT, p, Some(b)).await
    }
    async fn delete(&mut self, p: &str) -> (StatusCode, Value) {
        self.call(Method::DELETE, p, None).await
    }
    async fn me(&mut self) -> Value {
        let (s, v) = self.get("/api/v1/auth/me").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        self.csrf = v["csrf"].as_str().map(str::to_owned);
        v
    }
}

fn base32_decode(s: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::new();
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("base32"),
        };
        bits = (bits << 5) | u32::from(v);
        n += 5;
        if n >= 8 {
            out.push((bits >> (n - 8)) as u8);
            n -= 8;
        }
    }
    out
}

fn totp(secret: &[u8], offset: i64) -> String {
    let step = ployrix_security::totp::step_at(ployrix_gateway_admin::store::now()) + offset;
    format!("{:06}", ployrix_security::totp::code_at(secret, step))
}

/// First owner through the setup token, with TOTP enrolled; fully signed in.
async fn owner(env: &Env) -> (Browser, Vec<u8>) {
    let store = Store::open(&env.store_dir).await.expect("store");
    let path = ployrix_gateway_admin::setup_token_issue(&store)
        .await
        .expect("issue")
        .expect("no users yet");
    let token = std::fs::read_to_string(&path)
        .expect("token")
        .trim()
        .to_owned();
    let mut b = Browser::new(env.addr);
    let (s, _) = b
        .post(
            "/api/v1/auth/setup",
            json!({"setup_token": token, "email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = b.post("/api/v1/auth/enroll/begin", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let secret = base32_decode(v["secret"].as_str().expect("secret"));
    let step = ployrix_security::totp::step_at(ployrix_gateway_admin::store::now());
    let (s, _) = b
        .post(
            "/api/v1/auth/enroll/confirm",
            json!({"code": format!("{:06}", ployrix_security::totp::code_at(&secret, step))}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    b.me().await;
    (b, secret)
}

/// A signed-in member of `role` with an enrolled second factor.
async fn member(env: &Env, email: &str, role: Role) -> Browser {
    let store = Store::open(&env.store_dir).await.expect("store");
    let secret = b"member-totp-secret-0123456789".to_vec();
    store
        .create_enrolled_user(email, PW, role, &secret, &[])
        .await
        .expect("member");
    let mut b = Browser::new(env.addr);
    let (s, _) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": email, "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = b
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK);
    b.me().await;
    b
}

/// A panel reached through its proxy socket, where `X-Real-IP` decides the
/// client address: the socket and its folder (to remove afterwards).
#[cfg(unix)]
async fn start_behind_socket(tag: &str) -> (Env, PathBuf, PathBuf) {
    let dir = tmpdir("gw-state");
    let gw = Gateway::new(Some(dir));
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc("a.test").to_string().as_bytes())
            .expect("doc"),
    )
    .await
    .expect("apply");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let gw_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(GW_TOKEN).expect("t")),
    ));
    let data = tmpdir("data");
    let token_file = data.join("gw-token");
    std::fs::write(&token_file, GW_TOKEN).expect("tf");
    let store = Store::open(&data.join("admin")).await.expect("store");
    let sdir = PathBuf::from(format!("/tmp/pga-access-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&sdir).expect("dir");
    let sock = sdir.join("p.sock");
    let _ = std::fs::remove_file(&sock);
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let port = held.local_addr().expect("addr").port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let panel = Panel {
        public_url: format!("http://127.0.0.1:{port}"),
        allow: vec![],
        trusted_proxies: vec![],
        proxy_socket: Some(sock.clone()),
        browse_roots: vec![],
        sites: None,
        root_socket: None,
        tcp: true,
        own_ports: vec![],
        web: true,
    };
    let state = Arc::new(State {
        store,
        gateway: GatewayApi::new(gw_addr, token_file).expect("api"),
        panel,
        assets: None,
        passkeys: ployrix_gateway_admin::passkey::Passkeys::new(&format!(
            "http://127.0.0.1:{port}"
        )),
        breach: ployrix_gateway_admin::breached::Breach::off(),
        host: None,
        previews: Default::default(),
        geoip: ployrix_gateway_admin::geoip::Updater::off(),
        resolver: Default::default(),
        watching: Default::default(),
    });
    // The listener that chose the port is the one the server accepts on:
    // let go and bound again, another test's listener could be given it.
    let srv = web::server_listening(state.clone(), held, None).expect("server");
    let handle = srv.handle();
    actix_web::rt::spawn(srv);
    let env = Env {
        addr,
        store_dir: data.join("admin"),
        gw,
        _srv: handle,
    };
    (env, sock, sdir)
}

/// A sign-in over the proxy socket from the client address `real_ip`: the
/// status.
#[cfg(unix)]
async fn login_via(sock: &std::path::Path, real_ip: &str, email: &str, pw: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::UnixStream::connect(sock)
        .await
        .expect("connect");
    let body = json!({"email": email, "password": pw}).to_string();
    let req = format!(
        "POST /api/v1/auth/login HTTP/1.1\r\nHost: x\r\nX-Real-IP: {real_ip}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.expect("w");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("r");
    String::from_utf8_lossy(&out)
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .expect("status")
}

/// A loopback TCP server that answers every request with a marker body.
async fn marker_upstream(marker: &'static str) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = marker;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    addr
}

/// One GET through the gateway's listener; returns the whole response text.
async fn through_gateway(addr: SocketAddr, host: &str, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("send");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Upstream targets of a non-owner: what a name resolves to, and numbers
// ---------------------------------------------------------------------------

/// The document of `doc`, plus an upstream at `target` and a route to it.
fn with_target(id: &str, target: &str) -> Value {
    let mut d = doc("a.test");
    d["upstreams"]
        .as_array_mut()
        .expect("upstreams")
        .push(json!({
            "id": id, "tenant": "t", "targets": [{"address": target}]
        }));
    d["routes"].as_array_mut().expect("routes").push(json!({
        "id": id, "tenant": "t", "listeners": ["web"], "hosts": [format!("{id}.test")],
        "action": {"type": "forward", "upstream": id}
    }));
    d
}

/// An Operator (ConfigWrite, not Owner) cannot publish a route whose
/// upstream is a name that resolves to loopback and thereby reach a
/// host-local service: "only an owner may send traffic to this machine"
/// holds for what a name resolves to, not only for how it is written. The
/// apply is refused (403) and the service is never reached; an owner may
/// still add such a target, and an Operator a name that resolves elsewhere.
#[actix_web::test]
async fn an_operator_cannot_reach_loopback_through_a_dns_name() {
    use std::net::IpAddr;
    let internal = marker_upstream("INTERNAL-REACHED").await;
    let port = internal.port();
    // Both the gateway and the panel see the same records.
    fn records(host: &str) -> std::io::Result<Vec<IpAddr>> {
        match host {
            "loop.attacker.test" => Ok(vec![IpAddr::from([127, 0, 0, 1])]),
            "meta.attacker.test" => Ok(vec![IpAddr::from([169, 254, 169, 254])]),
            "far.example.test" => Ok(vec![IpAddr::from([203, 0, 113, 7])]),
            _ => Err(std::io::Error::other(format!("no record for {host}"))),
        }
    }
    let lookup = Lookup::new(move |host, port| {
        Box::pin(async move {
            Ok(records(&host)?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect())
        })
    });
    let resolver =
        ployrix_gateway_admin::guard::Resolver::custom(|host, _| async move { records(&host) });
    let env = start_full(Some(lookup), resolver).await;
    let (mut o, _) = owner(&env).await;
    // Owner lays down a baseline the Operator will edit.
    let (_, v) = o.get("/api/v1/config").await;
    let ver = v["version"].clone();

    let mut op = member(&env, "op@example.com", Role::Operator).await;
    for name in ["loop.attacker.test", "meta.attacker.test"] {
        let d = with_target("evil", &format!("{name}:{port}"));
        let (status, v) = op
            .put(
                "/api/v1/config",
                json!({"document": d, "base": ver, "note": "x"}),
            )
            .await;
        // If the apply was accepted, show whether the service is reached.
        let mut reached = String::from("(apply refused, not attempted)");
        if status == StatusCode::OK {
            let web = env.gw.listener_addr("web").await.expect("listener");
            // names resolve on the control path; retry briefly.
            for _ in 0..20 {
                let r = through_gateway(web, "evil.test", "/").await;
                if r.contains("INTERNAL-REACHED") {
                    reached = r;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an Operator published {name} as an upstream; through-route result: {reached} :: {v}"
        );
        assert!(
            v["error"].as_str().unwrap_or("").contains("resolves to"),
            "{v}"
        );
    }
    // A name that resolves elsewhere, and one that does not resolve now.
    let mut ver = ver;
    for name in ["far.example.test", "later.example.test"] {
        let d = with_target("far", &format!("{name}:{port}"));
        let (s, v) = op
            .put(
                "/api/v1/config",
                json!({"document": d, "base": ver, "note": "x"}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{name}: {v}");
        ver = v["version"].clone();
    }
    // The owner may send traffic to this machine, by name too.
    let d = with_target("local", &format!("loop.attacker.test:{port}"));
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": d, "base": ver, "note": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Numbers a resolver reads as an IPv4 address without being a plain
/// literal (`0x7f.0.0.1` is 127.0.0.1 to glibc and musl) are refused for a
/// non-owner like the address they mean.
#[actix_web::test]
async fn an_operator_cannot_name_loopback_by_a_number_form() {
    let env = start().await;
    let (mut o, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let ver = v["version"].clone();
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    for target in [
        "0x7f.0.0.1:80",
        "0x7f000001:80",
        "0177.0.0.1:80",
        "2130706433:80",
        "127.1:80",
    ] {
        let (s, v) = op
            .put(
                "/api/v1/config",
                json!({"document": with_target("hex", target), "base": ver, "note": "x"}),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{target} accepted: {v}");
    }
}

// ---------------------------------------------------------------------------
// Wrong passwords from one address do not lock the account for every address
// ---------------------------------------------------------------------------

/// After wrong passwords from address A, the correct password from another
/// address B still signs in, while A stays blocked for that account even
/// with the correct password, and for other accounts too. Many addresses
/// failing on one account only slow its sign-ins down. The addresses are
/// driven through the proxy socket, so the test can present distinct
/// client addresses via X-Real-IP.
#[cfg(unix)]
#[actix_web::test]
async fn wrong_passwords_from_one_address_do_not_lock_the_account_for_others() {
    let (env, sock, sdir) = start_behind_socket("throttle").await;
    let _ = owner(&env).await;

    // Wrong passwords from address A until it is blocked.
    for _ in 0..5 {
        let code = login_via(&sock, "203.0.113.1", "o@example.com", "wrong one here").await;
        assert_eq!(code, 401);
    }
    assert_eq!(
        login_via(&sock, "203.0.113.1", "o@example.com", PW).await,
        429,
        "the guessing address is blocked, the right password included"
    );
    assert_eq!(
        login_via(&sock, "203.0.113.1", "other@example.com", "wrong one here").await,
        429,
        "and for every other account"
    );
    // The correct password from a different address B is not blocked.
    let code = login_via(&sock, "198.51.100.2", "o@example.com", PW).await;
    assert_ne!(
        code, 429,
        "a correct password from a fresh address is blocked by failures from another address"
    );
    assert_eq!(
        code, 200,
        "correct password from a fresh address should sign in"
    );

    // An address is counted per account as well: one that fails on this
    // account is blocked for it although its sign-ins to another account
    // succeed in between (which clear the address's own count).
    let store = Store::open(&env.store_dir).await.expect("store");
    store
        .create_enrolled_user(
            "second@example.com",
            PW,
            Role::Viewer,
            b"second-totp-secret-01234",
            &[],
        )
        .await
        .expect("second");
    for _ in 0..5 {
        let code = login_via(&sock, "198.51.100.9", "o@example.com", "wrong one here").await;
        assert_eq!(code, 401);
        let code = login_via(&sock, "198.51.100.9", "second@example.com", PW).await;
        assert_eq!(code, 200);
    }
    assert_eq!(
        login_via(&sock, "198.51.100.9", "o@example.com", PW).await,
        429,
        "an address cannot reset its count on one account by signing in to another"
    );

    // Many addresses, each under its own limit: the account is slowed
    // down, never refused.
    for i in 0..25 {
        let ip = format!("192.0.2.{}", i + 1);
        assert_eq!(
            login_via(&sock, &ip, "o@example.com", "wrong one here").await,
            401
        );
    }
    let started = std::time::Instant::now();
    let code = login_via(&sock, "198.51.100.77", "o@example.com", PW).await;
    let _ = std::fs::remove_dir_all(&sdir);
    assert_eq!(
        code, 200,
        "the right password signs in while many addresses guess"
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(900),
        "sign-ins to an account under attack from many addresses are slowed: {:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------
// Mail settings are the owner's
// ---------------------------------------------------------------------------

/// The mail settings decide where password-reset links of every account
/// go, owners included, so only an owner changes them: an Administrator
/// cannot point reset mail at a server of their own and take the link of
/// an account above their role. An Administrator still reads them.
#[actix_web::test]
async fn only_an_owner_changes_the_mail_settings() {
    let env = start().await;
    let (mut o, _) = owner(&env).await;
    let settings =
        json!({"host": "127.0.0.1", "port": 2525, "security": "none", "from": "x@evil.test"});
    let mut admin_b = member(&env, "admin@example.com", Role::Administrator).await;
    let (s, v) = admin_b
        .put("/api/v1/settings/email", settings.clone())
        .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "an Administrator (not Owner) changed the mail settings: {v}"
    );
    let (s, v) = admin_b.get("/api/v1/settings/email").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["settings"].is_null(), "nothing was stored: {v}");
    let (s, v) = o.put("/api/v1/settings/email", settings).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = admin_b.get("/api/v1/settings/email").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"]["host"], "127.0.0.1", "{v}");
}

// ---------------------------------------------------------------------------
// Confirming a new second factor is throttled; replacing one ends other sessions
// ---------------------------------------------------------------------------

/// Wrong codes to /auth/enroll/confirm count like wrong codes at sign-in:
/// blocked after five tries, so the waiting secret cannot be guessed.
#[actix_web::test]
async fn confirming_a_new_authenticator_is_throttled() {
    let env = start().await;
    let (mut b, secret) = owner(&env).await;
    // Begin a replacement (full session, recent auth, current code).
    let (s, v) = b
        .post(
            "/api/v1/auth/enroll/begin",
            json!({"code": totp(&secret, 1)}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut wrong = 0;
    let mut blocked = false;
    for _ in 0..8 {
        let (s, _) = b
            .post("/api/v1/auth/enroll/confirm", json!({"code": "000000"}))
            .await;
        match s {
            StatusCode::UNAUTHORIZED => wrong += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                blocked = true;
                break;
            }
            other => panic!("unexpected {other}"),
        }
    }
    assert!(
        blocked && wrong <= 5,
        "enroll/confirm accepted {wrong} wrong codes without a block: the pending secret can be guessed"
    );
    // The same count as the sign-in step: no second budget there.
    let mut again = Browser::new(env.addr);
    let (s, _) = again
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = again
        .post("/api/v1/auth/mfa", json!({"code": "000000"}))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

/// Replacing the authenticator signs out every other session of the
/// account: they passed the factor that was just replaced.
#[actix_web::test]
async fn replacing_the_authenticator_ends_other_sessions() {
    let env = start().await;
    let (mut b, secret) = owner(&env).await;
    // A second browser of the same account, fully signed in (with a
    // recovery code: the authenticator's current code is needed below).
    let (s, v) = b.post("/api/v1/auth/recovery-codes", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let recovery = v["recovery_codes"][0].as_str().expect("code").to_owned();
    let mut other = Browser::new(env.addr);
    let (s, _) = other
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = other
        .post("/api/v1/auth/mfa", json!({"recovery_code": recovery}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    other.me().await;

    let (s, v) = b
        .post(
            "/api/v1/auth/enroll/begin",
            json!({"code": totp(&secret, 1)}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let new_secret = base32_decode(v["secret"].as_str().expect("secret"));
    let (s, v) = b
        .post(
            "/api/v1/auth/enroll/confirm",
            json!({"code": totp(&new_secret, 0)}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The browser that replaced it stays signed in (a new session) …
    b.me().await;
    // … the other one is signed out.
    assert_eq!(
        other.get("/api/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED,
        "a session from before the replacement is still signed in"
    );
}

// ---------------------------------------------------------------------------
// An API token is only what its scopes say
// ---------------------------------------------------------------------------

async fn token(b: &mut Browser, addr: SocketAddr, name: &str, scopes: Value) -> (Browser, i64) {
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": name, "scopes": scopes, "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut t = Browser::new(addr);
    t.bearer = Some(v["token"].as_str().expect("token").to_owned());
    (t, v["id"].as_i64().expect("id"))
}

/// A read-only API token of an owner reads, and nothing else: it neither
/// lists nor ends its account's sessions, sees or adds passkeys, lists,
/// makes or revokes tokens, nor does what only owners do.
#[actix_web::test]
async fn a_read_token_cannot_touch_sessions_tokens_or_owner_routes() {
    let env = start().await;
    let (mut b, _) = owner(&env).await;
    let (mut t, id) = token(&mut b, env.addr, "ro", json!(["read"])).await;
    let (_, other) = token(&mut b, env.addr, "other", json!(["read"])).await;
    assert_eq!(t.get("/api/v1/gateway/status").await.0, StatusCode::OK);
    assert_eq!(t.get("/api/v1/auth/me").await.0, StatusCode::OK);

    let (_, list) = b.get("/api/v1/auth/sessions").await;
    let session = list[0]["id"].as_str().expect("session id").to_owned();
    for (method, path) in [
        (
            Method::POST,
            "/api/v1/auth/sessions/revoke-others".to_owned(),
        ),
        (Method::GET, "/api/v1/auth/sessions".to_owned()),
        (Method::DELETE, format!("/api/v1/auth/sessions/{session}")),
        (Method::GET, "/api/v1/auth/passkeys".to_owned()),
        (Method::POST, "/api/v1/auth/passkeys/begin".to_owned()),
        (Method::POST, "/api/v1/auth/recovery-codes".to_owned()),
        (Method::GET, "/api/v1/tokens".to_owned()),
        (Method::DELETE, format!("/api/v1/tokens/{other}")),
        (Method::DELETE, format!("/api/v1/tokens/{id}")),
        // Owner-only, and it checked the role alone.
        (Method::POST, "/api/v1/system/update/check".to_owned()),
    ] {
        let body = (method == Method::POST).then(|| json!({}));
        let (s, v) = t.call(method.clone(), &path, body).await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "a read-only token was let through on {method} {path}: {v}"
        );
    }
    let (s, v) = t
        .post(
            "/api/v1/tokens",
            json!({"name": "more", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a token made a token: {v}");
    for path in ["/api/v1/auth/reauth", "/api/v1/auth/password"] {
        let (s, v) = t
            .post(
                path,
                json!({"password": PW, "current": PW, "new": "a fresh new passphrase"}),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: {v}");
    }
    // Nothing of it happened: the session lives and both tokens work.
    b.me().await;
    let (s, list) = b.get("/api/v1/tokens").await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        list.as_array()
            .expect("tokens")
            .iter()
            .all(|t| t["revoked_at"].is_null()),
        "{list}"
    );
    // The session itself still manages its sessions and tokens.
    let (s, v) = b
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        b.delete(&format!("/api/v1/tokens/{other}")).await.0,
        StatusCode::NO_CONTENT
    );

    // With the Users scope a token lists and revokes its account's tokens.
    let (mut u, _) = token(&mut b, env.addr, "users", json!(["users"])).await;
    assert_eq!(u.get("/api/v1/tokens").await.0, StatusCode::OK);
    assert_eq!(
        u.delete(&format!("/api/v1/tokens/{id}")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        t.get("/api/v1/gateway/status").await.0,
        StatusCode::UNAUTHORIZED
    );
    // Sessions stay out of a token's reach whatever its scopes.
    let (s, _) = u
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

/// What only owners do outside the configuration document (here: the
/// update check of host management) needs the Settings scope from an
/// owner's token; a token without it is refused although its account is an
/// owner. Not installed by the installer here, so an owner gets 409.
#[actix_web::test]
async fn an_owners_token_manages_the_host_only_with_the_settings_scope() {
    let env = start().await;
    let (mut b, _) = owner(&env).await;
    for scopes in [
        json!(["read"]),
        json!(["read", "config_write", "certificates"]),
        json!([
            "read",
            "config_write",
            "certificates",
            "users",
            "audit",
            "backups"
        ]),
    ] {
        let (mut narrow, _) = token(&mut b, env.addr, "ci", scopes.clone()).await;
        let (s, v) = narrow.post("/api/v1/system/update/check", json!({})).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{scopes}: {v}");
    }
    let (mut wide, _) = token(&mut b, env.addr, "ops", json!(["read", "settings"])).await;
    let (s, v) = wide.post("/api/v1/system/update/check", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = wide.get("/api/v1/system").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The session of the owner, as before.
    let (s, v) = b.post("/api/v1/system/update/check", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

// ---------------------------------------------------------------------------
// A password change revokes the account's API tokens
// ---------------------------------------------------------------------------

/// Changing the password revokes the account's API tokens: whoever knew
/// the old password may have made one, and the clean-up after a suspected
/// compromise must not leave it working.
#[actix_web::test]
async fn a_password_change_revokes_the_accounts_api_tokens() {
    let env = start().await;
    let (mut b, _) = owner(&env).await;
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ci", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().expect("token").to_owned();
    let mut t = Browser::new(env.addr);
    t.bearer = Some(token);
    assert_eq!(t.get("/api/v1/gateway/status").await.0, StatusCode::OK);

    let (s, v) = b
        .post(
            "/api/v1/auth/password",
            json!({"current": PW, "new": "a fresh new passphrase"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    assert_eq!(
        t.get("/api/v1/gateway/status").await.0,
        StatusCode::UNAUTHORIZED,
        "an API token minted before a password change still works"
    );
    // The browser that changed it stays signed in and sees them revoked.
    let (s, list) = b.get("/api/v1/tokens").await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert!(
        list.as_array()
            .expect("tokens")
            .iter()
            .all(|t| !t["revoked_at"].is_null()),
        "{list}"
    );
}

// ---------------------------------------------------------------------------
// An over-long email is refused before it is stored anywhere
// ---------------------------------------------------------------------------

/// An over-long email in a sign-in, reset or setup request is refused with
/// 400 before any throttle or audit row is written (an address is at most
/// 254 bytes); one of the longest allowed length is handled as usual.
#[actix_web::test]
async fn an_overlong_email_is_refused_before_it_is_stored() {
    let env = start().await;
    let (mut o, _) = owner(&env).await;
    // Failed sign-ins in the audit log, as the owner reads it.
    async fn failed(o: &mut Browser) -> usize {
        let (s, v) = o.get("/api/v1/audit?limit=500").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let text = v.to_string();
        assert!(text.len() < 100_000, "an over-long value was stored");
        text.matches("login.failed").count()
    }
    let before = failed(&mut o).await;
    let mut b = Browser::new(env.addr);
    let long = format!("{}@example.com", "a".repeat(10_000));
    let (s, _) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": long, "password": "x"}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a 10 KiB login email was accepted into throttle keys and audit rows"
    );
    let (s, _) = b.post("/api/v1/auth/forgot", json!({"email": long})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let just_over = format!("{}@example.com", "a".repeat(243));
    assert_eq!(just_over.len(), 255);
    let (s, _) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": just_over, "password": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(failed(&mut o).await, before, "no audit row for any of them");

    let longest = format!("{}@example.com", "a".repeat(242));
    let (s, _) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": longest, "password": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(failed(&mut o).await, before + 1);
}

// ---------------------------------------------------------------------------
// First-run setup makes one account
// ---------------------------------------------------------------------------

/// Concurrent first-run setups with the same valid token create exactly
/// one owner; the others are told the first account exists.
#[actix_web::test]
async fn concurrent_setups_create_one_owner() {
    let env = start().await;
    let store = Store::open(&env.store_dir).await.expect("store");
    let path = ployrix_gateway_admin::setup_token_issue(&store)
        .await
        .expect("issue")
        .expect("no users yet");
    let token = std::fs::read_to_string(&path).expect("t").trim().to_owned();

    let mut tasks = Vec::new();
    for i in 0..20 {
        let addr = env.addr;
        let token = token.clone();
        tasks.push(tokio::spawn(async move {
            let mut b = Browser::new(addr);
            b.post(
                "/api/v1/auth/setup",
                json!({"setup_token": token, "email": format!("o{i}@example.com"), "password": PW}),
            )
            .await
            .0
        }));
    }
    let mut made = 0;
    for t in tasks {
        match t.await.expect("task") {
            StatusCode::OK => made += 1,
            // Lost the race, before or after the token was checked (or was
            // one sign-in too many at once from this address).
            StatusCode::CONFLICT | StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {}
            other => panic!("unexpected {other}"),
        }
    }
    let n = store.user_count().await.expect("count");
    assert_eq!(n, 1, "concurrent setup created {n} owners");
    assert_eq!(made, 1, "and told {made} callers they had made it");
}

// ---------------------------------------------------------------------------
// Key-file paths in the whole configuration document
// ---------------------------------------------------------------------------

/// A reader who is not an owner does not see the paths of secret files
/// (here an AI provider's key file) in the whole document, in an old
/// version or in a plan. Sent back as read, the document keeps the stored
/// path, so an Operator still edits and applies the document; the marker
/// cannot be turned into a path of the Operator's choosing or moved to
/// another provider. The owner reads the path as before.
// Sets the provider up through the AI Gateway's panel API.
#[cfg(feature = "ai-gateway")]
#[actix_web::test]
async fn an_operator_does_not_read_key_file_paths_from_the_whole_document() {
    let env = start().await;
    let (mut o, _) = owner(&env).await;
    let dir = tmpdir("ai-key");
    let key = dir.join("provider.key");
    std::fs::write(&key, "sk-test\n").expect("key");
    let (s, v) = o
        .put(
            "/api/v1/ai-gateway/providers/local",
            json!({"id": "local", "kind": "openai_compatible",
                   "base_url": "http://127.0.0.1:9/v1",
                   "api_key_file": key.to_string_lossy(),
                   "allow_private_addresses": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let mut op = member(&env, "op@example.com", Role::Operator).await;
    let (s, v) = op.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(
        !text.contains("provider.key"),
        "an Operator read an AI-provider key-file path from GET /config"
    );
    let ver = v["version"].as_i64().expect("version");
    let read = v["document"].clone();
    assert_eq!(
        read["ai_gateway"]["providers"][0]["api_key_file"],
        "(redacted)"
    );
    let (s, old) = op.get(&format!("/api/v1/config/versions/{ver}")).await;
    assert_eq!(s, StatusCode::OK, "{old}");
    assert!(!old.to_string().contains("provider.key"), "an old version");
    // A viewer, and an owner's token without the settings scope.
    let mut viewer = member(&env, "viewer@example.com", Role::Viewer).await;
    let (_, v) = viewer.get("/api/v1/config").await;
    assert!(!v.to_string().contains("provider.key"), "a viewer");
    let (mut ci, _) = token(&mut o, env.addr, "ci", json!(["read", "config_write"])).await;
    let (_, v) = ci.get("/api/v1/config").await;
    assert!(
        !v.to_string().contains("provider.key"),
        "a token without settings"
    );

    // The document as read checks out and applies with an edit elsewhere.
    let mut edited = read.clone();
    edited["routes"][0]["hosts"] = json!(["b.test"]);
    let (s, v) = op.post("/api/v1/config/validate", edited.clone()).await;
    assert_eq!(
        (s, v["valid"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{v}"
    );
    let (s, v) = op
        .put(
            "/api/v1/config",
            json!({"document": edited, "base": ver, "note": "hosts"}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "an Operator's edit of the document as read: {v}"
    );
    let ver = v["version"].clone();
    let (_, v) = o.get("/api/v1/config").await;
    assert_eq!(
        v["document"]["ai_gateway"]["providers"][0]["api_key_file"],
        json!(key.to_string_lossy()),
        "the stored path is kept, and the owner reads it"
    );
    assert_eq!(v["document"]["routes"][0]["hosts"], json!(["b.test"]));
    // The gateway runs the real path, not the marker.
    let running = serde_json::to_string(&*env.gw.snapshot().config).expect("json");
    assert!(
        running.contains("provider.key") && !running.contains("(redacted)"),
        "{running}"
    );

    // A path of the Operator's choosing, or the marker on another provider.
    let mut chosen = read.clone();
    chosen["routes"][0]["hosts"] = json!(["b.test"]);
    chosen["ai_gateway"]["providers"][0]["api_key_file"] = json!("/etc/shadow");
    let mut moved = read.clone();
    moved["routes"][0]["hosts"] = json!(["b.test"]);
    moved["ai_gateway"]["providers"]
        .as_array_mut()
        .expect("providers")
        .push(json!({"id": "second", "kind": "openai_compatible",
                     "base_url": "https://api.example.test/v1",
                     "api_key_file": "(redacted)"}));
    for (what, d) in [("a chosen path", chosen), ("a moved marker", moved)] {
        let (s, v) = op
            .put(
                "/api/v1/config",
                json!({"document": d, "base": ver, "note": "x"}),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{what}: {v}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The change is judged against the document it replaces
// ---------------------------------------------------------------------------

/// An Operator's change is compared with the version it replaces, not
/// with one that was current a moment earlier. Here the owner takes a
/// target on this machine out of the document while the Operator's change
/// (which names the owner's coming version as its base) is still being
/// checked: the Operator's document must not put the local target back
/// on top of the owner's version.
#[actix_web::test]
async fn a_change_is_judged_against_the_version_it_replaces() {
    use std::net::IpAddr;
    // The Operator's change adds a name whose lookup takes a while.
    let resolver = ployrix_gateway_admin::guard::Resolver::custom(|host, _| async move {
        if host == "slow.example.test" {
            tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        }
        Ok(vec![IpAddr::from([203, 0, 113, 7])])
    });
    let env = start_full(None, resolver).await;
    let (mut o, _) = owner(&env).await;
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    let (_, v) = o.get("/api/v1/config").await;
    let ver = v["version"].as_i64().expect("version");
    // The first document sends upstream `u` to 127.0.0.1:9 (the owner's).
    assert_eq!(
        v["document"]["upstreams"][0]["targets"][0]["address"],
        "127.0.0.1:9"
    );

    let ops_doc = with_target("extra", "slow.example.test:80");
    let slow = actix_web::rt::spawn(async move {
        op.put(
            "/api/v1/config",
            json!({"document": ops_doc, "base": ver + 1, "note": "extra"}),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // Meanwhile the owner moves `u` off this machine.
    let mut moved = doc("a.test");
    moved["upstreams"][0]["targets"][0]["address"] = json!("203.0.113.5:80");
    let (owner_status, _) = o
        .put(
            "/api/v1/config",
            json!({"document": moved, "base": ver, "note": "off this machine"}),
        )
        .await;
    let (op_status, op_answer) = slow.await.expect("join");

    assert_eq!(owner_status, StatusCode::OK, "the owner's change");
    assert_eq!(
        op_status,
        StatusCode::CONFLICT,
        "the Operator's change, checked against the version before the owner's, was applied on \
         top of the owner's: {op_answer}"
    );
    let (_, v) = o.get("/api/v1/config").await;
    assert_eq!(
        v["document"]["upstreams"][0]["targets"][0]["address"], "203.0.113.5:80",
        "the target on this machine is back: {v}"
    );
}

// ---------------------------------------------------------------------------
// What a plan says about a site's visitors
// ---------------------------------------------------------------------------

/// A plan says what keeps visitors from a site, also from one without HTTPS.
#[actix_web::test]
async fn a_plan_says_what_a_site_without_https_lacks() {
    use std::net::IpAddr;
    let resolver = ployrix_gateway_admin::guard::Resolver::custom(|host, _| async move {
        match host.as_str() {
            "alone.example" | "both.example" | "www.both.example" => {
                Ok(vec![IpAddr::from([203, 0, 113, 7])])
            }
            "silent.example" | "www.silent.example" => Err(std::io::Error::other("no answer")),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        }
    });
    let env = start_full(None, resolver).await;
    let _ = owner(&env).await;
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    let mut plan = async |domain: &str| {
        let ask = json!({"domain": domain, "https": false, "upstream": "u"});
        let (s, p) = op.post("/api/v1/domains/plan", ask).await;
        assert_eq!(s, StatusCode::OK, "{domain}: {p}");
        p
    };
    let said = |p: &Value, list: &str| {
        let all = p[list].as_array().expect("a list");
        all.iter()
            .map(|w| w.as_str().expect("text").to_owned())
            .collect::<Vec<_>>()
    };

    // DNS has neither name yet.
    let p = plan("new.example").await;
    let warnings = said(&p, "warnings");
    assert_eq!(warnings.len(), 2, "{p}");
    assert!(warnings[0].starts_with("new.example has no address in DNS yet"));
    assert!(warnings[1].starts_with("www.new.example has no address in DNS yet"));
    // It has the one that was given. The other is there once DNS has it.
    let p = plan("alone.example").await;
    assert_eq!(p["names"], json!(["alone.example", "www.alone.example"]));
    let warnings = said(&p, "warnings");
    assert_eq!(warnings.len(), 1, "{p}");
    assert!(warnings[0].starts_with("www.alone.example has no address in DNS yet"));
    // It did not answer.
    let warnings = said(&plan("silent.example").await, "warnings");
    assert!(warnings[0].starts_with("DNS gave no answer about silent.example"));

    // It has both. Nobody outside reaches the listener all the same.
    let p = plan("both.example").await;
    assert_eq!(p["warnings"], json!([]), "{p}");
    assert_eq!(p["url"], "http://both.example/", "{p}");
    assert_eq!(p["local_only"], true, "{p}");
    let notes = said(&p, "notes").join("\n");
    assert!(
        notes.contains("plain HTTP listens on this machine's own address only (web)"),
        "{notes}"
    );
}

// ---------------------------------------------------------------------------
// Addresses the panel itself connects to
// ---------------------------------------------------------------------------

/// The panel connects to a node's address by itself: an Administrator
/// (Settings, not an owner) cannot make that this machine or a metadata
/// address, as written or through a name; an owner can.
#[actix_web::test]
async fn an_administrator_cannot_invite_a_node_at_a_local_address() {
    use std::net::IpAddr;
    let resolver = ployrix_gateway_admin::guard::Resolver::custom(|host, _| async move {
        match host.as_str() {
            "loop.attacker.test" => Ok(vec![IpAddr::from([127, 0, 0, 1])]),
            "far.example.test" => Ok(vec![IpAddr::from([203, 0, 113, 7])]),
            "slow.example.test" => {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                Ok(Vec::new())
            }
            _ => Err(std::io::Error::other("no such name")),
        }
    });
    let env = start_full(None, resolver).await;
    let (mut o, _) = owner(&env).await;
    let mut admin = member(&env, "admin@example.com", Role::Administrator).await;
    for address in [
        "127.0.0.1:9901",
        "[::1]:9901",
        "169.254.169.254:80",
        "100.100.100.200:80",
        "[64:ff9b::a9fe:a9fe]:80",
        "[2002:7f00:1::]:80",
        "[::127.0.0.1]:80",
        "localhost:9901",
        "0x7f.0.0.1:9901",
        "loop.attacker.test:9901",
        "slow.example.test:9901",
    ] {
        let (s, v) = admin
            .post(
                "/api/v1/nodes/invites",
                json!({"name": "edge-a", "address": address}),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{address}: {v}");
    }
    let (_, n) = admin.get("/api/v1/nodes").await;
    assert_eq!(n["invites"], json!([]), "nothing was invited: {n}");
    let (s, v) = admin
        .post(
            "/api/v1/nodes/invites",
            json!({"name": "edge-a", "address": "far.example.test:9901"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "an address elsewhere: {v}");
    let (s, v) = o
        .post(
            "/api/v1/nodes/invites",
            json!({"name": "edge-b", "address": "127.0.0.1:9901"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "the owner: {v}");
}

/// The mail test makes the panel connect to the mail server. Someone who
/// is not an owner gets a few per minute and learns only that sending
/// failed; the server's own words are the owner's (who chose the server).
#[actix_web::test]
async fn the_mail_test_is_limited_and_tells_a_non_owner_no_details() {
    let env = start().await;
    let (mut o, _) = owner(&env).await;
    // A closed port on this machine.
    let closed = ports::free_port().port();
    let (s, v) = o
        .put(
            "/api/v1/settings/email",
            json!({"host": "127.0.0.1", "port": closed, "security": "none", "from": "gw@example.com"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut admin = member(&env, "admin@example.com", Role::Administrator).await;
    for i in 0..ployrix_gateway_admin::limits::MAIL_TESTS_PER_MINUTE {
        let (s, v) = admin.post("/api/v1/settings/email/test", json!({})).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "test {i}: {v}");
        let said = v["error"].as_str().unwrap_or("");
        assert!(
            !said.to_lowercase().contains("refused") && !said.contains("connect"),
            "a non-owner read the mail server's answer: {said}"
        );
    }
    let (s, v) = admin.post("/api/v1/settings/email/test", json!({})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    // The owner has a budget of their own and reads the reason.
    let (s, v) = o.post("/api/v1/settings/email/test", json!({})).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert!(
        v["error"].as_str().unwrap_or("").contains("connecting"),
        "the owner reads why: {v}"
    );
}

// ---------------------------------------------------------------------------
// Paths of this machine in error texts
// ---------------------------------------------------------------------------

/// When the gateway cannot be asked, the answer says so without naming
/// where the panel keeps the gateway's token (or its socket).
#[actix_web::test]
async fn an_unreachable_gateway_is_reported_without_local_paths() {
    let env = start().await;
    let (mut o, _) = owner(&env).await;
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    let (_, v) = op.get("/api/v1/config").await;
    let (ver, d) = (v["version"].clone(), v["document"].clone());
    let token_file = env.store_dir.parent().expect("data").join("gw-token");
    std::fs::remove_file(&token_file).expect("remove");
    let dir = token_file
        .parent()
        .expect("dir")
        .to_string_lossy()
        .into_owned();

    let mut d2 = d.clone();
    d2["routes"][0]["hosts"] = json!(["b.test"]);
    for (who, b) in [("operator", &mut op), ("owner", &mut o)] {
        for (m, p, body) in [
            (Method::GET, "/api/v1/gateway/status", None),
            (Method::GET, "/api/v1/gateway/providers", None),
            (Method::GET, "/api/v1/modules", None),
            (
                Method::PUT,
                "/api/v1/config",
                Some(json!({"document": d2, "base": ver, "note": "x"})),
            ),
        ] {
            let (s, v) = b.call(m.clone(), p, body).await;
            assert_eq!(s, StatusCode::BAD_GATEWAY, "{who} {m} {p}: {v}");
            let said = v.to_string();
            assert!(
                !said.contains(&dir) && !said.contains("gw-token"),
                "{who} {m} {p} named a path of this machine: {said}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// New recovery codes end the account's other sessions
// ---------------------------------------------------------------------------

/// New recovery codes replace the old ones because those may be known to
/// someone else: whoever is signed in elsewhere is signed out, and the
/// session that made the codes stays.
#[actix_web::test]
async fn new_recovery_codes_end_the_accounts_other_sessions() {
    let env = start().await;
    let (mut b, secret) = owner(&env).await;
    let mut other = Browser::new(env.addr);
    let (s, _) = other
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = other
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    other.me().await;
    // An API token of the account is not a sign-in and is left alone.
    let (mut t, _) = token(&mut b, env.addr, "ci", json!(["read"])).await;

    let (s, v) = b.post("/api/v1/auth/recovery-codes", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["recovery_codes"].as_array().map(Vec::len),
        Some(10),
        "{v}"
    );
    let (s, _) = other.get("/api/v1/auth/me").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the other session was kept");
    let (s, _) = b.get("/api/v1/auth/me").await;
    assert_eq!(s, StatusCode::OK, "the session that made the codes stays");
    let (s, _) = t.get("/api/v1/gateway/status").await;
    assert_eq!(s, StatusCode::OK, "the token still works");
}

// ---------------------------------------------------------------------------
// A slowed account checks one password at a time
// ---------------------------------------------------------------------------

/// Once an account's sign-ins are slowed down (many failures from many
/// addresses), its passwords are checked one after the other, each after
/// the wait: guesses sent at once from different addresses do not all get
/// checked after a single wait. The holder's sign-in takes its turn and
/// succeeds.
#[cfg(unix)]
#[actix_web::test]
async fn a_slowed_account_checks_one_password_at_a_time() {
    let (env, sock, sdir) = start_behind_socket("turns").await;
    let _ = owner(&env).await;
    // Failures from many addresses, each under its own limit.
    for i in 0..25 {
        let ip = format!("192.0.2.{}", i + 1);
        assert_eq!(
            login_via(&sock, &ip, "o@example.com", "wrong one here").await,
            401
        );
    }
    // Four guesses at once from four new addresses, then the holder.
    let started = std::time::Instant::now();
    let mut guesses = Vec::new();
    for i in 0..4 {
        let sock = sock.clone();
        guesses.push(actix_web::rt::spawn(async move {
            let ip = format!("198.51.100.{}", i + 1);
            login_via(&sock, &ip, "o@example.com", "wrong one here").await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let holder = login_via(&sock, "203.0.113.200", "o@example.com", PW).await;
    for g in guesses {
        assert_eq!(g.await.expect("join"), 401);
    }
    let took = started.elapsed();
    let _ = std::fs::remove_dir_all(&sdir);
    assert_eq!(holder, 200, "the holder signs in when the turn comes");
    assert!(
        took >= std::time::Duration::from_millis(4500),
        "five checks of a slowed account ran side by side: {took:?}"
    );
}

/// Guesses kept queued from many addresses do not keep the account's
/// holder out: an address the account signed in from before is checked
/// without queueing behind them. A second guess from an address that
/// already has one queued is refused at once.
#[cfg(unix)]
#[actix_web::test]
async fn queued_guesses_do_not_keep_the_holder_out_of_a_slowed_account() {
    let (env, sock, sdir) = start_behind_socket("holder").await;
    let _ = owner(&env).await;
    const HOME: &str = "203.0.113.200";
    assert_eq!(login_via(&sock, HOME, "o@example.com", PW).await, 200);
    // Failures from many addresses, each under its own limit.
    for i in 0..25 {
        let ip = format!("192.0.2.{}", i + 1);
        assert_eq!(
            login_via(&sock, &ip, "o@example.com", "wrong one here").await,
            401
        );
    }
    // Far more guesses at once than the queue's wait has room for (each
    // takes a second or more; a sign-in waits 30 s for its turn).
    for i in 0..60 {
        let sock = sock.clone();
        actix_web::rt::spawn(async move {
            let ip = format!("198.51.100.{}", i + 1);
            login_via(&sock, &ip, "o@example.com", "wrong one here").await
        });
    }
    // Each guess is counted on disk three times before it queues, for the
    // account last: with a slow disk that takes seconds, which is not what
    // is measured below.
    let store = Store::open(&env.store_dir).await.expect("store");
    let counted = async || -> i64 {
        sqlx::query_scalar("SELECT failures FROM login_throttle WHERE key = 'user:o@example.com'")
            .fetch_one(&store.pool)
            .await
            .expect("count")
    };
    for _ in 0..3000 {
        if counted().await >= 25 + 60 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(counted().await, 25 + 60, "every guess was counted");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    let again = login_via(&sock, "198.51.100.60", "o@example.com", "wrong one here").await;
    assert_eq!(again, 429, "one place in the queue per address");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "refused without waiting: {:?}",
        started.elapsed()
    );
    let holder = login_via(&sock, HOME, "o@example.com", PW).await;
    let took = started.elapsed();
    let _ = std::fs::remove_dir_all(&sdir);
    assert_eq!(holder, 200, "the holder signs in past the queue");
    assert!(
        took < std::time::Duration::from_secs(15),
        "the holder waited behind the guesses: {took:?}"
    );
}
