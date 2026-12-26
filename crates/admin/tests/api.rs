//! The management API end to end: a real gateway behind its real admin API,
//! the admin process on a loopback port, and a small cookie-aware client.

#[path = "../../gateway/tests/common/ports.rs"]
mod ports;

use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use ployrix_gateway::config::ModuleId;
use ployrix_gateway_admin::gateway::GatewayApi;
use ployrix_gateway_admin::store::Store;
use ployrix_gateway_admin::web::{self, Panel, State};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ployrix_mmdb_test as mmdb;

const GW_TOKEN: &str = "gateway-admin-token-for-tests-0123456789";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-admin-{tag}-{}-{}",
        std::process::id(),
        ployrix_security::random_token().expect("rng")[..8].to_owned()
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

/// Starting a child copies this process's descriptor table, and the copies
/// marked close-on-exec are only closed when the child execs. A `flock`
/// let go by one test is therefore still held, for that moment, by a child
/// another test is starting. Tests take this for reading while they start
/// the CLI; a test that needs a dropped panel lock to be free at once (a
/// restore after the lock is let go) takes it for writing.
static SPAWN: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// Runs the CLI: started while holding [`SPAWN`] for reading, and waited for
/// after it is let go (once started, the child has exec'd and holds none of
/// this process's files).
fn cli_output(cmd: &mut std::process::Command) -> std::process::Output {
    use std::process::Stdio;
    let child = {
        let _spawning = SPAWN.blocking_read();
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run")
    };
    child.wait_with_output().expect("run")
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
    state: Arc<State>,
    addr: SocketAddr,
    store_dir: PathBuf,
    gw: Arc<Gateway>,
    _srv: actix_web::dev::ServerHandle,
}

async fn start() -> Env {
    start_at("127.0.0.1").await
}

/// The panel's public URL names `host` (passkeys need a host name).
async fn start_at(host: &str) -> Env {
    start_full(host, |_| {}).await
}

/// As [`start_at`], with the panel's settings adjusted by `tweak`.
async fn start_full(host: &str, tweak: impl FnOnce(&mut Panel)) -> Env {
    start_with(
        host,
        tweak,
        ployrix_gateway_admin::breached::Breach::off(),
        None,
    )
    .await
}

/// As [`start_full`], with a breached-password check.
async fn start_with(
    host: &str,
    tweak: impl FnOnce(&mut Panel),
    breach: ployrix_gateway_admin::breached::Breach,
    host_ops: Option<std::sync::Arc<ployrix_gateway_admin::web::system::HostOps>>,
) -> Env {
    start_all(
        host,
        tweak,
        breach,
        host_ops,
        ployrix_gateway_admin::geoip::Updater::off(),
        None,
    )
    .await
}

async fn start_all(
    host: &str,
    tweak: impl FnOnce(&mut Panel),
    breach: ployrix_gateway_admin::breached::Breach,
    host_ops: Option<std::sync::Arc<ployrix_gateway_admin::web::system::HostOps>>,
    geoip: ployrix_gateway_admin::geoip::Updater,
    waf: Option<Arc<ployrix_gateway_admin::waf::WafControl>>,
) -> Env {
    start_all_in(host, tweak, breach, host_ops, move |_| geoip, waf).await
}

/// [`start_all`], with the country database updater made for the panel's
/// data directory (passed to `geoip`).
async fn start_all_in(
    host: &str,
    tweak: impl FnOnce(&mut Panel),
    breach: ployrix_gateway_admin::breached::Breach,
    host_ops: Option<std::sync::Arc<ployrix_gateway_admin::web::system::HostOps>>,
    geoip: impl FnOnce(&Path) -> ployrix_gateway_admin::geoip::Updater,
    waf: Option<Arc<ployrix_gateway_admin::waf::WafControl>>,
) -> Env {
    // A state directory: imported certificates are kept there.
    let gw = Gateway::new(Some(tmpdir("gw-state")));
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
    let geoip = geoip(&dir.join("admin"));
    // The port is held from here on and handed to the server as it is:
    // let go and bound again, another test's listener could be given it.
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let port = held.local_addr().expect("addr").port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let public_url = format!("http://{host}:{port}");
    let mut panel = Panel {
        public_url: public_url.clone(),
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
    tweak(&mut panel);
    let state = Arc::new(State {
        store,
        gateway: match waf {
            Some(w) => GatewayApi::new(gw_addr, token_file)
                .expect("api")
                .with_waf(w),
            None => GatewayApi::new(gw_addr, token_file).expect("api"),
        },
        panel,
        assets: None,
        passkeys: ployrix_gateway_admin::passkey::Passkeys::new(&public_url),
        breach,
        host: host_ops,
        previews: Default::default(),
        geoip,
        // No name server is asked: `invalid` names have no address, the
        // others one elsewhere.
        resolver: ployrix_gateway_admin::guard::Resolver::custom(|host, _| async move {
            match host.as_str() {
                "localhost" => Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
                name if name.ends_with(".invalid") => Err(std::io::ErrorKind::NotFound.into()),
                _ => Ok(vec![std::net::IpAddr::from([203, 0, 113, 7])]),
            }
        }),
        watching: Default::default(),
    });
    // The listener that chose the port is the one the server accepts on.
    let srv = web::server_listening(state.clone(), held, None).expect("server");
    let handle = srv.handle();
    actix_web::rt::spawn(srv);
    Env {
        state,
        addr,
        store_dir: dir.join("admin"),
        gw,
        _srv: handle,
    }
}

/// A browser: keeps the session cookie and the CSRF token.
struct Browser {
    addr: SocketAddr,
    cookie: Option<String>,
    csrf: Option<String>,
    bearer: Option<String>,
    origin: Option<String>,
    /// The body of the last answer, as sent.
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
    ) -> (StatusCode, Value, http::HeaderMap) {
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
        // Sign-in steps hand over the new session's CSRF token.
        if let Some(t) = v.get("csrf").and_then(Value::as_str) {
            self.csrf = Some(t.to_owned());
        }
        (status, v, headers)
    }

    async fn get(&mut self, p: &str) -> (StatusCode, Value) {
        let (s, v, _) = self.call(Method::GET, p, None).await;
        (s, v)
    }
    async fn post(&mut self, p: &str, b: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.call(Method::POST, p, Some(b)).await;
        (s, v)
    }
    async fn put(&mut self, p: &str, b: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.call(Method::PUT, p, Some(b)).await;
        (s, v)
    }

    /// Loads `/me` and keeps its CSRF token.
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

/// The code [`owner`] enrolled `secret` with, whatever the time is now:
/// the same digits, so a second use is a replay even when the clock has
/// moved on to the next step since.
fn enrolled_code(secret: &[u8]) -> String {
    let step = *ENROLLED
        .lock()
        .expect("lock")
        .get(secret)
        .expect("a secret `owner` enrolled");
    format!("{:06}", ployrix_security::totp::code_at(secret, step))
}

static ENROLLED: std::sync::Mutex<std::collections::BTreeMap<Vec<u8>, i64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

const PW: &str = "correct horse battery staple";

/// Creates the first owner through the setup token and enrolls TOTP.
/// Returns the browser (fully signed in), the secret and recovery codes.
async fn owner(env: &Env) -> (Browser, Vec<u8>, Vec<String>) {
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
    let (s, v) = b.get("/api/v1/auth/state").await;
    assert_eq!(
        (s, v["needs_setup"].as_bool()),
        (StatusCode::OK, Some(true))
    );
    let (s, _) = b
        .post(
            "/api/v1/auth/setup",
            json!({"setup_token": "wrong", "email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a wrong setup token is refused");
    let (s, v) = b
        .post(
            "/api/v1/auth/setup",
            json!({"setup_token": token, "email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!path.exists(), "the setup-token file is removed");
    let (s, _) = b
        .post(
            "/api/v1/auth/setup",
            json!({"setup_token": token, "email": "x@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "setup works once");

    // Nothing but enrollment before a second factor exists.
    let (s, v) = b.get("/api/v1/gateway/status").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = b.post("/api/v1/auth/enroll/begin", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["otpauth"]
            .as_str()
            .expect("uri")
            .starts_with("otpauth://totp/")
    );
    assert!(v["qr"]["path"].as_str().expect("qr").starts_with('M'));
    let secret = base32_decode(v["secret"].as_str().expect("secret"));
    let (s, _) = b
        .post("/api/v1/auth/enroll/confirm", json!({"code": "000000"}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let step = ployrix_security::totp::step_at(ployrix_gateway_admin::store::now());
    ENROLLED.lock().expect("lock").insert(secret.clone(), step);
    let (s, v) = b
        .post(
            "/api/v1/auth/enroll/confirm",
            json!({"code": format!("{:06}", ployrix_security::totp::code_at(&secret, step))}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let codes: Vec<String> = v["recovery_codes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|c| c.as_str().expect("c").to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    b.me().await;
    (b, secret, codes)
}

#[actix_web::test]
async fn setup_mfa_csrf_and_headers() {
    let env = start().await;
    let (mut b, secret, codes) = owner(&env).await;

    // Security headers on every answer; API answers are not cached.
    let (s, _, h) = b.call(Method::GET, "/api/v1/gateway/status", None).await;
    assert_eq!(s, StatusCode::OK);
    for name in [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ] {
        assert!(h.contains_key(name), "{name}");
    }
    assert_eq!(h["cache-control"], "no-store");

    // A change needs the CSRF token and, if sent, the panel's origin.
    let csrf = b.csrf.take();
    let (s, _) = b
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no CSRF token");
    b.csrf = csrf;
    b.origin = Some("http://evil.example".into());
    let (s, v) = b
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "foreign origin");
    // The refusal names the panel's address, never the foreign one.
    let msg = v.to_string();
    assert!(msg.contains("not open at the panel's address"), "{msg}");
    assert!(!msg.contains("evil.example"), "{msg}");
    // It names the origin the panel expects.
    assert!(
        msg.contains(&format!("only pages from the origin http://{}", env.addr)),
        "{msg}"
    );
    // Scheme and host are compared without regard to case.
    b.origin = Some(format!("HTTP://{}", env.addr));
    let (s, v) = b
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    b.origin = Some(format!("http://{}", env.addr));
    let (s, _) = b
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Sign out, then in again: password, then the code; a used code is refused.
    let (s, _) = b.post("/api/v1/auth/logout", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = b.get("/api/v1/auth/me").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Sign-in from another site's page is refused before the password is
    // checked, and sets no cookie (no login CSRF); the setup step too.
    let mut x = Browser::new(env.addr);
    x.origin = Some("http://evil.example".into());
    let (s, v) = x
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "foreign origin: {v}");
    assert!(x.cookie.is_none(), "no half session from a foreign page");
    let msg = v.to_string();
    assert!(
        msg.contains("not open at the panel's address") && !msg.contains("evil.example"),
        "{msg}"
    );
    let (s, _) = x
        .post(
            "/api/v1/auth/setup",
            json!({"setup_token": "t", "email": "x@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "foreign origin at setup");
    let mut c = Browser::new(env.addr);
    c.origin = Some(format!("http://{}", env.addr));
    let (s, v) = c
        .post(
            "/api/v1/auth/login",
            json!({"email": "O@example.com", "password": PW}),
        )
        .await;
    assert_eq!((s, v["next"].as_str()), (StatusCode::OK, Some("mfa")));
    let (s, _) = c.get("/api/v1/gateway/status").await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the password alone is not enough"
    );
    let (s, _) = c
        .post("/api/v1/auth/mfa", json!({"code": enrolled_code(&secret)}))
        .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the code used at enrollment is spent"
    );
    let (s, v) = c
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    c.me().await;

    // A recovery code works once.
    let mut d = Browser::new(env.addr);
    d.post(
        "/api/v1/auth/login",
        json!({"email": "o@example.com", "password": PW}),
    )
    .await;
    let (s, v) = d
        .post("/api/v1/auth/mfa", json!({"recovery_code": codes[0]}))
        .await;
    assert_eq!(
        (s, v["recovery_codes_left"].as_i64()),
        (StatusCode::OK, Some(9))
    );
    let mut e = Browser::new(env.addr);
    e.post(
        "/api/v1/auth/login",
        json!({"email": "o@example.com", "password": PW}),
    )
    .await;
    let (s, _) = e
        .post("/api/v1/auth/mfa", json!({"recovery_code": codes[0]}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn sign_in_failures_are_throttled_and_do_not_tell_accounts_apart() {
    let env = start().await;
    let _ = owner(&env).await;
    let mut b = Browser::new(env.addr);
    let (s1, v1) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": "wrong password here"}),
        )
        .await;
    let (s2, v2) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": "nobody@example.com", "password": "wrong password here"}),
        )
        .await;
    assert_eq!(
        (s1, s2),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        v1, v2,
        "same answer for a wrong password and an unknown account"
    );
    for _ in 0..3 {
        b.post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": "wrong password here"}),
        )
        .await;
    }
    let (s, v) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "blocked even with the right password: {v}"
    );
}

#[actix_web::test]
async fn config_versions_apply_conflict_and_rollback_through_the_real_gateway() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;

    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v1 = v["version"]
        .as_i64()
        .expect("the running config is adopted as version 1");
    assert_eq!(v["document"]["routes"][0]["hosts"][0], "a.test");

    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": doc("b.test"), "base": v1, "note": "move to b"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v2 = v["version"].as_i64().expect("v2");
    let running = env.gw.snapshot().config.clone();
    assert_eq!(
        running.routes[0].hosts,
        vec!["b.test".to_owned()],
        "the gateway runs it"
    );
    assert_eq!(
        running.revision.as_deref(),
        Some(format!("admin-{v2}").as_str())
    );
    // Reading it back does not record the gateway's echo (defaults filled
    // in) as a new version.
    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(
        (s, v["version"].as_i64()),
        (StatusCode::OK, Some(v2)),
        "{v}"
    );

    // An editor who started from v1 cannot overwrite v2.
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": doc("c.test"), "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(
        env.gw.snapshot().config.clone().routes[0].hosts,
        vec!["b.test".to_owned()]
    );

    // An invalid document never reaches the gateway.
    let mut bad = doc("d.test");
    bad["routes"][0]["action"]["upstream"] = json!("missing");
    let (s, _) = b
        .put("/api/v1/config", json!({"document": bad, "base": v2}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, v) = b.post("/api/v1/config/validate", bad.clone()).await;
    assert_eq!((s, v["valid"].as_bool()), (StatusCode::OK, Some(false)));
    // Every broken rule comes with its path, for the editor to move to.
    let mut worse = bad;
    worse["routes"][0]["hosts"] = json!(["not a host"]);
    let (_, v) = b.post("/api/v1/config/validate", worse).await;
    let errors = v["errors"].as_array().expect("errors");
    assert!(errors.len() >= 2, "{v}");
    assert!(
        errors.iter().all(|e| e["path"]
            .as_str()
            .is_some_and(|p| p.starts_with("routes[0]"))),
        "{v}"
    );

    // The middleware order preview: the gateway's phase model for a route
    // the editor has not applied, with warnings and order problems.
    let mut route = doc("e.test")["routes"][0].clone();
    route["middlewares"] = json!({"ip_allowlist": ["10.0.0.0/8"], "compress": true,
        "redirect": {"to": "https://x.test"}, "order": ["redirect"], "disabled": ["compress"]});
    let (s, v) = b.post("/api/v1/config/pipeline", route.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let steps: Vec<(&str, bool)> = v["pipeline"]
        .as_array()
        .expect("pipeline")
        .iter()
        .map(|p| {
            (
                p["step"].as_str().unwrap_or(""),
                p["disabled"].as_bool().unwrap_or(false),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("request_limits", false),
            ("redirect", false),
            ("ip_allowlist", false),
            ("forward", false),
            ("compress", true),
            ("access_log", false)
        ],
        "{v}"
    );
    assert!(v["errors"].as_array().is_some_and(Vec::is_empty), "{v}");
    assert!(
        v["warnings"]
            .to_string()
            .contains("redirect runs before ip_allowlist"),
        "{v}"
    );
    route["middlewares"]["order"] = json!(["countries"]);
    let (_, v) = b.post("/api/v1/config/pipeline", route.clone()).await;
    assert!(
        v["errors"].to_string().contains("countries is not set"),
        "{v}"
    );
    route["middlewares"]["order"] = json!(["basic_auth"]);
    let (_, v) = b.post("/api/v1/config/pipeline", route.clone()).await;
    assert!(v["errors"].to_string().contains("unknown variant"), "{v}");
    // Valid documents come back with their warnings.
    let mut warned = doc("e.test");
    warned["routes"][0]["middlewares"] = json!({"ip_allowlist": ["10.0.0.0/8"],
        "redirect": {"to": "https://x.test"}, "order": ["redirect"]});
    let (_, v) = b.post("/api/v1/config/validate", warned).await;
    assert_eq!(v["valid"], true, "{v}");
    assert!(
        v["warnings"].to_string().contains("redirect runs before"),
        "{v}"
    );

    // Rollback applies v1's document as a new version.
    let (s, v) = b
        .post(
            &format!("/api/v1/config/versions/{v1}/rollback"),
            json!({"base": v2}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v3 = v["version"].as_i64().expect("v3");
    assert!(v3 > v2);
    assert_eq!(
        env.gw.snapshot().config.clone().routes[0].hosts,
        vec!["a.test".to_owned()]
    );
    let (_, v) = b.get("/api/v1/config/versions").await;
    assert_eq!(v["current"].as_i64(), Some(v3));
    assert_eq!(
        v["versions"][0]["note"],
        format!("rollback to version {v1}")
    );
    assert_eq!(v["versions"][0]["author"], "o@example.com");

    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(
        audit
            .as_array()
            .expect("audit")
            .iter()
            .any(|e| e["action"] == "config.apply")
    );

    // A gateway whose routes come from elsewhere (Docker labels) refuses
    // every apply: the panel says so instead of calling it a conflict.
    env.gw
        .set_config_owner("the configuration comes from Docker labels".into());
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": doc("e.test"), "base": v3}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let msg = v["error"].as_str().unwrap_or_default();
    assert!(
        msg.contains("does not take configuration from the panel")
            && msg.contains("Docker labels")
            && !msg.contains("changed since"),
        "{v}"
    );
    assert_eq!(
        env.gw.snapshot().config.clone().routes[0].hosts,
        vec!["a.test".to_owned()]
    );
}

#[actix_web::test]
async fn roles_tokens_and_the_last_owner() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let store = Store::open(&env.store_dir).await.expect("store");

    // The only owner cannot be demoted or removed.
    let me = store
        .user_by_email("o@example.com")
        .await
        .expect("q")
        .expect("owner");
    assert!(
        store
            .set_role(me.id, ployrix_gateway_admin::rbac::Role::Viewer)
            .await
            .is_err()
    );
    assert!(store.delete_user(me.id).await.is_err());
    assert_eq!(store.owner_count().await.expect("n"), 1);

    // A viewer reads but changes nothing.
    let (s, v) = b.post("/api/v1/users", json!({"email": "v@example.com", "password": "viewer pass phrase ok", "role": "viewer"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, _) = b
        .post(
            "/api/v1/users",
            json!({"email": "w@example.com", "password": "password123456", "role": "viewer"}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a common password is refused");

    // An API token with read only: reads status, cannot change config, then revoked.
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ci", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().expect("token").to_owned();
    let id = v["id"].as_i64().expect("id");
    let mut t = Browser::new(env.addr);
    t.bearer = Some(token.clone());
    let (s, _) = t.get("/api/v1/gateway/status").await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = t
        .put(
            "/api/v1/config",
            json!({"document": doc("x.test"), "base": null}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t
        .post(
            "/api/v1/tokens",
            json!({"name": "more", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a token cannot mint tokens");
    let (s, _, _) = b
        .call(Method::DELETE, &format!("/api/v1/tokens/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = t.get("/api/v1/gateway/status").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Only the hash is stored.
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE token_hash = ?")
        .bind(&token)
        .fetch_one(&store.pool)
        .await
        .expect("q");
    assert_eq!(n, 0);

    // A token of a viewer cannot carry more than read.
    let viewer = store
        .user_by_email("v@example.com")
        .await
        .expect("q")
        .expect("viewer");
    assert!(
        store
            .api_token_create(
                &viewer,
                "x",
                &[ployrix_gateway_admin::rbac::Permission::ConfigWrite],
                None
            )
            .await
            .is_err()
    );

    // The audit log cannot be changed.
    assert!(
        sqlx::query("UPDATE audit SET actor = 'x'")
            .execute(&store.pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit")
            .execute(&store.pool)
            .await
            .is_err()
    );
}

#[actix_web::test]
async fn a_viewer_cannot_change_anything() {
    let env = start().await;
    let _ = owner(&env).await;
    let store = Store::open(&env.store_dir).await.expect("store");
    let v = store
        .create_user(
            "v@example.com",
            "viewer pass phrase ok",
            ployrix_gateway_admin::rbac::Role::Viewer,
        )
        .await
        .expect("viewer");
    let (_, secret) = store.totp_begin(&v).await.expect("begin");
    let secret = base32_decode(&secret);
    store
        .totp_confirm(&v, &totp(&secret, 0))
        .await
        .expect("confirm")
        .expect("codes");
    let mut b = Browser::new(env.addr);
    b.post(
        "/api/v1/auth/login",
        json!({"email": "v@example.com", "password": "viewer pass phrase ok"}),
    )
    .await;
    let (s, x) = b
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK, "{x}");
    b.me().await;
    let (s, _) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = b
        .put(
            "/api/v1/config",
            json!({"document": doc("x.test"), "base": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = b.get("/api/v1/users").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = b.get("/api/v1/audit").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = b
        .post(
            "/api/v1/users",
            json!({"email": "z@example.com", "password": "another pass phrase", "role": "owner"}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn password_reset_links_work_once_and_end_sessions() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let store = Store::open(&env.store_dir).await.expect("store");
    let u = store
        .user_by_email("o@example.com")
        .await
        .expect("q")
        .expect("owner");
    let token = store.reset_create(u.id).await.expect("reset");
    let mut r = Browser::new(env.addr);
    let (s, _) = r
        .post(
            "/api/v1/auth/reset",
            json!({"token": token, "password": "qwerty123456"}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "weak password refused, link not spent"
    );
    let (s, v) = r
        .post(
            "/api/v1/auth/reset",
            json!({"token": token, "password": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = r
        .post(
            "/api/v1/auth/reset",
            json!({"token": token, "password": "yet another passphrase"}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a link works once");
    let (s, _) = b.get("/api/v1/auth/me").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the old session ended");
    let (s, v) = r
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(
        (s, v["next"].as_str()),
        (StatusCode::OK, Some("mfa")),
        "the second factor stays"
    );

    // Asking for a link tells nothing about the account (email is not set up here).
    let (s1, v1) = r
        .post("/api/v1/auth/forgot", json!({"email": "o@example.com"}))
        .await;
    let (s2, v2) = r
        .post(
            "/api/v1/auth/forgot",
            json!({"email": "nobody@example.com"}),
        )
        .await;
    assert_eq!((s1, &v1), (s2, &v2));
    assert_eq!(s1, StatusCode::ACCEPTED);
}

#[actix_web::test]
async fn backups_are_sealed_verified_and_restored_only_locally() {
    use ployrix_gateway_admin::backup;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;

    let (s, v) = b.post("/api/v1/backups", json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let name = v["name"].as_str().expect("name").to_owned();
    let (s, v) = b.get("/api/v1/backups").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["backups"][0]["name"], name.as_str());
    assert_eq!(v["interval_hours"], 24);

    // Sealed: nothing readable in the file, and it is the owner's alone.
    let file = env.store_dir.join(backup::DIR).join(&name);
    let raw = std::fs::read(&file).expect("backup");
    assert!(!raw.windows(13).any(|w| w == b"o@example.com"));
    assert!(!raw.windows(6).any(|w| w == b"SQLite"));
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).expect("m").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let (s, _, h) = b
        .call(Method::GET, &format!("/api/v1/backups/{name}"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        h.get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains(&name))
    );
    // Names from requests never leave the backups directory.
    for bad in ["..%2Fadmin.key", "admin.key", "%2E%2E%2Fadmin.db"] {
        let (s, _, _) = b
            .call(Method::GET, &format!("/api/v1/backups/{bad}"), None)
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }

    let (s, v) = b
        .post(&format!("/api/v1/backups/{name}/verify"), json!({}))
        .await;
    assert_eq!(
        (s, v["valid"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{v}"
    );
    assert_eq!(v["summary"]["owners"], 1);

    // A changed byte, or another server's key, fails verification.
    let mut bad = raw.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let tampered = env.store_dir.join("tampered.pgwb");
    std::fs::write(&tampered, &bad).expect("write");
    assert!(backup::verify(&env.store_dir, &tampered).await.is_err());
    let other = tmpdir("other-key");
    Store::open(&other).await.expect("other store");
    assert!(backup::verify(&other, &file).await.is_err());

    // Changes after the backup; then a restore brings the old state back.
    let (s, v) = b.post("/api/v1/users", json!({"email": "late@example.com", "password": "blue cactus orbit 2041", "role": "viewer"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // No other test starts a child from here to the last restore: one being
    // started would hold a copy of a lock let go below (see `SPAWN`).
    let no_spawns = SPAWN.write().await;
    // Refused while the panel holds the directory.
    let lock = ployrix_gateway_admin::store::lock(&env.store_dir).expect("lock");
    let e = backup::restore(&env.store_dir, &file)
        .await
        .expect_err("refused while running");
    assert!(e.to_string().contains("stop it first"), "{e}");
    drop(lock);
    // A damaged file never replaces the database.
    assert!(backup::restore(&env.store_dir, &tampered).await.is_err());
    assert!(
        env.store_dir
            .join(ployrix_gateway_admin::store::DB_FILE)
            .exists()
    );

    let (summary, kept) = backup::restore(&env.store_dir, &file)
        .await
        .expect("restore");
    drop(no_spawns);
    assert_eq!(summary.users, 1);
    assert!(kept.exists(), "the previous database is kept");
    let store = Store::open(&env.store_dir).await.expect("store");
    assert!(
        store
            .user_by_email("late@example.com")
            .await
            .expect("q")
            .is_none()
    );
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&store.pool)
        .await
        .expect("q");
    assert_eq!(sessions, 0, "sessions from the backup are ended");
    let restored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE action = 'backup.restored'")
            .fetch_one(&store.pool)
            .await
            .expect("q");
    assert_eq!(restored, 1);
}

#[actix_web::test]
async fn the_config_schema_comes_from_the_gateway_types() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b.get("/api/v1/config/schema").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for key in [
        "version",
        "listeners",
        "upstreams",
        "routes",
        "certificates",
    ] {
        assert!(v["properties"][key].is_object(), "{key} in {v}");
    }
    let defs = v["definitions"].as_object().expect("definitions");
    let route = &defs["Route"]["properties"];
    assert!(route["hosts"].is_object() && route["action"].is_object());
    assert_eq!(defs["Route"]["additionalProperties"], false);
    // The tagged action variants are listed, with their type names.
    let actions = serde_json::to_string(&defs["RouteAction"]).expect("json");
    for t in ["\"forward\"", "\"redirect_https\""] {
        assert!(actions.contains(t), "{t} in {actions}");
    }
    // Doc comments become descriptions.
    assert!(v["description"].as_str().is_some_and(|d| !d.is_empty()));
    assert_eq!(defs["TargetAddress"]["type"], "string");
    assert!(
        defs["TargetAddress"]["description"]
            .as_str()
            .is_some_and(|d| d.contains("unix:/")),
        "{}",
        defs["TargetAddress"]
    );

    // Not without signing in.
    let (s, _) = Browser::new(env.addr).get("/api/v1/config/schema").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn basic_auth_hashes_are_made_on_the_server_for_config_writers() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b
        .post(
            "/api/v1/config/basic-auth-hash",
            json!({"password": "gate keeper 7"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let hash = v["hash"].as_str().expect("hash");
    assert!(hash.starts_with("$2"), "{hash}");
    assert!(bcrypt::verify("gate keeper 7", hash).expect("verify"));
    // The gateway accepts it in a route.
    let mut d = doc("a.test");
    d["routes"][0]["middlewares"] = json!({"basic_auth": [{"username": "u", "hash": hash}]});
    assert!(ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes()).is_ok());
    for bad in ["short", &"x".repeat(73)] {
        let (s, _) = b
            .post("/api/v1/config/basic-auth-hash", json!({"password": bad}))
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Viewers cannot.
    let (s, v) = b.post("/api/v1/users", json!({"email": "view@example.com", "password": "blue cactus orbit 2041", "role": "viewer"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ro", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut t = Browser::new(env.addr);
    t.bearer = v["token"].as_str().map(str::to_owned);
    let (s, _) = t
        .post(
            "/api/v1/config/basic-auth-hash",
            json!({"password": "gate keeper 7"}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

/// Signs in an account made directly in the store with a known TOTP secret.
async fn member(env: &Env, email: &str, role: ployrix_gateway_admin::rbac::Role) -> Browser {
    let store = Store::open(&env.store_dir).await.expect("store");
    let secret = b"member-totp-secret-0123456789".to_vec();
    store
        .create_enrolled_user(email, PW, role, &secret, &[])
        .await
        .expect("member");
    let mut b = Browser::new(env.addr);
    let (s, v) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": email, "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = b
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    b
}

#[actix_web::test]
async fn operators_cannot_expose_protected_files_or_take_the_panel_route() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    // The owner sets up a panel route (tenant "system") and a basic-auth site.
    let mut base = doc("a.test");
    base["upstreams"].as_array_mut().unwrap().push(
        json!({"id": "panel", "tenant": "system", "targets": [{"address": "127.0.0.1:9443"}]}),
    );
    base["routes"].as_array_mut().unwrap().push(json!({"id": "panel", "tenant": "system",
        "listeners": ["web"], "hosts": ["admin.test"], "action": {"type": "forward", "upstream": "panel"}}));
    base["routes"][0]["middlewares"] = json!({
        "basic_auth": [{"username": "u", "hash": bcrypt::hash("pw", 4).expect("hash")}],
        "request_headers": {"Authorization": "Bearer upstream-secret"}
    });
    let (s, v) = o.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": base, "base": v["version"], "note": "base"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ver = v["version"].clone();

    let mut op = member(
        &env,
        "op@example.com",
        ployrix_gateway_admin::rbac::Role::Operator,
    )
    .await;
    let mut cases = Vec::new();
    // Serve the gateway token's directory.
    let mut d = base.clone();
    d["routes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "leak", "tenant": "t", "listeners": ["web"],
        "hosts": ["leak.test"], "action": {"type": "static", "root": "/etc/ployrix-gateway"}}));
    cases.push(d);
    // Point the panel's upstream elsewhere.
    let mut d = base.clone();
    d["upstreams"][1]["targets"][0]["address"] = json!("203.0.113.9:443");
    cases.push(d);
    // Take the panel's host name with another route.
    let mut d = base.clone();
    d["routes"][0]["hosts"] = json!(["a.test", "admin.test"]);
    cases.push(d);
    // A new upstream on a Unix socket (a host path the gateway would open).
    let mut d = base.clone();
    d["upstreams"].as_array_mut().unwrap().push(
        json!({"id": "sock", "tenant": "t", "targets": [{"address": "unix:/run/app/app.sock"}]}),
    );
    cases.push(d);
    for d in cases {
        let (s, v) = op
            .put(
                "/api/v1/config",
                json!({"document": d, "base": ver, "note": "x"}),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    }
    // An ordinary change is fine.
    let mut d = base.clone();
    d["routes"][0]["hosts"] = json!(["a.test", "www.a.test"]);
    let (s, v) = op
        .put(
            "/api/v1/config",
            json!({"document": d, "base": ver, "note": "www"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Viewers do not see hashes or request header values.
    let mut viewer = member(
        &env,
        "view@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    let (s, v) = viewer.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(
        !text.contains("$2b$") && !text.contains("upstream-secret"),
        "{text}"
    );
    let (_, v) = op.get("/api/v1/config").await;
    assert!(
        v.to_string().contains("upstream-secret"),
        "writers see the real document"
    );
}

impl Browser {
    /// Another connection with the same cookie and CSRF token.
    fn twin(&self) -> Browser {
        Browser {
            addr: self.addr,
            cookie: self.cookie.clone(),
            csrf: self.csrf.clone(),
            bearer: self.bearer.clone(),
            origin: self.origin.clone(),
            raw: Vec::new(),
        }
    }
}

/// An account with `role` and an enrolled second factor, signed in.
async fn signed_in(
    env: &Env,
    store: &Store,
    email: &str,
    role: ployrix_gateway_admin::rbac::Role,
) -> Browser {
    let u = store
        .create_user(email, "a long enough pass phrase", role)
        .await
        .expect("user");
    let (_, secret) = store.totp_begin(&u).await.expect("begin");
    let secret = base32_decode(&secret);
    store
        .totp_confirm(&u, &totp(&secret, 0))
        .await
        .expect("confirm")
        .expect("codes");
    let mut b = Browser::new(env.addr);
    let (s, v) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": email, "password": "a long enough pass phrase"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = b
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    b.me().await;
    b
}

#[actix_web::test]
async fn parallel_wrong_codes_are_all_counted_and_then_blocked() {
    let env = start().await;
    let (_, secret, _) = owner(&env).await;
    let mut c = Browser::new(env.addr);
    let (s, _) = c
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let mut b = c.twin();
        tasks.push(tokio::spawn(async move {
            b.post(
                "/api/v1/auth/mfa",
                json!({"recovery_code": "not-a-recovery-code"}),
            )
            .await
            .0
        }));
    }
    let mut wrong = 0;
    let mut blocked = 0;
    for t in tasks {
        match t.await.expect("task") {
            StatusCode::UNAUTHORIZED => wrong += 1,
            StatusCode::TOO_MANY_REQUESTS => blocked += 1,
            s => panic!("unexpected {s}"),
        }
    }
    assert_eq!(
        (wrong, blocked),
        (5, 45),
        "only five codes are checked in the window"
    );
    let (s, _) = c
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "blocked, even a right code"
    );
}

#[actix_web::test]
async fn changing_the_password_is_throttled_like_signing_in() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    for _ in 0..5 {
        let (s, _) = b
            .post(
                "/api/v1/auth/password",
                json!({"current": "not the password at all", "new": "a fresh new passphrase"}),
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, v) = b
        .post(
            "/api/v1/auth/password",
            json!({"current": PW, "new": "a fresh new passphrase"}),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
}

#[actix_web::test]
async fn the_smtp_password_is_asked_again_when_the_server_changes() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let base = json!({"host": "127.0.0.1", "port": 2525, "security": "none",
                      "username": "mailer", "from": "gw@example.com"});
    let mut with_pw = base.clone();
    with_pw["password"] = json!("smtp secret one");
    let (s, v) = b.put("/api/v1/settings/email", with_pw).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Unchanged server: the stored password is kept.
    let (s, v) = b.put("/api/v1/settings/email", base.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for (field, value) in [
        ("host", json!("smtp.elsewhere.example")),
        ("port", json!(2526)),
        ("username", json!("someone")),
        ("security", json!("starttls")),
    ] {
        let mut changed = base.clone();
        changed[field] = value;
        let (s, v) = b.put("/api/v1/settings/email", changed.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{field}: {v}");
        assert!(
            v["error"].as_str().unwrap_or("").contains("password again"),
            "{v}"
        );
        changed["password"] = json!("smtp secret two");
        let (s, v) = b.put("/api/v1/settings/email", changed).await;
        assert_eq!(s, StatusCode::OK, "{field} with a password: {v}");
        let mut back = base.clone();
        back["password"] = json!("smtp secret one");
        b.put("/api/v1/settings/email", back).await;
    }
}

#[actix_web::test]
async fn forgot_answers_at_once_while_the_mail_goes_out_in_the_background() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    // An SMTP server that accepts and then never speaks: a send would wait
    // for the client's timeout.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = l.accept().await {
            held.push(sock);
            let _ = tx.send(());
        }
    });
    let (s, v) = b
        .put(
            "/api/v1/settings/email",
            json!({"host": "127.0.0.1", "port": port, "security": "none", "from": "gw@example.com"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut r = Browser::new(env.addr);
    let started = std::time::Instant::now();
    let (s1, v1) = r
        .post("/api/v1/auth/forgot", json!({"email": "o@example.com"}))
        .await;
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(3),
        "the answer does not wait for the mail server ({took:?})"
    );
    let (s2, v2) = r
        .post(
            "/api/v1/auth/forgot",
            json!({"email": "nobody@example.com"}),
        )
        .await;
    assert_eq!((s1, &v1), (s2, &v2));
    assert_eq!(s1, StatusCode::ACCEPTED);
    // The mail for the real account is attempted all the same.
    tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
        .await
        .expect("the mailer connects")
        .expect("accepted");
}

/// A mail server on loopback that takes every message and hands its text
/// (the body decoded) to the test.
async fn mail_sink() -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use base64::Engine as _;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut lines = BufReader::new(r).lines();
                let _ = w.write_all(b"220 sink\r\n").await;
                let mut data: Option<Vec<String>> = None;
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(d) = &mut data {
                        if line != "." {
                            d.push(line);
                            continue;
                        }
                        let text = data.take().unwrap_or_default();
                        let at = text.iter().position(String::is_empty).unwrap_or(0);
                        let body = base64::engine::general_purpose::STANDARD
                            .decode(text[at..].concat())
                            .unwrap_or_default();
                        let _ = tx.send(String::from_utf8_lossy(&body).into_owned());
                        let _ = w.write_all(b"250 taken\r\n").await;
                        continue;
                    }
                    let answer: &[u8] = match line.split(' ').next().unwrap_or("") {
                        "DATA" => {
                            data = Some(Vec::new());
                            b"354 go on\r\n"
                        }
                        "QUIT" => b"221 bye\r\n",
                        _ => b"250 ok\r\n",
                    };
                    let _ = w.write_all(answer).await;
                }
            });
        }
    });
    (port, rx)
}

/// The next mail the sink took, waited for at most `wait` milliseconds.
async fn next_mail(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    wait: u64,
) -> Option<String> {
    tokio::time::timeout(std::time::Duration::from_millis(wait), rx.recv())
        .await
        .ok()
        .flatten()
}

/// The token of the reset link in a mail.
fn reset_token(mail: &str) -> String {
    let at = mail.find("token=").expect("a link") + "token=".len();
    mail[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

/// Anyone can ask for a reset link for any account. While a link of the
/// account works, asking again makes and mails nothing: the link in the
/// holder's mailbox stays good and the mailbox gets one mail, however
/// often and from wherever it is asked. The answer is the same each time.
/// A used link makes room for the next.
#[actix_web::test]
async fn one_reset_link_per_account_at_a_time() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (port, mut mails) = mail_sink().await;
    let (s, v) = b
        .put(
            "/api/v1/settings/email",
            json!({"host": "127.0.0.1", "port": port, "security": "none", "from": "gw@example.com"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut r = Browser::new(env.addr);
    let (s1, v1) = r
        .post("/api/v1/auth/forgot", json!({"email": "o@example.com"}))
        .await;
    assert_eq!(s1, StatusCode::ACCEPTED);
    let first = next_mail(&mut mails, 10_000)
        .await
        .expect("the first link is mailed");
    let token = reset_token(&first);
    for _ in 0..3 {
        let (s, v) = r
            .post("/api/v1/auth/forgot", json!({"email": "o@example.com"}))
            .await;
        assert_eq!((s, &v), (s1, &v1), "the same answer every time");
    }
    assert!(
        next_mail(&mut mails, 1_500).await.is_none(),
        "further requests mailed the account again"
    );
    // The link that was mailed still works.
    let (s, v) = r
        .post(
            "/api/v1/auth/reset",
            json!({"token": token, "password": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "later requests voided the link in the mailbox: {v}"
    );
    // The password-change notice, then nothing else.
    while next_mail(&mut mails, 1_000).await.is_some() {}
    // Used up: the next request mails a new one.
    let (s, _) = r
        .post("/api/v1/auth/forgot", json!({"email": "o@example.com"}))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let second = next_mail(&mut mails, 10_000)
        .await
        .expect("a new link after the first was used");
    assert_ne!(reset_token(&second), token);
}

/// Backups made on request are limited per account: each copies and seals
/// the whole database.
#[actix_web::test]
async fn backups_on_request_are_limited_per_account() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    for i in 0..ployrix_gateway_admin::limits::BACKUPS_PER_HOUR {
        let (s, v) = b.post("/api/v1/backups", json!({})).await;
        assert_eq!(s, StatusCode::CREATED, "backup {i}: {v}");
    }
    let (s, v) = b.post("/api/v1/backups", json!({})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    // Reading and verifying the ones there is not held back.
    let (s, v) = b.get("/api/v1/backups").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let name = v["backups"][0]["name"].as_str().expect("name").to_owned();
    let (s, v) = b
        .post(&format!("/api/v1/backups/{name}/verify"), json!({}))
        .await;
    assert_eq!(
        (s, v["valid"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{v}"
    );
    // A name that is no backup of the folder.
    let (s, _) = b
        .post("/api/v1/backups/admin-1-zzzzzzzz.pgwb/verify", json!({}))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn basic_auth_hashes_are_rate_limited_per_account() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    // Every request counts, also refused ones (they cost nothing to send).
    for _ in 0..20 {
        let (s, _) = b
            .post(
                "/api/v1/config/basic-auth-hash",
                json!({"password": "short"}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let (s, v) = b
        .post(
            "/api/v1/config/basic-auth-hash",
            json!({"password": "gate keeper 7"}),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
}

/// The terminal account (root's socket, in panel mode too) is no owner a
/// person signs in with: next to it, the last person's owner can be
/// neither disabled, demoted nor removed.
#[actix_web::test]
async fn the_last_persons_owner_stays_next_to_the_terminal_account() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut ob, _, _) = owner(&env).await;
    let store = Store::open(&env.store_dir).await.expect("store");
    store.ensure_terminal_account().await.expect("terminal");
    let mut pb = signed_in(&env, &store, "p@example.com", Role::Owner).await;
    let id = |e: &'static str| {
        let store = &store;
        async move { store.user_by_email(e).await.expect("q").expect("user").id }
    };
    let (o, p) = (id("o@example.com").await, id("p@example.com").await);
    // Both at once, each disabling the other: at most one succeeds, and a
    // person's owner is left enabled.
    let off = Some(json!({"disabled": true}));
    let (to_p, to_o) = (format!("/api/v1/users/{p}"), format!("/api/v1/users/{o}"));
    let (a, b) = tokio::join!(
        ob.call(Method::PATCH, &to_p, off.clone()),
        pb.call(Method::PATCH, &to_o, off.clone()),
    );
    let ok = [&a, &b].iter().filter(|r| r.0 == StatusCode::OK).count();
    assert!(ok <= 1, "both succeeded: {:?} {:?}", a.1, b.1);
    for r in [&a, &b] {
        assert!(
            r.0 == StatusCode::OK || r.1.to_string().contains("last owner"),
            "{:?} {}",
            r.0,
            r.1
        );
    }
    let mut left = 0;
    for u in [o, p] {
        let u = store.user(u).await.expect("q").expect("kept");
        left += usize::from(u.role == Role::Owner && !u.disabled);
    }
    assert!(left >= 1);
    // One after the other: the second is refused, whoever is left.
    if ok == 0 {
        let (s, v, _) = ob.call(Method::PATCH, &to_p, off.clone()).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let last = if store.user(o).await.expect("q").expect("o").disabled {
        p
    } else {
        o
    };
    // The terminal account acts on root's socket only; as the store it is
    // still no person's owner: the last one cannot be demoted or removed.
    store
        .set_role(last, Role::Viewer)
        .await
        .expect_err("the last person's owner");
    store
        .delete_user(last)
        .await
        .expect_err("the last person's owner");
}

#[actix_web::test]
async fn administrators_manage_only_roles_below_their_own() {
    use ployrix_gateway_admin::rbac::{Permission, Role};
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let store = Store::open(&env.store_dir).await.expect("store");
    let mut a1 = signed_in(&env, &store, "a1@example.com", Role::Administrator).await;
    let _a2 = signed_in(&env, &store, "a2@example.com", Role::Administrator).await;
    let a2 = store
        .user_by_email("a2@example.com")
        .await
        .expect("q")
        .expect("a2");
    let owner = store
        .user_by_email("o@example.com")
        .await
        .expect("q")
        .expect("owner");

    // Not a peer administrator.
    for body in [
        json!({"disabled": true}),
        json!({"reset_mfa": true}),
        json!({"role": "operator"}),
    ] {
        let (s, v, _) = a1
            .call(
                Method::PATCH,
                &format!("/api/v1/users/{}", a2.id),
                Some(body.clone()),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}: {v}");
    }
    let (s, _, _) = a1
        .call(Method::DELETE, &format!("/api/v1/users/{}", a2.id), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = a1
        .post(
            &format!("/api/v1/users/{}/sessions/revoke", a2.id),
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = a1
        .post(
            "/api/v1/users",
            json!({"email": "a3@example.com", "password": "blue cactus orbit 2041", "role": "administrator"}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no new peers either");
    assert!(!store.user(a2.id).await.expect("q").expect("a2").disabled);

    // Below: yes.
    let (s, v) = a1
        .post(
            "/api/v1/users",
            json!({"email": "op@example.com", "password": "blue cactus orbit 2041", "role": "operator"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let op = v["id"].as_i64().expect("id");
    let (s, v, _) = a1
        .call(
            Method::PATCH,
            &format!("/api/v1/users/{op}"),
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Tokens: not a peer's, not an owner's; an operator's, yes.
    let operator = store.user(op).await.expect("q").expect("op");
    let (_, t_a2) = store
        .api_token_create(&a2, "a2", &[Permission::Read], None)
        .await
        .expect("token");
    let (_, t_owner) = store
        .api_token_create(&owner, "o", &[Permission::Read], None)
        .await
        .expect("token");
    let (_, t_op) = store
        .api_token_create(&operator, "op", &[Permission::Read], None)
        .await
        .expect("token");
    for id in [t_a2, t_owner] {
        let (s, _, _) = a1
            .call(Method::DELETE, &format!("/api/v1/tokens/{id}"), None)
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "token {id}");
    }
    let (s, _, _) = a1
        .call(Method::DELETE, &format!("/api/v1/tokens/{t_op}"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Owners manage everyone.
    let (s, _, _) = o
        .call(Method::DELETE, &format!("/api/v1/tokens/{t_a2}"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, v, _) = o
        .call(
            Method::PATCH,
            &format!("/api/v1/users/{}", a2.id),
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// A software passkey (P-256, "none" attestation) that answers the
/// browser API's JSON as a real authenticator would, so webauthn-rs
/// verifies real signatures.
struct SoftKey {
    key: p256::ecdsa::SigningKey,
    cred_id: Vec<u8>,
    origin: String,
    counter: u32,
}

fn b64u(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b).to_vec()
}

impl SoftKey {
    fn new(seed: u8, origin: String) -> Self {
        Self {
            key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("key"),
            cred_id: vec![seed; 32],
            origin,
            counter: 0,
        }
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        json!({"type": kind, "challenge": options["publicKey"]["challenge"], "origin": self.origin, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    fn auth_data(&mut self, flags: u8, attested: bool) -> Vec<u8> {
        use serde_cbor_2::Value as C;
        self.counter += 1;
        let mut d = sha256(b"localhost");
        d.push(flags);
        d.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            d.extend_from_slice(&[0; 16]);
            d.extend_from_slice(
                &u16::try_from(self.cred_id.len())
                    .expect("len")
                    .to_be_bytes(),
            );
            d.extend_from_slice(&self.cred_id);
            let point = self.key.verifying_key().to_sec1_bytes();
            let cose = C::Map(
                [
                    (C::Integer(1), C::Integer(2)),
                    (C::Integer(3), C::Integer(-7)),
                    (C::Integer(-1), C::Integer(1)),
                    (C::Integer(-2), C::Bytes(point[1..33].to_vec())),
                    (C::Integer(-3), C::Bytes(point[33..65].to_vec())),
                ]
                .into_iter()
                .collect(),
            );
            d.extend(serde_cbor_2::to_vec(&cose).expect("cose"));
        }
        d
    }

    /// `navigator.credentials.create`: user present and verified (0x45).
    fn register(&mut self, options: &Value) -> Value {
        use serde_cbor_2::Value as C;
        let client = self.client_data("webauthn.create", options);
        let att = C::Map(
            [
                (C::Text("fmt".into()), C::Text("none".into())),
                (C::Text("attStmt".into()), C::Map(Default::default())),
                (
                    C::Text("authData".into()),
                    C::Bytes(self.auth_data(0x45, true)),
                ),
            ]
            .into_iter()
            .collect(),
        );
        json!({"id": b64u(&self.cred_id), "rawId": b64u(&self.cred_id), "type": "public-key",
               "response": {"attestationObject": b64u(&serde_cbor_2::to_vec(&att).expect("cbor")),
                            "clientDataJSON": b64u(&client)},
               "extensions": {}})
    }

    /// `navigator.credentials.get` with the given flags (0x05: present
    /// and verified).
    fn sign(&mut self, options: &Value, flags: u8) -> Value {
        use p256::ecdsa::signature::Signer;
        let client = self.client_data("webauthn.get", options);
        let auth = self.auth_data(flags, false);
        let mut msg = auth.clone();
        msg.extend(sha256(&client));
        let sig: p256::ecdsa::Signature = self.key.sign(&msg);
        json!({"id": b64u(&self.cred_id), "rawId": b64u(&self.cred_id), "type": "public-key",
               "response": {"authenticatorData": b64u(&auth), "clientDataJSON": b64u(&client),
                            "signature": b64u(sig.to_der().as_bytes()), "userHandle": null},
               "extensions": {}})
    }
}

/// Signs in with the password only: the browser waits at the second step.
async fn password_only(env: &Env, email: &str, password: &str) -> Browser {
    let mut b = Browser::new(env.addr);
    let (s, v) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": email, "password": password}),
        )
        .await;
    assert_eq!(
        (s, v["next"].as_str()),
        (StatusCode::OK, Some("mfa")),
        "{v}"
    );
    b
}

#[actix_web::test]
async fn passkeys_replace_the_code_and_are_bound_to_their_account() {
    let env = start_at("localhost").await;
    let origin = format!("http://localhost:{}", env.addr.port());
    let (mut b, _, _) = owner(&env).await;
    let mut key = SoftKey::new(7, origin.clone());

    // Adding one: a fresh password confirmation, a name, the device's answer.
    let (s, v) = b.get("/api/v1/auth/passkeys").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["unavailable"].is_null(), "{v}");
    let (s, opts) = b.post("/api/v1/auth/passkeys/begin", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{opts}");
    assert_eq!(opts["publicKey"]["rp"]["id"], "localhost");
    assert_eq!(
        opts["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    let handle = opts["publicKey"]["user"]["id"].as_str().expect("handle");
    assert!(
        !handle.contains("o@example.com"),
        "the user handle is random"
    );
    let answer = key.register(&opts);
    let (s, v) = b
        .post(
            "/api/v1/auth/passkeys/finish",
            json!({"name": "", "credential": answer}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a name is needed: {v}");
    // An answer made for another site is refused, and uses up the ceremony.
    let mut phish = SoftKey::new(7, "http://evil.localhost:1".into());
    let (s, _) = b
        .post(
            "/api/v1/auth/passkeys/finish",
            json!({"name": "laptop", "credential": phish.register(&opts)}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "wrong origin");
    let (s, _) = b
        .post(
            "/api/v1/auth/passkeys/finish",
            json!({"name": "laptop", "credential": answer}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a ceremony is used once");
    let (_, opts) = b.post("/api/v1/auth/passkeys/begin", json!({})).await;
    let answer = key.register(&opts);
    let (s, v) = b
        .post(
            "/api/v1/auth/passkeys/finish",
            json!({"name": "laptop", "credential": answer}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = b
        .post(
            "/api/v1/auth/passkeys/finish",
            json!({"name": "again", "credential": answer}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "not twice");
    let pk_id = v["id"].as_i64().expect("id");
    let (_, v) = b.get("/api/v1/auth/passkeys").await;
    assert_eq!(v["passkeys"][0]["name"], "laptop");
    assert!(v["passkeys"][0].get("credential").is_none(), "{v}");

    // Signing in: the password, then the passkey instead of the code.
    let mut c = password_only(&env, "o@example.com", PW).await;
    let (_, st) = c.get("/api/v1/auth/state").await;
    assert_eq!(st["session"]["passkey"], true, "{st}");
    let (s, v) = c.get("/api/v1/gateway/status").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    let (s, opts) = c.post("/api/v1/auth/mfa/passkey/begin", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{opts}");
    // Without user verification (no PIN or biometrics): refused.
    let (s, _) = c
        .post("/api/v1/auth/mfa/passkey", key.sign(&opts, 0x01))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "user verification is required");
    // A replayed answer, after its ceremony was used: refused.
    let (_, opts) = c.post("/api/v1/auth/mfa/passkey/begin", json!({})).await;
    let good = key.sign(&opts, 0x05);
    let (s, v) = c.post("/api/v1/auth/mfa/passkey", good.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = c.get("/api/v1/gateway/status").await;
    assert_eq!(s, StatusCode::OK, "fully signed in");
    let mut d = password_only(&env, "o@example.com", PW).await;
    let (s, _) = d.post("/api/v1/auth/mfa/passkey", good).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "no ceremony: a captured answer does not replay"
    );

    // Another account's passkey does not sign in this one.
    let store = Store::open(&env.store_dir).await.expect("store");
    let mut viewer = signed_in(
        &env,
        &store,
        "v@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    let mut e = password_only(&env, "v@example.com", "a long enough pass phrase").await;
    let (s, v) = e.post("/api/v1/auth/mfa/passkey/begin", json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no passkey of its own: {v}");
    let (s, _) = e
        .post("/api/v1/auth/mfa/passkey", key.sign(&opts, 0x05))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // ... nor can it remove the owner's.
    let (s, _, _) = viewer
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/passkeys/{pk_id}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "only the account's own passkeys");

    // Wrong answers count like wrong codes and then block.
    let mut f = password_only(&env, "o@example.com", PW).await;
    let mut blocked = false;
    for _ in 0..8 {
        let (_, opts) = f.post("/api/v1/auth/mfa/passkey/begin", json!({})).await;
        let mut bad = key.sign(&opts, 0x05);
        bad["response"]["signature"] =
            json!(b64u(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]));
        let (s, _) = f.post("/api/v1/auth/mfa/passkey", bad).await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            blocked = true;
            break;
        }
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    assert!(blocked, "failed passkey answers are throttled");

    // Removing it needs a recent password confirmation and is audited.
    let (s, _, _) = b
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/passkeys/{pk_id}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = b.get("/api/v1/auth/passkeys").await;
    assert_eq!(v["passkeys"].as_array().map(Vec::len), Some(0));
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit WHERE action LIKE 'passkey.%' ORDER BY id")
            .fetch_all(&store.pool)
            .await
            .expect("audit");
    assert_eq!(actions, ["passkey.added", "passkey.removed"]);

    // The local second-factor reset (recovery CLI) removes passkeys too.
    let mut other_key = SoftKey::new(9, origin);
    let (_, opts) = b.post("/api/v1/auth/passkeys/begin", json!({})).await;
    let (s, _) = b
        .post(
            "/api/v1/auth/passkeys/finish",
            json!({"name": "phone", "credential": other_key.register(&opts)}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let owner_id = store
        .user_by_email("o@example.com")
        .await
        .expect("q")
        .expect("owner")
        .id;
    assert_eq!(store.passkey_count(owner_id).await.expect("count"), 1);
    store.mfa_reset(owner_id).await.expect("reset");
    assert_eq!(store.passkey_count(owner_id).await.expect("count"), 0);
}

#[actix_web::test]
async fn passkeys_are_unavailable_without_a_host_name() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, v) = b.get("/api/v1/auth/passkeys").await;
    assert!(
        v["unavailable"]
            .as_str()
            .is_some_and(|r| r.contains("host name")),
        "{v}"
    );
    let (s, _) = b.post("/api/v1/auth/passkeys/begin", json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn without_the_web_panel_the_api_still_answers() {
    // `serve --no-web` (terminal installations) leaves the panel out, as
    // here: pages say how to manage the server, the API works.
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    for page in ["/", "/routes", "/index.html"] {
        let (s, _) = b.get(page).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{page}");
        let text = String::from_utf8_lossy(&b.raw).into_owned();
        assert!(text.contains("ployrix-gateway manage"), "{text}");
    }
    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// The status of `GET /api/v1/health` sent raw with an `X-Forwarded-For`.
async fn health_status<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    s: S,
    xff: &str,
) -> u16 {
    health_status_with(s, &format!("X-Forwarded-For: {xff}\r\n")).await
}

async fn health_status_with<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    headers: &str,
) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req =
        format!("GET /api/v1/health HTTP/1.1\r\nHost: x\r\n{headers}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    let line = String::from_utf8_lossy(&out);
    line.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .expect("status")
}

#[cfg(unix)]
#[actix_web::test]
async fn the_gateways_socket_is_believed_and_the_tcp_listener_is_not() {
    use std::os::unix::fs::PermissionsExt;
    // Short: macOS limits socket paths to 104 bytes.
    let dir = PathBuf::from(format!("/tmp/pga-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let sock = dir.join("p.sock");
    // A stale socket from an earlier run is replaced.
    drop(std::os::unix::net::UnixListener::bind(&sock).expect("stale"));
    let s2 = sock.clone();
    let env = start_full("127.0.0.1", move |p| {
        p.allow = vec![("203.0.113.7".parse().expect("ip"), 32)];
        p.proxy_socket = Some(s2);
    })
    .await;
    let mode = std::fs::metadata(&sock)
        .expect("socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "only the panel's group may connect");
    let unix = || async {
        tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect")
    };
    // Through the gateway's socket the last hop is the client.
    assert_eq!(health_status(unix().await, "203.0.113.7").await, 200);
    assert_eq!(health_status(unix().await, "198.51.100.1").await, 403);
    // A client's own header comes first; the gateway's hop wins.
    assert_eq!(
        health_status(unix().await, "203.0.113.7, 198.51.100.1").await,
        403
    );
    // Behind a proxy the gateway trusts (a CDN), the last hop is that
    // proxy; X-Real-IP is the client as the gateway resolved it.
    let via_cdn = "X-Forwarded-For: 203.0.113.7, 198.51.100.1\r\nX-Real-IP: 203.0.113.7\r\n";
    assert_eq!(health_status_with(unix().await, via_cdn).await, 200);
    let spoof = "X-Forwarded-For: 203.0.113.7\r\nX-Real-IP: 198.51.100.1\r\n";
    assert_eq!(health_status_with(unix().await, spoof).await, 403);
    // On TCP nobody is a trusted proxy: the header is ignored.
    let tcp = tokio::net::TcpStream::connect(env.addr).await.expect("tcp");
    assert_eq!(health_status(tcp, "203.0.113.7").await, 403);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A GET of `path` with `headers`, answering the status and the body.
#[cfg(unix)]
async fn get_with<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    path: &str,
    headers: &str,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{headers}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .expect("status");
    (status, text)
}

/// Panel mode's listeners side by side: root's socket, the gateway's
/// proxy socket and TCP. Only the root peer on root's socket acts as the
/// terminal account; headers a client sends (a loopback X-Forwarded-For or
/// X-Real-IP, a made-up Authorization or root-looking header) give nothing
/// on the other two.
#[cfg(unix)]
#[actix_web::test]
async fn only_roots_socket_gives_root_access_next_to_the_proxy_socket_and_tcp() {
    use ployrix_gateway_admin::web::RootSocket;
    let dir = PathBuf::from(format!("/tmp/pgr-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let proxy = dir.join("p.sock");
    let root = dir.join("r.sock");
    let uid = my_uid(&dir);
    let (p2, r2) = (proxy.clone(), root.clone());
    let env = start_full("127.0.0.1", move |p| {
        p.proxy_socket = Some(p2);
        p.root_socket = Some(RootSocket { path: r2, uid });
    })
    .await;
    env.state
        .store
        .ensure_terminal_account()
        .await
        .expect("account");
    let spoofs = [
        "X-Forwarded-For: 127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\n",
        "Authorization: Root\r\n",
        "Authorization: Bearer root\r\nX-Forwarded-For: 127.0.0.1\r\n",
        "X-Peer-Uid: 0\r\nX-Remote-User: root\r\nX-Forwarded-For: 127.0.0.1\r\n",
    ];
    for path in ["/api/v1/auth/me", "/api/v1/config"] {
        for h in spoofs {
            let unix = tokio::net::UnixStream::connect(&proxy)
                .await
                .expect("proxy");
            let (s, body) = get_with(unix, path, h).await;
            assert!(
                s == 401 || s == 403,
                "proxy socket {path} {h:?}: {s} {body}"
            );
            assert!(
                !body.contains(ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT),
                "{body}"
            );
            let tcp = tokio::net::TcpStream::connect(env.addr).await.expect("tcp");
            let (s, body) = get_with(tcp, path, h).await;
            assert!(s == 401 || s == 403, "tcp {path} {h:?}: {s} {body}");
            assert!(
                !body.contains(ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT),
                "{body}"
            );
        }
    }
    // The live stream too.
    for h in spoofs {
        let tcp = tokio::net::TcpStream::connect(env.addr).await.expect("tcp");
        let (s, _) = get_with(tcp, "/api/v1/traffic/stream", h).await;
        assert!(s == 401 || s == 403, "tcp stream {h:?}: {s}");
        let unix = tokio::net::UnixStream::connect(&proxy)
            .await
            .expect("proxy");
        let (s, _) = get_with(unix, "/api/v1/traffic/stream", h).await;
        assert!(s == 401 || s == 403, "proxy stream {h:?}: {s}");
    }
    // Root on root's socket still is root, with or without such headers.
    for h in ["", spoofs[2]] {
        let unix = tokio::net::UnixStream::connect(&root).await.expect("root");
        let (s, body) = get_with(unix, "/api/v1/auth/me", h).await;
        assert_eq!(s, 200, "{body}");
        assert!(
            body.contains(ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT),
            "{body}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[actix_web::test]
async fn the_proxy_socket_never_replaces_a_file() {
    let dir = PathBuf::from(format!("/tmp/pgb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("p.sock");
    std::fs::write(&path, b"keep").expect("file");
    std::fs::write(dir.join("token"), GW_TOKEN).expect("token");
    let store = Store::open(&tmpdir("file").join("admin"))
        .await
        .expect("store");
    let state = Arc::new(State {
        store,
        gateway: GatewayApi::new(SocketAddr::from(([127, 0, 0, 1], 1)), dir.join("token"))
            .expect("api"),
        panel: Panel {
            public_url: "http://127.0.0.1:1".into(),
            allow: vec![],
            trusted_proxies: vec![],
            proxy_socket: Some(path.clone()),
            browse_roots: vec![],
            sites: None,
            root_socket: None,
            tcp: true,
            own_ports: vec![],
            web: true,
        },
        assets: None,
        passkeys: ployrix_gateway_admin::passkey::Passkeys::new("http://127.0.0.1:1"),
        breach: ployrix_gateway_admin::breached::Breach::off(),
        host: None,
        previews: Default::default(),
        geoip: ployrix_gateway_admin::geoip::Updater::off(),
        resolver: Default::default(),
        watching: Default::default(),
    });
    let e = web::server(state, "127.0.0.1:0".parse().expect("addr"), None)
        .err()
        .expect("refused");
    assert!(e.to_string().contains("not a socket"), "{e}");
    assert_eq!(std::fs::read(&path).expect("kept"), b"keep");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A k-anonymity range service on loopback: knows one breached password
/// and pads every answer; records each request line and its padding header.
async fn fake_range_service(breached: &str) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let digest = ployrix_gateway_admin::breached::Breach::digest(breached).to_string();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/range/", l.local_addr().expect("addr"));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let line = req.lines().next().unwrap_or("").to_owned();
            let padded = req.to_ascii_lowercase().contains("\r\nadd-padding: true");
            log.lock()
                .expect("log")
                .push(format!("{line} padded={padded}"));
            let prefix = line
                .split(' ')
                .nth(1)
                .unwrap_or("")
                .trim_start_matches("/range/");
            let mut body = String::from("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n");
            if prefix.eq_ignore_ascii_case(&digest[..5]) {
                body.push_str(&format!("{}:3730471\r\n", &digest[5..]));
            }
            let res = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = c.write_all(res.as_bytes()).await;
        }
    });
    (url, seen)
}

const BREACHED: &str = "summer holiday 2019 in rome";

#[actix_web::test]
async fn breached_passwords_are_refused_and_flagged_at_sign_in() {
    let (url, seen) = fake_range_service(BREACHED).await;
    let breach = ployrix_gateway_admin::breached::Breach::new(&url).expect("url");
    let env = start_with("127.0.0.1", |_| {}, breach, None).await;
    let (mut b, secret, _) = owner(&env).await;

    // A new password from the corpus is refused; the link to the corpus
    // carries only five hex digits of the hash, padded.
    let (s, v) = b
        .post(
            "/api/v1/auth/password",
            json!({"current": PW, "new": BREACHED}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"].as_str().unwrap_or("").contains("data breaches"),
        "{v}"
    );
    {
        let log = seen.lock().expect("log");
        assert!(!log.is_empty());
        for l in log.iter() {
            let path = l.split(' ').nth(1).expect("path");
            let prefix = path.strip_prefix("/range/").expect("range path");
            assert!(
                prefix.len() == 5 && prefix.bytes().all(|c| c.is_ascii_hexdigit()),
                "{l}"
            );
            assert!(l.ends_with("padded=true"), "{l}");
        }
    }
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(
        audit.to_string().contains("password.refused_breached"),
        "{audit}"
    );

    // An account whose password is already in the corpus is flagged when
    // it signs in, and the flag goes when the password changes.
    let store = Store::open(&env.store_dir).await.expect("store");
    let u = store
        .user_by_email("o@example.com")
        .await
        .expect("q")
        .expect("owner");
    store.set_password(&u, BREACHED).await.expect("set");
    let mut r = Browser::new(env.addr);
    let (s, v) = r
        .post(
            "/api/v1/auth/login",
            json!({"email": "o@example.com", "password": BREACHED}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "the sign-in itself does not wait: {v}");
    let mut flagged = false;
    for _ in 0..50 {
        let u = store
            .user_by_email("o@example.com")
            .await
            .expect("q")
            .expect("owner");
        if u.password_breached {
            flagged = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(flagged, "the account is flagged");
    let (s, v) = r
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, me) = r.get("/api/v1/auth/me").await;
    assert_eq!(me["user"]["password_breached"], json!(true), "{me}");
    let (s, v) = r
        .post(
            "/api/v1/auth/password",
            json!({"current": BREACHED, "new": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, me) = r.get("/api/v1/auth/me").await;
    assert_eq!(me["user"]["password_breached"], json!(false), "{me}");
}

#[actix_web::test]
async fn an_unreachable_breach_service_is_audited_not_silently_passed() {
    let port = ports::free_port().port();
    let breach =
        ployrix_gateway_admin::breached::Breach::new(&format!("http://127.0.0.1:{port}/range/"))
            .expect("url");
    let env = start_with("127.0.0.1", |_| {}, breach, None).await;
    let (mut b, _, _) = owner(&env).await;
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(
        audit
            .to_string()
            .contains("password.breach_check_unavailable"),
        "{audit}"
    );
}

/// A release server on loopback: `files` by name; anything else 404.
async fn fake_release_server(files: std::collections::BTreeMap<String, Vec<u8>>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/gateway/", l.local_addr().expect("addr"));
    let files = Arc::new(files);
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let files = files.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_string();
                let path = req.split(' ').nth(1).unwrap_or("").to_owned();
                let name = path.trim_start_matches("/gateway/");
                let (head, body) = match files.get(name) {
                    Some(b) => ("200 OK", b.clone()),
                    None => ("404 Not Found", Vec::new()),
                };
                let _ = c
                    .write_all(
                        format!(
                            "HTTP/1.1 {head}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = c.write_all(&body).await;
            });
        }
    });
    url
}

/// A signed release for this machine (manifest, signature, programs).
fn signed_release(
    kp: &ring::signature::Ed25519KeyPair,
    version: &str,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    use base64::Engine;
    use ployrix_gateway_admin::release;
    let arch = release::arch();
    let mut files = std::collections::BTreeMap::new();
    let mut assets = serde_json::Map::new();
    for part in release::PARTS {
        let file = format!("ployrix-{part}-linux-{arch}");
        let data = format!("\x7fELF {part} {version}").into_bytes();
        assets.insert(
            format!("{part}-linux-{arch}"),
            json!({"url": format!("https://x.test/{file}"),
                   "sha256": ployrix_security::sha256_hex(&data)}),
        );
        files.insert(file, data);
    }
    let m = serde_json::to_vec(&json!({
        "product": "ployrix-gateway", "version": version,
        "notes": "faster and safer", "assets": assets,
    }))
    .expect("json");
    files.insert(
        release::SIGNATURE.into(),
        base64::engine::general_purpose::STANDARD
            .encode(kp.sign(&m).as_ref())
            .into_bytes(),
    );
    files.insert(release::MANIFEST.into(), m);
    files
}

fn release_key() -> (ring::signature::Ed25519KeyPair, String) {
    use base64::Engine;
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("key");
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
    let public = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
    (kp, public)
}

/// A panel set up by the installer: an installation record naming the
/// release source, and a host directory.
async fn managed(url: &str, public: &str) -> (Env, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "pgw-host-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("install.json"),
        json!({"installer_version": "0.1.0", "release_version": "0.1.0",
               "answers": {"update": {"url": url, "public_key": public}}})
        .to_string(),
    )
    .expect("record");
    let ops = ployrix_gateway_admin::web::system::ops_for_tests(&dir);
    let env = start_with(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        Some(ops),
    )
    .await;
    (env, dir)
}

async fn wait_for(p: &Path) -> bool {
    for _ in 0..100 {
        if p.exists() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// An installed version the panel cannot compare with releases is no
/// licence to install any release: neither the check nor the update goes
/// on, and nothing is staged or asked of root.
#[actix_web::test]
async fn the_panel_does_not_update_from_a_version_it_cannot_compare() {
    let (kp, public) = release_key();
    let url = fake_release_server(signed_release(&kp, "0.2.0")).await;
    let (env, dir) = managed(&url, &public).await;
    std::fs::write(
        dir.join("install.json"),
        json!({"installer_version": "0.1.0", "release_version": "nightly-build",
               "answers": {"update": {"url": url, "public_key": public}}})
        .to_string(),
    )
    .expect("record");
    let (mut b, _, _) = owner(&env).await;

    let (s, v) = b.post("/api/v1/system/update/check", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("cannot be compared"),
        "{v}"
    );
    // Any version, an old one included, is refused.
    for version in ["0.2.0", "0.0.1"] {
        let (s, v) = b
            .post("/api/v1/system/update/apply", json!({"version": version}))
            .await;
        assert_eq!(s, StatusCode::CONFLICT, "{version}: {v}");
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!dir.join("host").join("request.json").exists());
    assert!(!dir.join("host").join("staging").exists());
    let (s, v) = b.get("/api/v1/system").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["local"].is_null(), "nothing was started: {v}");
}

/// Two update requests sent together: one takes the host, the other is
/// refused; they do not both download into the staging folder.
#[actix_web::test]
async fn two_updates_sent_together_do_not_both_start() {
    let (kp, public) = release_key();
    let url = fake_release_server(signed_release(&kp, "0.2.0")).await;
    let (env, _dir) = managed(&url, &public).await;
    let (b, _, _) = owner(&env).await;
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let mut b = Browser {
            addr: b.addr,
            cookie: b.cookie.clone(),
            csrf: b.csrf.clone(),
            bearer: None,
            origin: None,
            raw: Vec::new(),
        };
        tasks.push(actix_web::rt::spawn(async move {
            b.post("/api/v1/system/update/apply", json!({"version": "0.2.0"}))
                .await
                .0
        }));
    }
    let mut accepted = 0;
    for t in tasks {
        match t.await.expect("join") {
            StatusCode::ACCEPTED => accepted += 1,
            StatusCode::CONFLICT => {}
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(accepted, 1, "one request takes the host");
}

#[actix_web::test]
async fn owners_check_and_stage_signed_updates_for_root() {
    let (kp, public) = release_key();
    let url = fake_release_server(signed_release(&kp, "0.2.0")).await;
    let (env, dir) = managed(&url, &public).await;
    let (mut b, _, _) = owner(&env).await;

    let (s, v) = b.get("/api/v1/system").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["installed_version"], "0.1.0");
    assert_eq!(v["sources"]["kind"], "none");

    let (s, v) = b.post("/api/v1/system/update/check", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["latest"], "0.2.0");
    assert_eq!(v["newer"], true);
    assert_eq!(v["notes"], "faster and safer");

    // Not newer: refused before anything is fetched.
    let (s, _) = b
        .post("/api/v1/system/update/apply", json!({"version": "0.1.0"}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = b
        .post("/api/v1/system/update/apply", json!({"version": "0.2.0"}))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let req = dir.join("host").join("request.json");
    assert!(wait_for(&req).await, "a request for root");
    let env_req: ployrix_gateway_admin::host::Envelope =
        serde_json::from_slice(&std::fs::read(&req).expect("req")).expect("envelope");
    assert_eq!(
        env_req.request,
        ployrix_gateway_admin::host::Request::Upgrade {
            version: "0.2.0".into()
        }
    );
    // The staged files verify on their own (as root will check them).
    let staging = dir.join("host").join("staging");
    let read = |n: &str, _max: usize| std::fs::read(staging.join(n)).map_err(|e| e.to_string());
    ployrix_gateway_admin::release::verify_dir(
        &read,
        &ployrix_gateway_admin::release::parse_public(&public).expect("key"),
        "0.2.0",
        "0.1.0",
    )
    .expect("staged release verifies");

    // One operation at a time.
    let (s, _) = b.post("/api/v1/system/restart-gateway", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(audit.to_string().contains("system.update.requested"));
}

#[actix_web::test]
async fn a_tampered_release_is_never_handed_to_root() {
    let (kp, public) = release_key();
    let mut files = signed_release(&kp, "0.2.0");
    let bin = format!(
        "ployrix-gateway-linux-{}",
        ployrix_gateway_admin::release::arch()
    );
    files.insert(bin, b"\x7fELF something else".to_vec());
    let url = fake_release_server(files).await;
    let (env, dir) = managed(&url, &public).await;
    let (mut b, _, _) = owner(&env).await;
    let (s, _) = b
        .post("/api/v1/system/update/apply", json!({"version": "0.2.0"}))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let mut failed = false;
    for _ in 0..100 {
        let (_, v) = b.get("/api/v1/system").await;
        if v["local"]["state"] == "failed" {
            assert!(
                v["local"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("SHA-256"),
                "{v}"
            );
            failed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(failed, "the download is reported as failed");
    assert!(!dir.join("host").join("request.json").exists());
    assert!(!dir.join("host").join("staging").exists());

    // Signed by another key: the check itself fails.
    let (other, _) = release_key();
    let url = fake_release_server(signed_release(&other, "0.2.0")).await;
    let (env, _) = managed(&url, &public).await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b.post("/api/v1/system/update/check", json!({})).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert!(
        v["error"].as_str().unwrap_or("").contains("not signed"),
        "{v}"
    );
}

#[actix_web::test]
async fn only_owners_change_the_host_and_sources_are_checked() {
    let (_, public) = release_key();
    let (env, dir) = managed("http://127.0.0.1:9/gateway/", &public).await;
    let (mut b, _, _) = owner(&env).await;
    let store = Store::open(&env.store_dir).await.expect("store");
    let mut admin = signed_in(
        &env,
        &store,
        "a@example.com",
        ployrix_gateway_admin::rbac::Role::Administrator,
    )
    .await;
    for (m, p) in [
        ("post", "/api/v1/system/update/check"),
        ("post", "/api/v1/system/restart-gateway"),
        ("put", "/api/v1/system/sources"),
    ] {
        let body = json!({"sources": {"kind": "none"}});
        let (s, _) = if m == "put" {
            admin.put(p, body).await
        } else {
            admin.post(p, json!({})).await
        };
        assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    }
    // A source that would break out of the unit is refused here already.
    let (s, _) = b
        .put(
            "/api/v1/system/sources",
            json!({"sources": {"kind": "docker",
                "endpoint": "unix:///var/run/docker.sock --admin 0.0.0.0:9901"}}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = b
        .put(
            "/api/v1/system/sources",
            json!({"sources": {"kind": "docker", "endpoint": "unix:///var/run/docker.sock",
                "network": "web"}}),
        )
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let req: ployrix_gateway_admin::host::Envelope =
        serde_json::from_slice(&std::fs::read(dir.join("host").join("request.json")).expect("req"))
            .expect("envelope");
    assert!(matches!(
        req.request,
        ployrix_gateway_admin::host::Request::Sources { .. }
    ));
    assert_eq!(req.requested_by, "o@example.com");
}

/// An upstream that answers every request with a page the cache may keep.
async fn cacheable_upstream() -> SocketAddr {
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
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=300\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    addr
}

/// One GET through the gateway's listener; the `X-Cache` answer.
async fn through_gateway(addr: SocketAddr, host: &str, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    let text = String::from_utf8_lossy(&out).into_owned();
    text.lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("x-cache:")
                .map(|v| v.trim().to_ascii_uppercase())
        })
        .unwrap_or_else(|| format!("no x-cache header: {text}"))
}

#[actix_web::test]
async fn the_panel_purges_and_counts_the_gateways_page_cache() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let upstream = cacheable_upstream().await;
    let mut d = doc("a.test");
    d["cache"] = json!({});
    d["upstreams"][0]["targets"][0]["address"] = json!(upstream.to_string());
    d["routes"][0]["middlewares"] = json!({"cache": {"default_ttl_seconds": 60}});
    let (s, v) = o.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": d, "base": v["version"], "note": "cache"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let web = env.gw.listener_addr("web").await.expect("listener");

    assert_eq!(through_gateway(web, "a.test", "/page?x=1").await, "MISS");
    assert_eq!(through_gateway(web, "a.test", "/page?x=1").await, "HIT");
    assert_eq!(through_gateway(web, "a.test", "/other").await, "MISS");

    // Statistics: the host's counters, for a viewer too.
    let mut viewer = member(&env, "viewer@example.com", Role::Viewer).await;
    viewer.me().await;
    let (s, v) = viewer.get("/api/v1/cache/stats?tenant=t&host=a.test").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let row = &v["hosts"][0];
    assert_eq!(
        (&row["tenant"], &row["host"], &row["hit"], &row["miss"]),
        (&json!("t"), &json!("a.test"), &json!(1), &json!(2)),
        "{v}"
    );
    let (s, v) = viewer.get("/api/v1/cache/stats").await;
    assert_eq!(
        (s, v["hosts"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(1))
    );
    for bad in [
        "/api/v1/cache/stats?tenant=a%26host=b",
        "/api/v1/cache/stats?host=a%2Fb",
        "/api/v1/cache/stats?other=1",
    ] {
        let (s, _) = viewer.get(bad).await;
        assert!(
            s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {s}"
        );
    }
    // Suggestions: the cached paths (no query), for a viewer too.
    let (s, v) = viewer
        .get("/api/v1/cache/paths?tenant=t&host=A.test&prefix=/p")
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["paths"], json!(["/page"]), "{v}");
    let (s, v) = viewer.get("/api/v1/cache/paths?tenant=t&host=a.test").await;
    assert_eq!(
        (s, v["paths"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(2))
    );
    for bad in [
        "/api/v1/cache/paths?host=a.test",
        "/api/v1/cache/paths?tenant=t",
        "/api/v1/cache/paths?tenant=t&host=a%2Fb",
        "/api/v1/cache/paths?tenant=t&host=a.test&prefix=x",
        "/api/v1/cache/paths?tenant=t&host=a.test&limit=0",
        "/api/v1/cache/paths?tenant=t&host=a.test&other=1",
    ] {
        let (s, _) = viewer.get(bad).await;
        assert!(
            s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {s}"
        );
    }
    // A viewer cannot purge.
    let (s, _) = viewer
        .post(
            "/api/v1/cache/purge",
            json!({"tenant": "t", "host": "a.test", "all": true}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(through_gateway(web, "a.test", "/page?x=1").await, "HIT");

    // An operator purges one URL: the exact query only.
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    op.me().await;
    let (s, v) = op
        .post(
            "/api/v1/cache/purge",
            json!({"tenant": "t", "host": "a.test", "urls": ["/page?x=1"]}),
        )
        .await;
    assert_eq!((s, &v["purged"]), (StatusCode::OK, &json!(1)), "{v}");
    assert_eq!(through_gateway(web, "a.test", "/page?x=1").await, "MISS");
    assert_eq!(through_gateway(web, "a.test", "/other").await, "HIT");

    // Another tenant's or host's pages are not touched.
    let (s, v) = op
        .post(
            "/api/v1/cache/purge",
            json!({"tenant": "someone-else", "host": "a.test", "all": true}),
        )
        .await;
    assert_eq!((s, &v["purged"]), (StatusCode::OK, &json!(0)), "{v}");
    assert_eq!(through_gateway(web, "a.test", "/other").await, "HIT");

    // Everything of the host.
    let (s, v) = op
        .post(
            "/api/v1/cache/purge",
            json!({"tenant": "t", "host": "a.test", "all": true}),
        )
        .await;
    assert_eq!((s, &v["purged"]), (StatusCode::OK, &json!(2)), "{v}");
    assert_eq!(through_gateway(web, "a.test", "/other").await, "MISS");

    // Bad requests are refused before the gateway.
    for bad in [
        json!({"tenant": "t"}),
        json!({"tenant": "t", "all": true, "tags": ["x"]}),
        json!({"tenant": "t", "urls": ["/a"]}),
        json!({"tenant": "t", "host": "a.test", "urls": ["a"]}),
        json!({"tenant": "T t", "all": true}),
        json!({"tenant": "t", "all": true, "extra": 1}),
    ] {
        let (s, _) = op.post("/api/v1/cache/purge", bad.clone()).await;
        assert!(
            s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {s}"
        );
    }

    // Audited without the URLs or tags.
    let (s, v) = o.get("/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK);
    let rows: Vec<&Value> = v
        .as_array()
        .expect("audit")
        .iter()
        .filter(|e| e["action"] == "cache.purged")
        .collect();
    assert_eq!(rows.len(), 3, "{v}");
    assert!(rows.iter().all(|e| e["actor"] == "op@example.com"));
    assert!(
        rows.iter()
            .any(|e| e["detail"] == json!({"kind": "urls", "count": 1}))
    );
    assert!(!v.to_string().contains("/page?x=1"));

    // 30 purges a minute per account.
    let mut limited = false;
    for _ in 0..40 {
        let (s, _) = op
            .post(
                "/api/v1/cache/purge",
                json!({"tenant": "t", "host": "a.test", "all": true}),
            )
            .await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "the purge limit applies");
}

const PREVIEW_PAGE: &str = "<!doctype html><style>h1{color:#c00}</style><h1 style=\"x\">{{status}} {{reason}}</h1><p>{{request_id}} on {{host}}</p><script>alert(1)</script>";

#[actix_web::test]
async fn error_page_previews_are_served_with_their_own_policy_to_their_session_only() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let create = json!({"html": PREVIEW_PAGE, "status": 503, "host": "Shop.Example.com"});
    // Not signed in: nothing, with or without the token.
    let mut anon = Browser::new(env.addr);
    let (s, _) = anon
        .post("/api/v1/error-pages/preview", create.clone())
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = anon.get("/api/v1/error-pages/preview/abc").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A signed-in session without its CSRF token is refused like any write.
    let csrf = o.csrf.take();
    let (s, v) = o.post("/api/v1/error-pages/preview", create.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    o.csrf = csrf;

    let (s, v) = o.post("/api/v1/error-pages/preview", create.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = v["id"].as_str().expect("id").to_owned();
    let request_id = v["request_id"].as_str().expect("request id").to_owned();
    assert_eq!(id.len(), 64);
    let (s, _, h) = o
        .call(
            Method::GET,
            &format!("/api/v1/error-pages/preview/{id}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let header = |n: &str| h.get(n).map(|v| v.to_str().expect("ascii").to_owned());
    assert_eq!(
        header("content-security-policy").as_deref(),
        Some(ployrix_gateway_admin::preview::CONTENT_SECURITY_POLICY),
        "the preview's own policy, not the panel's"
    );
    for want in [
        "sandbox",
        "default-src 'none'",
        "style-src 'unsafe-inline'",
        "img-src data:",
    ] {
        assert!(
            header("content-security-policy").unwrap().contains(want),
            "{want}"
        );
    }
    assert!(
        !header("content-security-policy")
            .unwrap()
            .contains("script-src")
    );
    assert_eq!(header("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(header("x-frame-options").as_deref(), Some("SAMEORIGIN"));
    assert!(header("content-type").unwrap().starts_with("text/html"));
    // The panel's other protections stay.
    assert_eq!(header("referrer-policy").as_deref(), Some("no-referrer"));
    let page = String::from_utf8(o.raw.clone()).expect("utf-8");
    assert_eq!(
        page,
        format!(
            "<!doctype html><style>h1{{color:#c00}}</style><h1 style=\"x\">503 Service Unavailable</h1><p>{request_id} on shop.example.com</p><script>alert(1)</script>"
        ),
        "the page as written, placeholders filled"
    );

    // A host that is not a DNS name is refused (escaping is unit-tested).
    let (s, v) = o
        .post(
            "/api/v1/error-pages/preview",
            json!({"html": "{{host}}|{{reason}}", "status": 429, "host": "a<b>"}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("host"), "{v}");

    // Another account's session cannot read it; the same account's other
    // session cannot either.
    let mut viewer = member(
        &env,
        "view@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    let (s, _) = viewer
        .get(&format!("/api/v1/error-pages/preview/{id}"))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = viewer
        .post("/api/v1/error-pages/preview", create.clone())
        .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "viewers cannot edit the configuration: {v}"
    );
    let mut op = member(
        &env,
        "op@example.com",
        ployrix_gateway_admin::rbac::Role::Operator,
    )
    .await;
    let (s, _) = op.get(&format!("/api/v1/error-pages/preview/{id}")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // An API token has no session: it cannot make or read one.
    let (s, v) = o
        .post(
            "/api/v1/tokens",
            json!({"name": "all", "scopes": ["read", "config_write"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut t = Browser::new(env.addr);
    t.bearer = v["token"].as_str().map(str::to_owned);
    let (s, _) = t.post("/api/v1/error-pages/preview", create.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.get(&format!("/api/v1/error-pages/preview/{id}")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // An unknown id is just as absent.
    let (s, _) = o
        .get(&format!("/api/v1/error-pages/preview/{}", "0".repeat(64)))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn error_page_previews_are_bounded() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let max = ployrix_gateway_admin::preview::MAX_PAGE_BYTES;
    // The largest page the gateway accepts is accepted, even when every
    // byte needs escaping in JSON.
    let (s, v) = o
        .post(
            "/api/v1/error-pages/preview",
            json!({"html": "\u{1}".repeat(max), "status": 500}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "{}",
        v.to_string().chars().take(200).collect::<String>()
    );
    let (s, v) = o
        .post(
            "/api/v1/error-pages/preview",
            json!({"html": "x".repeat(max + 1), "status": 500}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("byte limit"), "{v}");
    for status in [200, 399, 600] {
        let (s, v) = o
            .post(
                "/api/v1/error-pages/preview",
                json!({"html": "x", "status": status}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{status}: {v}");
    }
    let (s, _) = o
        .post(
            "/api/v1/error-pages/preview",
            json!({"html": "x", "status": 500, "extra": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unknown fields are refused");
    // A session keeps only its newest previews.
    let mut ids = Vec::new();
    for i in 0..ployrix_gateway_admin::preview::MAX_PER_SESSION + 2 {
        let (s, v) = o
            .post(
                "/api/v1/error-pages/preview",
                json!({"html": format!("page {i}"), "status": 404}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        ids.push(v["id"].as_str().unwrap().to_owned());
    }
    let (s, _) = o
        .get(&format!("/api/v1/error-pages/preview/{}", ids[0]))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "the oldest was dropped");
    let (s, _) = o
        .get(&format!(
            "/api/v1/error-pages/preview/{}",
            ids[ids.len() - 1]
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
}

// ---- Country database updates ----

use ployrix_gateway_admin::geoip::{self, Month, Updater};

/// A fake DB-IP download server on loopback: `(status, location, body)` by
/// request path, and a log of the paths asked for.
type DbipFiles =
    Arc<std::sync::Mutex<std::collections::HashMap<String, (u16, Option<String>, Vec<u8>)>>>;

struct Dbip {
    base: String,
    files: DbipFiles,
    hits: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Dbip {
    async fn start() -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}/free/", l.local_addr().expect("addr"));
        let files: DbipFiles = Default::default();
        let hits: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let (f, h) = (files.clone(), hits.clone());
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let (files, hits) = (f.clone(), h.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let path = req.split(' ').nth(1).unwrap_or("").to_owned();
                    hits.lock().expect("hits").push(path.clone());
                    let found = files.lock().expect("files").get(&path).cloned();
                    let (status, location, body) = found.unwrap_or((404, None, Vec::new()));
                    let loc = location.map_or(String::new(), |l| format!("location: {l}\r\n"));
                    let _ = c
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} X\r\n{loc}content-length: {}\r\nconnection: close\r\n\r\n",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    let _ = c.write_all(&body).await;
                });
            }
        });
        Self { base, files, hits }
    }

    /// The month's country database; the other one is sound.
    fn put(&self, month: Month, status: u16, body: Vec<u8>) {
        self.files.lock().expect("files").insert(
            format!("/free/dbip-country-lite-{month}.mmdb.gz"),
            (status, None, body),
        );
        self.put_asn(month, 200, gz(&asn_db()));
    }

    fn put_asn(&self, month: Month, status: u16, body: Vec<u8>) {
        self.files.lock().expect("files").insert(
            format!("/free/dbip-asn-lite-{month}.mmdb.gz"),
            (status, None, body),
        );
    }

    fn redirect(&self, month: Month, to: &str) {
        self.files.lock().expect("files").insert(
            format!("/free/dbip-country-lite-{month}.mmdb.gz"),
            (302, Some(to.to_owned()), Vec::new()),
        );
    }

    fn asked(&self) -> Vec<String> {
        self.hits.lock().expect("hits").clone()
    }
}

fn gz(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).expect("gz");
    e.finish().expect("gz")
}

fn country_db() -> Vec<u8> {
    mmdb::Builder::v6()
        .network("8.8.8.0/24", "US")
        .network("198.51.100.0/24", "TR")
        .build()
}

fn asn_db() -> Vec<u8> {
    mmdb::Builder::v6()
        .layout(mmdb::Layout::Asn)
        .network("8.8.8.0/24", "15169")
        .network("198.51.100.0/24", "64496")
        .build()
}

fn this_month() -> Month {
    Month::of(ployrix_gateway_admin::store::now())
}

/// An environment whose panel updates from `dbip`, with files in a fresh
/// directory.
async fn geo_env(dbip: &Dbip) -> (Env, PathBuf) {
    geo_env_with(dbip, |u| u).await
}

async fn geo_env_with(dbip: &Dbip, tune: impl FnOnce(Updater) -> Updater) -> (Env, PathBuf) {
    let dir = tmpdir("geoip");
    let updater = tune(Updater::with_base(dir.clone(), &dbip.base).expect("updater"));
    let env = start_all(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        updater,
        None,
    )
    .await;
    (env, dir)
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("dir")
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .collect();
    v.sort();
    v
}

async fn running_geoip(b: &mut Browser) -> Value {
    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["document"]["geoip"].clone()
}

async fn audit_text(b: &mut Browser) -> String {
    let (_, a) = b.get("/api/v1/audit").await;
    a.to_string()
}

/// With the panel managing the country database in a folder whose name is
/// protected (the installer's `/var/lib/ployrix-gateway-geoip`; here inside
/// the panel's own data folder, which is protected too), the panel's own
/// flow works end to end: it downloads the database and points
/// `geoip.database` at it, and then a countries rule is saved through
/// `PUT /api/v1/config` with that document. Only the databases the panel
/// keeps there are allowed: any other file in the folder, a link there, or
/// the same name in another protected folder, is still refused (another
/// key naming the database: `guard`'s unit tests).
#[actix_web::test]
async fn a_countries_rule_is_saved_with_the_panels_own_country_database() {
    let dbip = Dbip::start().await;
    let geo = Arc::new(std::sync::Mutex::new(PathBuf::new()));
    let seen = geo.clone();
    let base = dbip.base.clone();
    let env = start_all_in(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        move |data| {
            let dir = data.join("geoip");
            std::fs::create_dir_all(&dir).expect("geoip dir");
            *seen.lock().expect("dir") = dir.clone();
            Updater::with_base(dir, &base).expect("updater")
        },
        None,
    )
    .await;
    let dir = geo.lock().expect("dir").clone();
    let (mut o, _, _) = owner(&env).await;
    let cur = this_month();
    dbip.put(cur, 200, gz(&country_db()));
    let (s, v) = o
        .put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let out = geoip::run(&env.state, "tester", "", false)
        .await
        .expect("update");
    assert!(out.applied, "{out:?}");
    let file = dir.join(format!("dbip-country-lite-{cur}.mmdb"));
    assert_eq!(
        running_geoip(&mut o).await["database"],
        json!(file.to_str().expect("utf8"))
    );

    // The panel's settings page saves a countries rule on a route.
    let (s, v) = o.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let base = v["version"].as_i64().expect("version");
    let mut with_rule = v["document"].clone();
    with_rule["routes"][0]["middlewares"] = json!({"countries": {"allow": ["TR"]}});
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": with_rule.clone(), "base": base}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "the panel's own database: {v}");
    let base = v["version"].as_i64().expect("version");
    assert!(
        env.gw.snapshot().config.routes[0]
            .middlewares
            .countries
            .is_some()
    );

    // Nothing else in that folder or elsewhere in protected places.
    std::fs::write(dir.join("other.mmdb"), b"x").expect("other");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        env.store_dir.join(ployrix_gateway_admin::store::KEY_FILE),
        dir.join("dbip-country-lite-2001-01.mmdb"),
    )
    .expect("link");
    let mut refused = vec![
        dir.join("other.mmdb"),
        env.store_dir.join(format!("dbip-country-lite-{cur}.mmdb")),
    ];
    #[cfg(unix)]
    refused.push(dir.join("dbip-country-lite-2001-01.mmdb"));
    for path in &refused {
        let mut d = with_rule.clone();
        d["geoip"] = json!({"database": path.to_str().expect("utf8")});
        let (s, v) = o
            .put("/api/v1/config", json!({"document": d, "base": base}))
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{}: {v}", path.display());
        assert!(v.to_string().contains("protected location"), "{v}");
    }
}

#[actix_web::test]
async fn automatic_updates_download_check_apply_and_audit() {
    let dbip = Dbip::start().await;
    let (env, dir) = geo_env(&dbip).await;
    let (mut o, _, _) = owner(&env).await;
    let cur = this_month();
    dbip.put(cur, 200, gz(&country_db()));

    // Off: nothing is changed in the configuration, but the status says so.
    let (s, v) = o.get("/api/v1/geoip/status").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], json!(false));
    assert_eq!(v["available"], json!(true));
    assert_eq!(v["source"], json!(geoip::SOURCE));
    assert!(
        v["installed_month"].is_null() && v["attribution"].is_null(),
        "{v}"
    );

    let (s, v) = o
        .put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let out = geoip::run(&env.state, "tester", "", false)
        .await
        .expect("update");
    assert_eq!(
        (out.month.as_str(), out.downloaded, out.applied),
        (cur.to_string().as_str(), true, true)
    );
    let file = dir.join(format!("dbip-country-lite-{cur}.mmdb"));
    assert_eq!(
        files_in(&dir),
        [
            format!("dbip-asn-lite-{cur}.mmdb"),
            format!("dbip-country-lite-{cur}.mmdb")
        ]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "the gateway's account must be able to read it");
    }
    // The configuration names it (created: there was no geoip section), the
    // gateway really runs with it, and the history and audit say why.
    let asn = dir.join(format!("dbip-asn-lite-{cur}.mmdb"));
    assert_eq!(
        running_geoip(&mut o).await,
        json!({"database": file.to_str().expect("utf8"),
               "asn_database": asn.to_str().expect("utf8")})
    );
    assert!(env.gw.snapshot().config.geoip.is_some());
    let (_, vs) = o.get("/api/v1/config/versions").await;
    assert_eq!(
        vs["versions"][0]["note"],
        format!("geoip database updated to {cur}")
    );
    assert_eq!(vs["versions"][0]["author"], "tester");
    let audit = audit_text(&mut o).await;
    assert!(
        audit.contains("geoip.updated")
            && audit.contains(&format!("geoip database updated to {cur}")),
        "{audit}"
    );

    // The status: installed, path, attribution, a next check a day on.
    let (_, v) = o.get("/api/v1/geoip/status").await;
    assert_eq!(v["installed_month"], json!(cur.to_string()), "{v}");
    assert_eq!(v["path"], json!(file.to_str().expect("utf8")));
    assert_eq!(v["managed"], json!(true));
    assert_eq!(v["last_error"], Value::Null);
    assert_eq!(
        v["next_check"].as_i64(),
        v["last_check"].as_i64().map(|t| t + geoip::INTERVAL_SECS)
    );
    assert_eq!(v["attribution"]["url"], json!("https://db-ip.com"));

    // This month's file is installed: a new check asks for nothing.
    let asked = dbip.asked().len();
    let out = geoip::run(&env.state, "tester", "", false)
        .await
        .expect("again");
    assert_eq!((out.downloaded, out.applied), (false, false));
    assert_eq!(dbip.asked().len(), asked);
}

#[actix_web::test]
async fn a_missing_month_falls_back_to_the_previous_one() {
    let dbip = Dbip::start().await;
    let (env, dir) = geo_env(&dbip).await;
    let (mut o, _, _) = owner(&env).await;
    let (cur, prev) = (this_month(), this_month().previous());
    // The new month's file is not published yet (404).
    dbip.put(prev, 200, gz(&country_db()));
    o.put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    let out = geoip::run(&env.state, "tester", "", false)
        .await
        .expect("update");
    assert_eq!(out.month, prev.to_string());
    assert!(out.downloaded && out.applied);
    assert_eq!(
        dbip.asked(),
        vec![
            format!("/free/dbip-country-lite-{cur}.mmdb.gz"),
            format!("/free/dbip-country-lite-{prev}.mmdb.gz"),
            format!("/free/dbip-asn-lite-{cur}.mmdb.gz"),
            format!("/free/dbip-asn-lite-{prev}.mmdb.gz"),
        ]
    );
    // The next day: still nothing for this month, and the previous month
    // is installed, so it is not fetched again and nothing is an error.
    let out = geoip::run(&env.state, "tester", "", false)
        .await
        .expect("up to date");
    assert_eq!(
        (out.month.as_str(), out.downloaded),
        (prev.to_string().as_str(), false)
    );
    assert_eq!(
        files_in(&dir),
        [
            format!("dbip-asn-lite-{prev}.mmdb"),
            format!("dbip-country-lite-{prev}.mmdb")
        ]
    );
    // Both months missing is an error that names them.
    let dbip2 = Dbip::start().await;
    let (env2, _) = geo_env(&dbip2).await;
    let e = geoip::run(&env2.state, "tester", "", false)
        .await
        .expect_err("404");
    assert!(e.to_string().contains(&cur.to_string()), "{e}");
}

#[actix_web::test]
async fn bad_downloads_keep_the_old_database_and_the_configuration() {
    let dbip = Dbip::start().await;
    let other = Dbip::start().await;
    let cur = this_month();
    let old_month = cur.previous().previous();
    let big = gz(&vec![0u8; 3 << 20]);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("not gzip", b"this is not gzip at all".to_vec(), "gzip"),
        (
            "not an mmdb",
            gz(b"just some text, not a database"),
            "MaxMind",
        ),
        (
            "no country records",
            gz(&mmdb::Builder::v6()
                .layout(mmdb::Layout::NoCountry)
                .network("8.8.8.0/24", "US")
                .build()),
            "country",
        ),
        ("too large unpacked", big, "unpacked"),
        ("empty", gz(b""), "empty"),
    ];
    for (what, body, expect) in cases {
        let (env, dir) = geo_env_with(&dbip, |u| u.with_limits(1 << 20, 1 << 20)).await;
        let (mut o, _, _) = owner(&env).await;
        // An old database is installed and in use.
        let old = dir.join(format!("dbip-country-lite-{old_month}.mmdb"));
        std::fs::write(&old, country_db()).expect("old");
        o.put("/api/v1/settings/geoip", json!({"enabled": true}))
            .await;
        let before = o.get("/api/v1/config").await.1;
        dbip.put(cur, 200, body);
        let e = geoip::run(&env.state, "tester", "", false)
            .await
            .expect_err(what)
            .to_string();
        assert!(e.contains(expect), "{what}: {e}");
        // Nothing but the old file is left (no temporary file, no new one),
        // and the configuration is the one it was.
        assert_eq!(
            files_in(&dir),
            vec![format!("dbip-country-lite-{old_month}.mmdb")],
            "{what}"
        );
        assert_eq!(std::fs::read(&old).expect("old"), country_db(), "{what}");
        assert_eq!(
            o.get("/api/v1/config").await.1["version"],
            before["version"],
            "{what}"
        );
        let (_, v) = o.get("/api/v1/geoip/status").await;
        assert!(
            v["last_error"].as_str().is_some_and(|m| m.contains(expect)),
            "{what}: {v}"
        );
        assert!(v["last_check"].as_i64().is_some(), "{what}");
    }

    // A compressed answer over the limit.
    let (env, dir) = geo_env_with(&dbip, |u| u.with_limits(1 << 10, 1 << 20)).await;
    dbip.put(cur, 200, vec![7u8; 4096]);
    let e = geoip::run(&env.state, "t", "", false)
        .await
        .expect_err("big")
        .to_string();
    assert!(e.contains("too large"), "{e}");
    assert!(files_in(&dir).is_empty(), "{:?}", files_in(&dir));

    // A redirect is not followed, to this host or another.
    dbip.redirect(cur, &format!("{}elsewhere.gz", other.base));
    other.put(cur, 200, gz(&country_db()));
    let e = geoip::run(&env.state, "t", "", false)
        .await
        .expect_err("redirect")
        .to_string();
    assert!(e.contains("302"), "{e}");
    assert!(other.asked().is_empty(), "{:?}", other.asked());
    assert!(files_in(&dir).is_empty());
}

/// A network database that cannot be had does not hold back the country
/// one; the panel says so, and the next run completes the pair.
#[actix_web::test]
async fn a_bad_network_database_leaves_the_country_one_in_use() {
    let dbip = Dbip::start().await;
    let (env, dir) = geo_env(&dbip).await;
    let (mut o, _, _) = owner(&env).await;
    let cur = this_month();
    dbip.put(cur, 200, gz(&country_db()));
    dbip.put_asn(cur, 200, gz(&country_db()));
    o.put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    let e = geoip::run(&env.state, "t", "", false)
        .await
        .expect_err("no AS numbers")
        .to_string();
    assert!(
        e.contains("network (ASN) database") && e.contains("no AS numbers"),
        "{e}"
    );
    let g = running_geoip(&mut o).await;
    assert!(
        g["database"].is_string() && g["asn_database"].is_null(),
        "{g}"
    );
    let (_, v) = o.get("/api/v1/geoip/status").await;
    assert!(
        v["last_error"].is_string() && v["installed_asn_month"].is_null(),
        "{v}"
    );

    dbip.put_asn(cur, 200, gz(&asn_db()));
    let out = geoip::run(&env.state, "t", "", false).await.expect("run");
    assert!(out.downloaded && out.applied, "{out:?}");
    let asn = dir.join(format!("dbip-asn-lite-{cur}.mmdb"));
    let g = running_geoip(&mut o).await;
    assert_eq!(g["asn_database"], json!(asn.to_str().expect("utf8")));

    // Ready for a rule: it is saved, and the panel shows the lists' state.
    let (_, v) = o.get("/api/v1/config").await;
    let mut document = v["document"].clone();
    document["blocklist"] = json!({"asns": [64496], "addresses": ["203.0.113.9"]});
    let (s, v2) = o
        .put(
            "/api/v1/config",
            json!({"document": document, "base": v["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v2}");
    let (s, v) = o.get("/api/v1/blocklist/status").await;
    assert_eq!((s, &v), (StatusCode::OK, &json!({"sources": []})));
}

#[actix_web::test]
async fn a_database_the_operator_set_up_is_not_replaced_unless_updates_are_on() {
    let dbip = Dbip::start().await;
    let (env, dir) = geo_env(&dbip).await;
    let (mut o, _, _) = owner(&env).await;
    let cur = this_month();
    dbip.put(cur, 200, gz(&country_db()));
    // The operator's own file is in use.
    let own = dir.join("GeoLite2-Country.mmdb");
    std::fs::write(&own, country_db()).expect("own");
    let (_, v) = o.get("/api/v1/config").await;
    let mut document = v["document"].clone();
    document["geoip"] = json!({"database": own.to_str().expect("utf8")});
    let (s, v2) = o
        .put(
            "/api/v1/config",
            json!({"document": document, "base": v["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v2}");

    // Off: the file is fetched but the configuration stays.
    let out = geoip::run(&env.state, "t", "", false).await.expect("run");
    assert_eq!((out.downloaded, out.applied), (true, false));
    assert_eq!(
        running_geoip(&mut o).await,
        json!({"database": own.to_str().expect("utf8")})
    );
    // On: the managed file takes over, and the operator's file is untouched.
    o.put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    let out = geoip::run(&env.state, "t", "", false).await.expect("run");
    assert_eq!((out.downloaded, out.applied), (false, true));
    assert_eq!(
        running_geoip(&mut o).await["database"],
        json!(
            dir.join(format!("dbip-country-lite-{cur}.mmdb"))
                .to_str()
                .expect("utf8")
        )
    );
    assert!(own.exists());
}

#[actix_web::test]
async fn old_files_go_after_the_new_one_is_in_use() {
    let dbip = Dbip::start().await;
    let (env, dir) = geo_env(&dbip).await;
    let (mut o, _, _) = owner(&env).await;
    let cur = this_month();
    for back in [3, 2] {
        let mut m = cur;
        for _ in 0..back {
            m = m.previous();
        }
        std::fs::write(
            dir.join(format!("dbip-country-lite-{m}.mmdb")),
            country_db(),
        )
        .expect("old");
    }
    std::fs::write(dir.join(".tmp-leftover"), b"x").expect("tmp");
    std::fs::write(dir.join("notes.txt"), b"mine").expect("other");
    dbip.put(cur, 200, gz(&country_db()));
    o.put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    geoip::run(&env.state, "t", "", false).await.expect("run");
    let mut prev2 = cur;
    for _ in 0..2 {
        prev2 = prev2.previous();
    }
    // The new file and the one before stay; older ones and leftovers go;
    // files that are not ours are left alone.
    assert_eq!(
        files_in(&dir),
        vec![
            format!("dbip-asn-lite-{cur}.mmdb"),
            format!("dbip-country-lite-{prev2}.mmdb"),
            format!("dbip-country-lite-{cur}.mmdb"),
            "notes.txt".to_owned()
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
}

#[actix_web::test]
async fn geoip_endpoints_check_roles_csrf_and_rate_limits() {
    let dbip = Dbip::start().await;
    let (env, dir) = geo_env(&dbip).await;
    let (mut o, _, _) = owner(&env).await;
    dbip.put(this_month(), 200, gz(&country_db()));

    // Signed out: nothing.
    let mut anon = Browser::new(env.addr);
    for p in ["/api/v1/settings/geoip", "/api/v1/geoip/status"] {
        assert_eq!(anon.get(p).await.0, StatusCode::UNAUTHORIZED, "{p}");
    }
    assert_eq!(
        anon.put("/api/v1/settings/geoip", json!({"enabled": true}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        anon.post("/api/v1/geoip/update-now", json!({})).await.0,
        StatusCode::UNAUTHORIZED
    );

    // A viewer reads and changes nothing.
    let mut viewer = member(
        &env,
        "v@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    viewer.me().await;
    let (s, v) = viewer.get("/api/v1/geoip/status").await;
    assert_eq!(s, StatusCode::OK);
    assert!(!v.to_string().contains(&*dir.to_string_lossy()), "{v}");
    assert_eq!(viewer.get("/api/v1/settings/geoip").await.0, StatusCode::OK);
    assert_eq!(
        viewer
            .put("/api/v1/settings/geoip", json!({"enabled": true}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        viewer.post("/api/v1/geoip/update-now", json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    // Without its CSRF token even an owner is refused.
    let csrf = o.csrf.take();
    assert_eq!(
        o.put("/api/v1/settings/geoip", json!({"enabled": true}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        o.post("/api/v1/geoip/update-now", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    o.csrf = csrf;
    assert_eq!(
        o.get("/api/v1/settings/geoip").await.1["enabled"],
        json!(false)
    );

    // Unknown fields are refused; the setting is audited.
    let (s, _) = o
        .put("/api/v1/settings/geoip", json!({"enabled": true, "x": 1}))
        .await;
    assert!(
        s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY,
        "{s}"
    );
    assert_eq!(
        o.put("/api/v1/settings/geoip", json!({"enabled": true}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        o.get("/api/v1/settings/geoip").await.1["enabled"],
        json!(true)
    );
    assert!(audit_text(&mut o).await.contains("geoip.auto_update"));

    // Update now works once; the next one within five minutes is refused
    // (and does not download).
    let (s, v) = o.post("/api/v1/geoip/update-now", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["downloaded"].clone(), v["applied"].clone()),
        (json!(true), json!(true))
    );
    let asked = dbip.asked().len();
    let (s, v) = o.post("/api/v1/geoip/update-now", json!({})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(dbip.asked().len(), asked);
    assert!(audit_text(&mut o).await.contains("geoip.update_requested"));

    // A failing update is a 502 with the reason, and the status keeps it.
    let dbip2 = Dbip::start().await;
    let (env2, _) = geo_env(&dbip2).await;
    let (mut o2, _, _) = owner(&env2).await;
    dbip2.put(this_month(), 200, b"garbage".to_vec());
    let (s, v) = o2.post("/api/v1/geoip/update-now", json!({})).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert!(
        v["error"].as_str().is_some_and(|m| m.contains("failed")),
        "{v}"
    );
    assert!(o2.get("/api/v1/geoip/status").await.1["last_error"].is_string());
}

#[actix_web::test]
async fn without_a_geoip_directory_updates_are_not_offered() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/geoip/status").await;
    assert_eq!(
        (v["available"].clone(), v["enabled"].clone()),
        (json!(false), json!(false))
    );
    let (s, v) = o
        .put("/api/v1/settings/geoip", json!({"enabled": true}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|m| m.contains("--geoip-dir")),
        "{v}"
    );
    assert_eq!(
        o.post("/api/v1/geoip/update-now", json!({})).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        o.put("/api/v1/settings/geoip", json!({"enabled": false}))
            .await
            .0,
        StatusCode::OK
    );
}

#[actix_web::test]
async fn modules_are_listed_for_readers_and_switched_only_through_audited_versions() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;

    // Readers see every module, as the gateway reports it.
    let mut viewer = member(&env, "mv@example.com", Role::Viewer).await;
    viewer.me().await;
    let (s, v) = viewer.get("/api/v1/modules").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["panel_version"], env!("CARGO_PKG_VERSION"));
    let ids: Vec<&str> = v["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(ids.contains(&"http_cache") && ids.contains(&"waf"), "{v}");
    let cache = v["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .find(|m| m["id"] == "http_cache")
        .expect("http_cache");
    assert!(
        cache["navigation"]
            .as_array()
            .is_some_and(|n| !n.is_empty())
    );

    // A viewer cannot switch; nobody switches without the CSRF token.
    let (s, _) = viewer
        .put("/api/v1/modules/http_cache", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let mut no_csrf = o.twin();
    no_csrf.csrf = None;
    let (s, _) = no_csrf
        .put("/api/v1/modules/http_cache", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(env.gw.snapshot().modules.contains(ModuleId::HttpCache));

    // Unknown modules, planned modules, unknown fields.
    o.me().await;
    let (s, _) = o
        .put("/api/v1/modules/nope", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = o
        .put("/api/v1/modules/mcp_gateway", json!({"enabled": true}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"].as_str().unwrap_or("").contains("not available"),
        "{v}"
    );
    let (s, _) = o
        .put("/api/v1/modules/cluster", json!({"enabled": false, "x": 1}))
        .await;
    assert!(s.is_client_error(), "{s}");

    // A module the configuration uses is refused with every user named,
    // and nothing is applied.
    let (s, v) = o.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v1 = v["version"].as_i64().expect("v1");
    let mut used = doc("a.test");
    used["upstreams"][0]["health_check"] = json!({"path": "/health"});
    let (s, v) = o
        .put("/api/v1/config", json!({"document": used, "base": v1}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v2 = v["version"].as_i64().expect("v2");
    let (s, v) = o
        .put(
            "/api/v1/modules/load_balancing",
            json!({"enabled": false, "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["valid"], false, "{v}");
    assert_eq!(v["used_by"][0]["path"], "upstreams[0].health_check", "{v}");
    let (s, v) = o
        .put("/api/v1/modules/load_balancing", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let all = v["errors"].to_string();
    // service_discovery, left at its default, follows load_balancing
    // (ADR G0012), so only the use is reported.
    assert!(
        all.contains("upstreams[0].health_check")
            && !all.contains("service_discovery needs load_balancing"),
        "{v}"
    );
    let (_, v) = o.get("/api/v1/config/versions").await;
    assert_eq!(v["current"].as_i64(), Some(v2), "nothing applied");

    // A stale base is a conflict.
    let (s, _) = o
        .put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // An administrator switches an unused module off: a new version, the
    // gateway runs it, the audit log has it.
    let mut op = member(&env, "mo@example.com", Role::Administrator).await;
    op.me().await;
    let (s, v) = op
        .put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "base": v2}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v3 = v["version"].as_i64().expect("v3");
    assert_eq!(v["changed"], true);
    assert!(!env.gw.snapshot().modules.contains(ModuleId::Cluster));
    let (_, v) = o.get("/api/v1/config/versions").await;
    assert_eq!(v["current"].as_i64(), Some(v3));
    assert_eq!(v["versions"][0]["note"], "module cluster disabled");
    assert_eq!(v["versions"][0]["author"], "mo@example.com");
    let (_, v) = o.get("/api/v1/config").await;
    assert_eq!(
        v["document"]["modules"],
        json!({"cluster": {"enabled": false}})
    );
    let (s, v) = o.get("/api/v1/modules").await;
    assert_eq!(s, StatusCode::OK);
    let cluster = v["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .find(|m| m["id"] == "cluster")
        .expect("cluster");
    assert_eq!(cluster["state"], "disabled");

    // The same switch again changes nothing; on again removes the entry.
    let (s, v) = op
        .put("/api/v1/modules/cluster", json!({"enabled": false}))
        .await;
    assert_eq!(
        (s, v["changed"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{v}"
    );
    let (s, v) = op
        .put("/api/v1/modules/cluster", json!({"enabled": true}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = o.get("/api/v1/config").await;
    assert!(v["document"].get("modules").is_none(), "{v}");
    assert!(env.gw.snapshot().modules.contains(ModuleId::Cluster));

    let store = Store::open(&env.store_dir).await.expect("store");
    let actions: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT actor, action, target FROM audit WHERE action LIKE 'module.%' ORDER BY id",
    )
    .fetch_all(&store.pool)
    .await
    .expect("audit");
    let row = |a: &str, x: &str, t: &str| (a.to_owned(), x.to_owned(), t.to_owned());
    assert_eq!(
        actions,
        vec![
            row("mv@example.com", "module.change_refused", "http_cache"),
            row("o@example.com", "module.change_refused", "mcp_gateway"),
            row("o@example.com", "module.change_refused", "load_balancing"),
            row("o@example.com", "module.change_conflict", "cluster"),
            row("mo@example.com", "module.disabled", "cluster"),
            row("mo@example.com", "module.enabled", "cluster"),
        ]
    );
}

async fn module_audit(env: &Env) -> Vec<(String, String)> {
    sqlx::query_as("SELECT action, target FROM audit WHERE action LIKE 'module.%' ORDER BY id")
        .fetch_all(&env.state.store.pool)
        .await
        .expect("audit")
}

/// Two editors that started from the same version: exactly one applies,
/// the other is told to reload, and what the gateway runs is the winner's
/// document (a lost write must never silently drop a protection).
#[actix_web::test]
async fn concurrent_applies_from_the_same_base_let_exactly_one_win() {
    use ployrix_gateway_admin::versions::{self, ApplyError};
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");

    // At the library: both writers pass the base check before either has
    // pushed; the second must see the first's result.
    let mut protected = doc("a.test");
    protected["routes"][0]["middlewares"] = json!({"basic_auth": [{"username": "u", "hash": bcrypt::hash("gate keeper 7", 4).expect("hash")}]});
    let other = doc("b.test");
    let (st, gw) = (&env.state.store, &env.state.gateway);
    let (text_a, text_b) = (protected.to_string(), other.to_string());
    let (a, b) = tokio::join!(
        versions::apply(st, gw, &text_a, Some(v1), "a", "protect"),
        versions::apply(st, gw, &text_b, Some(v1), "b", "move"),
    );
    let (winner, loser) = if a.is_ok() { (a, b) } else { (b, a) };
    assert!(winner.is_ok(), "one of them applies");
    assert!(
        matches!(loser, Err(ApplyError::Conflict { .. })),
        "the other conflicts: {loser:?}"
    );
    let running = env.gw.snapshot().config.clone();
    let has_auth = !running.routes[0].middlewares.basic_auth.is_empty();
    assert_eq!(
        has_auth,
        running.routes[0].hosts == vec!["a.test".to_owned()],
        "the running document is exactly one writer's, not a mix"
    );
    assert_eq!(
        running.revision.as_deref(),
        Some(format!("admin-{}", winner.expect("id")).as_str())
    );

    // Through the API: a configuration PUT and a module switch from the
    // same base, starting from a document without basic auth.
    let (_, v) = o.get("/api/v1/config").await;
    let cur = v["version"].as_i64().expect("current");
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": doc("z.test"), "base": cur}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = o.get("/api/v1/config").await;
    let base = v["version"].as_i64().expect("base");
    let mut doc_with_auth = v["document"].clone();
    doc_with_auth["routes"][0]["middlewares"] = json!({"basic_auth": [{"username": "u", "hash": bcrypt::hash("gate keeper 7", 4).expect("hash")}]});
    let had_auth = !env.gw.snapshot().config.routes[0]
        .middlewares
        .basic_auth
        .is_empty();
    let mut w1 = o.twin();
    let mut w2 = o.twin();
    let ((s1, v1_), (s2, v2_)) = tokio::join!(
        w1.put(
            "/api/v1/config",
            json!({"document": doc_with_auth, "base": base})
        ),
        w2.put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "base": base})
        ),
    );
    let mut codes = [s1, s2];
    codes.sort();
    assert_eq!(
        codes,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{v1_} / {v2_}"
    );
    let running = env.gw.snapshot().config.clone();
    assert!(!had_auth);
    if s1 == StatusCode::OK {
        assert!(!running.routes[0].middlewares.basic_auth.is_empty());
        assert!(env.gw.snapshot().modules.contains(ModuleId::Cluster));
    } else {
        assert!(!env.gw.snapshot().modules.contains(ModuleId::Cluster));
        assert!(running.routes[0].middlewares.basic_auth.is_empty());
    }
}

/// Module switches are audited whatever happens, and an audit that cannot
/// be written never turns an applied change into an error.
#[actix_web::test]
async fn every_module_outcome_is_audited_and_a_failing_audit_never_undoes_a_change() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");

    // 422: the configuration uses the module.
    let mut used = doc("a.test");
    used["upstreams"][0]["health_check"] = json!({"path": "/health"});
    let (s, v) = o
        .put("/api/v1/config", json!({"document": used, "base": v1}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v2 = v["version"].as_i64().expect("v2");
    let (s, _) = o
        .put("/api/v1/modules/load_balancing", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // 409: a stale base.
    let (s, _) = o
        .put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // 403: a viewer.
    let mut viewer = member(&env, "av@example.com", Role::Viewer).await;
    viewer.me().await;
    let (s, _) = viewer
        .put("/api/v1/modules/cluster", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Dry runs change nothing and are not recorded.
    let (s, _) = o
        .put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        module_audit(&env).await,
        vec![
            ("module.change_refused".into(), "load_balancing".into()),
            ("module.change_conflict".into(), "cluster".into()),
            ("module.change_refused".into(), "cluster".into()),
        ]
    );

    // The audit table is gone: the change is still applied and answered.
    sqlx::query("ALTER TABLE audit RENAME TO audit_moved")
        .execute(&env.state.store.pool)
        .await
        .expect("rename");
    let (s, v) = o
        .put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "base": v2}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!env.gw.snapshot().modules.contains(ModuleId::Cluster));
    let base = v["version"].as_i64().expect("version");
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": doc("c.test"), "base": base}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        env.gw.snapshot().config.routes[0].hosts,
        vec!["c.test".to_owned()]
    );
}

/// A refused or conflicting general configuration change leaves an audit row.
#[actix_web::test]
async fn refused_and_conflicting_config_changes_are_audited() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    let (s, _) = o
        .put(
            "/api/v1/config",
            json!({"document": doc("b.test"), "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = o
        .put(
            "/api/v1/config",
            json!({"document": doc("c.test"), "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let mut bad = doc("d.test");
    bad["routes"][0]["action"] = json!({"type": "static", "root": "/etc"});
    let (s, _) = o
        .put("/api/v1/config", json!({"document": bad, "base": v1 + 1}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit WHERE action LIKE 'config.%' ORDER BY id")
            .fetch_all(&env.state.store.pool)
            .await
            .expect("audit");
    assert!(
        rows.contains(&"config.apply_conflict".to_owned()),
        "{rows:?}"
    );
    assert!(
        rows.contains(&"config.apply_refused".to_owned()),
        "{rows:?}"
    );
}

/// Sending the running document again records no empty version, and a
/// dry run of `PUT /config` answers what the real apply would: the same
/// owner-only refusal, the same stale-base conflict, and nothing recorded.
#[actix_web::test]
async fn an_apply_without_changes_records_nothing_and_a_dry_run_runs_the_real_checks() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    let d = v["document"].clone();
    let count = |v: &Value| v["versions"].as_array().map_or(0, Vec::len);
    let (_, before) = o.get("/api/v1/config/versions").await;

    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": d, "base": v1, "note": "again"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["version"].as_i64(), &v["unchanged"]),
        (Some(v1), &json!(true))
    );
    let (_, after) = o.get("/api/v1/config/versions").await;
    assert_eq!(count(&after), count(&before), "no empty version: {after}");

    let mut changed = d.clone();
    changed["routes"][0]["hosts"] = json!(["b.test"]);
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": changed, "base": v1, "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["dry_run"], &v["unchanged"]),
        (&json!(true), &json!(false))
    );
    let (_, after) = o.get("/api/v1/config/versions").await;
    assert_eq!(count(&after), count(&before), "a dry run records nothing");
    assert_eq!(after["current"].as_i64(), Some(v1));

    let mut op = member(&env, "dry@example.com", Role::Operator).await;
    op.me().await;
    let mut local = d.clone();
    local["upstreams"][0]["targets"] = json!([{"address": "127.0.0.1:22"}]);
    let (s, dry) = op
        .put(
            "/api/v1/config",
            json!({"document": local, "base": v1, "dry_run": true}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "the dry run is refused like the apply: {dry}"
    );
    let (s, real) = op
        .put("/api/v1/config", json!({"document": local, "base": v1}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{real}");
    assert_eq!(dry["error"], real["error"]);

    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": changed, "base": v1 - 1, "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "a stale base: {v}");
    let mut invalid = d.clone();
    invalid["routes"][0]["action"]["upstream"] = json!("missing");
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": invalid, "base": v1, "dry_run": true}),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::UNPROCESSABLE_ENTITY,
        "an invalid document: {v}"
    );
    let (_, after) = o.get("/api/v1/config/versions").await;
    assert_eq!(count(&after), count(&before));
}

/// A dry run says what the real switch would answer, guard included.
#[actix_web::test]
async fn a_dry_run_reports_a_guard_refusal_instead_of_valid() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let mut admin = member(&env, "dr@example.com", Role::Administrator).await;
    admin.me().await;
    // A document set outside the panel that no non-owner may carry on:
    // the gateway's own admin token is a protected file.
    let mut d = doc("a.test");
    d["upstreams"][0]["targets"] = json!([{"address": "unix:/etc/passwd.sock"}]);
    env.gw
        .apply(
            ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
                .expect("doc"),
        )
        .await
        .expect("apply outside the panel");
    o.get("/api/v1/config").await; // adopts it
    let (s, v) = admin
        .put(
            "/api/v1/modules/cluster",
            json!({"enabled": false, "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["valid"], false, "{v}");
    assert!(
        v["reason"]
            .as_str()
            .is_some_and(|r| r.contains("protected")),
        "{v}"
    );
    // And the real switch is the 403 the dry run predicted.
    let (s, _) = admin
        .put("/api/v1/modules/cluster", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(env.gw.snapshot().modules.contains(ModuleId::Cluster));
}

/// Switching a module needs the Settings permission (administrators and
/// owners); readers and operators can look but not switch, and cannot do
/// it through the general configuration either.
#[actix_web::test]
async fn only_settings_level_accounts_switch_modules() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let mut viewer = member(&env, "sv@example.com", Role::Viewer).await;
    viewer.me().await;
    let mut op = member(&env, "so@example.com", Role::Operator).await;
    op.me().await;
    let mut admin = member(&env, "sa@example.com", Role::Administrator).await;
    admin.me().await;

    for who in [&mut viewer, &mut op] {
        let (s, _) = who.get("/api/v1/modules").await;
        assert_eq!(s, StatusCode::OK, "reading stays open");
        for m in ["observability", "cluster", "http_cache"] {
            let (s, _) = who
                .put(&format!("/api/v1/modules/{m}"), json!({"enabled": false}))
                .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{m}");
        }
    }
    // The general configuration is no way around it.
    let (_, v) = op.get("/api/v1/config").await;
    let base = v["version"].as_i64().expect("base");
    let mut d = doc("a.test");
    d["modules"] = json!({"observability": {"enabled": false}});
    let (s, v) = op
        .put("/api/v1/config", json!({"document": d, "base": base}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(env.gw.snapshot().modules.contains(ModuleId::Observability));
    // An operator's ordinary change is untouched.
    let (s, v) = op
        .put(
            "/api/v1/config",
            json!({"document": doc("b.test"), "base": base}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, v) = admin
        .put("/api/v1/modules/observability", json!({"enabled": false}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!env.gw.snapshot().modules.contains(ModuleId::Observability));
    let (s, _) = o
        .put("/api/v1/modules/observability", json!({"enabled": true}))
        .await;
    assert_eq!(s, StatusCode::OK);
}

/// The status of one GET through the gateway's listener with `key` as a
/// bearer token; any 5xx (the upstream is the discard port: the request
/// passed every check) is reported as 502.
async fn status_with_key(addr: SocketAddr, host: &str, key: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {key}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    String::from_utf8_lossy(&out)
        .split(' ')
        .nth(1)
        .and_then(|c: &str| c.parse::<u16>().ok())
        .map_or(0, |c| if c >= 500 { 502 } else { c })
}

#[actix_web::test]
async fn api_keys_are_issued_once_rotated_revoked_and_audited_without_secrets() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    // A route that needs a key (the upstream is the discard port: a request
    // that passes the check answers 5xx, one that does not 401).
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    let mut d = doc("a.test");
    d["routes"][0]["middlewares"] = json!({"api_key": {"scopes": ["orders:read"]}});
    d["api_gateway"] = json!({});
    let (s, v) = o
        .put("/api/v1/config", json!({"document": d, "base": v1}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let web = env.gw.listener_addr("web").await.expect("listener");

    let mut viewer = member(&env, "agv@example.com", Role::Viewer).await;
    viewer.me().await;
    let mut op = member(&env, "ago@example.com", Role::Operator).await;
    op.me().await;

    // Readers list; only config writers change; nobody without CSRF.
    let (s, v) = viewer.get("/api/v1/api-gateway/consumers").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["consumers"], json!([]));
    let (s, _) = viewer
        .post(
            "/api/v1/api-gateway/consumers",
            json!({"id": "acme", "name": "Acme"}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let mut no_csrf = op.twin();
    no_csrf.csrf = None;
    let (s, _) = no_csrf
        .post(
            "/api/v1/api-gateway/consumers",
            json!({"id": "acme", "name": "Acme"}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, v) = op
        .post(
            "/api/v1/api-gateway/consumers",
            json!({"id": "acme", "name": "Acme", "tags": ["partner"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = op
        .post(
            "/api/v1/api-gateway/consumers",
            json!({"id": "Bad Id", "name": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    // Issue: the secret is in this answer and nowhere else.
    let (s, v, h) = op
        .call(
            Method::POST,
            "/api/v1/api-gateway/consumers/acme/keys",
            Some(json!({"scopes": ["orders:read"], "label": "ci"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    let key1 = v["key"].as_str().expect("key").to_owned();
    let id1 = v["id"].as_str().expect("id").to_owned();
    assert!(
        key1.starts_with(&format!("pgk_{id1}_")) && key1.len() == 85,
        "{key1}"
    );
    assert_eq!(status_with_key(web, "a.test", &key1).await, 502, "accepted");
    assert_eq!(
        status_with_key(web, "a.test", &key1.replace(&key1[80..], "00000")).await,
        401
    );

    // A key without the route's scope is accepted as a key, refused by scope.
    let (_, v) = op
        .post(
            "/api/v1/api-gateway/consumers/acme/keys",
            json!({"scopes": ["other"]}),
        )
        .await;
    let narrow = v["key"].as_str().expect("key").to_owned();
    assert_eq!(status_with_key(web, "a.test", &narrow).await, 403);

    // Rotation: both work during the overlap; the new one keeps the scopes.
    let (s, v) = op
        .post(
            &format!("/api/v1/api-gateway/consumers/acme/keys/{id1}/rotate"),
            json!({"overlap_seconds": 3600}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let key2 = v["key"].as_str().expect("key").to_owned();
    let id2 = v["id"].as_str().expect("id").to_owned();
    assert_eq!(v["scopes"], json!(["orders:read"]));
    assert!(v["old_ends_at"].as_u64().is_some(), "{v}");
    assert_eq!(status_with_key(web, "a.test", &key1).await, 502);
    assert_eq!(status_with_key(web, "a.test", &key2).await, 502);
    // Revoke the old one: refused at once.
    let (s, v) = op
        .post(
            &format!("/api/v1/api-gateway/consumers/acme/keys/{id1}/revoke"),
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(status_with_key(web, "a.test", &key1).await, 401);
    assert_eq!(status_with_key(web, "a.test", &key2).await, 502);
    // Disabling the consumer refuses all its keys.
    let (s, v, _) = op
        .call(
            Method::PATCH,
            "/api/v1/api-gateway/consumers/acme",
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(status_with_key(web, "a.test", &key2).await, 401);

    // Listings never carry a digest or a secret, for anyone.
    for b in [&mut viewer, &mut op] {
        let (s, v) = b.get("/api/v1/api-gateway/consumers").await;
        assert_eq!(s, StatusCode::OK);
        let text = v.to_string();
        assert!(
            !text.contains("sha256:") && !text.contains(&key2[21..]),
            "{text}"
        );
        let states: Vec<&str> = v["consumers"][0]["api_keys"]
            .as_array()
            .expect("keys")
            .iter()
            .filter_map(|k| k["state"].as_str())
            .collect();
        assert_eq!(states, ["revoked", "active", "active"], "{v}");
    }
    let (_, v) = viewer.get("/api/v1/config").await;
    assert!(
        !v.to_string().contains("sha256:"),
        "readers get hashes redacted"
    );

    // A stale base is a conflict; unknown consumers and keys are 404.
    let (s, _) = op
        .post(
            "/api/v1/api-gateway/consumers/acme/keys",
            json!({"base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = op
        .post("/api/v1/api-gateway/consumers/nope/keys", json!({}))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = op
        .post(
            "/api/v1/api-gateway/consumers/acme/keys/0000000000000000/revoke",
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // JWT providers are an owner's change (outbound endpoints).
    let (_, v) = op.get("/api/v1/config").await;
    let cur = v["version"].as_i64().expect("version");
    let mut with_idp = v["document"].clone();
    with_idp["api_gateway"]["jwt_providers"] = json!([{"id": "idp",
        "issuer": "https://idp.test", "audiences": ["api"],
        "jwks_url": "https://idp.test/certs"}]);
    let (s, v) = op
        .put("/api/v1/config", json!({"document": with_idp, "base": cur}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    // Delete the consumer with its keys.
    let (s, v, _) = op
        .call(Method::DELETE, "/api/v1/api-gateway/consumers/acme", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = op.get("/api/v1/api-gateway/consumers").await;
    assert_eq!(v["consumers"], json!([]));

    // Every action is audited with key ids and never a secret.
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT actor, action, target, detail FROM audit WHERE action LIKE 'api_gateway.%' ORDER BY id",
    )
    .fetch_all(&env.state.store.pool)
    .await
    .expect("audit");
    let actions: Vec<(&str, &str)> = rows
        .iter()
        .map(|(actor, action, _, _)| (actor.as_str(), action.as_str()))
        .collect();
    assert_eq!(
        actions,
        [
            ("agv@example.com", "api_gateway.change_refused"),
            ("ago@example.com", "api_gateway.consumer_created"),
            ("ago@example.com", "api_gateway.change_refused"),
            ("ago@example.com", "api_gateway.key_issued"),
            ("ago@example.com", "api_gateway.key_issued"),
            ("ago@example.com", "api_gateway.key_rotated"),
            ("ago@example.com", "api_gateway.key_revoked"),
            ("ago@example.com", "api_gateway.consumer_updated"),
            ("ago@example.com", "api_gateway.change_conflict"),
            ("ago@example.com", "api_gateway.change_refused"),
            ("ago@example.com", "api_gateway.change_refused"),
            ("ago@example.com", "api_gateway.consumer_deleted"),
        ]
    );
    let all = sqlx::query_scalar::<_, String>("SELECT detail FROM audit")
        .fetch_all(&env.state.store.pool)
        .await
        .expect("audit")
        .join("\n");
    for k in [&key1, &key2, &narrow] {
        assert!(!all.contains(&k[21..]), "a secret reached the audit log");
    }
    assert!(rows[3].3.contains(&id1), "{:?}", rows[3]);
    assert!(rows[5].3.contains(&id2), "{:?}", rows[5]);
}

#[actix_web::test]
async fn quotas_rate_limits_and_analytics_through_the_panel() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    let mut d = doc("a.test");
    d["routes"][0]["middlewares"] = json!({"api_key": {}});
    d["api_gateway"] = json!({});
    let (s, v) = o
        .put("/api/v1/config", json!({"document": d, "base": v1}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let web = env.gw.listener_addr("web").await.expect("listener");
    let mut viewer = member(&env, "qv@example.com", Role::Viewer).await;
    viewer.me().await;
    let mut op = member(&env, "qo@example.com", Role::Operator).await;
    op.me().await;

    // A consumer with a quota and a rate limit, a key with its own quota.
    let (s, v) = op
        .post(
            "/api/v1/api-gateway/consumers",
            json!({"id": "acme", "name": "Acme", "quota": {"per_minute": 100},
                   "rate_limit": {"average": 100, "burst": 100}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["consumer"]["quota"]["per_minute"], 100, "{v}");
    let (s, v) = op
        .post(
            "/api/v1/api-gateway/consumers/acme/keys",
            json!({"quota": {"per_minute": 2}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let key = v["key"].as_str().expect("key").to_owned();
    let id = v["id"].as_str().expect("id").to_owned();
    assert_eq!(status_with_key(web, "a.test", &key).await, 502);
    assert_eq!(status_with_key(web, "a.test", &key).await, 502);
    assert_eq!(status_with_key(web, "a.test", &key).await, 429, "key quota");

    // Raise the key's quota; clear the consumer's rate limit with null.
    let (s, v, _) = op
        .call(
            Method::PATCH,
            &format!("/api/v1/api-gateway/consumers/acme/keys/{id}"),
            Some(json!({"quota": {"per_minute": 10}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(status_with_key(web, "a.test", &key).await, 502);
    let (s, v, _) = op
        .call(
            Method::PATCH,
            "/api/v1/api-gateway/consumers/acme",
            Some(json!({"rate_limit": null})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["consumer"]["rate_limit"].is_null(), "{v}");
    assert_eq!(v["consumer"]["quota"]["per_minute"], 100, "untouched");
    // Readers may not change quotas; a bad quota is refused.
    let (s, _, _) = viewer
        .call(
            Method::PATCH,
            "/api/v1/api-gateway/consumers/acme",
            Some(json!({"quota": null})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = op
        .call(
            Method::PATCH,
            "/api/v1/api-gateway/consumers/acme",
            Some(json!({"quota": {"per_minute": 0}})),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // Readers see usage, analytics and provider states.
    let (s, v) = viewer.get("/api/v1/api-gateway/quotas?consumer=acme").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let key_row = v["quotas"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["kind"] == "key")
        .expect("key row")
        .clone();
    assert_eq!(key_row["windows"][0]["limit"], 10, "{v}");
    let (s, v) = viewer
        .get("/api/v1/api-gateway/analytics?window=1h&consumer=acme")
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["totals"]["requests"], 4, "{v}");
    assert_eq!(v["totals"]["by_class"]["4xx"], 1, "{v}");
    let (s, v) = viewer.get("/api/v1/api-gateway/providers").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["oidc_clients"].is_array());
    let (s, _) = viewer.get("/api/v1/api-gateway/analytics?window=7d").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = viewer.get("/api/v1/api-gateway/analytics?limit=1000").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Audited.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit WHERE action LIKE 'api_gateway.%' ORDER BY id",
    )
    .fetch_all(&env.state.store.pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        [
            "api_gateway.consumer_created",
            "api_gateway.key_issued",
            "api_gateway.key_updated",
            "api_gateway.consumer_updated",
            "api_gateway.change_refused",
            "api_gateway.change_refused",
        ]
    );
}

/// A build without the AI Gateway: saving or checking a document that uses
/// it is refused with the one message, the account's view names the module
/// as not in this build, and its panel API is not served.
#[actix_web::test]
async fn a_build_without_the_ai_gateway_refuses_it_and_tells_the_panel() {
    const MSG: &str = "the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)";
    // Whichever crate's feature built it in.
    if ployrix_gateway_config::ModuleId::AiGateway.built() {
        return;
    }
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    let me = o.me().await;
    assert_eq!(
        me["not_in_build"],
        json!([{"id": "ai_gateway", "title": "AI Gateway", "navigation": [{"path": "/ai-gateway"}]}]),
        "{me}"
    );
    let (s, v) = o.get("/api/v1/modules").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ai = v["modules"]
        .as_array()
        .and_then(|l| l.iter().find(|m| m["id"] == "ai_gateway"))
        .expect("listed");
    assert_eq!(
        (&ai["compiled"], &ai["state"]),
        (&json!(false), &json!("not_compiled")),
        "{ai}"
    );

    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    let mut section = doc("a.test");
    section["ai_gateway"] = json!({
        "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}]
    });
    let mut route = doc("a.test");
    route["routes"][0]["action"] = json!({"type": "ai"});
    let mut switch = doc("a.test");
    switch["modules"] = json!({"ai_gateway": {"enabled": true}});
    for (d, path) in [
        (section, "ai_gateway"),
        (route, "routes[0].action"),
        (switch, "modules.ai_gateway.enabled"),
    ] {
        let (s, v) = o
            .put("/api/v1/config", json!({"document": d, "base": v1}))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {v}");
        assert!(v.to_string().contains(MSG), "{path}: {v}");
        let (s, v) = o.post("/api/v1/config/validate", d).await;
        assert_eq!(
            (s, v["valid"].as_bool()),
            (StatusCode::OK, Some(false)),
            "{v}"
        );
        assert_eq!(
            v["errors"],
            json!([{"path": path, "message": MSG}]),
            "{path}"
        );
    }
    // The module's switch in the panel.
    let (s, v) = o
        .put(
            "/api/v1/modules/ai_gateway",
            json!({"enabled": true, "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains(MSG), "{v}");
    // Nothing was saved, and the module's own API is not there.
    let (_, v) = o.get("/api/v1/config").await;
    assert_eq!(v["version"].as_i64(), Some(v1));
    let (s, _) = o.get("/api/v1/ai-gateway").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// The panel's AI Gateway API is there exactly when the panel accepts
/// documents that use the AI Gateway, however the build got the feature
/// (the gateway's feature alone turns it on for the configuration too):
/// never a panel that takes such a document and has no page for it.
#[actix_web::test]
async fn the_ai_gateway_api_is_served_exactly_when_its_documents_are_accepted() {
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let mut d = doc("a.test");
    d["modules"] = json!({"ai_gateway": {"enabled": true}});
    let (s, v) = o.post("/api/v1/config/validate", d).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let accepted = v["valid"].as_bool().expect("valid");
    assert_eq!(
        accepted,
        ployrix_gateway_config::ModuleId::AiGateway.built(),
        "{v}"
    );
    let (s, _) = o.get("/api/v1/ai-gateway").await;
    assert_eq!(
        s,
        if accepted {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }
    );
}

#[cfg(feature = "ai-gateway")]
#[actix_web::test]
async fn ai_gateway_settings_are_owner_guarded_validated_and_audited() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let (_, v) = o.get("/api/v1/config").await;
    let v1 = v["version"].as_i64().expect("v1");
    let mut d = doc("a.test");
    d["api_gateway"] = json!({"consumers": [{"id": "acme", "name": "Acme"}]});
    let (s, v) = o
        .put("/api/v1/config", json!({"document": d, "base": v1}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut viewer = member(&env, "aiv@example.com", Role::Viewer).await;
    viewer.me().await;
    let mut op = member(&env, "aio@example.com", Role::Operator).await;
    op.me().await;

    // Providers are the owner's.
    let provider = json!({"id": "local", "kind": "ollama", "base_url": "http://127.0.0.1:9/v1",
                          "allow_private_addresses": true});
    let (s, v) = op
        .put("/api/v1/ai-gateway/providers/local", provider.clone())
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = o
        .put("/api/v1/ai-gateway/providers/local", provider.clone())
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = o
        .put("/api/v1/ai-gateway/providers/other", provider.clone())
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // A plain-http endpoint without the private-address opt-in is refused
    // by the gateway's own rules.
    let mut public = provider.clone();
    public["allow_private_addresses"] = json!(false);
    let (s, v) = o.put("/api/v1/ai-gateway/providers/local", public).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    // Models, prices and budgets: config writers.
    let (s, v) = op
        .put(
            "/api/v1/ai-gateway/models/team/smart",
            json!({"name": "team/smart", "capabilities": ["chat", "streaming"],
                   "targets": [{"provider": "local", "model": "llama3.1:8b"}]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = op
        .put(
            "/api/v1/ai-gateway/pricing",
            json!({"provider": "local", "model": "llama3.1:8b",
                   "versions": [{"since": 0, "input": "0.10", "output": "0.40"}]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = op
        .put(
            "/api/v1/ai-gateway/budgets/acme-day",
            json!({"id": "acme-day", "scope": "consumer", "subject": "acme", "daily_spend": "2.50"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = op
        .put(
            "/api/v1/ai-gateway/budgets/ghost",
            json!({"id": "ghost", "scope": "consumer", "subject": "nobody", "daily_tokens": 5}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(
        env.gw
            .snapshot()
            .config
            .ai_gateway
            .as_ref()
            .map(|a| a.budgets.len()),
        Some(1),
        "the gateway runs it"
    );

    // Readers: the section, usage, budgets and provider state.
    let (s, v) = viewer.get("/api/v1/ai-gateway").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ai_gateway"]["models"][0]["name"], "team/smart");
    let (s, v) = viewer
        .get("/api/v1/ai-gateway/usage?window=7d&group_by=consumer")
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["window"].clone(), v["rows"].clone()),
        (json!("7d"), json!([]))
    );
    let (s, _) = viewer.get("/api/v1/ai-gateway/usage?window=1y").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = viewer.get("/api/v1/ai-gateway/budgets?consumer=acme").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["budgets"][0]["id"], "acme-day");
    assert_eq!(v["budgets"][0]["windows"][0]["spend_limit"], "2.50");
    let (s, v) = viewer.get("/api/v1/ai-gateway/providers/state").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["providers"][0]["id"], "local");

    // The connection test: config writers, free, audited.
    let (s, _) = viewer
        .post("/api/v1/ai-gateway/providers/local/test", json!({}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = op
        .post("/api/v1/ai-gateway/providers/local/test", json!({}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["ok"].clone(), v["billable"].clone()),
        (json!(false), json!(false))
    );

    // Deleting: a model in use by nothing goes; readers cannot.
    let (s, _, _) = viewer
        .call(Method::DELETE, "/api/v1/ai-gateway/models/team/smart", None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v, _) = op
        .call(Method::DELETE, "/api/v1/ai-gateway/budgets/acme-day", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit WHERE action LIKE 'ai_gateway.%' ORDER BY id")
            .fetch_all(&env.state.store.pool)
            .await
            .expect("audit");
    assert_eq!(
        actions,
        [
            "ai_gateway.change_refused",
            "ai_gateway.provider_created",
            "ai_gateway.change_refused",
            "ai_gateway.change_refused",
            "ai_gateway.model_created",
            "ai_gateway.pricing_created",
            "ai_gateway.budget_created",
            "ai_gateway.change_refused",
            "ai_gateway.provider_tested",
            "ai_gateway.change_refused",
            "ai_gateway.budget_deleted",
        ]
    );
}

#[cfg(feature = "ai-gateway")]
#[actix_web::test]
async fn ai_gateway_key_paths_and_endpoint_paths_are_the_owners() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let dir = tmpdir("ai-redact");
    let key = dir.join("provider.key");
    std::fs::write(&key, "sk-test-key\n").expect("key");
    let provider = json!({"id": "local", "kind": "openai_compatible",
                          "base_url": "http://127.0.0.1:9/secret/v1",
                          "api_key_file": key.to_string_lossy(),
                          "allow_private_addresses": true});
    let (s, v) = o.put("/api/v1/ai-gateway/providers/local", provider).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut viewer = member(&env, "air@example.com", Role::Viewer).await;
    viewer.me().await;
    let (s, v) = viewer.get("/api/v1/ai-gateway").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p = &v["ai_gateway"]["providers"][0];
    assert!(p.get("api_key_file").is_none(), "{p}");
    assert_eq!(p["api_key_file_set"], true);
    assert_eq!(p["base_url"], "http://127.0.0.1:9");
    assert!(!v.to_string().contains("provider.key"), "{v}");
    let (s, v) = viewer.get("/api/v1/ai-gateway/providers/state").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["providers"][0]["base_url"], "http://127.0.0.1:9");
    // The owner sees (and edits) the whole entry.
    let (_, v) = o.get("/api/v1/ai-gateway").await;
    assert_eq!(
        v["ai_gateway"]["providers"][0]["api_key_file"],
        key.to_string_lossy().as_ref()
    );
    let (_, v) = o.get("/api/v1/ai-gateway/providers/state").await;
    assert_eq!(
        v["providers"][0]["base_url"],
        "http://127.0.0.1:9/secret/v1"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stand-in for the WAF's Caddy admin API on a Unix socket: records
/// every `POST /load`, answers `GET /config/` with the last one, and
/// refuses loads while `refuse` is set.
struct FakeWaf {
    socket: PathBuf,
    loads: Arc<std::sync::Mutex<Vec<Value>>>,
    refuse: Arc<std::sync::atomic::AtomicBool>,
    /// Refuses (400) any configuration with this site.
    refuse_site: Arc<std::sync::Mutex<Option<String>>>,
    /// Answers loads with 500 (a module that fails to provision).
    fail: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(unix)]
async fn fake_waf() -> FakeWaf {
    use hyper::service::service_fn;
    let dir = tmpdir("waf");
    let socket = dir.join("admin.sock");
    let l = tokio::net::UnixListener::bind(&socket).expect("bind");
    let loads: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let refuse: Arc<std::sync::atomic::AtomicBool> = Arc::default();
    let refuse_site: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let fail: Arc<std::sync::atomic::AtomicBool> = Arc::default();
    let (lo, re, rs, fa) = (
        loads.clone(),
        refuse.clone(),
        refuse_site.clone(),
        fail.clone(),
    );
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            let (lo, re, rs, fa) = (lo.clone(), re.clone(), rs.clone(), fa.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let (lo, re, rs, fa) = (lo.clone(), re.clone(), rs.clone(), fa.clone());
                    async move {
                        assert_eq!(req.headers()["host"], "localhost");
                        let (code, body) = match (req.method().as_str(), req.uri().path()) {
                            ("POST", "/load") => {
                                let b = req.into_body().collect().await.expect("body").to_bytes();
                                let doc: Value = serde_json::from_slice(&b).expect("json");
                                let bad_site = rs
                                    .lock()
                                    .expect("lock")
                                    .as_ref()
                                    .is_some_and(|x| waf_sites(&doc).contains(x));
                                if fa.load(std::sync::atomic::Ordering::SeqCst) {
                                    (
                                        500,
                                        r#"{"error":"loading new config: provision http: waf"}"#
                                            .to_owned(),
                                    )
                                } else if re.load(std::sync::atomic::Ordering::SeqCst) || bad_site {
                                    (
                                        400,
                                        r#"{"error":"loading config: bad directive"}"#.to_owned(),
                                    )
                                } else {
                                    lo.lock().expect("lock").push(doc);
                                    (200, String::new())
                                }
                            }
                            ("GET", "/config/") => (
                                200,
                                lo.lock()
                                    .expect("lock")
                                    .last()
                                    .map_or("null".into(), Value::to_string),
                            ),
                            _ => (404, String::new()),
                        };
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(code)
                                .body(Full::new(Bytes::from(body)))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    FakeWaf {
        socket,
        loads,
        refuse,
        refuse_site,
        fail,
    }
}

/// The site ids (route ids) of a loaded WAF configuration.
fn waf_sites(v: &Value) -> Vec<String> {
    v["apps"]["http"]["servers"]["sites"]["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .filter_map(|r| r["match"][0]["header"]["X-Ployrix-Waf-Site"][0].as_str())
        .map(str::to_owned)
        .collect()
}

#[cfg(unix)]
#[actix_web::test]
async fn waf_policies_are_settings_changes_loaded_into_the_waf_around_each_apply() {
    use ployrix_gateway_admin::rbac::Role;
    use std::sync::atomic::Ordering;
    let fake = fake_waf().await;
    let log = tmpdir("waflog").join("waf.log");
    let control = Arc::new(
        ployrix_gateway_admin::waf::WafControl::new(ployrix_gateway_admin::waf::WafOptions {
            socket: fake.socket.clone(),
            log: Some(log.clone()),
            bind: "0.0.0.0".parse().expect("ip"),
            trusted_proxies: vec![("127.0.0.1".parse().expect("ip"), 32)],
        })
        .expect("control"),
    );
    let env = start_all(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        ployrix_gateway_admin::geoip::Updater::off(),
        Some(control.clone()),
    )
    .await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let mut op = member(&env, "wo@example.com", Role::Operator).await;
    op.me().await;
    let mut viewer = member(&env, "wv@example.com", Role::Viewer).await;
    viewer.me().await;

    // Readers see the status; nothing is protected yet.
    let (s, v) = viewer.get("/api/v1/waf").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["managed"], true, "{v}");
    assert_eq!(v["module_enabled"], true, "{v}");
    assert_eq!(v["engine"]["image"], "ployrix/waf:4.25.2-r1", "{v}");
    assert!(v["endpoint"].is_null(), "{v}");

    // Only Settings-level accounts change the firewall.
    let endpoint = json!({"endpoint": {"address": "127.0.0.1:18080"}});
    for b in [&mut op, &mut viewer] {
        let (s, _) = b.put("/api/v1/waf/endpoint", endpoint.clone()).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = b
            .put(
                "/api/v1/waf/policies/r",
                json!({"policy": {"mode": "block"}}),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = b.post("/api/v1/waf/sync", json!({})).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // A policy before the endpoint is refused by the document's rules.
    let (s, v) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "block"}}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("top-level waf section"),
        "{v}"
    );
    let (s, v) = o.put("/api/v1/waf/endpoint", endpoint.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Exclusions name rules of the pinned CRS, never its own control rules.
    for (rule, why) in [(1, "is not in OWASP CRS"), (949_110, "cannot be excluded")] {
        let (s, v) = o
            .put(
                "/api/v1/waf/policies/r",
                json!({"policy": {"mode": "block", "exclusions": [{"rule_id": rule}]}}),
            )
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains(why), "{v}");
    }

    // A blocking policy: the WAF gets the site before the gateway routes
    // to it, and the gateway compiles the hop.
    let before = fake.loads.lock().expect("lock").len();
    let (s, v) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "block", "exclusions": [
                {"rule_id": 942100, "path_prefix": "/api", "target": {"collection": "args", "name": "q"}}
            ]}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let loads = fake.loads.lock().expect("lock")[before..].to_vec();
    assert!(loads.len() >= 2, "before and after the push: {loads:?}");
    assert_eq!(
        waf_sites(&loads[0]),
        ["r"],
        "loaded before the gateway applied"
    );
    assert_eq!(waf_sites(loads.last().expect("load")), ["r"]);
    assert!(env.gw.snapshot().upstreams.contains_key("u~waf"));
    let (_, v) = viewer.get("/api/v1/waf").await;
    assert_eq!(v["sync"]["state"], "in_sync", "{v}");
    assert_eq!(v["sync"]["sites"], 1, "{v}");
    assert_eq!(v["routes"]["block"], 1, "{v}");
    let (_, v) = viewer.get("/api/v1/waf/policies").await;
    let r = &v["routes"][0];
    assert_eq!(r["route"], "r", "{v}");
    assert_eq!(r["policy"]["mode"], "block", "{v}");
    assert_eq!(r["effective"]["fail_mode"], "closed", "{v}");
    assert_eq!(r["effective"]["active"], true, "{v}");

    // A WAF that refuses its configuration stops the apply: the gateway
    // keeps blocking through the closed hop.
    fake.refuse.store(true, Ordering::SeqCst);
    let generation = env.gw.snapshot().generation;
    let (s, v) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "detect"}}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("the WAF refused its configuration"),
        "{v}"
    );
    assert_eq!(env.gw.snapshot().generation, generation, "nothing applied");
    assert!(env.gw.snapshot().upstreams.contains_key("u~waf"));
    let (_, v) = viewer.get("/api/v1/waf").await;
    assert_eq!(v["sync"]["state"], "refused", "{v}");
    fake.refuse.store(false, Ordering::SeqCst);

    // Removing the policy: the WAF keeps the site until the gateway stops
    // sending it, then drops it.
    let before = fake.loads.lock().expect("lock").len();
    let (s, v) = o
        .put("/api/v1/waf/policies/r", json!({"policy": null}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let loads = fake.loads.lock().expect("lock")[before..].to_vec();
    assert_eq!(
        waf_sites(&loads[0]),
        ["r"],
        "still known while the gateway sends it"
    );
    assert!(waf_sites(loads.last().expect("load")).is_empty());
    assert!(!env.gw.snapshot().upstreams.contains_key("u~waf"));

    // A stale base is a conflict.
    let (s, _) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "block"}, "base": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Re-sync loads again whatever the WAF runs.
    let before = fake.loads.lock().expect("lock").len();
    let (s, v) = o.post("/api/v1/waf/sync", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(fake.loads.lock().expect("lock").len(), before + 1);

    // Events: bounded, newest first, no query strings or matched data.
    let line = |tx: &str| {
        format!(
            "{}\n{}\n",
            r#"{"level":"error","ts":1796550293.48,"logger":"http.handlers.waf","msg":"[client \"203.0.113.9\"] Coraza: Warning. SQL Injection Attack Detected via libinjection [file \"x\"] [line \"1\"] [id \"942100\"] [rev \"\"] [msg \"SQL Injection Attack Detected via libinjection\"] [data \"Matched Data: s&sos found within ARGS:id: 1' OR '1'='1\"] [severity \"critical\"] [ver \"OWASP_CRS/4.25.2\"] [maturity \"0\"] [accuracy \"0\"] [hostname \"\"] [uri \"/a?id=1'%20OR%20'1'='1&key=s3cret\"] [unique_id \"TX\"]"}"#.replace("TX", tx),
            r#"{"level":"warn","ts":1796550293.49,"logger":"http.handlers.waf","msg":"[client \"203.0.113.9\"] Coraza: Warning. ployrix-waf site=r method=GET score=5 [file \"\"] [line \"1\"] [id \"9990\"] [rev \"\"] [msg \"ployrix-waf site=r method=GET score=5\"] [data \"\"] [severity \"unknown\"] [ver \"\"] [maturity \"0\"] [accuracy \"0\"] [hostname \"\"] [uri \"/a?id=1'%20OR%20'1'='1&key=s3cret\"] [unique_id \"TX\"]"}"#.replace("TX", tx),
        )
    };
    std::fs::write(&log, format!("{}{}", line("tx1"), line("tx2"))).expect("log");
    control.ingest();
    let (s, v) = viewer.get("/api/v1/waf/events?limit=1").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let events = v["events"].as_array().expect("events");
    assert_eq!(events.len(), 1, "{v}");
    let e = &events[0];
    assert_eq!(e["reference"], "tx2", "{v}");
    assert_eq!(e["route"], "r");
    // Who asked for what is for those who may watch requests.
    assert_eq!((&e["path"], &e["client_ip"]), (&Value::Null, &Value::Null));
    let (_, whole) = o.get("/api/v1/waf/events?limit=1").await;
    assert_eq!(whole["events"][0]["path"], "/a", "{whole}");
    assert_eq!(whole["events"][0]["client_ip"], "203.0.113.9");
    assert!(!whole.to_string().contains("s3cret"), "{whole}");
    assert_eq!(e["rules"][0]["id"], 942100, "{v}");
    assert_eq!(e["rules"][0]["target"], "ARGS:id", "{v}");
    let text = v.to_string();
    assert!(
        !text.contains("s3cret") && !text.contains("' OR") && !text.contains('?'),
        "{text}"
    );
    let (_, v) = viewer.get("/api/v1/waf/events?route=other").await;
    assert_eq!(v["events"], json!([]));
    let (s, _) = viewer.get("/api/v1/waf/events?route=a%20b").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = viewer.get("/api/v1/waf/events?limit=100000").await;
    assert_eq!(v["events"].as_array().map(Vec::len), Some(2));

    // Every change and refusal is audited.
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT action, target FROM audit WHERE action LIKE 'waf.%' ORDER BY id")
            .fetch_all(&env.state.store.pool)
            .await
            .expect("audit");
    let row = |a: &str, t: &str| (a.to_owned(), t.to_owned());
    assert_eq!(
        rows,
        vec![
            row("waf.change_refused", "waf"),
            row("waf.change_refused", "r"),
            row("waf.resync_refused", "waf"),
            row("waf.change_refused", "waf"),
            row("waf.change_refused", "r"),
            row("waf.resync_refused", "waf"),
            row("waf.change_refused", "r"),
            row("waf.endpoint_changed", "waf"),
            row("waf.change_refused", "r"),
            row("waf.change_refused", "r"),
            row("waf.policy_changed", "r"),
            row("waf.change_refused", "r"),
            row("waf.policy_changed", "r"),
            row("waf.change_conflict", "r"),
            row("waf.resynced", "waf"),
        ],
        "{rows:?}"
    );
}

/// The WAF's health listener while `up` is set; otherwise connections are
/// closed without an answer.
async fn waf_health_stub(up: Arc<std::sync::atomic::AtomicBool>) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let up = up.load(std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                if up {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    port
}

/// A WAF whose admin socket does not answer while its health listener
/// does serves an old configuration: the apply is refused (503) and the
/// version recorded as not applied. A WAF that is down as a whole does not
/// stop an apply; the answer says where the WAF stands.
#[cfg(unix)]
#[actix_web::test]
async fn an_apply_never_succeeds_while_the_waf_keeps_an_old_configuration() {
    use std::sync::atomic::Ordering;
    let up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let health = waf_health_stub(up.clone()).await;
    let control = Arc::new(
        ployrix_gateway_admin::waf::WafControl::new(ployrix_gateway_admin::waf::WafOptions {
            // Nothing listens here.
            socket: tmpdir("wafdead").join("admin.sock"),
            log: None,
            bind: "127.0.0.1".parse().expect("ip"),
            trusted_proxies: vec![("127.0.0.1".parse().expect("ip"), 32)],
        })
        .expect("control"),
    );
    let env = start_all(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        ployrix_gateway_admin::geoip::Updater::off(),
        Some(control.clone()),
    )
    .await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;

    // Down as a whole: applied; the answer says the WAF is unreachable.
    let (s, v) = o
        .put(
            "/api/v1/waf/endpoint",
            json!({"endpoint": {"address": "127.0.0.1:18080", "health_port": health}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["waf_sync"]["state"], "unreachable", "{v}");
    assert!(v.to_string().contains("admin.sock"), "{v}");

    // Where its socket is, is an owner's to know.
    let mut op = member(
        &env,
        "waf-op@example.com",
        ployrix_gateway_admin::rbac::Role::Operator,
    )
    .await;
    op.me().await;
    let (_, cur) = op.get("/api/v1/config").await;
    let mut d = cur["document"].clone();
    d["routes"][0]["hosts"] = json!(["changed.test"]);
    let sent = json!({"document": d, "base": cur["version"]});
    let (s, v) = op.put("/api/v1/config", sent).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["waf_sync"]["state"], "unreachable", "{v}");
    assert!(!v.to_string().contains("admin.sock"), "{v}");

    // Its data plane up, its admin API silent: refused, nothing applied.
    up.store(true, Ordering::SeqCst);
    let generation = env.gw.snapshot().generation;
    // A dry run finds the silent admin API as the apply does.
    let (_, cur) = o.get("/api/v1/config").await;
    let (s, dry) = o
        .put(
            "/api/v1/config",
            json!({"document": cur["document"], "base": cur["version"], "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{dry}");
    assert!(
        dry["error"]
            .as_str()
            .unwrap_or("")
            .contains("running but its admin API does not answer"),
        "{dry}"
    );
    let (s, v) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "block"}}),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("running but its admin API does not answer"),
        "{v}"
    );
    assert_eq!(env.gw.snapshot().generation, generation, "nothing applied");
    assert!(!env.gw.snapshot().upstreams.contains_key("u~waf"));
    let (applied, error): (i64, Option<String>) =
        sqlx::query_as("SELECT applied, error FROM config_versions ORDER BY id DESC LIMIT 1")
            .fetch_one(&env.state.store.pool)
            .await
            .expect("version");
    assert_eq!(applied, 0);
    assert!(error.unwrap_or_default().contains("admin API"));
    let detail: String = sqlx::query_scalar(
        "SELECT detail FROM audit WHERE action = 'config.apply_failed' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&env.state.store.pool)
    .await
    .expect("audit");
    let detail: Value = serde_json::from_str(&detail).expect("detail");
    assert_eq!(detail["waf_sync"]["state"], "unreachable", "{detail}");
    let detail: String = sqlx::query_scalar(
        "SELECT detail FROM audit WHERE action = 'config.apply' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&env.state.store.pool)
    .await
    .expect("audit");
    assert!(detail.contains("waf_sync"), "{detail}");

    // The route parameter is checked before it is used or audited.
    for bad in ["a%0Ab", "R", &"a".repeat(300)] {
        let (s, v) = o
            .put(
                &format!("/api/v1/waf/policies/{bad}"),
                json!({"policy": {"mode": "block"}}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
        assert!(!v.to_string().contains("aaaa"), "{v}");
    }
    let targets: Vec<String> = sqlx::query_scalar(
        "SELECT target FROM audit WHERE action = 'waf.change_refused' ORDER BY id",
    )
    .fetch_all(&env.state.store.pool)
    .await
    .expect("audit");
    assert!(
        targets.iter().all(|t| !t.contains('\n') && t.len() < 64),
        "{targets:?}"
    );
    assert_eq!(
        targets
            .iter()
            .filter(|t| *t == "(invalid route id)")
            .count(),
        3,
        "{targets:?}"
    );
}

/// A dry run probes only the running document's WAF health listener: an
/// address and port in the submitted document are never connected to (a
/// one-bit probe of internal ports otherwise), the answer names
/// `waf_health` as not checked, and every dry run is in the audit log.
#[cfg(unix)]
#[actix_web::test]
async fn a_dry_run_never_probes_a_submitted_waf_endpoint_and_is_audited() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let up = Arc::new(AtomicBool::new(false));
    let health = waf_health_stub(up.clone()).await;
    // A listener that answers 200 to anyone and counts who connects.
    let probed = Arc::new(AtomicUsize::new(0));
    let other = {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        let probed = probed.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                probed.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });
        port
    };
    let control = Arc::new(
        ployrix_gateway_admin::waf::WafControl::new(ployrix_gateway_admin::waf::WafOptions {
            // Nothing listens here: the admin API is down.
            socket: tmpdir("wafprobe").join("admin.sock"),
            log: None,
            bind: "127.0.0.1".parse().expect("ip"),
            trusted_proxies: vec![("127.0.0.1".parse().expect("ip"), 32)],
        })
        .expect("control"),
    );
    let env = start_all(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        ployrix_gateway_admin::geoip::Updater::off(),
        Some(control.clone()),
    )
    .await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let (s, v) = o
        .put(
            "/api/v1/waf/endpoint",
            json!({"endpoint": {"address": "127.0.0.1:18080", "health_port": health}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (_, cur) = o.get("/api/v1/config").await;
    let mut doc = cur["document"].clone();
    doc["waf"]["health_port"] = json!(other);
    let (s, dry) = o
        .put(
            "/api/v1/config",
            json!({"document": doc, "base": cur["version"], "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{dry}");
    assert_eq!(
        probed.load(Ordering::SeqCst),
        0,
        "the submitted port was probed"
    );
    assert!(
        dry["not_checked"]
            .as_array()
            .is_some_and(|a| a.contains(&json!("waf_health"))),
        "{dry}"
    );

    // The running endpoint is still probed: its data plane up while the
    // admin API is silent is a stale WAF, as the apply finds it.
    up.store(true, Ordering::SeqCst);
    let (s, dry) = o
        .put(
            "/api/v1/config",
            json!({"document": cur["document"], "base": cur["version"], "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{dry}");

    let rows: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM audit WHERE action = 'config.dry_run' ORDER BY id")
            .fetch_all(&env.state.store.pool)
            .await
            .expect("audit");
    let rows: Vec<Value> = rows
        .iter()
        .map(|d| serde_json::from_str(d).expect("detail"))
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["ok"], json!(true), "{rows:?}");
    assert!(rows[0]["not_checked"].to_string().contains("waf_health"));
    assert_eq!(
        (&rows[1]["ok"], &rows[1]["status"]),
        (&json!(false), &json!(503)),
        "{rows:?}"
    );
    assert_eq!(probed.load(Ordering::SeqCst), 0);
}

/// A site of the running document that the WAF now refuses does not block
/// the apply that removes it.
#[cfg(unix)]
#[actix_web::test]
async fn a_running_site_the_waf_refuses_does_not_block_its_removal() {
    let fake = fake_waf().await;
    let control = Arc::new(
        ployrix_gateway_admin::waf::WafControl::new(ployrix_gateway_admin::waf::WafOptions {
            socket: fake.socket.clone(),
            log: None,
            bind: "127.0.0.1".parse().expect("ip"),
            trusted_proxies: vec![("127.0.0.1".parse().expect("ip"), 32)],
        })
        .expect("control"),
    );
    let env = start_all(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        ployrix_gateway_admin::geoip::Updater::off(),
        Some(control.clone()),
    )
    .await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let (s, v) = o
        .put(
            "/api/v1/waf/endpoint",
            json!({"endpoint": {"address": "127.0.0.1:18080"}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "block"}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["waf_sync"]["state"], "in_sync", "{v}");
    assert_eq!(v["waf_sync"]["sites"], 1, "{v}");

    // A 500 from Caddy is a refusal too: it did not load the configuration.
    fake.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let generation = env.gw.snapshot().generation;
    let (s, v) = o
        .put(
            "/api/v1/waf/policies/r",
            json!({"policy": {"mode": "detect"}}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"].as_str().unwrap_or("").contains("HTTP 500"),
        "{v}"
    );
    assert_eq!(env.gw.snapshot().generation, generation, "nothing applied");
    fake.fail.store(false, std::sync::atomic::Ordering::SeqCst);

    // After an image update, say, the WAF refuses site r.
    *fake.refuse_site.lock().expect("lock") = Some("r".into());
    let (s, v) = o
        .put("/api/v1/waf/policies/r", json!({"policy": null}))
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the change that removes r goes through: {v}"
    );
    assert_eq!(v["waf_sync"]["state"], "in_sync", "{v}");
    assert!(!env.gw.snapshot().upstreams.contains_key("u~waf"));
    let last = fake
        .loads
        .lock()
        .expect("lock")
        .last()
        .cloned()
        .expect("load");
    assert!(waf_sites(&last).is_empty(), "{last}");

    // The general editor answers with the WAF's state too.
    let (_, cur) = o.get("/api/v1/config").await;
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": cur["document"], "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["waf_sync"]["state"], "in_sync", "{v}");
}

#[actix_web::test]
async fn doctor_preview_apply_conflict_and_rollback() {
    let env = start().await;
    let (mut owner, _, _) = owner(&env).await;
    let (_, initial) = owner.get("/api/v1/config").await;
    let mut document = doc("a.test");
    document["upstreams"][0]["timeouts"] = json!({"response_body_idle_ms":0});
    let (status, v) = owner
        .put(
            "/api/v1/config",
            json!({"base":initial["version"],"document":document,"note":"idle disabled"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let base = v["version"].as_i64().expect("base");
    let mut reader = member(
        &env,
        "doctor-view@example.com",
        ployrix_gateway_admin::rbac::Role::Viewer,
    )
    .await;
    let (status, res) = reader.post("/api/v1/doctor/run", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["version"], base);
    assert_eq!(
        reader
            .post("/api/v1/doctor/run", json!({"domain":"unconfigured.test"}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    // Where files and the admin API are is for owners.
    let data = env.state.store.dir().display().to_string();
    let admin_api = env.state.gateway.addr().to_string();
    let (_, whole) = owner.post("/api/v1/doctor/run", json!({})).await;
    for (who, v, shown) in [("owner", &whole, true), ("viewer", &res, false)] {
        let all = v["report"]["findings"].as_array().expect("findings");
        for place in [&data, &admin_api] {
            let with = all.iter().filter(|f| f.to_string().contains(place));
            let with: Vec<_> = with.collect();
            assert_eq!(!with.is_empty(), shown, "{who}: {place}: {with:?}");
            let anywhere = v["report"].to_string().contains(place);
            assert_eq!(
                anywhere, shown,
                "{who}: {place}: {}",
                v["report"]["sources"]
            );
        }
    }
    let finding = res["report"]["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["id"] == "CFG-008" && f["auto_fix"] == true)
        .expect("timeout");
    let mut request = json!({"base":base,"id":finding["id"],"subject":finding["subject"]});
    let preview = "/api/v1/doctor/preview";
    let apply = "/api/v1/doctor/apply";
    assert_eq!(
        reader.post(preview, request.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let (_, before) = owner.get("/api/v1/config/versions").await;
    let (status, p) = owner.post(preview, request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(p["plan"]["edits"][0]["before"], 0);
    assert_eq!(owner.get("/api/v1/config/versions").await.1, before);
    request["digest"] = p["digest"].clone();
    assert_eq!(
        owner.post(apply, request.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    request["confirm"] = json!(true);
    let mut bad = request.clone();
    bad["digest"] = json!("mismatch");
    assert_eq!(owner.post(apply, bad).await.0, StatusCode::CONFLICT);
    assert_eq!(
        reader.post(apply, request.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let csrf = owner.csrf.take();
    assert_eq!(
        owner.post(apply, request.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    owner.csrf = csrf;
    let (status, applied) = owner.post(apply, request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(owner.post(apply, request).await.0, StatusCode::CONFLICT);
    let (_, changed) = owner.get("/api/v1/config").await;
    assert_eq!(
        changed["document"]["upstreams"][0]["timeouts"]["response_body_idle_ms"],
        p["plan"]["edits"][0]["after"]
    );
    let (status, v) = owner
        .post(
            &format!("/api/v1/config/versions/{base}/rollback"),
            json!({"base":applied["version"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        owner.get("/api/v1/config").await.1["document"]["upstreams"][0]["timeouts"]["response_body_idle_ms"],
        0
    );
    let (_, audit) = owner.get("/api/v1/audit").await;
    assert!(audit.to_string().contains("Doctor CFG-008"));
}

#[path = "api/health.rs"]
mod health;

#[path = "api/alerts.rs"]
mod alerts_e2e;
#[path = "api/apply.rs"]
mod apply_e2e;
#[path = "api/certs.rs"]
mod certs_e2e;
#[path = "api/cli.rs"]
mod cli_e2e;
#[path = "api/client.rs"]
mod client_e2e;
#[path = "api/containers.rs"]
mod containers_e2e;
#[path = "api/content.rs"]
mod content_e2e;
#[path = "api/domain_remove.rs"]
mod domain_remove_e2e;
#[path = "api/folders.rs"]
mod folders_e2e;
#[path = "api/host_users.rs"]
mod host_users_e2e;
#[path = "api/inspect.rs"]
mod inspect_e2e;
#[path = "api/middleware_sets.rs"]
mod middleware_sets_e2e;
#[path = "api/migrate.rs"]
mod migrate_e2e;
#[path = "api/nodes.rs"]
mod nodes_e2e;
#[path = "api/pages.rs"]
mod pages_e2e;
#[path = "api/plans.rs"]
mod plans_e2e;
#[path = "api/posture.rs"]
mod posture_e2e;
#[path = "api/presets.rs"]
mod presets_e2e;
#[path = "api/rollout.rs"]
mod rollout_e2e;
#[path = "api/shared_usage.rs"]
mod shared_usage_e2e;
#[path = "api/sites.rs"]
mod sites_e2e;
#[path = "api/traffic.rs"]
mod traffic_e2e;
#[path = "api/unavailable.rs"]
mod unavailable_e2e;

#[actix_web::test]
async fn the_terminal_account_is_reserved_and_acts_nowhere_but_on_roots_socket() {
    use ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    // Nobody can be given the address, in any spelling.
    for email in [TERMINAL_ACCOUNT, "Terminal@Ployrix-Gateway.local"] {
        let (s, v) = b
            .post(
                "/api/v1/users",
                json!({"email": email, "password": "a long and unusual passphrase", "role": "viewer"}),
            )
            .await;
        assert!(s.is_client_error(), "{email}: {s} {v}");
    }
    let store = &env.state.store;
    let u = store.ensure_terminal_account().await.expect("account");
    assert!(u.mfa_enabled);

    // A token of the account, left in the store: refused over TCP.
    let (token, _) = store
        .api_token_create(
            &u,
            "terminal",
            &[ployrix_gateway_admin::rbac::Permission::Read],
            None,
        )
        .await
        .expect("token");
    let mut t = Browser::new(env.addr);
    t.bearer = Some(token);
    for path in ["/api/v1/config", "/api/v1/auth/me", "/api/v1/users"] {
        let (s, v) = t.get(path).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: {v}");
        assert!(v.to_string().contains("root's socket"), "{path}: {v}");
    }

    // A session of the account, left in the store (second factor passed):
    // refused as well, for reading and for writing.
    let (cookie, csrf) = store
        .session_create(u.id, true, "127.0.0.1", "a browser")
        .await
        .expect("session");
    let mut c = Browser::new(env.addr);
    c.cookie = Some(format!("pgw_session={cookie}"));
    c.csrf = Some(csrf);
    for path in ["/api/v1/config", "/api/v1/auth/me"] {
        let (s, v) = c.get(path).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: {v}");
    }
    let (s, v) = c
        .post(
            "/api/v1/tokens",
            json!({"name": "x", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // The same token of a person's account works: the refusal is the
    // account's, not the listener's.
    let (s, _) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK);

    // A password set behind the panel's back signs nobody in.
    store
        .set_password(&u, "a password someone set by hand")
        .await
        .expect("set");
    let mut p = Browser::new(env.addr);
    let (s, _) = p
        .post(
            "/api/v1/auth/login",
            json!({"email": TERMINAL_ACCOUNT, "password": "a password someone set by hand"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Ensuring it again keeps the same account.
    assert_eq!(
        store.ensure_terminal_account().await.expect("again").id,
        u.id
    );
}

/// How many sessions, passkeys, reset links and API tokens the account
/// has, in that order.
async fn belongings(store: &Store, user: i64) -> [i64; 4] {
    let mut n = [0; 4];
    for (i, count) in [
        "SELECT COUNT(*) FROM sessions WHERE user_id = ?",
        "SELECT COUNT(*) FROM passkeys WHERE user_id = ?",
        "SELECT COUNT(*) FROM reset_tokens WHERE user_id = ?",
        "SELECT COUNT(*) FROM api_tokens WHERE user_id = ?",
    ]
    .into_iter()
    .enumerate()
    {
        n[i] = sqlx::query_scalar(count)
            .bind(user)
            .fetch_one(&store.pool)
            .await
            .expect("count");
    }
    n
}

#[actix_web::test]
async fn an_account_at_the_reserved_address_becomes_the_terminal_account() {
    use ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT;
    use ployrix_gateway_admin::rbac::{Permission, Role};
    let env = start().await;
    let (_b, _, _) = owner(&env).await;
    let store = &env.state.store;
    // A person's account that holds the address (made before it was
    // reserved): a viewer, disabled, with everything an account can have.
    let old = store
        .create_user(
            "earlier@example.com",
            "a quite unusual pass phrase 417",
            Role::Viewer,
        )
        .await
        .expect("user");
    sqlx::query("UPDATE users SET email = ?, disabled = 1 WHERE id = ?")
        .bind(TERMINAL_ACCOUNT)
        .bind(old.id)
        .execute(&store.pool)
        .await
        .expect("rename");
    let (session, _) = store
        .session_create(old.id, true, "127.0.0.1", "a browser")
        .await
        .expect("session");
    let (token, _) = store
        .api_token_create(&old, "left over", &[Permission::Read], None)
        .await
        .expect("token");
    store.reset_create(old.id).await.expect("reset link");
    sqlx::query(
        "INSERT INTO passkeys (user_id, cred_id, name, credential, created_at) VALUES (?, 'c', 'key', '{}', 0)",
    )
    .bind(old.id)
    .execute(&store.pool)
    .await
    .expect("passkey");
    let hash_of = || async {
        sqlx::query_scalar::<_, String>("SELECT password_hash FROM users WHERE id = ?")
            .bind(old.id)
            .fetch_one(&store.pool)
            .await
            .expect("hash")
    };
    let before = hash_of().await;
    assert_eq!(belongings(store, old.id).await, [1; 4]);

    let u = store.ensure_terminal_account().await.expect("ensure");
    assert_eq!(u.id, old.id);
    assert_eq!(u.role, Role::Owner);
    assert!(!u.disabled);
    assert!(u.mfa_enabled);
    let after = hash_of().await;
    assert_ne!(before, after, "the password someone knew is gone");
    assert!(
        !ployrix_security::verify_password("a quite unusual pass phrase 417", &after),
        "the old password no longer matches"
    );
    assert_eq!(belongings(store, u.id).await, [0; 4]);
    assert!(store.session(&session).await.expect("q").is_none());
    assert!(store.api_token(&token).await.expect("q").is_none());
}

#[actix_web::test]
async fn the_terminal_account_is_not_managed_like_a_persons_account() {
    use ployrix_gateway_admin::rbac::Role;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let store = &env.state.store;
    let u = store.ensure_terminal_account().await.expect("account");
    let path = format!("/api/v1/users/{}", u.id);
    for (method, path, body) in [
        (Method::PATCH, path.clone(), Some(json!({"role": "viewer"}))),
        (Method::PATCH, path.clone(), Some(json!({"disabled": true}))),
        (
            Method::PATCH,
            path.clone(),
            Some(json!({"reset_mfa": true})),
        ),
        (Method::DELETE, path.clone(), None),
        (
            Method::POST,
            format!("{path}/sessions/revoke"),
            Some(json!({})),
        ),
    ] {
        let (s, v, _) = b.call(method.clone(), &path, body.clone()).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path} {body:?}: {v}");
        assert!(
            v.to_string().contains("installer repair"),
            "{method} {path}: {v}"
        );
    }
    // Nothing of it changed.
    let now = store.user(u.id).await.expect("q").expect("still there");
    assert_eq!(now.role, Role::Owner);
    assert!(!now.disabled && now.mfa_enabled);
    // No reset link is made for it either.
    assert_eq!(belongings(store, u.id).await, [0; 4]);
}

/// This process's uid, as the kernel gives it to the socket's peer check.
#[cfg(unix)]
fn my_uid(dir: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    let f = dir.join("uid-probe");
    std::fs::write(&f, b"").expect("probe");
    std::fs::metadata(&f).expect("meta").uid()
}

#[cfg(unix)]
#[actix_web::test]
async fn roots_socket_admits_only_the_kernel_checked_uid_and_needs_no_token() {
    use ployrix_gateway_admin::client::{Client, Target};
    use ployrix_gateway_admin::web::RootSocket;
    use zeroize::Zeroizing;
    let dir = tmpdir("root-socket");
    // Socket paths are short on macOS: keep it near the root of /tmp.
    let path = std::path::PathBuf::from(format!("/tmp/pgw-root-{}.sock", std::process::id()));
    let uid = my_uid(&dir);
    let p = path.clone();
    let env = start_full("127.0.0.1", move |panel| {
        panel.root_socket = Some(RootSocket { path: p, uid });
        // A network allow-list (here: the test's own browser) does not
        // apply to root's socket, which has no address to match.
        panel.allow = vec![("127.0.0.1".parse().expect("ip"), 32)];
    })
    .await;
    // The person who signs in to read the audit log (first: setup needs
    // an empty user table).
    let (mut b, _, _) = owner(&env).await;
    env.state
        .store
        .ensure_terminal_account()
        .await
        .expect("account");
    let root = Client::new(&Target {
        url: format!("unix:{}", path.display()),
        token: Zeroizing::new(String::new()),
        ca_file: None,
    })
    .expect("client");

    // Reads and writes as the terminal account, without any credential.
    let me = root
        .ok(http::Method::GET, "/api/v1/auth/me", None)
        .await
        .expect("me");
    assert_eq!(
        me["user"]["email"],
        ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT
    );
    let cfg = root
        .ok(http::Method::GET, "/api/v1/config", None)
        .await
        .expect("config");
    let mut doc = cfg["document"].clone();
    doc["revision"] = json!("from-root");
    root.ok(
        http::Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": doc, "base": cfg["version"], "note": "root"})),
    )
    .await
    .expect("apply");
    // Audited as root (the socket decides that, not a header).
    let (_, log) = b.get("/api/v1/audit?limit=20").await;
    let row = log
        .as_array()
        .or_else(|| log["entries"].as_array())
        .and_then(|rows| {
            rows.iter()
                .find(|r| r["actor"].as_str().is_some_and(|a| a.ends_with("(root)")))
                .cloned()
        })
        .unwrap_or_else(|| panic!("no root entry: {log}"));
    assert_eq!(
        row["actor"],
        format!(
            "{} (root)",
            ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT
        ),
        "{row}"
    );

    // What needs a person signed in stays out of reach.
    let e = root
        .ok(
            http::Method::POST,
            "/api/v1/tokens",
            Some(&json!({"name": "x", "scopes": ["read"], "days": 1})),
        )
        .await
        .expect_err("refused");
    assert_eq!(e.status(), Some(403), "{e}");

    // Another uid on the same socket gets nothing.
    let other = std::path::PathBuf::from(format!("/tmp/pgw-other-{}.sock", std::process::id()));
    let o = other.clone();
    let env2 = start_full("127.0.0.1", move |panel| {
        panel.root_socket = Some(RootSocket {
            path: o,
            uid: uid.wrapping_add(1),
        });
    })
    .await;
    env2.state
        .store
        .ensure_terminal_account()
        .await
        .expect("account");
    let stranger = Client::new(&Target {
        url: format!("unix:{}", other.display()),
        token: Zeroizing::new(String::new()),
        ca_file: None,
    })
    .expect("client");
    for path in ["/api/v1/config", "/api/v1/health", "/api/v1/auth/me"] {
        let e = stranger
            .ok(http::Method::GET, path, None)
            .await
            .expect_err("refused");
        assert_eq!(e.status(), Some(403), "{path}: {e}");
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&other);
}

/// Applying the current document again records no version but still sends
/// it to the WAF and the gateway, so a WAF or gateway that drifted is
/// brought back; a dry run sends nothing and names what it cannot check.
#[cfg(unix)]
#[actix_web::test]
async fn an_apply_without_changes_still_resyncs_the_waf_and_the_gateway() {
    let fake = fake_waf().await;
    let control = Arc::new(
        ployrix_gateway_admin::waf::WafControl::new(ployrix_gateway_admin::waf::WafOptions {
            socket: fake.socket.clone(),
            log: None,
            bind: "127.0.0.1".parse().expect("ip"),
            trusted_proxies: vec![("127.0.0.1".parse().expect("ip"), 32)],
        })
        .expect("control"),
    );
    let env = start_all(
        "127.0.0.1",
        |_| {},
        ployrix_gateway_admin::breached::Breach::off(),
        None,
        ployrix_gateway_admin::geoip::Updater::off(),
        Some(control.clone()),
    )
    .await;
    let (mut o, _, _) = owner(&env).await;
    o.me().await;
    let (_, cur) = o.get("/api/v1/config").await;
    let v1 = cur["version"].as_i64().expect("v1");
    let versions = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM config_versions")
            .fetch_one(&env.state.store.pool)
            .await
            .expect("count")
    };
    let rows = versions().await;
    let loads = fake.loads.lock().expect("lock").len();
    let generation = env.gw.snapshot().generation;

    let (s, dry) = o
        .put(
            "/api/v1/config",
            json!({"document": cur["document"], "base": v1, "dry_run": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{dry}");
    assert_eq!(
        dry["not_checked"],
        json!(["gateway_activation", "waf_load"]),
        "{dry}"
    );
    assert_eq!(
        fake.loads.lock().expect("lock").len(),
        loads,
        "a dry run loads nothing"
    );
    assert_eq!(
        env.gw.snapshot().generation,
        generation,
        "nor applies anything"
    );

    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": cur["document"], "base": v1}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["version"].as_i64(), &v["unchanged"]),
        (Some(v1), &json!(true))
    );
    assert_eq!(versions().await, rows, "no version recorded");
    assert!(
        fake.loads.lock().expect("lock").len() > loads,
        "the WAF got the running document again"
    );
    assert!(
        env.gw.snapshot().generation > generation,
        "the gateway got the running document again"
    );
    assert_eq!(v["waf_sync"]["state"], "in_sync", "{v}");
    let (_, after) = o.get("/api/v1/config").await;
    assert_eq!(after["version"].as_i64(), Some(v1));
}
