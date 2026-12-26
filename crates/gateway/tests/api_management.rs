//! The API Gateway module's second part through the real proxy: quotas (windows,
//! 429 with `Retry-After` and `RateLimit` headers, per-key and per-route
//! quotas, counters kept across a reapply and a restart), rate limits by
//! consumer against by address, analytics, token introspection (RFC 7662),
//! OIDC discovery, and the browser OpenID Connect login (state, nonce,
//! PKCE, cookie flags, tampered cookies, return paths, logout).

#![cfg(feature = "api-gateway")]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use ployrix_gateway::api_gateway::analytics::{Query, Window};
use ring::rand::SystemRandom;
use ring::signature::{self, RsaKeyPair};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Keys of consumer `acme` (A, B) and `beta` (C).
const KEY_A: &str =
    "pgk_0123456789abcdef_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const KEY_B: &str =
    "pgk_1111111111111111_ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const KEY_C: &str =
    "pgk_2222222222222222_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CLIENT_SECRET: &str = "test-client-secret";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn hash(key: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    let hex: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

fn key_entry(key: &str, extra: Value) -> Value {
    let mut v = json!({"id": &key[4..20], "hash": hash(key), "scopes": ["orders:read"]});
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    v
}

fn route(id: &str, host: &str, middlewares: Value) -> Value {
    json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": [host],
           "middlewares": middlewares, "action": {"type": "forward", "upstream": "u"}})
}

fn api_doc(upstream: SocketAddr, consumers: Value, routes: Vec<Value>, extra: Value) -> Value {
    let mut section = json!({"consumers": consumers});
    if let (Some(o), Some(e)) = (section.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": upstream.to_string()}]}],
        "routes": routes,
        "api_gateway": section,
    })
}

async fn send(c: &HttpClient, host: &str, path: &str, key: &str) -> (StatusCode, http::HeaderMap) {
    let auth = format!("Bearer {key}");
    let (code, _, h) = c
        .send(
            host,
            http::Method::GET,
            path,
            Bytes::new(),
            &[("authorization", auth.as_str())],
        )
        .await;
    (code, h)
}

fn quota_consumers() -> Value {
    json!([
        {"id": "acme", "name": "Acme", "quota": {"per_minute": 3, "per_day": 1000},
         "api_keys": [key_entry(KEY_A, json!({})),
                      key_entry(KEY_B, json!({"quota": {"per_minute": 1}}))]},
        {"id": "beta", "name": "Beta",
         "api_keys": [key_entry(KEY_C, json!({}))]}
    ])
}

fn quota_routes() -> Vec<Value> {
    vec![
        route("orders", "orders.test", json!({"api_key": {}})),
        route(
            "search",
            "search.test",
            json!({"api_key": {}, "quota": {"per_minute": 1}}),
        ),
        route("health", "health.test", json!({"api_key": {}, "quota": {}})),
        route("plain", "plain.test", json!({})),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quotas_refuse_with_headers_and_survive_a_reapply() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    let cfg = api_doc(up.addr, quota_consumers(), quota_routes(), json!({}));
    gw.apply(config(cfg.clone())).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));

    // Three requests a minute for acme; each answer names the policies and
    // what is left of the tightest.
    for left in [2, 1, 0] {
        let (code, h) = send(&c, "orders.test", "/", KEY_A).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            h["ratelimit-policy"], "\"minute\";q=3;w=60, \"day\";q=1000;w=86400",
            "{h:?}"
        );
        let current = h["ratelimit"].to_str().expect("ascii");
        assert!(
            current.starts_with(&format!("\"minute\";r={left};t=")),
            "{current}"
        );
    }
    let (code, h) = send(&c, "orders.test", "/", KEY_A).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = h["retry-after"]
        .to_str()
        .expect("test value")
        .parse()
        .expect("test value");
    assert!((1..=60).contains(&retry), "{retry}");
    assert!(
        h["ratelimit"]
            .to_str()
            .expect("test value")
            .starts_with("\"minute\";r=0;t=")
    );
    assert_eq!(
        up.hits.load(Ordering::SeqCst),
        3,
        "refused before the upstream"
    );

    // A route quota counts per caller instead of the consumer's; an empty
    // one exempts the route.
    assert_eq!(send(&c, "search.test", "/", KEY_A).await.0, StatusCode::OK);
    assert_eq!(
        send(&c, "search.test", "/", KEY_A).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    for _ in 0..5 {
        let (code, h) = send(&c, "health.test", "/", KEY_A).await;
        assert_eq!(code, StatusCode::OK);
        assert!(h.get("ratelimit").is_none());
    }
    // Another consumer is not affected.
    assert_eq!(send(&c, "orders.test", "/", KEY_C).await.0, StatusCode::OK);

    // The counters survive a reapply of a changed document.
    let mut changed = cfg.clone();
    changed["routes"][3]["hosts"] = json!(["plain2.test"]);
    gw.apply(config(changed)).await.expect("reapply");
    assert_eq!(
        send(&c, "orders.test", "/", KEY_A).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "a reapply does not reset quotas"
    );

    // Prometheus counts refusals by route and reason, without consumers.
    let text = gw.metrics().encode();
    assert!(
        text.contains("gateway_api_refusals_total{route=\"orders\",reason=\"quota_exceeded\"} 2"),
        "{text}"
    );
    assert!(!text.contains("gateway_api_consumer_requests_total"));

    // The admin view of quotas.
    let report = gw
        .api_shared()
        .quota_report(&gw.snapshot().config, Some("acme"));
    let rows = report["quotas"].as_array().expect("rows");
    let consumer = rows.iter().find(|r| r["kind"] == "consumer").expect("row");
    assert_eq!(consumer["windows"][0]["used"], 3, "{report}");
    assert_eq!(consumer["windows"][0]["remaining"], 0);
    assert!(rows.iter().any(|r| r["kind"] == "key"), "{report}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_quota_applies_besides_its_consumers() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(api_doc(
        up.addr,
        quota_consumers(),
        quota_routes(),
        json!({}),
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    assert_eq!(send(&c, "orders.test", "/", KEY_B).await.0, StatusCode::OK);
    let (code, h) = send(&c, "orders.test", "/", KEY_B).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS, "the key's own quota");
    assert!(h.contains_key("retry-after"));
    // The refused request was not counted against the consumer: key A
    // still has two of acme's three.
    assert_eq!(send(&c, "orders.test", "/", KEY_A).await.0, StatusCode::OK);
    assert_eq!(send(&c, "orders.test", "/", KEY_A).await.0, StatusCode::OK);
    assert_eq!(
        send(&c, "orders.test", "/", KEY_A).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn day_and_month_quotas_survive_a_restart() {
    let up = upstream("app").await;
    let state = TempDir::new("quota-state");
    let consumers = json!([{"id": "acme", "name": "Acme",
        "quota": {"per_day": 4, "per_month": 100},
        "api_keys": [key_entry(KEY_A, json!({}))]}]);
    let doc = api_doc(
        up.addr,
        consumers,
        vec![route("orders", "orders.test", json!({"api_key": {}}))],
        json!({"quotas": {"persist": true, "flush_seconds": 5}}),
    );
    {
        let gw = Gateway::new(Some(state.path().to_path_buf()));
        gw.apply(config(doc.clone())).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        for _ in 0..3 {
            assert_eq!(send(&c, "orders.test", "/", KEY_A).await.0, StatusCode::OK);
        }
        // Shutdown writes the counters.
        gw.drain(Duration::from_millis(100)).await;
    }
    let file = state.path().join("api-quotas.json");
    let saved = std::fs::read_to_string(&file).expect("state file");
    assert!(saved.contains("\"c:acme\""), "{saved}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file)
            .expect("test value")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the state file is private: {mode:o}");
    }

    let gw = Gateway::new(Some(state.path().to_path_buf()));
    gw.apply(config(doc)).await.expect("apply after restart");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let (code, h) = send(&c, "orders.test", "/", KEY_A).await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        h["ratelimit"]
            .to_str()
            .expect("test value")
            .starts_with("\"day\";r=0;"),
        "{h:?}"
    );
    assert_eq!(
        send(&c, "orders.test", "/", KEY_A).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "the fourth request of the day was the last, restart or not"
    );

    // A damaged state file is ignored, not fatal.
    std::fs::write(&file, b"{not json").expect("write");
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    let consumers = json!([{"id": "acme", "name": "Acme", "quota": {"per_day": 4},
        "api_keys": [key_entry(KEY_A, json!({}))]}]);
    gw.apply(config(api_doc(
        up.addr,
        consumers,
        vec![route("orders", "orders.test", json!({"api_key": {}}))],
        json!({}),
    )))
    .await
    .expect("apply with a damaged state file");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limits_by_consumer_differ_from_limits_by_address() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    let consumers = json!([
        {"id": "acme", "name": "Acme", "api_keys": [key_entry(KEY_A, json!({}))]},
        {"id": "beta", "name": "Beta",
         "rate_limit": {"average": 1, "burst": 1, "period_seconds": 60},
         "api_keys": [key_entry(KEY_C, json!({}))]}
    ]);
    let rl = |key: &str| json!({"average": 1, "burst": 1, "period_seconds": 60, "key": key});
    let routes = vec![
        route(
            "by-consumer",
            "consumer.test",
            json!({"api_key": {}, "rate_limit": rl("consumer")}),
        ),
        route(
            "by-ip",
            "ip.test",
            json!({"api_key": {}, "rate_limit": {"average": 1, "burst": 1, "period_seconds": 60}}),
        ),
        route("free", "free.test", json!({"api_key": {}})),
    ];
    gw.apply(config(api_doc(up.addr, consumers, routes, json!({}))))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));

    // Per consumer: each has its own bucket, from the same address.
    assert_eq!(
        send(&c, "consumer.test", "/", KEY_A).await.0,
        StatusCode::OK
    );
    let (code, h) = send(&c, "consumer.test", "/", KEY_A).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.contains_key("retry-after"));
    assert_eq!(h["ratelimit-policy"], "\"route\";q=1;w=60");
    assert_eq!(
        send(&c, "consumer.test", "/", KEY_C).await.0,
        StatusCode::OK
    );

    // Per address: the second consumer from the same address is refused.
    assert_eq!(send(&c, "ip.test", "/", KEY_A).await.0, StatusCode::OK);
    assert_eq!(
        send(&c, "ip.test", "/", KEY_A).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Beta's own limit (one a minute) holds on every route; beta used it
    // on consumer.test above.
    assert_eq!(
        send(&c, "free.test", "/", KEY_C).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(send(&c, "free.test", "/", KEY_A).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn analytics_count_per_route_consumer_and_key_and_stay_bounded() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    let consumers = json!([
        {"id": "acme", "name": "Acme", "api_keys": [key_entry(KEY_A, json!({}))]},
        {"id": "beta", "name": "Beta", "api_keys": [key_entry(KEY_C, json!({}))]}
    ]);
    let routes = vec![
        route("orders", "orders.test", json!({"api_key": {}})),
        route("plain", "plain.test", json!({})),
    ];
    gw.apply(config(api_doc(
        up.addr,
        consumers,
        routes,
        json!({"analytics": {"max_consumers": 10, "max_series": 100,
                             "prometheus_consumer_label": true}}),
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    for _ in 0..3 {
        send(&c, "orders.test", "/", KEY_A).await;
    }
    send(&c, "orders.test", "/", KEY_C).await;
    for _ in 0..2 {
        send(&c, "orders.test", "/", "pgk_wrong").await;
    }
    for _ in 0..4 {
        c.get("plain.test", "/").await;
    }
    let report = gw.api_shared().analytics.query(&Query {
        window: Window::Hour,
        route: None,
        consumer: None,
        limit: 50,
    });
    assert_eq!(report.totals.requests, 6, "the plain route is not counted");
    assert_eq!(report.totals.by_class.c2, 4);
    assert_eq!(report.totals.by_class.c4, 2);
    assert_eq!(report.timeline.len(), 60);
    let acme = report
        .series
        .iter()
        .find(|r| r.consumer == "acme")
        .expect("acme");
    assert_eq!(
        (acme.requests, acme.key_id.as_deref()),
        (3, Some("0123456789abcdef"))
    );
    let anon = report
        .series
        .iter()
        .find(|r| r.consumer == "-")
        .expect("anonymous");
    assert_eq!(anon.top_errors[0].status, 401);
    assert_eq!(report.top_errors[0].status, 401);
    assert!(report.series.iter().all(|r| r.route != "plain"));

    // One consumer only.
    let only = gw.api_shared().analytics.query(&Query {
        window: Window::Day,
        route: Some("orders".into()),
        consumer: Some("beta".into()),
        limit: 50,
    });
    assert_eq!((only.totals.requests, only.bucket_seconds), (1, 3_600));

    // The consumer label is there because the document opted in.
    let text = gw.metrics().encode();
    assert!(
        text.contains(
            "gateway_api_consumer_requests_total{route=\"orders\",consumer=\"acme\",code=\"2xx\"} 3"
        ),
        "{text}"
    );

    // Bounded: past max_consumers, new consumers share one overflow series.
    let analytics = &gw.api_shared().analytics;
    let route: Arc<str> = Arc::from("orders");
    for i in 0..50 {
        let name: Arc<str> = Arc::from(format!("jwt:idp:user-{i}"));
        analytics
            .series(&route, Some(&name), None)
            .record(200, Duration::from_millis(3));
    }
    let report = analytics.query(&Query {
        window: Window::Hour,
        route: None,
        consumer: None,
        limit: 500,
    });
    assert!(
        report.tracked_consumers <= 10,
        "{}",
        report.tracked_consumers
    );
    assert!(
        report.overflowed_requests >= 40,
        "{}",
        report.overflowed_requests
    );
    assert!(report.series.iter().any(|r| r.consumer == "_other"));
}

// ---------------------------------------------------------------------------
// An identity provider over HTTPS: discovery, JWKS, token and
// introspection endpoints.

struct Signer {
    rsa: RsaKeyPair,
    jwk: Value,
}

impl Signer {
    fn new() -> Self {
        // A test-only RSA key (tests/common/jwt_test_rsa.pem).
        let pem = include_str!("common/jwt_test_rsa.pem");
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("pem");
        let rsa = RsaKeyPair::from_pkcs8(&der).expect("rsa key");
        let pc = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(rsa.public());
        let jwk = json!({"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256",
            "n": B64.encode(&pc.n), "e": B64.encode(&pc.e)});
        Self { rsa, jwk }
    }

    fn sign(&self, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(json!({"alg": "RS256", "typ": "JWT", "kid": "rsa-1"}).to_string()),
            B64.encode(claims.to_string())
        );
        let mut sig = vec![0u8; self.rsa.public().modulus_len()];
        self.rsa
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut sig,
            )
            .expect("sign");
        format!("{input}.{}", B64.encode(sig))
    }
}

#[derive(Default)]
struct IdpState {
    /// Issuer the discovery document names (`None`: the real one).
    claimed_issuer: Option<String>,
    /// code → (PKCE challenge, nonce to put in the ID token, subject).
    codes: HashMap<String, (String, String, String)>,
    /// code → claims merged into (or, when `null`, removed from) that
    /// code's ID token.
    extra_claims: HashMap<String, Value>,
    /// Lifetime of the access tokens; given with a refresh token (`rt-0`,
    /// then a new one with each use) when set.
    expires_in: Option<u64>,
    /// Refresh token → subject. Each is good once.
    refresh_tokens: HashMap<String, String>,
    refreshes: u64,
    /// Claims merged into ID tokens of refreshes; `None`: no ID token.
    refresh_claims: Option<Value>,
    /// The token endpoint answers refreshes with this status.
    refresh_fails: Option<(u16, &'static str)>,
    /// The discovery document names an `end_session_endpoint`.
    ends_sessions: bool,
    /// What the token endpoint received (form pairs and Authorization).
    token_requests: Vec<(HashMap<String, String>, Option<String>)>,
    /// Introspection calls per token.
    introspected: HashMap<String, usize>,
    /// Authorization headers of introspection calls.
    introspection_auth: Vec<String>,
}

struct Idp {
    issuer: String,
    ca: std::path::PathBuf,
    secret_file: std::path::PathBuf,
    state: Arc<Mutex<IdpState>>,
    discovery_hits: Arc<AtomicU64>,
    _dir: TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Idp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn form_pairs(body: &[u8]) -> HashMap<String, String> {
    let decode = |s: &str| {
        let s = s.replace('+', " ");
        let mut out = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

fn introspection_answer(token: &str) -> Value {
    let mut v = introspection_answer_body(token);
    if v["active"] == json!(true) {
        v["aud"] = json!("orders");
    }
    v
}

fn introspection_answer_body(token: &str) -> Value {
    match token {
        "good" => json!({"active": true, "sub": "svc-acme", "scope": "orders:read orders:write",
                         "exp": now() + 300}),
        "stranger" => json!({"active": true, "sub": "someone", "scope": "orders:read",
                             "exp": now() + 300}),
        "noscope" => {
            json!({"active": true, "sub": "svc-acme", "scope": "other", "exp": now() + 300})
        }
        "short" => {
            // The same expiry every time it is asked about.
            static EXP: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
            json!({"active": true, "sub": "svc-acme", "scope": "orders:read",
                   "exp": *EXP.get_or_init(|| now() + 2)})
        }
        "stringy" => json!({"active": "true", "sub": "svc-acme", "scope": "orders:read"}),
        // A subject too long to be a name: limited by the token instead.
        "longsub" => json!({"active": true, "sub": "s".repeat(300), "scope": "orders:read",
                            "exp": now() + 300}),
        _ => json!({"active": false}),
    }
}

impl Idp {
    async fn start() -> Self {
        use rustls::pki_types::pem::PemObject as _;
        let dir = TempDir::new("idp");
        let cert = self_signed(dir.path(), "idp", &["127.0.0.1"]);
        let secret_file = dir.path().join("client-secret");
        std::fs::write(&secret_file, format!("{CLIENT_SECRET}\n")).expect("secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600))
                .expect("secret mode");
        }
        let chain =
            rustls::pki_types::CertificateDer::from_pem_file(&cert.cert_path).expect("cert");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cert.key_path).expect("key");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![chain], key)
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        let issuer = format!("https://{addr}");
        let state = Arc::new(Mutex::new(IdpState::default()));
        let discovery_hits = Arc::new(AtomicU64::new(0));
        let signer = Arc::new(Signer::new());
        let (st, iss, dh) = (state.clone(), issuer.clone(), discovery_hits.clone());
        let task = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let (acceptor, st, iss, dh, signer) = (
                    acceptor.clone(),
                    st.clone(),
                    iss.clone(),
                    dh.clone(),
                    signer.clone(),
                );
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(s).await else {
                        return;
                    };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (st, iss, dh, signer) =
                            (st.clone(), iss.clone(), dh.clone(), signer.clone());
                        async move {
                            Ok::<_, Infallible>(idp_answer(req, &st, &iss, &dh, &signer).await)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        Self {
            issuer,
            ca: cert.cert_path.clone(),
            secret_file,
            state,
            discovery_hits,
            _dir: dir,
            task,
        }
    }

    fn introspection_provider(&self, allow_private: bool) -> Value {
        json!({"id": "as", "introspection_url": format!("{}/introspect", self.issuer),
               "client_id": "gw", "client_secret_file": self.secret_file,
               "ca_bundle": self.ca, "allow_private_addresses": allow_private,
               "cache_seconds": 60, "negative_cache_seconds": 1, "timeout_ms": 400,
               "leeway_seconds": 0, "audiences": ["orders"]})
    }
}

fn idp_reply(status: u16, v: &Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(v.to_string())))
        .expect("resp")
}

/// A refresh: the token is good once, and a new one comes with the answer.
fn idp_refresh(
    form: &HashMap<String, String>,
    auth: Option<String>,
    st: &Mutex<IdpState>,
    issuer: &str,
    signer: &Signer,
) -> Response<Full<Bytes>> {
    let mut s = st.lock().expect("lock");
    s.token_requests.push((form.clone(), auth));
    s.refreshes += 1;
    if let Some((code, error)) = s.refresh_fails {
        return idp_reply(code, &json!({"error": error}));
    }
    let Some(sub) = s.refresh_tokens.remove(&form["refresh_token"]) else {
        return idp_reply(400, &json!({"error": "invalid_grant"}));
    };
    let token = format!("rt-next-{}", s.refreshes);
    s.refresh_tokens.insert(token.clone(), sub.clone());
    let mut answer = json!({"access_token": "at", "token_type": "Bearer",
        "refresh_token": token, "expires_in": s.expires_in});
    if let Some(Value::Object(extra)) = s.refresh_claims.clone() {
        let mut claims = json!({"iss": issuer, "aud": "gw-web", "sub": sub,
            "iat": now() - 5, "exp": now() + 300});
        claims.as_object_mut().expect("claims").extend(extra);
        answer["id_token"] = json!(signer.sign(&claims));
    }
    idp_reply(200, &answer)
}

async fn idp_answer(
    req: Request<Incoming>,
    st: &Mutex<IdpState>,
    issuer: &str,
    discovery_hits: &AtomicU64,
    signer: &Signer,
) -> Response<Full<Bytes>> {
    let reply = |status: u16, v: Value| idp_reply(status, &v);
    let path = req.uri().path().to_owned();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    match path.as_str() {
        "/.well-known/openid-configuration" => {
            discovery_hits.fetch_add(1, Ordering::SeqCst);
            let (claimed, ends) = {
                let s = st.lock().expect("lock");
                (s.claimed_issuer.clone(), s.ends_sessions)
            };
            let mut d = json!({"issuer": claimed.unwrap_or_else(|| issuer.to_owned()),
                       "jwks_uri": format!("{issuer}/certs"),
                       "authorization_endpoint": format!("{issuer}/authorize"),
                       "token_endpoint": format!("{issuer}/token")});
            if ends {
                d["end_session_endpoint"] = json!(format!("{issuer}/logout?ui=1"));
            }
            reply(200, d)
        }
        "/certs" => reply(200, json!({"keys": [signer.jwk]})),
        "/introspect" => {
            let form = form_pairs(&body);
            let token = form.get("token").cloned().unwrap_or_default();
            {
                let mut s = st.lock().expect("lock");
                *s.introspected.entry(token.clone()).or_default() += 1;
                s.introspection_auth.push(auth.unwrap_or_default());
            }
            if token == "slow" {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            reply(200, introspection_answer(&token))
        }
        "/token" => {
            let form = form_pairs(&body);
            if form.get("grant_type").is_some_and(|g| g == "refresh_token") {
                return idp_refresh(&form, auth, st, issuer, signer);
            }
            let (entry, extra) = {
                let mut s = st.lock().expect("lock");
                s.token_requests.push((form.clone(), auth));
                let code = form.get("code").cloned().unwrap_or_default();
                (s.codes.remove(&code), s.extra_claims.remove(&code))
            };
            let Some((challenge, nonce, sub)) = entry else {
                return reply(400, json!({"error": "invalid_grant"}));
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let computed = B64.encode(ring::digest::digest(
                &ring::digest::SHA256,
                verifier.as_bytes(),
            ));
            if computed != challenge {
                return reply(400, json!({"error": "invalid_grant", "why": "pkce"}));
            }
            let mut claims = json!({
                "iss": issuer, "aud": "gw-web", "sub": sub, "nonce": nonce,
                "email": format!("{sub}@example.test"), "email_verified": true,
                "iat": now() - 5, "exp": now() + 300});
            if let (Some(c), Some(Value::Object(e))) = (claims.as_object_mut(), extra) {
                for (k, v) in e {
                    if v.is_null() {
                        c.remove(&k);
                    } else {
                        c.insert(k, v);
                    }
                }
            }
            let id_token = signer.sign(&claims);
            let mut answer =
                json!({"access_token": "at", "token_type": "Bearer", "id_token": id_token});
            let mut s = st.lock().expect("lock");
            if let Some(e) = s.expires_in {
                let token = format!("rt-{}", s.refresh_tokens.len());
                s.refresh_tokens.insert(token.clone(), sub);
                answer["expires_in"] = json!(e);
                answer["refresh_token"] = json!(token);
            }
            reply(200, answer)
        }
        _ => reply(404, json!({})),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opaque_tokens_are_introspected_cached_and_bounded() {
    let up = upstream("app").await;
    let idp = Idp::start().await;
    let gw = Gateway::new(None);
    let consumers = json!([{"id": "acme", "name": "Acme",
        "jwt_subjects": [{"provider": "as", "subject": "svc-acme"}]}]);
    let routes = vec![route(
        "orders",
        "orders.test",
        json!({"introspection": {"provider": "as", "scopes": ["orders:read"],
                                 "consumer_header": "X-Consumer-Id"}}),
    )];
    gw.apply(config(api_doc(
        up.addr,
        consumers.clone(),
        routes.clone(),
        json!({"introspection_providers": [idp.introspection_provider(true)]}),
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let get = |token: &'static str| {
        let c = c.clone();
        async move {
            let auth = format!("Bearer {token}");
            c.send(
                "orders.test",
                http::Method::GET,
                "/headers",
                Bytes::new(),
                &[
                    ("authorization", auth.as_str()),
                    ("x-consumer-id", "forged"),
                ],
            )
            .await
        }
    };
    let calls = |token: &str| {
        idp.state
            .lock()
            .expect("test value")
            .introspected
            .get(token)
            .copied()
            .unwrap_or(0)
    };

    // Active: the consumer the subject maps to; the token is not forwarded.
    let (code, body, _) = get("good").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(body.contains("x-consumer-id: acme\n"), "{body}");
    assert!(
        !body.contains("forged") && !body.contains("authorization"),
        "{body}"
    );
    // The client authenticated with HTTP Basic and the secret file.
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("gw:{CLIENT_SECRET}"))
    );
    assert_eq!(idp.state.lock().expect("lock").introspection_auth[0], basic);
    // Cached: a second request does not ask again.
    assert_eq!(get("good").await.0, StatusCode::OK);
    assert_eq!(calls("good"), 1);
    // An unmapped subject is namespaced.
    let (code, body, _) = get("stranger").await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-consumer-id: oauth:as:someone\n"), "{body}");

    // Inactive, a non-boolean `active`, missing scope.
    for t in ["dead", "stringy"] {
        let (code, _, h) = get(t).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{t}");
        assert!(
            h["www-authenticate"]
                .to_str()
                .expect("test value")
                .contains("invalid_token")
        );
    }
    assert_eq!(get("noscope").await.0, StatusCode::FORBIDDEN);
    // Negative answers are cached briefly (1 s here), then asked again.
    get("dead").await;
    assert_eq!(calls("dead"), 1);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    get("dead").await;
    assert_eq!(calls("dead"), 2);

    // A positive answer is cached no longer than the token lives.
    assert_eq!(get("short").await.0, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    assert_eq!(get("short").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(calls("short"), 2);

    // A provider slower than timeout_ms: 503, not cached.
    let started = std::time::Instant::now();
    let (code, _, h) = get("slow").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(h.contains_key("retry-after"));
    assert!(started.elapsed() < Duration::from_millis(1_500));
    let status = gw.api_shared().statuses();
    let p = &status["introspection_providers"][0];
    assert!(p["failures"].as_u64().expect("test value") >= 1, "{status}");
    assert!(!status.to_string().contains(CLIENT_SECRET));
    assert_eq!(
        upstream_hits_of(&up),
        4,
        "only good, good, stranger and short passed"
    );

    // SSRF: the same provider without allow_private_addresses never
    // connects to 127.0.0.1.
    let before = idp
        .state
        .lock()
        .expect("test value")
        .introspected
        .values()
        .sum::<usize>();
    gw.apply(config(api_doc(
        up.addr,
        consumers,
        routes,
        json!({"introspection_providers": [idp.introspection_provider(false)]}),
    )))
    .await
    .expect("apply");
    assert_eq!(get("fresh-token").await.0, StatusCode::SERVICE_UNAVAILABLE);
    let after = idp
        .state
        .lock()
        .expect("test value")
        .introspected
        .values()
        .sum::<usize>();
    assert_eq!(before, after, "a private address was contacted");
}

fn upstream_hits_of(up: &Upstream) -> usize {
    up.hits.load(Ordering::SeqCst)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jwt_providers_discover_their_keys_and_refuse_another_issuer() {
    let up = upstream("app").await;
    let idp = Idp::start().await;
    let signer = Signer::new();
    let provider = json!({"id": "idp", "issuer": idp.issuer, "audiences": ["orders-api"],
        "ca_bundle": idp.ca, "allow_private_addresses": true, "min_refetch_seconds": 30});
    let doc = api_doc(
        up.addr,
        json!([]),
        vec![route(
            "orders",
            "orders.test",
            json!({"jwt": {"provider": "idp", "consumer_header": "X-Consumer-Id"}}),
        )],
        json!({"jwt_providers": [provider]}),
    );
    let token = signer.sign(&json!({"iss": idp.issuer, "aud": "orders-api", "sub": "u1",
        "exp": now() + 300}));
    let gw = Gateway::new(None);
    gw.apply(config(doc.clone())).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    assert_eq!(
        send(&c, "orders.test", "/", &token).await.0,
        StatusCode::OK,
        "keys found through discovery"
    );
    assert!(idp.discovery_hits.load(Ordering::SeqCst) >= 1);
    let st = gw.jwt_providers();
    assert!(st[0].discovery, "{st:?}");
    assert!(st[0].jwks_url.ends_with("/certs"), "{}", st[0].jwks_url);

    // A discovery document naming another issuer is refused (OIDC
    // Discovery §4.3): no keys, so tokens are not accepted.
    idp.state.lock().expect("lock").claimed_issuer = Some("https://evil.test".into());
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    assert_eq!(
        send(&c, "orders.test", "/", &token).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let st = gw.jwt_providers();
    let err = st[0].last_error.clone().unwrap_or_default();
    assert!(err.contains("issuer"), "{err}");
}

// ---------------------------------------------------------------------------
// The browser login.

struct Browser {
    send: hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
}

impl Browser {
    async fn new(addr: SocketAddr, cert: &TestCert) -> Self {
        let tls = tls_connector(&[cert]);
        let (send, _) = tls_conn(addr, &tls, "app.test").await;
        Self { send }
    }

    async fn get(
        &mut self,
        path: &str,
        cookies: &[String],
    ) -> (StatusCode, http::HeaderMap, String) {
        self.request(http::Method::GET, path, cookies, &[]).await
    }

    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        cookies: &[String],
        headers: &[(&str, &str)],
    ) -> (StatusCode, http::HeaderMap, String) {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, "app.test");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        if !cookies.is_empty() {
            b = b.header(http::header::COOKIE, cookies.join("; "));
        }
        self.send.ready().await.expect("connection ready");
        let resp = self
            .send
            .send_request(b.body(Empty::new()).expect("request"))
            .await
            .expect("response");
        let (parts, body) = resp.into_parts();
        let body = body.collect().await.expect("body").to_bytes();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&body).into_owned(),
        )
    }
}

/// The `name=value` of the Set-Cookie for `name`, and the whole header.
fn set_cookie(h: &http::HeaderMap, name: &str) -> Option<(String, String)> {
    h.get_all(http::header::SET_COOKIE).iter().find_map(|v| {
        let s = v.to_str().ok()?;
        let pair = s.split(';').next()?.trim();
        pair.starts_with(&format!("{name}="))
            .then(|| (pair.to_owned(), s.to_owned()))
    })
}

fn query_of(location: &str) -> HashMap<String, String> {
    form_pairs(location.split_once('?').map_or("", |(_, q)| q).as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_browser_login_uses_state_nonce_and_pkce() {
    let up = upstream("app").await;
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc");
    let cert = self_signed(dir.path(), "app", &["app.test"]);
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "app", "hosts": ["app.test"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [{"id": "app", "tenant": "t", "listeners": ["websecure"], "hosts": ["app.test"],
                    "middlewares": {"oidc": {"client": "web", "consumer_header": "X-User",
                                             "email_header": "X-Email"}},
                    "action": {"type": "forward", "upstream": "u"}}],
        "api_gateway": {"oidc_clients": [{"id": "web", "issuer": idp.issuer,
            "client_id": "gw-web", "client_secret_file": idp.secret_file,
            "scopes": ["openid", "email"], "ca_bundle": idp.ca,
            "allow_private_addresses": true}]}
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let mut b = Browser::new(addr, &cert).await;

    // Not logged in: sent to the provider with state, nonce and an S256
    // challenge; a login cookie binds the state to this browser.
    let (code, h, _) = b.get("/orders?page=2", &[]).await;
    assert_eq!(code, StatusCode::FOUND);
    let location = h["location"].to_str().expect("test value").to_owned();
    assert!(
        location.starts_with(&format!("{}/authorize?", idp.issuer)),
        "{location}"
    );
    let q = query_of(&location);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "gw-web");
    assert_eq!(q["redirect_uri"], "https://app.test/_oidc/callback");
    assert_eq!(q["scope"], "openid email");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"].len(), 43);
    let (login, raw) = set_cookie(&h, "__Host-pgw_web_login").expect("login cookie");
    for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(raw.contains(flag), "{raw}");
    }
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);

    let state = q["state"].clone();
    let code_for = |nonce: &str, sub: &str| {
        let code = format!("code-{}", B64.encode(&nonce.as_bytes()[..6]));
        idp.state.lock().expect("lock").codes.insert(
            code.clone(),
            (
                q["code_challenge"].clone(),
                nonce.to_owned(),
                sub.to_owned(),
            ),
        );
        code
    };
    let code = code_for(&q["nonce"], "alice");

    // The callback without the login cookie, with a tampered one, or with
    // another state is refused, and the login stays usable.
    let cb = format!("/_oidc/callback?code={code}&state={state}");
    assert_eq!(b.get(&cb, &[]).await.0, StatusCode::BAD_REQUEST);
    let mut tampered = login.clone();
    let last = tampered.pop().expect("test value");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(b.get(&cb, &[tampered]).await.0, StatusCode::BAD_REQUEST);
    let other_state = format!(
        "/_oidc/callback?code={code}&state={}",
        B64.encode([7u8; 32])
    );
    assert_eq!(
        b.get(&other_state, std::slice::from_ref(&login)).await.0,
        StatusCode::BAD_REQUEST
    );

    // The real callback: code exchanged with the verifier (the provider
    // checks it against the challenge), the ID token's nonce checked.
    let (code_status, h, _) = b.get(&cb, std::slice::from_ref(&login)).await;
    assert_eq!(code_status, StatusCode::FOUND);
    assert_eq!(h["location"], "/orders?page=2", "back where the user was");
    let (session, raw) = set_cookie(&h, "__Host-pgw_web").expect("session cookie");
    for flag in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=28800",
    ] {
        assert!(raw.contains(flag), "{raw}");
    }
    let (_, cleared) = set_cookie(&h, "__Host-pgw_web_login").expect("login cookie cleared");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    {
        let s = idp.state.lock().expect("lock");
        let (form, auth) = s.token_requests.last().expect("token request");
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["redirect_uri"], "https://app.test/_oidc/callback");
        assert!(
            auth.as_deref().unwrap_or("").starts_with("Basic "),
            "client_secret_basic"
        );
    }
    // A replayed callback is refused (the login was used).
    assert_eq!(
        b.get(&cb, std::slice::from_ref(&login)).await.0,
        StatusCode::BAD_REQUEST
    );

    // Logged in: the upstream sees the user, never the gateway's cookies.
    let (code, _, body) = b
        .get("/headers", &[session.clone(), "theme=dark".into()])
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-user: oidc:web:alice\n"), "{body}");
    assert!(body.contains("x-email: alice@example.test\n"), "{body}");
    assert!(
        body.contains("theme=dark") && !body.contains("__Host-pgw"),
        "{body}"
    );

    // A tampered session cookie is no session.
    let mut forged = session.clone();
    let last = forged.pop().expect("test value");
    forged.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(b.get("/headers", &[forged]).await.0, StatusCode::FOUND);

    // A wrong nonce in the ID token: refused.
    let (_, h, _) = b.get("/x", &[]).await;
    let q2 = query_of(h["location"].to_str().expect("test value"));
    let (login2, _) = set_cookie(&h, "__Host-pgw_web_login").expect("test value");
    let code2 = format!("bad-{}", &q2["state"][..8]);
    idp.state.lock().expect("lock").codes.insert(
        code2.clone(),
        (
            q2["code_challenge"].clone(),
            "another-nonce".into(),
            "mallory".into(),
        ),
    );
    let cb2 = format!("/_oidc/callback?code={code2}&state={}", q2["state"]);
    assert_eq!(b.get(&cb2, &[login2]).await.0, StatusCode::UNAUTHORIZED);

    // A path that would leave the site as a return path is refused
    // before the login starts.
    assert_eq!(
        b.get("//evil.test/steal", &[]).await.0,
        StatusCode::BAD_REQUEST
    );
    let (_, h, _) = b.get("/", &[]).await;
    let q3 = query_of(h["location"].to_str().expect("test value"));
    let (login3, _) = set_cookie(&h, "__Host-pgw_web_login").expect("test value");
    let code3 = code_for(&q3["nonce"], "bob");
    {
        // The challenge of this login, not the first one.
        let mut s = idp.state.lock().expect("lock");
        let e = s.codes.get_mut(&code3).expect("test value");
        e.0 = q3["code_challenge"].clone();
    }
    let cb3 = format!("/_oidc/callback?code={code3}&state={}", q3["state"]);
    let (code, h, _) = b.get(&cb3, &[login3]).await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(h["location"], "/");

    // Logout ends the session here (a POST from the site itself).
    let (code, h, _) = b
        .request(
            http::Method::POST,
            "/_oidc/logout",
            std::slice::from_ref(&session),
            &[("origin", "https://app.test")],
        )
        .await;
    assert_eq!(code, StatusCode::SEE_OTHER);
    let (_, cleared) = set_cookie(&h, "__Host-pgw_web").expect("cleared");
    assert!(cleared.contains("Max-Age=0"));
    assert_eq!(b.get("/headers", &[session]).await.0, StatusCode::FOUND);

    let st = gw.api_shared().statuses();
    assert_eq!(st["oidc_clients"][0]["logins"], 2, "{st}");
    assert!(
        st["oidc_clients"][0]["failed_logins"]
            .as_u64()
            .expect("test value")
            >= 4,
        "{st}"
    );
    assert!(!st.to_string().contains(CLIENT_SECRET));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admin_api_serves_analytics_quotas_and_providers() {
    use ployrix_gateway::admin::{self, AdminToken};
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(api_doc(
        up.addr,
        quota_consumers(),
        quota_routes(),
        json!({}),
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    send(&c, "orders.test", "/", KEY_A).await;

    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let admin_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("token")),
    ));
    let a = HttpClient::new(admin_addr);
    let auth = format!("Bearer {secret}");
    let get = |q: &'static str| {
        let a = a.clone();
        let auth = auth.clone();
        async move {
            let (code, body, _) = a
                .send(
                    "admin",
                    http::Method::GET,
                    q,
                    Bytes::new(),
                    &[("authorization", auth.as_str())],
                )
                .await;
            (code, body)
        }
    };
    assert_eq!(
        a.get("admin", "/api-gateway/analytics").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (code, body) = get("/api-gateway/analytics?window=24h&consumer=acme&limit=5").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).expect("test value");
    assert_eq!(v["totals"]["requests"], 1, "{body}");
    assert_eq!(v["bucket_seconds"], 3600);
    let (code, body) = get("/api-gateway/quotas?consumer=acme").await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("\"window\":\"minute\""), "{body}");
    let (code, body) = get("/api-gateway/providers").await;
    assert_eq!(code, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).expect("test value");
    for k in [
        "jwt_providers",
        "introspection_providers",
        "oidc_clients",
        "ldap_directories",
    ] {
        assert!(v[k].is_array(), "{body}");
    }
    for bad in [
        "/api-gateway/analytics?window=7d",
        "/api-gateway/analytics?limit=0",
        "/api-gateway/analytics?other=1",
        "/api-gateway/analytics?route=a&route=b",
        "/api-gateway/quotas?consumer=",
    ] {
        assert_eq!(get(bad).await.0, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

// ---------------------------------------------------------------------------
// Hardening (security review of the second part): logins and sessions under floods,
// logout, `azp`, unverified e-mail, identities without a subject.

/// A gateway serving `app.test` over HTTPS behind OIDC client `web` of
/// `idp`, with `extra` merged into the client's settings (`extra.route`:
/// into the route's `oidc`).
async fn oidc_app(
    idp: &Idp,
    dir: &TempDir,
    extra: Value,
) -> (Arc<Gateway>, TestCert, SocketAddr, Upstream) {
    let up = upstream("app").await;
    let cert = self_signed(dir.path(), "app", &["app.test"]);
    let mut client = json!({"id": "web", "issuer": idp.issuer,
        "client_id": "gw-web", "client_secret_file": idp.secret_file,
        "scopes": ["openid", "email"], "ca_bundle": idp.ca,
        "allow_private_addresses": true});
    let mut on_route = json!({"client": "web", "consumer_header": "X-User",
                              "email_header": "X-Email"});
    if let (Some(c), Some(e)) = (client.as_object_mut(), extra.as_object()) {
        c.extend(e.clone());
        if let Some(Value::Object(r)) = c.remove("route") {
            on_route.as_object_mut().expect("route").extend(r);
        }
    }
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "app", "hosts": ["app.test"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [{"id": "app", "tenant": "t", "listeners": ["websecure"], "hosts": ["app.test"],
                    "middlewares": {"oidc": on_route},
                    "action": {"type": "forward", "upstream": "u"}}],
        "api_gateway": {"oidc_clients": [client]}
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    (gw, cert, addr, up)
}

/// Starts a login at `path`: (login cookie, the authorize request's query).
async fn start_login(b: &mut Browser, path: &str) -> (String, HashMap<String, String>) {
    let (code, h, _) = b.get(path, &[]).await;
    assert_eq!(code, StatusCode::FOUND, "{path}");
    let q = query_of(h["location"].to_str().expect("location"));
    let (login, _) = set_cookie(&h, "__Host-pgw_web_login").expect("login cookie");
    (login, q)
}

/// Finishes a login as `sub` (the provider adds `extra` to the ID token):
/// the callback's status and headers.
async fn finish_login(
    b: &mut Browser,
    idp: &Idp,
    login: &str,
    q: &HashMap<String, String>,
    sub: &str,
    extra: Value,
) -> (StatusCode, http::HeaderMap) {
    let code = format!("code-{}", &q["state"][..16]);
    {
        let mut s = idp.state.lock().expect("lock");
        s.codes.insert(
            code.clone(),
            (
                q["code_challenge"].clone(),
                q["nonce"].clone(),
                sub.to_owned(),
            ),
        );
        s.extra_claims.insert(code.clone(), extra);
    }
    let cb = format!("/_oidc/callback?code={code}&state={}", q["state"]);
    let (status, h, _) = b.get(&cb, &[login.to_owned()]).await;
    (status, h)
}

/// Logs in as `sub`: the session cookie, or the callback's refusal.
async fn login_as(
    b: &mut Browser,
    idp: &Idp,
    sub: &str,
    extra: Value,
) -> Result<String, StatusCode> {
    let (login, q) = start_login(b, "/").await;
    let (status, h) = finish_login(b, idp, &login, &q, sub, extra).await;
    if status != StatusCode::FOUND {
        return Err(status);
    }
    Ok(set_cookie(&h, "__Host-pgw_web").expect("session cookie").0)
}

/// The headers the upstream received for a request with a forged e-mail.
async fn upstream_sees(b: &mut Browser, session: String) -> String {
    b.request(
        http::Method::GET,
        "/headers",
        &[session],
        &[("x-email", "forged@example.test")],
    )
    .await
    .2
}

async fn signed_in(b: &mut Browser, session: &str) -> bool {
    b.get("/headers", &[session.to_owned()]).await.0 == StatusCode::OK
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junk_login_starts_do_not_break_a_login_in_progress() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-flood");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({"max_pending": 10})).await;
    let mut b = Browser::new(addr, &cert).await;
    let (login, q) = start_login(&mut b, "/orders").await;
    // 5000 unauthenticated GETs each start a login of their own.
    let mut junk = Browser::new(addr, &cert).await;
    for i in 0..5_000 {
        let (code, _, _) = junk.get(&format!("/x{i}"), &[]).await;
        assert_eq!(code, StatusCode::FOUND);
    }
    let (status, h) = finish_login(&mut b, &idp, &login, &q, "alice", json!({})).await;
    assert_eq!(status, StatusCode::FOUND, "the real login still completes");
    assert_eq!(h["location"], "/orders");
    let (session, _) = set_cookie(&h, "__Host-pgw_web").expect("session cookie");
    assert!(signed_in(&mut b, &session).await);
    // The used login cannot be replayed.
    let (status, _) = finish_login(&mut b, &idp, &login, &q, "alice", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_are_capped_per_subject_and_never_evict_other_users() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-sessions");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({"max_sessions": 10})).await;
    let mut b = Browser::new(addr, &cert).await;
    // One user's sixth session ends that user's oldest (5 per subject by
    // default), nobody else's.
    let bob = login_as(&mut b, &idp, "bob", json!({})).await.expect("bob");
    let mut alice = Vec::new();
    for _ in 0..6 {
        alice.push(
            login_as(&mut b, &idp, "alice", json!({}))
                .await
                .expect("alice"),
        );
    }
    assert!(
        !signed_in(&mut b, &alice[0]).await,
        "alice's oldest session ended"
    );
    for s in &alice[1..] {
        assert!(signed_in(&mut b, s).await);
    }
    assert!(signed_in(&mut b, &bob).await);
    // The store full of live sessions (alice 5, bob, u0-u3): a new user is
    // refused with 503 instead of logging someone else out.
    for i in 0..4 {
        login_as(&mut b, &idp, &format!("u{i}"), json!({}))
            .await
            .expect("room left");
    }
    assert_eq!(
        login_as(&mut b, &idp, "mallory", json!({})).await,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert!(signed_in(&mut b, &bob).await, "bob was not logged out");
    assert!(signed_in(&mut b, &alice[1]).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unverified_email_is_not_forwarded() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-email");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({})).await;
    let mut b = Browser::new(addr, &cert).await;
    let alice = login_as(&mut b, &idp, "alice", json!({}))
        .await
        .expect("alice");
    let body = upstream_sees(&mut b, alice).await;
    assert!(body.contains("x-email: alice@example.test\n"), "{body}");
    for (sub, verified) in [
        ("bob", json!(false)),
        ("carol", json!("true")),
        ("dave", Value::Null),
    ] {
        let s = login_as(&mut b, &idp, sub, json!({"email_verified": verified}))
            .await
            .expect("login");
        let body = upstream_sees(&mut b, s).await;
        assert!(
            body.contains(&format!("x-user: oidc:web:{sub}\n")),
            "{body}"
        );
        assert!(!body.contains("x-email"), "{sub}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_needs_a_post_from_the_site_itself() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-logout");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({"post_logout_path": "/bye"})).await;
    let mut b = Browser::new(addr, &cert).await;
    let session = login_as(&mut b, &idp, "alice", json!({}))
        .await
        .expect("alice");
    let cookies = std::slice::from_ref(&session);
    // A link or an image on another site cannot log the user out.
    let (code, h, _) = b.get("/_oidc/logout", cookies).await;
    assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(h["allow"], "POST");
    assert!(set_cookie(&h, "__Host-pgw_web").is_none());
    assert!(signed_in(&mut b, &session).await);
    for headers in [
        vec![],
        vec![("origin", "https://evil.test")],
        vec![("origin", "null")],
        vec![("sec-fetch-site", "cross-site")],
        vec![("origin", "http://app.test")],
    ] {
        let (code, _, _) = b
            .request(http::Method::POST, "/_oidc/logout", cookies, &headers)
            .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{headers:?}");
        assert!(signed_in(&mut b, &session).await, "{headers:?}");
    }
    let (code, h, _) = b
        .request(
            http::Method::POST,
            "/_oidc/logout",
            cookies,
            &[("sec-fetch-site", "same-origin")],
        )
        .await;
    assert_eq!(code, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], "/bye");
    assert!(!signed_in(&mut b, &session).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_id_tokens_azp_must_name_this_client() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-azp");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({})).await;
    let mut b = Browser::new(addr, &cert).await;
    for refused in [
        json!({"aud": ["gw-web", "other"]}),
        json!({"aud": ["gw-web", "other"], "azp": "other"}),
        json!({"aud": "gw-web", "azp": "other"}),
        json!({"aud": "gw-web", "azp": 7}),
    ] {
        assert_eq!(
            login_as(&mut b, &idp, "alice", refused.clone()).await,
            Err(StatusCode::UNAUTHORIZED),
            "{refused}"
        );
    }
    for accepted in [
        json!({"aud": ["gw-web", "other"], "azp": "gw-web"}),
        json!({"aud": "gw-web", "azp": "gw-web"}),
        json!({"aud": ["gw-web"]}),
    ] {
        let s = login_as(&mut b, &idp, "alice", accepted.clone()).await;
        assert!(s.is_ok(), "{accepted}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_without_a_subject_are_still_limited() {
    let up = upstream("app").await;
    let idp = Idp::start().await;
    let signer = Signer::new();
    let provider = json!({"id": "idp", "issuer": idp.issuer, "audiences": ["orders-api"],
        "ca_bundle": idp.ca, "allow_private_addresses": true});
    let quota = json!({"per_day": 2});
    let doc = api_doc(
        up.addr,
        json!([]),
        vec![
            route(
                "quota",
                "quota.test",
                json!({"jwt": {"provider": "idp"}, "quota": quota}),
            ),
            route(
                "rate",
                "rate.test",
                json!({"jwt": {"provider": "idp"},
                       "rate_limit": {"average": 1, "burst": 1, "period_seconds": 3600,
                                      "key": "subject"}}),
            ),
            route(
                "opaque",
                "opaque.test",
                json!({"introspection": {"provider": "as"}, "quota": quota}),
            ),
        ],
        json!({"jwt_providers": [provider],
               "introspection_providers": [idp.introspection_provider(true)]}),
    );
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let token = |jti: &str| {
        signer.sign(&json!({"iss": idp.issuer, "aud": "orders-api", "jti": jti,
                            "exp": now() + 300}))
    };
    let (a, b2) = (token("a"), token("b"));
    // No `sub`: the route's quota still counts (by the token).
    assert_eq!(send(&c, "quota.test", "/", &a).await.0, StatusCode::OK);
    assert_eq!(send(&c, "quota.test", "/", &a).await.0, StatusCode::OK);
    assert_eq!(
        send(&c, "quota.test", "/", &a).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(send(&c, "quota.test", "/", &b2).await.0, StatusCode::OK);
    // A rate limit keyed by subject too.
    assert_eq!(send(&c, "rate.test", "/", &a).await.0, StatusCode::OK);
    assert_eq!(
        send(&c, "rate.test", "/", &a).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // An introspected subject longer than 256 bytes is no name either.
    for _ in 0..2 {
        assert_eq!(
            send(&c, "opaque.test", "/", "longsub").await.0,
            StatusCode::OK
        );
    }
    assert_eq!(
        send(&c, "opaque.test", "/", "longsub").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// Answers of one browser to `n` requests sent at the same time.
async fn at_once(addr: SocketAddr, cert: &TestCert, session: &str, n: usize) -> Vec<StatusCode> {
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..n {
        let mut b = Browser::new(addr, cert).await;
        let cookie = session.to_owned();
        all.spawn(async move { b.get("/headers", &[cookie]).await.0 });
    }
    all.join_all().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_are_confirmed_with_the_refresh_token_and_end_when_the_provider_says_so() {
    let idp = Idp::start().await;
    idp.state.lock().expect("lock").expires_in = Some(1);
    let dir = TempDir::new("oidc-refresh");
    let (gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({})).await;
    let mut b = Browser::new(addr, &cert).await;
    let session = login_as(&mut b, &idp, "alice", json!({})).await.unwrap();
    let past = Duration::from_millis(1_100);
    let refreshes = || idp.state.lock().expect("lock").refreshes;

    // Not due: nobody is asked. Due: asked once, however many requests
    // find out at the same time (the token is good only once).
    assert!(signed_in(&mut b, &session).await);
    assert_eq!(refreshes(), 0);
    tokio::time::sleep(past).await;
    // Sessions go by whole seconds, and the new token is good for one: all of
    // them within the same, or the last are due again.
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().expect("clock");
    let rest = 1_005 - now.subsec_millis();
    tokio::time::sleep(Duration::from_millis(rest.into())).await;
    let all = at_once(addr, &cert, &session, 8).await;
    assert!(all.iter().all(|s| *s == StatusCode::OK), "{all:?}");
    assert_eq!(refreshes(), 1);
    {
        let s = idp.state.lock().expect("lock");
        let (form, auth) = s.token_requests.last().expect("refresh");
        assert_eq!(form["refresh_token"], "rt-0");
        assert!(auth.as_ref().is_some_and(|a| a.starts_with("Basic ")));
        assert!(!form.contains_key("client_secret"));
    }
    // The next one goes with the new token.
    tokio::time::sleep(past).await;
    assert!(signed_in(&mut b, &session).await);
    assert_eq!(refreshes(), 2);

    // A provider that cannot say leaves the session, and is not asked again
    // at once.
    let fails = |f| idp.state.lock().expect("lock").refresh_fails = f;
    fails(Some((503, "temporarily_unavailable")));
    tokio::time::sleep(past).await;
    assert!(signed_in(&mut b, &session).await && signed_in(&mut b, &session).await);
    assert_eq!(refreshes(), 3);
    // Nor does one that refuses the gateway's secret end it at once.
    let mut b3 = Browser::new(addr, &cert).await;
    let third = login_as(&mut b3, &idp, "carol", json!({})).await.unwrap();
    for answer in [
        (401, "invalid_client"),
        (401, "unauthorized_client"),
        (429, "slow_down"),
    ] {
        fails(Some(answer));
        tokio::time::sleep(past).await;
        assert!(signed_in(&mut b3, &third).await, "{answer:?}");
    }
    // What says the user is no longer let in does.
    let mut b4 = Browser::new(addr, &cert).await;
    let fourth = login_as(&mut b4, &idp, "dave", json!({})).await.unwrap();
    fails(Some((400, "access_denied")));
    tokio::time::sleep(past).await;
    assert!(!signed_in(&mut b4, &fourth).await);
    fails(None);

    // The user is disabled there: the session is over, whatever the method.
    let mut b2 = Browser::new(addr, &cert).await;
    let other = login_as(&mut b2, &idp, "bob", json!({})).await.unwrap();
    idp.state.lock().expect("lock").refresh_tokens.clear();
    tokio::time::sleep(past).await;
    let (code, _, _) = b2
        .request(
            http::Method::POST,
            "/headers",
            std::slice::from_ref(&other),
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, h, _) = b2.get("/headers", &[other]).await;
    assert_eq!(code, StatusCode::FOUND);
    assert!(h["location"].to_str().unwrap().starts_with(&idp.issuer));
    let st = gw.api_shared().statuses();
    let c = &st["oidc_clients"][0];
    assert_eq!(
        (&c["renewals"], &c["ended_by_provider"]),
        (&json!(2), &json!(2)),
        "{st}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_id_token_must_be_the_same_users_and_brings_the_groups() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-renewed");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({})).await;
    let past = Duration::from_millis(1_100);
    for (claims, stays) in [
        (json!({}), true),
        (json!({"sub": "mallory"}), false),
        (json!({"nonce": "another"}), false),
        (json!({"aud": "other"}), false),
        (json!({"iss": "https://evil.test"}), false),
        (json!({"exp": 1}), false),
    ] {
        {
            let mut s = idp.state.lock().expect("lock");
            s.expires_in = Some(1);
            s.refresh_claims = Some(claims.clone());
        }
        let mut b = Browser::new(addr, &cert).await;
        let session = login_as(&mut b, &idp, "alice", json!({})).await.unwrap();
        tokio::time::sleep(past).await;
        assert_eq!(signed_in(&mut b, &session).await, stays, "{claims}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_lets_only_its_groups_in_and_tells_the_application() {
    let idp = Idp::start().await;
    let dir = TempDir::new("oidc-groups");
    let settings = json!({"groups_claim": "realm_access.roles",
        "route": {"groups": ["staff", "Web Admins"], "groups_header": "X-Groups"}});
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, settings).await;
    let roles = |r: Value| json!({"realm_access": {"roles": r}});
    let mut b = Browser::new(addr, &cert).await;

    let session = login_as(&mut b, &idp, "a", roles(json!(["staff", "x,admins"])))
        .await
        .unwrap();
    let (code, _, body) = b
        .request(
            http::Method::GET,
            "/headers",
            &[session],
            &[("x-groups", "admins"), ("x_groups", "admins")],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-groups: staff,x%2Cadmins\n"), "{body}");
    assert!(!body.contains(": admins"), "{body}");

    // A list longer than any other identity header may be.
    let many: Vec<String> = (0..60).map(|i| format!("department-{i:02}")).collect();
    let mut member = many.clone();
    member.push("staff".into());
    let s = login_as(&mut b, &idp, "m", roles(json!(member)))
        .await
        .unwrap();
    let (code, _, body) = b.get("/headers", &[s]).await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        body.contains(&format!("x-groups: {},staff\n", many.join(","))),
        "{body}"
    );

    for extra in [
        json!({}),
        roles(json!([])),
        roles(json!(["Staff", "staff ", 7])),
        json!({"groups": ["staff"]}),
        json!({"realm_access": "staff"}),
    ] {
        let s = login_as(&mut b, &idp, "b", extra.clone()).await.unwrap();
        let code = b.get("/headers", &[s]).await.0;
        assert_eq!(code, StatusCode::FORBIDDEN, "{extra}");
    }

    // Leaving the group at the provider counts from the next renewal on.
    {
        let mut s = idp.state.lock().expect("lock");
        s.expires_in = Some(1);
        s.refresh_claims = Some(roles(json!(["guests"])));
    }
    let s = login_as(&mut b, &idp, "c", roles(json!(["staff"])))
        .await
        .unwrap();
    assert!(signed_in(&mut b, &s).await);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(b.get("/headers", &[s]).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_logout_goes_on_to_the_provider() {
    let idp = Idp::start().await;
    idp.state.lock().expect("lock").ends_sessions = true;
    let dir = TempDir::new("oidc-end");
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, json!({"post_logout_path": "/bye"})).await;
    let mut b = Browser::new(addr, &cert).await;
    let origin = ("origin", "https://app.test");
    let logout = async |b: &mut Browser, session: &str, headers: &[(&str, &str)]| {
        let (code, h, _) = b
            .request(
                http::Method::POST,
                "/_oidc/logout",
                &[session.to_owned()],
                headers,
            )
            .await;
        assert_eq!(code, StatusCode::SEE_OTHER);
        assert!(
            set_cookie(&h, "__Host-pgw_web").is_some_and(|(_, rest)| rest.contains("Max-Age=0"))
        );
        assert!(!signed_in(b, session).await);
        h["location"].to_str().expect("location").to_owned()
    };

    // A page's form: the provider ends its session and sends the browser
    // back.
    let s = login_as(&mut b, &idp, "alice", json!({})).await.unwrap();
    let to = logout(&mut b, &s, &[origin, ("sec-fetch-mode", "navigate")]).await;
    assert!(
        to.starts_with(&format!("{}/logout?ui=1&", idp.issuer)),
        "{to}"
    );
    let q = query_of(&to);
    assert_eq!(q["client_id"], "gw-web");
    assert_eq!(q["post_logout_redirect_uri"], "https://app.test/bye");
    assert_eq!(q["id_token_hint"].split('.').count(), 3);
    // Without a session here there may still be one there.
    let q = query_of(&logout(&mut b, "__Host-pgw_web=x.y", &[origin]).await);
    assert!(q.contains_key("client_id") && !q.contains_key("id_token_hint"));

    // A script cannot follow to another site: it stays here.
    let s = login_as(&mut b, &idp, "alice", json!({})).await.unwrap();
    let to = logout(&mut b, &s, &[origin, ("sec-fetch-mode", "cors")]).await;
    assert_eq!(to, "/bye");
    // Switched off.
    let off = json!({"provider_logout": false});
    let (_gw, cert, addr, _up) = oidc_app(&idp, &dir, off).await;
    let mut b = Browser::new(addr, &cert).await;
    let s = login_as(&mut b, &idp, "alice", json!({})).await.unwrap();
    assert_eq!(logout(&mut b, &s, &[origin]).await, "/");
}
