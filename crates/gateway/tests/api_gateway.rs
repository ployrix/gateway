//! The API Gateway module through the real proxy: API keys (scopes,
//! expiry, revocation, rotation, where the key may come from, what reaches
//! the upstream) and JWTs against a JWKS served over HTTPS (good tokens,
//! wrong claims, `alg` tricks, unknown key ids, an issuer that is down, an
//! oversized JWKS, a private address).

#![cfg(feature = "api-gateway")]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A key for the test consumer `acme` (id `0123456789abcdef`).
const KEY_A: &str =
    "pgk_0123456789abcdef_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
/// A second key of `acme` (rotation).
const KEY_B: &str =
    "pgk_1111111111111111_ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
/// A key without the scope the routes need.
const KEY_NOSCOPE: &str =
    "pgk_2222222222222222_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_EXPIRED: &str =
    "pgk_3333333333333333_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const KEY_REVOKED: &str =
    "pgk_4444444444444444_cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
/// A key of the disabled consumer `gone`.
const KEY_DISABLED: &str =
    "pgk_5555555555555555_dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

const ISSUER: &str = "https://idp.test/realms/main";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn hash(key: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    format!(
        "sha256:{}",
        d.as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn key_entry(key: &str, scopes: &[&str], extra: Value) -> Value {
    let mut v = json!({"id": &key[4..20], "hash": hash(key), "scopes": scopes});
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    v
}

/// Signing keys and the JWKS document that publishes them.
struct Signer {
    rsa: RsaKeyPair,
    rsa_jwk: Value,
    /// The RSA public key in the form an HS256 confusion attack would use
    /// as an HMAC secret.
    rsa_public_der: Vec<u8>,
    ec: EcdsaKeyPair,
    ec_jwk: Value,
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
        let rsa_jwk = json!({"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256",
            "n": B64.encode(&pc.n), "e": B64.encode(&pc.e)});
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("ec");
        let ec = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .expect("ec");
        let point = ec.public_key().as_ref();
        let ec_jwk = json!({"kty": "EC", "crv": "P-256", "kid": "ec-1",
            "x": B64.encode(&point[1..33]), "y": B64.encode(&point[33..])});
        Self {
            rsa_public_der: rsa.public().as_ref().to_vec(),
            rsa,
            rsa_jwk,
            ec,
            ec_jwk,
        }
    }

    fn jwks(&self) -> Value {
        json!({"keys": [self.rsa_jwk, self.ec_jwk]})
    }

    fn rs256(&self, kid: &str, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(json!({"alg": "RS256", "typ": "JWT", "kid": kid}).to_string()),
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

    fn es256(&self, kid: &str, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(json!({"alg": "ES256", "kid": kid}).to_string()),
            B64.encode(claims.to_string())
        );
        let sig = self
            .ec
            .sign(&SystemRandom::new(), input.as_bytes())
            .expect("sign");
        format!("{input}.{}", B64.encode(sig.as_ref()))
    }

    /// `alg: HS256` signed with the RSA public key as the HMAC secret.
    fn hs256_confusion(&self, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(json!({"alg": "HS256", "kid": "rsa-1"}).to_string()),
            B64.encode(claims.to_string())
        );
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.rsa_public_der);
        let tag = ring::hmac::sign(&k, input.as_bytes());
        format!("{input}.{}", B64.encode(tag.as_ref()))
    }

    fn unsigned(claims: &Value) -> String {
        format!(
            "{}.{}.",
            B64.encode(json!({"alg": "none"}).to_string()),
            B64.encode(claims.to_string())
        )
    }
}

fn claims(sub: &str, scope: &str) -> Value {
    json!({"iss": ISSUER, "aud": "orders-api", "sub": sub, "scope": scope,
           "iat": now() - 10, "exp": now() + 300})
}

/// A JWKS endpoint over HTTPS on 127.0.0.1 with a test CA.
struct JwksServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    doc: Arc<Mutex<Vec<u8>>>,
    down: Arc<AtomicBool>,
    /// Milliseconds every answer is held back.
    delay_ms: Arc<AtomicU64>,
    ca: std::path::PathBuf,
    _dir: TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for JwksServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl JwksServer {
    async fn start(doc: &Value) -> Self {
        use rustls::pki_types::pem::PemObject as _;
        let dir = TempDir::new("jwks");
        let cert = self_signed(dir.path(), "jwks", &["127.0.0.1"]);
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
        let hits = Arc::new(AtomicUsize::new(0));
        let body = Arc::new(Mutex::new(doc.to_string().into_bytes()));
        let down = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicU64::new(0));
        let (h, b, d, dl) = (hits.clone(), body.clone(), down.clone(), delay_ms.clone());
        let task = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let (acceptor, h, b, d, dl) = (
                    acceptor.clone(),
                    h.clone(),
                    b.clone(),
                    d.clone(),
                    dl.clone(),
                );
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(s).await else {
                        return;
                    };
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        h.fetch_add(1, Ordering::SeqCst);
                        let (status, body) = if d.load(Ordering::SeqCst) {
                            (500, Vec::new())
                        } else {
                            (200, b.lock().expect("lock").clone())
                        };
                        let wait = dl.load(Ordering::SeqCst);
                        async move {
                            tokio::time::sleep(Duration::from_millis(wait)).await;
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .expect("resp"),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        Self {
            addr,
            hits,
            doc: body,
            down,
            delay_ms,
            ca: cert.cert_path.clone(),
            _dir: dir,
            task,
        }
    }

    fn set(&self, doc: &[u8]) {
        *self.doc.lock().expect("lock") = doc.to_vec();
    }

    fn provider(&self, id: &str, allow_private: bool) -> Value {
        json!({"id": id, "issuer": ISSUER, "audiences": ["orders-api"],
               "jwks_url": format!("https://{}/realms/main/certs", self.addr),
               "ca_bundle": self.ca, "allow_private_addresses": allow_private,
               "algorithms": ["RS256", "ES256"], "min_refetch_seconds": 30})
    }
}

fn route(id: &str, host: &str, middlewares: Value) -> Value {
    json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": [host],
           "middlewares": middlewares, "action": {"type": "forward", "upstream": "u"}})
}

fn doc(
    upstream: SocketAddr,
    providers: Vec<Value>,
    keys: Vec<Value>,
    extra_routes: Vec<Value>,
) -> Value {
    let subjects = |s: &str| {
        if providers.is_empty() {
            json!([])
        } else {
            json!([{"provider": "idp", "subject": s}])
        }
    };
    let mut routes = vec![
        route(
            "keys",
            "keys.test",
            json!({"api_key": {"scopes": ["orders:read"], "consumer_header": "X-Consumer-Id"}}),
        ),
        route(
            "query",
            "query.test",
            json!({"api_key": {"header": "X-Key", "query_parameter": "api_key"}}),
        ),
        route("plain", "plain.test", json!({})),
    ];
    routes.extend(extra_routes);
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": upstream.to_string()}]}],
        "routes": routes,
        "api_gateway": {
            "consumers": [
                {"id": "acme", "name": "Acme", "api_keys": keys,
                 "jwt_subjects": subjects("svc-acme")},
                {"id": "gone", "name": "Gone", "enabled": false,
                 "api_keys": [key_entry(KEY_DISABLED, &["orders:read"], json!({}))],
                 "jwt_subjects": subjects("svc-gone")}
            ],
            "jwt_providers": providers
        }
    })
}

fn default_keys() -> Vec<Value> {
    vec![
        key_entry(
            KEY_A,
            &["orders:read", "orders:write"],
            json!({"created_at": now()}),
        ),
        key_entry(KEY_NOSCOPE, &["other"], json!({})),
        key_entry(
            KEY_EXPIRED,
            &["orders:read"],
            json!({"expires_at": now() - 1}),
        ),
        key_entry(KEY_REVOKED, &["orders:read"], json!({"revoked": true})),
    ]
}

fn jwt_route() -> Value {
    route(
        "jwt",
        "jwt.test",
        json!({"jwt": {"provider": "idp", "scopes": ["orders:read"], "consumer_header": "X-Consumer-Id"}}),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_keys_are_checked_scoped_and_never_forwarded() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(up.addr, vec![], default_keys(), vec![])))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let send = |host: &'static str, path: &'static str, headers: Vec<(&'static str, String)>| {
        let c = c.clone();
        async move {
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            c.send(host, http::Method::GET, path, Bytes::new(), &h)
                .await
        }
    };
    let bearer = |k: &str| ("authorization", format!("Bearer {k}"));

    // A good key in either default header; the upstream sees the consumer
    // id the gateway set and neither the key nor the client's own copy.
    for header in [bearer(KEY_A), ("x-api-key", KEY_A.to_owned())] {
        let (code, body, _) = send(
            "keys.test",
            "/headers",
            vec![header, ("x-consumer-id", "admin".into())],
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("x-consumer-id: acme\n"), "{body}");
        assert!(
            !body.contains("admin"),
            "spoofed consumer header kept: {body}"
        );
        assert!(
            !body.contains(KEY_A) && !body.contains("authorization"),
            "{body}"
        );
        assert!(!body.contains("x-api-key"), "{body}");
    }
    // Refused: no key (even with a forged consumer header), both headers,
    // a wrong secret, an unknown id, expired, revoked, disabled consumer.
    let wrong = KEY_A.replace("ff00", "ff01");
    let unknown = KEY_A.replace("0123456789abcdef", "fedcba9876543210");
    for headers in [
        vec![("x-consumer-id", "acme".to_owned())],
        vec![bearer(KEY_A), ("x-api-key", KEY_A.to_owned())],
        vec![bearer(&wrong)],
        vec![bearer(&unknown)],
        vec![bearer(KEY_EXPIRED)],
        vec![bearer(KEY_REVOKED)],
        vec![bearer(KEY_DISABLED)],
        vec![bearer("not-a-key")],
        vec![("authorization", format!("Basic {KEY_A}"))],
    ] {
        let (code, _, h) = send("keys.test", "/headers", headers.clone()).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{headers:?}");
        assert_eq!(h["www-authenticate"], "Bearer realm=\"api\"");
    }
    assert_eq!(
        up.hits.load(Ordering::SeqCst),
        2,
        "refused requests never reach the upstream"
    );
    // A good key without the route's scope.
    let (code, _, _) = send("keys.test", "/", vec![bearer(KEY_NOSCOPE)]).await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    // A custom header and the query string, only where the route allows it.
    let (code, body, _) = send("query.test", "/headers", vec![("x-key", KEY_A.into())]).await;
    assert_eq!(code, StatusCode::OK);
    assert!(!body.contains(KEY_A), "{body}");
    let (code, _, _) = send("query.test", "/", vec![bearer(KEY_A)]).await;
    assert_eq!(
        code,
        StatusCode::UNAUTHORIZED,
        "Bearer is not this route's header"
    );
    up.paths.lock().expect("lock").clear();
    let path: &'static str = Box::leak(format!("/orders?x=1&api_key={KEY_A}&y=2").into_boxed_str());
    let (code, _, _) = send("query.test", path, vec![]).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        up.paths.lock().expect("lock").as_slice(),
        ["/orders?x=1&y=2"]
    );
    let path: &'static str = Box::leak(format!("/orders?api_key={KEY_A}").into_boxed_str());
    let (code, _, _) = send("query.test", path, vec![]).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        up.paths.lock().expect("lock").last().map(String::as_str),
        Some("/orders")
    );
    let path: &'static str =
        Box::leak(format!("/orders?api_key={KEY_A}&api_key={KEY_A}").into_boxed_str());
    assert_eq!(
        send("query.test", path, vec![]).await.0,
        StatusCode::UNAUTHORIZED
    );
    let path: &'static str = Box::leak(format!("/orders?api_key={KEY_A}").into_boxed_str());
    assert_eq!(
        send("keys.test", path, vec![]).await.0,
        StatusCode::UNAUTHORIZED,
        "no query keys unless the route enables them"
    );

    // The plain route is untouched: credentials and the header pass as sent.
    let (code, body, _) = send(
        "plain.test",
        "/headers",
        vec![bearer("anything"), ("x-consumer-id", "client".into())],
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        body.contains("authorization: Bearer anything") && body.contains("x-consumer-id: client")
    );

    // The admin view lists keys without their digests.
    let listed = gw.api_consumers().to_string();
    assert!(
        listed.contains("\"prefix\":\"pgk_0123456789abcdef\""),
        "{listed}"
    );
    assert!(listed.contains("\"state\":\"expired\"") && listed.contains("\"state\":\"revoked\""));
    assert!(
        !listed.contains("sha256:") && !listed.contains(&KEY_A[21..]),
        "{listed}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_key_works_until_its_overlap_ends() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    let with = |old_expiry: u64| {
        vec![
            key_entry(KEY_A, &["orders:read"], json!({"expires_at": old_expiry})),
            key_entry(KEY_B, &["orders:read"], json!({"created_at": now()})),
        ]
    };
    gw.apply(config(doc(up.addr, vec![], with(now() + 3600), vec![])))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let get = |k: &str| {
        let c = c.clone();
        let h = format!("Bearer {k}");
        async move {
            c.send(
                "keys.test",
                http::Method::GET,
                "/",
                Bytes::new(),
                &[("authorization", &h)],
            )
            .await
            .0
        }
    };
    assert_eq!(
        get(KEY_A).await,
        StatusCode::OK,
        "old key during the overlap"
    );
    assert_eq!(get(KEY_B).await, StatusCode::OK, "new key");
    // The overlap ends: the old key's expiry is in the past.
    gw.apply(config(doc(up.addr, vec![], with(now() - 1), vec![])))
        .await
        .expect("apply");
    assert_eq!(get(KEY_A).await, StatusCode::UNAUTHORIZED);
    assert_eq!(get(KEY_B).await, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jwts_are_verified_against_the_issuers_jwks() {
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(
        up.addr,
        vec![jwks.provider("idp", true)],
        default_keys(),
        vec![jwt_route()],
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let call = |token: String| {
        let c = c.clone();
        async move {
            let h = format!("Bearer {token}");
            c.send(
                "jwt.test",
                http::Method::GET,
                "/headers",
                Bytes::new(),
                &[("authorization", &h), ("x-consumer-id", "forged")],
            )
            .await
        }
    };

    // The first request waits for the first fetch.
    let (code, body, _) = call(s.rs256("rsa-1", &claims("svc-acme", "orders:read"))).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(body.contains("x-consumer-id: acme\n"), "{body}");
    assert!(
        !body.contains("forged") && !body.contains("authorization"),
        "{body}"
    );
    // ES256, and a subject that is no consumer's: forwarded as itself.
    let (code, body, _) = call(s.es256("ec-1", &claims("someone", "a orders:read"))).await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        body.contains("x-consumer-id: jwt:idp:someone\n"),
        "an unmapped subject is namespaced: {body}"
    );
    // An identity provider's user named like a consumer is not that
    // consumer to the upstream.
    let (code, body, _) = call(s.es256("ec-1", &claims("acme", "orders:read"))).await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-consumer-id: jwt:idp:acme\n"), "{body}");
    assert!(!body.contains("x-consumer-id: acme\n"), "{body}");
    assert_eq!(jwks.hits.load(Ordering::SeqCst), 1, "keys are cached");

    let mut wrong_iss = claims("svc-acme", "orders:read");
    wrong_iss["iss"] = "https://evil.test".into();
    let mut wrong_aud = claims("svc-acme", "orders:read");
    wrong_aud["aud"] = json!(["other-api"]);
    let mut expired = claims("svc-acme", "orders:read");
    expired["exp"] = (now() - 3600).into();
    let mut early = claims("svc-acme", "orders:read");
    early["nbf"] = (now() + 3600).into();
    let good = claims("svc-acme", "orders:read");
    let mut tampered = s.rs256("rsa-1", &good);
    let mid = tampered.find('.').unwrap() + 3;
    tampered.replace_range(
        mid..mid + 1,
        if &tampered[mid..=mid] == "A" {
            "B"
        } else {
            "A"
        },
    );
    for (what, token) in [
        ("wrong issuer", s.rs256("rsa-1", &wrong_iss)),
        ("wrong audience", s.rs256("rsa-1", &wrong_aud)),
        ("expired", s.rs256("rsa-1", &expired)),
        ("not yet valid", s.rs256("rsa-1", &early)),
        ("alg none", Signer::unsigned(&good)),
        ("HS256 with the RSA public key", s.hs256_confusion(&good)),
        ("RSA key id on an ES256 token", s.es256("rsa-1", &good)),
        (
            "disabled consumer",
            s.rs256("rsa-1", &claims("svc-gone", "orders:read")),
        ),
        ("tampered claims", tampered),
        ("garbage", "a.b.c".into()),
    ] {
        let (code, _, h) = call(token).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{what}");
        assert!(
            h["www-authenticate"]
                .to_str()
                .unwrap()
                .contains("invalid_token"),
            "{what}"
        );
    }
    // No token at all.
    let (code, _, _) = c.get("jwt.test", "/").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    // A valid token without the route's scope.
    let (code, _, h) = call(s.rs256("rsa-1", &claims("svc-acme", "orders:write"))).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(
        h["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
    assert_eq!(
        jwks.hits.load(Ordering::SeqCst),
        1,
        "bad tokens fetch nothing"
    );
    assert_eq!(up.hits.load(Ordering::SeqCst), 3);

    let status = serde_json::to_value(gw.jwt_providers()).unwrap();
    assert_eq!(status[0]["state"], "ok", "{status}");
    assert_eq!(status[0]["key_ids"], json!(["rsa-1", "ec-1"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_key_id_refetches_once_per_interval() {
    let s = Signer::new();
    let jwks = JwksServer::start(&json!({"keys": [s.ec_jwk]})).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(
        up.addr,
        vec![jwks.provider("idp", true)],
        vec![],
        vec![jwt_route()],
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let call = |token: String| {
        let c = c.clone();
        async move {
            let h = format!("Bearer {token}");
            c.send(
                "jwt.test",
                http::Method::GET,
                "/",
                Bytes::new(),
                &[("authorization", &h)],
            )
            .await
            .0
        }
    };
    // The scheduled first fetch, so every later one is a request's.
    assert!(
        eventually(Duration::from_secs(10), || jwks.hits.load(Ordering::SeqCst)
            == 1)
        .await
    );
    let good = claims("svc-acme", "orders:read");
    assert_eq!(call(s.es256("ec-1", &good)).await, StatusCode::OK);
    assert_eq!(jwks.hits.load(Ordering::SeqCst), 1);
    // The issuer rotates in a new RSA key; the first token signed with it
    // makes the gateway fetch the keys again.
    jwks.set(s.jwks().to_string().as_bytes());
    assert_eq!(call(s.rs256("rsa-1", &good)).await, StatusCode::OK);
    assert_eq!(jwks.hits.load(Ordering::SeqCst), 2);
    // Unknown ids within min_refetch_seconds do not fetch again.
    for _ in 0..5 {
        assert_eq!(
            call(s.rs256("rsa-9", &good)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(jwks.hits.load(Ordering::SeqCst), 2, "rate limited");
    // Once the interval has passed, one fetch more, and still refused.
    gw.jwt_provider("idp")
        .expect("provider")
        .backdate(Duration::ZERO);
    assert_eq!(
        call(s.rs256("rsa-9", &good)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(jwks.hits.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_down_issuer_is_bridged_until_max_stale_then_refused() {
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(
        up.addr,
        vec![jwks.provider("idp", true)],
        vec![],
        vec![jwt_route()],
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let token = s.rs256("rsa-1", &claims("svc-acme", "orders:read"));
    let call = || {
        let c = c.clone();
        let h = format!("Bearer {token}");
        async move {
            c.send(
                "jwt.test",
                http::Method::GET,
                "/",
                Bytes::new(),
                &[("authorization", &h)],
            )
            .await
            .0
        }
    };
    assert_eq!(call().await, StatusCode::OK);
    jwks.down.store(true, Ordering::SeqCst);
    let p = gw.jwt_provider("idp").expect("provider");
    // Older than the refresh interval: a fetch is tried, fails, and the
    // last keys stay in use.
    p.backdate(Duration::from_secs(2 * 3600));
    assert_eq!(call().await, StatusCode::OK);
    let st = serde_json::to_value(p.status()).unwrap();
    assert_eq!(st["state"], "stale", "{st}");
    assert!(
        st["last_error"].as_str().unwrap().contains("answered 500"),
        "{st}"
    );
    // Past max_stale_seconds (a day by default) the keys are not used.
    p.backdate(Duration::from_secs(86_400));
    assert_eq!(call().await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::to_value(p.status()).unwrap()["state"],
        "unavailable"
    );
    // The issuer comes back: the next request fetches and passes.
    jwks.down.store(false, Ordering::SeqCst);
    p.backdate(Duration::ZERO);
    assert_eq!(call().await, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_jwks_and_private_addresses_are_refused() {
    let s = Signer::new();
    let big = JwksServer::start(&s.jwks()).await;
    let mut huge = s.jwks();
    huge["padding"] = "x".repeat(70 * 1024).into();
    big.set(huge.to_string().as_bytes());
    let private = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    let mut second = jwt_route();
    second["id"] = "jwt-private".into();
    second["hosts"] = json!(["private.test"]);
    second["middlewares"]["jwt"]["provider"] = "private".into();
    let d = doc(
        up.addr,
        vec![
            big.provider("idp", true),
            private.provider("private", false),
        ],
        vec![],
        vec![jwt_route(), second],
    );
    gw.apply(config(d)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let h = format!(
        "Bearer {}",
        s.rs256("rsa-1", &claims("svc-acme", "orders:read"))
    );
    for host in ["jwt.test", "private.test"] {
        let (code, _, _) = c
            .send(
                host,
                http::Method::GET,
                "/",
                Bytes::new(),
                &[("authorization", &h)],
            )
            .await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{host}");
    }
    let st = serde_json::to_value(gw.jwt_providers()).unwrap();
    assert!(
        st[0]["last_error"].as_str().unwrap().contains("limit"),
        "{st}"
    );
    assert!(
        st[1]["last_error"]
            .as_str()
            .unwrap()
            .contains("non-public address 127.0.0.1"),
        "{st}"
    );
    assert_eq!(private.hits.load(Ordering::SeqCst), 0, "never connected");
    // The module reports what it runs and why it is degraded.
    let report = serde_json::to_value(gw.modules().await).unwrap();
    let m = report["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "api_gateway")
        .unwrap();
    assert_eq!(m["health"]["status"], "degraded", "{m}");
    assert_eq!(m["runtime"]["tasks"], 2);
    assert_eq!(m["runtime"]["clients"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_module_in_use_nothing_runs_and_disabling_names_the_users() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    let plain = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [route("plain", "plain.test", json!({}))]
    });
    gw.apply(config(plain.clone())).await.expect("apply");
    let report = serde_json::to_value(gw.modules().await).unwrap();
    let m = report["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "api_gateway")
        .unwrap()
        .clone();
    assert_eq!(m["state"], "enabled");
    assert_eq!(m["health"]["status"], "idle");
    assert_eq!(
        m["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let (code, body, _) = c
        .send(
            "plain.test",
            http::Method::GET,
            "/headers",
            Bytes::new(),
            &[("authorization", "Bearer x"), ("x-api-key", "y")],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("authorization: Bearer x") && body.contains("x-api-key: y"));

    // A document that uses the module while disabling it is refused with
    // every user named; the live one stays.
    let mut d = doc(up.addr, vec![], default_keys(), vec![]);
    d["modules"] = json!({"api_gateway": {"enabled": false}});
    let err = gw.apply(config(d)).await.unwrap_err().to_string();
    assert!(
        err.contains("api_gateway is disabled but the configuration uses it"),
        "{err}"
    );
    assert!(
        err.contains("routes[0].middlewares.api_key (route 'keys')"),
        "{err}"
    );
    assert!(
        err.contains("routes[1].middlewares.api_key (route 'query')"),
        "{err}"
    );

    // Removing the users and disabling it is fine; providers stop.
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    gw.apply(config(doc(
        up.addr,
        vec![jwks.provider("idp", true)],
        vec![],
        vec![],
    )))
    .await
    .expect("apply");
    assert!(gw.jwt_provider("idp").is_some());
    let mut off = plain;
    off["modules"] = json!({"api_gateway": {"enabled": false}});
    gw.apply(config(off)).await.expect("apply");
    assert!(gw.jwt_provider("idp").is_none());
    let report = serde_json::to_value(gw.modules().await).unwrap();
    let m = report["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "api_gateway")
        .unwrap()
        .clone();
    assert_eq!(m["state"], "disabled");
    assert_eq!(
        m["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );
}

/// The headers the upstream received, as `name: value` lines, for a raw
/// request with the given extra header lines.
async fn raw_headers(gw: &Gateway, host: &str, path: &str, lines: &[&str]) -> String {
    let addr = gw.listener_addr("web").await.expect("addr");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for l in lines {
        req.push_str(l);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    raw(addr, req.as_bytes(), Duration::from_secs(5)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn underscore_spellings_of_identity_headers_never_reach_the_upstream() {
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(
        up.addr,
        vec![jwks.provider("idp", true)],
        default_keys(),
        vec![jwt_route()],
    )))
    .await
    .expect("apply");
    let forged = [
        "X_Consumer_Id: admin",
        "X-Consumer_Id: admin2",
        "x_consumer_id: admin3",
        "X_Real_IP: 6.6.6.6",
        "X_Forwarded_For: 6.6.6.7",
        "X-Forwarded_Proto: gopher",
        "Keep_This: yes",
    ];
    fn with<'a>(forged: &[&'a str], extra: &'a str) -> Vec<&'a str> {
        let mut v = forged.to_vec();
        v.push(extra);
        v
    }
    let key = format!("Authorization: Bearer {KEY_A}");
    let jwt = format!(
        "Authorization: Bearer {}",
        s.rs256("rsa-1", &claims("svc-acme", "orders:read"))
    );
    for (host, auth) in [("keys.test", key), ("jwt.test", jwt)] {
        let out = raw_headers(&gw, host, "/headers", &with(&forged, &auth)).await;
        assert!(out.starts_with("HTTP/1.1 200"), "{host}: {out}");
        assert!(out.contains("x-consumer-id: acme\n"), "{host}: {out}");
        for gone in [
            "admin",
            "6.6.6",
            "gopher",
            "x_consumer_id",
            "x_real_ip",
            "x_forwarded",
        ] {
            assert!(
                !out.to_ascii_lowercase().contains(gone),
                "{host} {gone}: {out}"
            );
        }
        assert!(
            out.contains("keep_this: yes"),
            "unrelated headers stay: {out}"
        );
    }
    // The credential header with an underscore spelling is dropped too.
    let out = raw_headers(
        &gw,
        "keys.test",
        "/headers",
        &[
            &format!("X-API-Key: {KEY_A}"),
            &format!("X_API_Key: {KEY_A}"),
        ],
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(!out.to_ascii_lowercase().contains("x_api_key"), "{out}");
    assert!(!out.contains(KEY_A), "{out}");
}

fn tenant_doc(
    up: SocketAddr,
    jwks: &JwksServer,
    consumer_tenant: &str,
    provider_tenant: Option<&str>,
) -> Value {
    let mut d = doc(
        up,
        vec![jwks.provider("idp", true)],
        default_keys(),
        vec![
            json!({"id": "jwtr", "tenant": "t", "listeners": ["web"], "hosts": ["jwtr.test"],
                   "middlewares": {"jwt": {"provider": "idp", "require_consumer": true}},
                   "action": {"type": "forward", "upstream": "u"}}),
        ],
    );
    d["api_gateway"]["consumers"][0]["tenant"] = consumer_tenant.into();
    if let Some(t) = provider_tenant {
        d["api_gateway"]["jwt_providers"][0]["tenant"] = t.into();
    }
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consumers_and_providers_bound_to_a_tenant_serve_only_its_routes() {
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    // Consumer `acme` belongs to tenant `other`; the routes are tenant `t`.
    gw.apply(config(tenant_doc(up.addr, &jwks, "other", None)))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let key = format!("Bearer {KEY_A}");
    let (code, _, _) = c
        .send(
            "keys.test",
            http::Method::GET,
            "/",
            Bytes::new(),
            &[("authorization", &key)],
        )
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED, "another tenant's key");
    let tok = format!(
        "Bearer {}",
        s.rs256("rsa-1", &claims("svc-acme", "orders:read"))
    );
    let (code, _, _) = c
        .send(
            "jwtr.test",
            http::Method::GET,
            "/",
            Bytes::new(),
            &[("authorization", &tok)],
        )
        .await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "another tenant's consumer is no consumer"
    );
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);

    // The same consumer in tenant `t` is served.
    gw.apply(config(tenant_doc(up.addr, &jwks, "t", Some("t"))))
        .await
        .expect("apply");
    let (code, _, _) = c
        .send(
            "keys.test",
            http::Method::GET,
            "/",
            Bytes::new(),
            &[("authorization", &key)],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _, _) = c
        .send(
            "jwtr.test",
            http::Method::GET,
            "/",
            Bytes::new(),
            &[("authorization", &tok)],
        )
        .await;
    assert_eq!(code, StatusCode::OK);

    // A provider of another tenant cannot be named by a route.
    let err = gw
        .apply(config(tenant_doc(up.addr, &jwks, "t", Some("other"))))
        .await
        .expect_err("provider of another tenant");
    assert!(
        err.to_string().contains("belongs to another tenant"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_does_not_queue_behind_a_fetch_in_flight() {
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(
        up.addr,
        vec![jwks.provider("idp", true)],
        vec![],
        vec![jwt_route()],
    )))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let call = |kid: &'static str| {
        let c = c.clone();
        let t = format!(
            "Bearer {}",
            s.rs256(kid, &claims("svc-acme", "orders:read"))
        );
        async move {
            let started = std::time::Instant::now();
            let (code, _, _) = c
                .send(
                    "jwt.test",
                    http::Method::GET,
                    "/",
                    Bytes::new(),
                    &[("authorization", &t)],
                )
                .await;
            (code, started.elapsed())
        }
    };
    assert_eq!(call("rsa-1").await.0, StatusCode::OK, "keys loaded");
    // The issuer is slow from now on; a token with an unknown kid starts a
    // fetch, and a second one arrives while it runs.
    jwks.delay_ms.store(2_500, Ordering::SeqCst);
    gw.jwt_provider("idp")
        .expect("provider")
        .backdate(Duration::ZERO);
    let slow = tokio::spawn(call("rsa-8"));
    assert!(
        eventually(Duration::from_secs(5), || jwks.hits.load(Ordering::SeqCst)
            >= 2)
        .await,
        "the fetch started"
    );
    let (code, took) = call("rsa-9").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(
        took < Duration::from_millis(800),
        "answered from the cache, not after the fetch: {took:?}"
    );
    let (code, _) = slow.await.expect("task");
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ca_bundle_is_read_again_at_every_scheduled_refresh() {
    let s = Signer::new();
    let jwks = JwksServer::start(&s.jwks()).await;
    let up = upstream("app").await;
    let dir = TempDir::new("ca-reload");
    let ca = dir.path().join("ca.pem");
    let right = std::fs::read(&jwks.ca).expect("ca");
    std::fs::write(&ca, &right).expect("write");
    let other = self_signed(dir.path(), "other", &["127.0.0.1"]);
    let wrong = std::fs::read(&other.cert_path).expect("other ca");
    let mut p = jwks.provider("idp", true);
    p["ca_bundle"] = json!(ca);
    let gw = Gateway::new(None);
    gw.apply(config(doc(up.addr, vec![p], vec![], vec![jwt_route()])))
        .await
        .expect("apply");
    let provider = gw.jwt_provider("idp").expect("provider");
    assert!(
        provider.refresh_now().await,
        "the CA in the file is trusted"
    );
    // The operator rotates the bundle to a CA that does not sign the
    // issuer's certificate: the next refresh must use it.
    std::fs::write(&ca, &wrong).expect("write");
    assert!(!provider.refresh_now().await, "the new bundle is in force");
    // An unreadable or empty bundle keeps the roots in use.
    std::fs::write(&ca, &right).expect("write");
    assert!(provider.refresh_now().await, "restored");
    std::fs::write(&ca, b"not a pem").expect("write");
    assert!(
        provider.refresh_now().await,
        "a bad file keeps the old roots"
    );
    std::fs::write(&ca, vec![b'#'; 2 * 1024 * 1024]).expect("write");
    assert!(
        provider.refresh_now().await,
        "an oversized file keeps the old roots"
    );
}

/// A header named in the client's `Connection` is removed before the next
/// hop: the consumer header the gateway set must not be.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_cannot_have_the_consumer_header_removed_as_hop_by_hop() {
    let up = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(up.addr, vec![], default_keys(), vec![])))
        .await
        .expect("apply");
    let key = format!("Authorization: Bearer {KEY_A}");
    let out = raw_headers(
        &gw,
        "keys.test",
        "/headers",
        &["Connection: X-Consumer-Id", &key],
    )
    .await;
    assert!(out.contains("x-consumer-id: acme\n"), "{out}");
}

/// A copy of a request says neither who the client is nor how it proved it:
/// not the consumer header the gateway sets, not the key, under a name of
/// the route's own or in the query.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mirror_gets_neither_the_key_nor_the_consumer() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let one = upstream("one").await;
    let shadow = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let shadow_addr = shadow.local_addr().expect("address");
    let copies = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = copies.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = shadow.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read_u8().await {
                        Ok(b) => head.push(b),
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).to_lowercase();
                seen.lock().expect("lock").push(head);
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    let mut copied = route(
        "copied",
        "copied.test",
        json!({"api_key": {"header": "X-Key", "query_parameter": "api_key",
                           "consumer_header": "X-Consumer-Id"}}),
    );
    copied["mirror"] = json!({"upstream": "shadow", "percent": 100, "include_query": true});
    let mut d = doc(one.addr, Vec::new(), default_keys(), vec![copied]);
    d["upstreams"].as_array_mut().expect("list").push(
        json!({"id": "shadow", "tenant": "t", "targets": [{"address": shadow_addr.to_string()}]}),
    );
    let gw = Gateway::new(None);
    gw.apply(config(d)).await.expect("valid configuration");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("listener"));
    let by_query = format!("/headers?a=1&api_key={KEY_A}");
    let page = format!("https://copied.test{by_query}");
    for (path, headers) in [
        ("/headers?a=1", vec![("x-key", KEY_A), ("referer", &page)]),
        (by_query.as_str(), vec![("x-consumer-id", "forged")]),
    ] {
        let (code, body, _) = c
            .send(
                "copied.test",
                http::Method::GET,
                path,
                Bytes::new(),
                &headers,
            )
            .await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("x-consumer-id: acme\n"), "{body}");
    }
    assert!(
        eventually(Duration::from_secs(3), || copies
            .lock()
            .expect("lock")
            .len()
            == 2)
        .await,
        "both were copied"
    );
    for copy in copies.lock().expect("lock").iter() {
        assert!(copy.starts_with("get /headers?a=1 http/1.1\r\n"), "{copy}");
        for secret in [
            "pgk_",
            "x-key",
            "x-consumer-id",
            "acme",
            "forged",
            "referer",
        ] {
            assert!(!copy.contains(secret), "{secret} in {copy}");
        }
    }
}

/// A fetched list of bad addresses (`blocklist.sources`): every part or
/// nothing, only from a server whose certificate is trusted.
#[tokio::test]
async fn a_blocklist_is_fetched_whole_and_only_from_a_trusted_server() {
    use ployrix_gateway::{api_gateway::outbound::Outbound, blocklist::download};
    let srv = JwksServer::start(&json!({"cidr": "198.51.100.0/24"})).await;
    let url = |p: &str| format!("https://127.0.0.1:{}/{p}", srv.addr.port());
    let both = [url("v4"), url("v6")];
    let trusted = Outbound::new(Some(&srv.ca), true).expect("client");
    let text = download(&trusted, &both).await.expect("both parts");
    assert_eq!(text.lines().count(), 2, "{text}");
    assert_eq!(srv.hits.load(Ordering::SeqCst), 2);

    srv.down.store(true, Ordering::SeqCst);
    let e = download(&trusted, &both).await.expect_err("500");
    assert!(e.contains("answered 500"), "{e}");
    srv.down.store(false, Ordering::SeqCst);

    let public = Outbound::new(None, true).expect("client");
    assert!(download(&public, &both).await.is_err(), "unknown authority");
    let public_only = Outbound::new(Some(&srv.ca), false).expect("client");
    assert!(
        download(&public_only, &both).await.is_err(),
        "a private address"
    );
    *srv.doc.lock().expect("lock") = vec![b'x'; ployrix_gateway::blocklist::MAX_BYTES + 1];
    assert!(download(&trusted, &both).await.is_err(), "too large");
}
