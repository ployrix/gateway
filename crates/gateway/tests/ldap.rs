//! Sign-in against an LDAP directory (`middlewares.ldap`) through the
//! real proxy, with a small directory in the test: how the password gets
//! there (LDAPS, StartTLS, never readable to a public address), whose it
//! must be, groups, what the application sees, what is remembered, and
//! what happens when a server is down or the directory is misused.

#![cfg(feature = "api-gateway")]

mod common;

use base64::Engine as _;
use bytes::Bytes;
use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;

const LOOKUP: &str = "cn=lookup,dc=corp,dc=test";
const ALI: &str = "uid=ali,ou=people,dc=corp,dc=test";
const AYSE: &str = "cn=Ayse\\, K,ou=people,dc=corp,dc=test";

/// How the directory speaks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Plain,
    Tls,
    StartTls,
    /// Says no to StartTLS.
    NoStartTls,
    /// Agrees, and puts a readable "yes" to the bind in front of TLS.
    Injects,
    /// Takes connections and says nothing.
    Silent,
    /// Thinks about every password for [`SLOW`].
    Slow,
}

const SLOW: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Log {
    connections: usize,
    /// Name and whether the password was right.
    binds: Vec<(String, bool)>,
    /// A bind came over a readable connection.
    readable: bool,
}

struct Dir {
    addr: SocketAddr,
    log: Arc<Mutex<Log>>,
    /// Passwords by the name they are tried under.
    passwords: Arc<Mutex<Vec<(String, String)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Dir {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Dir {
    fn binds(&self) -> Vec<(String, bool)> {
        std::mem::take(&mut self.log.lock().expect("log").binds)
    }

    fn set_password(&self, name: &str, password: &str) {
        let mut p = self.passwords.lock().expect("passwords");
        p.retain(|(n, _)| n != name);
        p.push((name.into(), password.into()));
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    // Four bytes of length always, as Active Directory writes them.
    let mut out = vec![tag, 0x84];
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content);
    out
}

fn next(b: &mut &[u8]) -> (u8, Vec<u8>) {
    let (tag, first) = (b[0], b[1]);
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        let len = b[2..2 + n]
            .iter()
            .fold(0usize, |l, b| (l << 8) | usize::from(*b));
        (len, 2 + n)
    };
    let content = b[head..head + len].to_vec();
    *b = &b[head + len..];
    (tag, content)
}

fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).expect("text")
}

type Entry = (&'static str, Vec<(&'static str, Vec<&'static str>)>);

fn entries() -> Vec<Entry> {
    vec![
        (
            ALI,
            vec![
                ("objectClass", vec!["person"]),
                ("uid", vec!["ali"]),
                ("mail", vec!["ali@corp.test"]),
                (
                    "memberOf",
                    vec![
                        "CN=Ops,OU=groups,DC=corp,DC=test",
                        "cn=dev,ou=groups,dc=corp,dc=test",
                    ],
                ),
            ],
        ),
        (
            AYSE,
            vec![
                ("objectClass", vec!["person"]),
                ("uid", vec!["ayse"]),
                ("memberOf", vec!["cn=ops,ou=elsewhere,dc=corp,dc=test"]),
            ],
        ),
        (
            "uid=twin1,dc=corp,dc=test",
            vec![("objectClass", vec!["person"]), ("uid", vec!["twin"])],
        ),
        (
            "uid=twin2,dc=corp,dc=test",
            vec![("objectClass", vec!["person"]), ("uid", vec!["twin"])],
        ),
        (
            "cn=audit,ou=groups,dc=corp,dc=test",
            vec![("cn", vec!["audit"]), ("member", vec![AYSE])],
        ),
    ]
}

fn matches(e: &Entry, f: &(u8, Vec<u8>)) -> bool {
    let values = |a: &str| {
        e.1.iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(a))
            .flat_map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    let mut c = &f.1[..];
    match f.0 {
        0xa0 | 0xa1 => {
            let mut all = Vec::new();
            while !c.is_empty() {
                all.push(matches(e, &next(&mut c)));
            }
            if f.0 == 0xa0 {
                all.iter().all(|x| *x)
            } else {
                all.contains(&true)
            }
        }
        0xa3 => {
            let (a, v) = (text(&next(&mut c).1), text(&next(&mut c).1));
            values(&a).iter().any(|x| x.eq_ignore_ascii_case(&v))
        }
        0x87 => !values(&text(&f.1)).is_empty(),
        _ => panic!("a filter the test does not know: {:#x}", f.0),
    }
}

async fn message(io: &mut (impl AsyncRead + Unpin)) -> Option<(Vec<u8>, u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    io.read_exact(&mut head).await.ok()?;
    let len = if head[1] < 0x80 {
        usize::from(head[1])
    } else {
        let mut l = vec![0u8; usize::from(head[1] & 0x7f)];
        io.read_exact(&mut l).await.ok()?;
        l.iter().fold(0, |n, b| (n << 8) | usize::from(*b))
    };
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await.ok()?;
    let mut b = &body[..];
    let id = next(&mut b).1;
    let (tag, op) = next(&mut b);
    Some((id, tag, op))
}

fn reply(id: &[u8], tag: u8, op: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(2, id), tlv(tag, op)].concat())
}

fn result(id: &[u8], tag: u8, code: u8) -> Vec<u8> {
    let op = [tlv(0x0a, &[code]), tlv(4, b""), tlv(4, b"")].concat();
    reply(id, tag, &op)
}

type Passwords = Arc<Mutex<Vec<(String, String)>>>;

/// Answers one connection; `true`: the client asked for TLS.
async fn serve(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    way: Way,
    secured: bool,
    log: &Arc<Mutex<Log>>,
    passwords: &Passwords,
) -> bool {
    while let Some((id, tag, op)) = message(io).await {
        let mut b = &op[..];
        let out = match tag {
            0x77 => {
                assert_eq!(next(&mut b).1, b"1.3.6.1.4.1.1466.20037");
                let code = if way == Way::NoStartTls { 2 } else { 0 };
                let mut out = result(&id, 0x78, code);
                if way == Way::Injects {
                    out.extend(result(&[id[0] + 1], 0x61, 0));
                }
                let _ = io.write_all(&out).await;
                if way != Way::NoStartTls {
                    return true;
                }
                continue;
            }
            0x60 => {
                next(&mut b);
                let (name, password) = (text(&next(&mut b).1), text(&next(&mut b).1));
                let good = passwords
                    .lock()
                    .expect("passwords")
                    .iter()
                    .any(|(n, p)| n.eq_ignore_ascii_case(&name) && *p == password);
                {
                    let mut l = log.lock().expect("log");
                    l.binds.push((name, good));
                    l.readable |= !secured;
                }
                if way == Way::Slow {
                    tokio::time::sleep(SLOW).await;
                }
                result(&id, 0x61, if good { 0 } else { 49 })
            }
            0x63 => {
                let base = text(&next(&mut b).1).to_lowercase();
                let scope = next(&mut b).1[0];
                for _ in 0..4 {
                    next(&mut b);
                }
                let filter = next(&mut b);
                let mut out = Vec::new();
                for e in entries() {
                    let dn = e.0.to_lowercase();
                    let there = if scope == 0 {
                        dn == base
                    } else {
                        dn.ends_with(&base)
                    };
                    if there && matches(&e, &filter) {
                        let attributes: Vec<u8> =
                            e.1.iter()
                                .flat_map(|(n, v)| {
                                    let set: Vec<u8> =
                                        v.iter().flat_map(|v| tlv(4, v.as_bytes())).collect();
                                    tlv(0x30, &[tlv(4, n.as_bytes()), tlv(0x31, &set)].concat())
                                })
                                .collect();
                        let op = [tlv(4, e.0.as_bytes()), tlv(0x30, &attributes)].concat();
                        out.extend(reply(&id, 0x64, &op));
                    }
                }
                out.extend(result(&id, 0x65, 0));
                out
            }
            _ => return false,
        };
        if io.write_all(&out).await.is_err() {
            return false;
        }
    }
    false
}

async fn directory(way: Way, cert: &TestCert) -> Dir {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let log = Arc::new(Mutex::new(Log::default()));
    let passwords: Passwords = Arc::default();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::pem::PemObject::from_pem_file(&cert.key_path).expect("key");
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der.clone()], key)
        .expect("certificate");
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let (l, p) = (log.clone(), passwords.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            let (l, p, tls) = (l.clone(), p.clone(), tls.clone());
            tokio::spawn(async move {
                l.lock().expect("log").connections += 1;
                if way == Way::Silent {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                if !matches!(way, Way::Tls | Way::Slow) && !serve(&mut s, way, false, &l, &p).await
                {
                    return;
                }
                if let Ok(mut s) = tls.accept(s).await {
                    serve(&mut s, way, true, &l, &p).await;
                }
            });
        }
    });
    let d = Dir {
        addr,
        log,
        passwords,
        task,
    };
    d.set_password(LOOKUP, "lookup-pw");
    d.set_password(ALI, "ali-pw");
    d.set_password(AYSE, "ayse-pw");
    d
}

struct Setup {
    tmp: TempDir,
    cert: TestCert,
    app: Upstream,
}

async fn setup(tag: &str) -> Setup {
    let tmp = TempDir::new(tag);
    let cert = self_signed(tmp.path(), "dir", &["localhost"]);
    Setup {
        cert,
        app: upstream("app").await,
        tmp,
    }
}

impl Setup {
    fn secret(&self, name: &str, value: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let p = self.tmp.path().join(name);
        std::fs::write(&p, value).expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("mode");
        p
    }

    /// A directory entry that looks users up, with `extra` over it.
    fn looks_up(&self, url: &str, extra: Value) -> Value {
        let mut d = json!({
            "id": "corp", "urls": [url], "ca_bundle": self.cert.cert_path,
            "bind_dn": LOOKUP, "bind_password_file": self.secret("bind.pw", "lookup-pw\n"),
            "base_dn": "dc=corp,dc=test", "timeout_ms": 3000,
        });
        for (k, v) in extra.as_object().expect("object") {
            d[k] = v.clone();
        }
        d
    }

    /// `middlewares` are on `a.test` and on `b.test`, two routes.
    async fn gateway(&self, dir: Value, middlewares: Value) -> Site {
        self.gateway_with(dir, middlewares.clone(), middlewares)
            .await
    }

    async fn gateway_with(&self, dir: Value, middlewares: Value, others: Value) -> Site {
        let gw = Gateway::new(None);
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t",
                "targets": [{"address": self.app.addr.to_string()}]}],
            "routes": [
                {"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                 "middlewares": middlewares, "action": {"type": "forward", "upstream": "u"}},
                {"id": "r2", "tenant": "t", "listeners": ["web"], "hosts": ["b.test"],
                 "middlewares": others, "action": {"type": "forward", "upstream": "u"}},
            ],
            "api_gateway": {"ldap_directories": [dir]},
        });
        gw.apply(config(doc)).await.expect("apply");
        let client = HttpClient::new(gw.listener_addr("web").await.expect("address"));
        Site { gw, client }
    }
}

struct Site {
    gw: Arc<Gateway>,
    client: HttpClient,
}

fn basic(user: &str, password: &str) -> String {
    let v = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {v}")
}

impl Site {
    async fn sign_in(&self, user: &str, password: &str) -> (StatusCode, String) {
        self.sign_in_at("a.test", user, password).await
    }

    async fn sign_in_at(&self, host: &str, user: &str, password: &str) -> (StatusCode, String) {
        let auth = basic(user, password);
        let h = [
            ("authorization", &*auth),
            ("x-user", "admin"),
            ("X-Groups", "root"),
        ];
        let (code, body, _) = self
            .client
            .send(host, http::Method::GET, "/headers", Bytes::new(), &h)
            .await;
        (code, body)
    }

    fn last_error(&self) -> String {
        let s = self.gw.api_shared().statuses();
        s["ldap_directories"][0]["last_error"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

const NAMED: &str = r#"{"directory": "corp", "user_header": "X-User",
    "email_header": "X-Mail", "groups_header": "X-Groups"}"#;

fn named(extra: Value) -> Value {
    let mut l: Value = serde_json::from_str(NAMED).expect("json");
    for (k, v) in extra.as_object().expect("object") {
        l[k] = v.clone();
    }
    json!({"ldap": l})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_signs_in_over_every_encrypted_way() {
    let s = setup("ldap-ways").await;
    for way in [Way::Tls, Way::StartTls] {
        let d = directory(way, &s.cert).await;
        let scheme = if way == Way::Tls { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://localhost:{}", d.addr.port());
        let site = s
            .gateway(s.looks_up(&url, json!({})), named(json!({})))
            .await;
        let (code, _, h) = site.client.get("a.test", "/headers").await.pick();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
        assert!(h.starts_with("Basic "), "{h}");
        assert!(d.binds().is_empty(), "nothing to ask about");

        let (code, body) = site.sign_in("ALI", "ali-pw").await;
        assert_eq!(code, StatusCode::OK, "{}", site.last_error());
        // The directory's spelling of the name, no copy the client sent,
        // and nothing of the password.
        assert!(body.contains("x-user: ali\n"), "{body}");
        assert!(body.contains("x-mail: ali@corp.test\n"), "{body}");
        assert!(body.contains("x-groups: Ops,dev\n"), "{body}");
        assert!(!body.contains("admin") && !body.contains("root"), "{body}");
        assert!(!body.to_lowercase().contains("authorization"), "{body}");
        assert_eq!(d.binds(), [(LOOKUP.into(), true), (ALI.into(), true)]);
        assert!(!d.log.lock().expect("log").readable);
    }
}

/// `(status, body, the challenge)`.
trait Pick {
    fn pick(self) -> (StatusCode, String, String);
}
impl Pick for (StatusCode, String, http::HeaderMap) {
    fn pick(self) -> (StatusCode, String, String) {
        let h = self.2.get("www-authenticate");
        let h = h.map_or("", |v| v.to_str().expect("text")).to_owned();
        (self.0, self.1, h)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_is_never_sent_readable_or_to_a_stranger() {
    let s = setup("ldap-strip").await;
    // No StartTLS, or a "yes" put in front of the handshake: no bind.
    for way in [Way::NoStartTls, Way::Injects] {
        let d = directory(way, &s.cert).await;
        let url = format!("ldap://localhost:{}", d.addr.port());
        let site = s
            .gateway(s.looks_up(&url, json!({})), named(json!({})))
            .await;
        let (code, _) = site.sign_in("ali", "ali-pw").await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert!(d.binds().is_empty());
        assert!(!site.last_error().is_empty());
    }
    // A certificate for another name.
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://127.0.0.1:{}", d.addr.port());
    let site = s
        .gateway(s.looks_up(&url, json!({})), named(json!({})))
        .await;
    assert_eq!(
        site.sign_in("ali", "ali-pw").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(d.binds().is_empty());
    assert!(site.last_error().contains("TLS"), "{}", site.last_error());
    // Unencrypted is for private addresses, and only when asked for.
    let public = s.looks_up("ldap://192.88.99.1:389", json!({"start_tls": false}));
    let site = s.gateway(public, named(json!({}))).await;
    assert_eq!(
        site.sign_in("ali", "ali-pw").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        site.last_error().contains("public"),
        "{}",
        site.last_error()
    );
    let d = directory(Way::Plain, &s.cert).await;
    let url = format!("ldap://127.0.0.1:{}", d.addr.port());
    let site = s
        .gateway(
            s.looks_up(&url, json!({"start_tls": false})),
            named(json!({})),
        )
        .await;
    assert_eq!(site.sign_in("ali", "ali-pw").await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_right_password_of_one_person_passes() {
    let s = setup("ldap-who").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    // More tries than the built-in guard lets one address have.
    let guard = json!({"max_failures": 100});
    let mut m = named(json!({}));
    m["login_guard"] = guard;
    let site = s.gateway(s.looks_up(&url, json!({})), m.clone()).await;
    // These are refused without a question.
    for (user, password) in [("ali", ""), ("", "x"), (" ", "x"), ("a\u{7}", "x")] {
        assert_eq!(
            site.sign_in(user, password).await.0,
            StatusCode::UNAUTHORIZED,
            "{user:?}"
        );
    }
    assert_eq!(d.log.lock().expect("log").connections, 0);
    for user in ["ali", "ayse", "*", "ali)(uid=*", "a*", "twin", "nobody"] {
        assert_eq!(
            site.sign_in(user, "wrong").await.0,
            StatusCode::UNAUTHORIZED,
            "{user}"
        );
        let binds = d.binds();
        assert_eq!(
            binds.len(),
            2,
            "a name nobody has looks the same: {binds:?}"
        );
        assert!(!binds[1].1);
    }
    assert_eq!(
        site.sign_in("*", "ali-pw").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(site.sign_in("ayse", "ayse-pw").await.0, StatusCode::OK);

    // The name is put together from a template: what is typed stays one
    // value of it.
    d.binds();
    let direct = json!({"id": "corp", "urls": [url], "ca_bundle": s.cert.cert_path,
        "user_dn": "uid={user},ou=people,dc=corp,dc=test"});
    let site = s.gateway(direct, m.clone()).await;
    assert_eq!(site.sign_in("ali", "ali-pw").await.0, StatusCode::OK);
    assert_eq!(
        site.sign_in("x,uid=ali", "ali-pw").await.0,
        StatusCode::UNAUTHORIZED
    );
    let names: Vec<String> = d.binds().into_iter().map(|b| b.0).collect();
    assert_eq!(names, [ALI, "uid=x\\,uid\\=ali,ou=people,dc=corp,dc=test"]);

    // A login that is one person's while the entry the filter finds is
    // another's (a colleague who gave themselves the login `ali@…`).
    d.set_password("ali@corp.test", "mallory-pw");
    let login = json!({"id": "corp", "urls": [url], "ca_bundle": s.cert.cert_path,
        "user_dn": "{user}@corp.test", "base_dn": "dc=corp,dc=test"});
    let site = s.gateway(login, m).await;
    assert_eq!(
        site.sign_in("ali", "mallory-pw").await.0,
        StatusCode::UNAUTHORIZED
    );
    d.set_password("ali@corp.test", "ali-pw");
    let (code, body) = site.sign_in("ali", "ali-pw").await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-user: ali\n"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn groups_decide_who_of_them_passes() {
    let s = setup("ldap-groups").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let dir = s.looks_up(&url, json!({}));
    for (groups, ali, ayse) in [
        (json!(["ops"]), 200, 200),
        // The short name is any group's of that name; the whole is one's.
        (json!(["cn=ops, ou=groups, dc=corp, dc=test"]), 200, 403),
        (json!(["dev", "other"]), 200, 403),
        (json!(["op"]), 403, 403),
    ] {
        let site = s
            .gateway(dir.clone(), named(json!({"groups": groups})))
            .await;
        assert_eq!(site.sign_in("ali", "ali-pw").await.0, ali, "{groups}");
        assert_eq!(site.sign_in("ayse", "ayse-pw").await.0, ayse, "{groups}");
    }
    // Groups that list their members, asked for by the account.
    let listed = s.looks_up(&url, json!({"group_base_dn": "ou=groups,dc=corp,dc=test"}));
    let site = s.gateway(listed, named(json!({"groups": ["audit"]}))).await;
    assert_eq!(site.sign_in("ali", "ali-pw").await.0, StatusCode::FORBIDDEN);
    let (code, body) = site.sign_in("ayse", "ayse-pw").await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("x-groups: audit\n"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_page_is_one_question() {
    let s = setup("ldap-once").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let site = s
        .gateway(s.looks_up(&url, json!({})), named(json!({})))
        .await;
    let all = |password: &'static str| {
        let c = site.client.clone();
        async move {
            let auth = basic("ali", password);
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..8 {
                let (c, auth) = (c.clone(), auth.clone());
                set.spawn(async move {
                    let h = [("authorization", &*auth)];
                    c.send("a.test", http::Method::GET, "/", Bytes::new(), &h)
                        .await
                        .0
                });
            }
            set.join_all().await
        }
    };
    assert_eq!(all("ali-pw").await, [StatusCode::OK; 8]);
    assert_eq!(d.binds().len(), 2);
    // A wrong password counts once in the directory's own lockout too.
    assert_eq!(all("wrong").await, [StatusCode::UNAUTHORIZED; 8]);
    assert_eq!(d.binds().len(), 2);
    let st = site.gw.api_shared().statuses();
    let st = &st["ldap_directories"][0];
    assert_eq!(
        (st["calls"].as_u64(), st["refused"].as_u64()),
        (Some(2), Some(1))
    );
    assert_eq!(st["cached"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guessing_is_stopped_without_being_asked_to() {
    let s = setup("ldap-guess").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let site = s
        .gateway(s.looks_up(&url, json!({})), named(json!({})))
        .await;
    for i in 0..10 {
        let (code, _) = site.sign_in("ali", &format!("guess-{i}")).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{i}");
    }
    d.binds();
    assert_eq!(
        site.sign_in("ali", "ali-pw").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The directory is one, whichever site asks for its passwords.
    assert_eq!(
        site.sign_in_at("b.test", "ali", "ali-pw").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(d.binds().is_empty());
}

/// A hundred guesses sent at once are not a hundred guesses, and signing in
/// as oneself in between buys no more of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guesses_at_once_or_between_ones_own_logins_are_no_more() {
    let s = setup("ldap-burst").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let site = s
        .gateway(s.looks_up(&url, json!({})), named(json!({})))
        .await;
    let site = Arc::new(site);
    let guesses = |d: &Dir| {
        let binds = d.binds();
        binds.iter().filter(|b| b.0 == ALI && !b.1).count()
    };
    let mut set = tokio::task::JoinSet::new();
    for i in 0..100 {
        let site = site.clone();
        set.spawn(async move {
            let host = if i % 2 == 0 { "a.test" } else { "b.test" };
            site.sign_in_at(host, "ali", &format!("guess-{i}")).await.0
        });
    }
    let all = set.join_all().await;
    let wrong = all.iter().filter(|c| **c == StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.count(), 10, "{all:?}");
    assert_eq!(guesses(&d), 10);

    let site = s
        .gateway(s.looks_up(&url, json!({})), named(json!({})))
        .await;
    let mut refused = 0;
    for i in 0..30 {
        // Known from before, or asked again: both are right.
        let own = site.sign_in("ayse", "ayse-pw").await.0;
        let guess = site.sign_in("ali", &format!("again-{i}")).await.0;
        refused += usize::from(guess == StatusCode::TOO_MANY_REQUESTS);
        assert!(own == StatusCode::OK || i >= 10, "{i}: {own}");
    }
    assert_eq!((refused, guesses(&d)), (20, 10));
}

/// Another way to write the name is no new question: the same wrong
/// password is asked about once, and not once for each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_spellings_of_a_name_are_the_same_guess() {
    let s = setup("ldap-spelling").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let site = s
        .gateway(s.looks_up(&url, json!({})), named(json!({})))
        .await;
    for user in ["ali", "ALI", "aLi", " ali", "ali  ", "  Ali "] {
        for _ in 0..3 {
            let (status, _) = site.sign_in(user, "last-year").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{user:?}");
        }
    }
    let binds = d.binds();
    assert_eq!(binds.iter().filter(|b| b.0 == ALI).count(), 1, "{binds:?}");
    assert_eq!(site.sign_in("Ali", "ali-pw").await.0, StatusCode::OK);
}

/// Whoever hangs up before the answer has guessed all the same; a right
/// password is none, however often it is given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_nobody_waits_for_is_answered_and_counted() {
    let s = setup("ldap-abort").await;
    let d = directory(Way::Slow, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let site = s
        .gateway(
            s.looks_up(&url, json!({"cache_seconds": 0})),
            named(json!({})),
        )
        .await;
    let hang_up = async |password: String| {
        use tokio::io::AsyncWriteExt as _;
        let auth = basic("ali", &password);
        let addr = site.gw.listener_addr("web").await.expect("address");
        let mut c = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let head = format!("GET / HTTP/1.1\r\nhost: a.test\r\nauthorization: {auth}\r\n\r\n");
        // Gone while the directory thinks about the password.
        d.binds();
        let mut asked_ali = false;
        c.write_all(head.as_bytes()).await.expect("send");
        for _ in 0..500 {
            asked_ali = d.binds().iter().any(|b| b.0 == ALI);
            if asked_ali {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(asked_ali, "the directory was not asked about {password}");
        drop(c);
        tokio::time::sleep(SLOW * 2).await;
    };
    for _ in 0..12 {
        hang_up("ali-pw".into()).await;
    }
    assert_eq!(site.sign_in("ali", "ali-pw").await.0, StatusCode::OK);
    for i in 0..10 {
        hang_up(format!("guess-{i}")).await;
    }
    assert_eq!(
        site.sign_in("ali", "ali-pw").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A route that allows more, or forgets sooner, is no way around the
/// numbers of the others that ask the same directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_is_guarded_by_the_strictest_numbers() {
    let s = setup("ldap-numbers").await;
    let d = directory(Way::Tls, &s.cert).await;
    let url = format!("ldaps://localhost:{}", d.addr.port());
    let mut quick = named(json!({}));
    quick["login_guard"] = json!({"max_failures": 3, "window_seconds": 1, "ban_seconds": 1});
    let site = s
        .gateway_with(s.looks_up(&url, json!({})), named(json!({})), quick)
        .await;
    for i in 0..3 {
        let host = if i == 0 { "b.test" } else { "a.test" };
        let (status, _) = site.sign_in_at(host, "ali", &format!("guess-{i}")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    for host in ["a.test", "b.test"] {
        assert_eq!(
            site.sign_in_at(host, "ali", "ali-pw").await.0,
            StatusCode::TOO_MANY_REQUESTS,
            "{host}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_is_down_makes_way_and_nobody_passes_without_one() {
    let s = setup("ldap-down").await;
    let silent = directory(Way::Silent, &s.cert).await;
    let d = directory(Way::Tls, &s.cert).await;
    let u = |p: u16| format!("ldaps://localhost:{p}");
    let two = json!({"urls": [u(silent.addr.port()), u(d.addr.port())], "timeout_ms": 1000,
        "cache_seconds": 0});
    let site = s.gateway(s.looks_up("", two), named(json!({}))).await;
    for _ in 0..3 {
        assert_eq!(site.sign_in("ali", "ali-pw").await.0, StatusCode::OK);
    }
    // Asked once; then the one that answers goes first.
    assert_eq!(silent.log.lock().expect("log").connections, 1);

    // Nothing is remembered of a failure, and the account is not tried
    // again and again with a password that is wrong.
    let port = d.addr.port();
    d.set_password(LOOKUP, "changed");
    let site = s
        .gateway(s.looks_up(&u(port), json!({})), named(json!({})))
        .await;
    d.binds();
    for _ in 0..3 {
        assert_eq!(
            site.sign_in("ali", "ali-pw").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    assert_eq!(d.binds(), [(LOOKUP.into(), false)]);
    assert!(
        site.last_error().contains("bind_dn"),
        "{}",
        site.last_error()
    );
}
