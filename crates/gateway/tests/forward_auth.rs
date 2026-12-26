//! `forward_auth` through the real proxy: what the sign-in service is
//! asked, which of its answers let a request on, and that nothing a client
//! sends stands in for its answer.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const OK: &str = "HTTP/1.1 200 OK\r\nRemote-User: ada\r\nRemote-Groups: dev\r\n\
     Remote-Groups: ops\r\nX-Internal: secret\r\nContent-Length: 0\r\n\r\n";

type Heads = Arc<Mutex<Vec<String>>>;

/// A sign-in service that answers each question with `answer(head)`; an
/// empty answer is never sent.
async fn service(answer: fn(&str) -> String) -> (SocketAddr, Heads) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let heads: Heads = Arc::default();
    let seen = heads.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    while let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: Vec<u8> = got.drain(..i + 4).collect();
                        let head = String::from_utf8_lossy(&head).to_lowercase();
                        let a = answer(&head);
                        seen.lock().expect("lock").push(head);
                        if a.is_empty() {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        if s.write_all(a.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
            });
        }
    });
    (addr, heads)
}

fn doc(app: SocketAddr, auth: SocketAddr, more: &Value) -> Value {
    let mut fa = json!({"upstream": "auth", "path": "/check?mode=proxy",
                        "response_headers": ["Remote-User", "Remote-Groups"]});
    if let (Some(a), Some(b)) = (fa.as_object_mut(), more.as_object()) {
        a.extend(b.clone());
    }
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "app", "tenant": "t", "targets": [{"address": app.to_string()}]},
            {"id": "auth", "tenant": "t", "targets": [{"address": auth.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "middlewares": {"forward_auth": fa},
                    "action": {"type": "forward", "upstream": "app"}}]
    })
}

async fn start(doc: Value) -> (Arc<Gateway>, HttpClient, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("applies");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(addr), addr)
}

fn values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allowed_request_carries_the_services_identity_only() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| OK.into()).await;
    let (gw, c, _) = start(doc(app.addr, auth, &json!({}))).await;
    let (code, body, _) = c
        .send(
            "h.test",
            Method::GET,
            "/headers",
            Bytes::new(),
            &[
                ("remote-user", "root"),
                ("Remote_User", "root"),
                ("remote_groups", "admins"),
                ("remote.user", "root"),
                ("x-original-url", "/other"),
                ("X_Rewrite_Url", "/other"),
                ("x-forwarded-uri", "/other"),
                ("x-http-method-override", "DELETE"),
                ("cookie", "session=1"),
            ],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(values(&body, "remote-user"), ["ada"], "{body}");
    assert_eq!(values(&body, "remote-groups"), ["dev", "ops"], "{body}");
    for forged in [
        "root",
        "admins",
        "remote_",
        "remote.",
        "other",
        "DELETE",
        "secret",
        "x-ployrix-forward-auth",
    ] {
        assert!(!body.contains(forged), "{forged}: {body}");
    }
    let asked = heads.lock().expect("lock").clone();
    assert_eq!(asked.len(), 1);
    assert!(!asked[0].contains("root") && !asked[0].contains("admins"));
    assert_eq!(values(&asked[0], "cookie"), ["session=1"]);
    let m = gw.metrics().encode();
    assert!(
        m.lines().any(|l| l.contains("forward_auth_requests")
            && l.contains("allowed")
            && l.ends_with(" 1")),
        "counted"
    );
}

/// `Connection` names headers to remove before the next hop; it must not
/// reach what the gateway added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_have_the_identity_removed_as_hop_by_hop() {
    let app = upstream("app").await;
    let (auth, _) = service(|_| OK.into()).await;
    let (_gw, _c, addr) = start(doc(app.addr, auth, &json!({}))).await;
    let r = raw(
        addr,
        b"GET /headers HTTP/1.1\r\nHost: h.test\r\nX-Drop: 1\r\n\
          Connection: close, Remote-User, X-Drop\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert!(r.contains("remote-user: ada"), "{r}");
    assert!(!r.to_lowercase().contains("x-drop"), "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_question_describes_the_request_as_the_gateway_saw_it() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| OK.into()).await;
    let (_gw, c, _) = start(doc(app.addr, auth, &json!({}))).await;
    let (code, body, _) = c
        .send(
            "H.test:8080",
            Method::POST,
            "/a/b?x=1",
            Bytes::from_static(b"payload"),
            &[
                ("x-forwarded-host", "public.test"),
                ("x-forwarded-uri", "/public"),
                ("x_forwarded_uri", "/public"),
                ("x-forwarded-method", "HEAD"),
                ("x-forwarded-for", "10.9.9.9"),
                ("x-original-url", "https://public.test/"),
                ("x-http-method-override", "HEAD"),
                ("if-none-match", "\"a\""),
                ("range", "bytes=0-1"),
                ("content-type", "text/plain"),
                ("authorization", "Bearer mine"),
            ],
        )
        .await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "app"));
    let q = heads.lock().expect("lock")[0].clone();
    assert!(q.starts_with("get /check?mode=proxy http/1.1\r\n"), "{q}");
    for (name, want) in [
        ("host", auth.to_string().as_str()),
        ("x-forwarded-method", "post"),
        ("x-forwarded-proto", "http"),
        ("x-forwarded-host", "h.test:8080"),
        ("x-forwarded-uri", "/a/b?x=1"),
        ("x-forwarded-for", "127.0.0.1"),
        ("x-real-ip", "127.0.0.1"),
        ("x-original-method", "post"),
        ("x-original-url", "http://h.test:8080/a/b?x=1"),
        ("authorization", "bearer mine"),
    ] {
        assert_eq!(values(&q, name), [want], "{name}: {q}");
    }
    for gone in [
        "public", "10.9.9.9", "if-none", "range", "content-", "override", "_",
    ] {
        assert!(!q.contains(gone), "{gone}: {q}");
    }
}

/// A trusted proxy names the client and the scheme, but not the host the
/// service judges: that is the one the route was chosen by.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_a_trusted_proxy_the_routed_host_is_judged() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| OK.into()).await;
    let mut d = doc(app.addr, auth, &json!({}));
    d["listeners"][0]["trusted_proxies"] = json!(["127.0.0.1"]);
    let (_gw, c, _) = start(d).await;
    c.send(
        "h.test",
        Method::GET,
        "/",
        Bytes::new(),
        &[
            ("x-forwarded-host", "public.test"),
            ("x-forwarded-for", "6.6.6.6, 203.0.113.7"),
            ("x-forwarded-proto", "https"),
        ],
    )
    .await;
    let q = heads.lock().expect("lock")[0].clone();
    assert_eq!(values(&q, "x-forwarded-host"), ["h.test"]);
    assert_eq!(values(&q, "x-forwarded-for"), ["203.0.113.7"]);
    assert_eq!(values(&q, "x-original-url"), ["https://h.test/"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_is_the_visitors_answer() {
    let app = upstream("app").await;
    let (auth, _) = service(|head| {
        if head.contains("x-forwarded-uri: /login") {
            "HTTP/1.1 302 Found\r\nLocation: https://auth.test/?rd=x\r\nSet-Cookie: a=1\r\n\
             Set-Cookie: b=2\r\nConnection: x-hop\r\nX-Hop: 1\r\nContent-Length: 5\r\n\r\nlogin"
                .into()
        } else {
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"a\"\r\n\
             Cache-Control: public, max-age=60\r\nContent-Length: 2\r\n\r\nno"
                .into()
        }
    })
    .await;
    let (_gw, c, _) = start(doc(app.addr, auth, &json!({}))).await;
    let (code, body, h) = c.get("h.test", "/login").await;
    assert_eq!((code, body.as_str()), (StatusCode::FOUND, "login"));
    assert_eq!(h["location"], "https://auth.test/?rd=x");
    assert_eq!(h.get_all("set-cookie").iter().count(), 2);
    assert_eq!(h["cache-control"], "no-store");
    assert!(!h.contains_key("x-hop"));
    let (code, body, h) = c.get("h.test", "/x").await;
    assert_eq!((code, body.as_str()), (StatusCode::UNAUTHORIZED, "no"));
    assert_eq!(h["www-authenticate"], "Basic realm=\"a\"");
    assert_eq!(h["cache-control"], "no-store");
    let (code, body, _) = c
        .send("h.test", Method::HEAD, "/x", Bytes::new(), &[])
        .await;
    assert_eq!((code, body.as_str()), (StatusCode::UNAUTHORIZED, ""));
    assert_eq!(app.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anything_but_a_decision_refuses_the_request() {
    let app = upstream("app").await;
    let (auth, _) = service(|head| {
        let case = |p: &str| head.contains(&format!("x-forwarded-uri: {p}\r\n"));
        if case("/500") {
            "HTTP/1.1 500 Oops\r\nContent-Length: 6\r\n\r\nsecret".into()
        } else if case("/304") {
            "HTTP/1.1 304 Not Modified\r\n\r\n".into()
        } else if case("/garbage") {
            "nonsense\r\n\r\n".into()
        } else if case("/huge") {
            format!(
                "HTTP/1.1 403 No\r\nContent-Length: 2000000\r\n\r\n{}",
                "x".repeat(2_000_000)
            )
        } else {
            String::new()
        }
    })
    .await;
    let (_gw, c, _) = start(doc(app.addr, auth, &json!({"timeout_ms": 400}))).await;
    for path in ["/500", "/304", "/garbage", "/huge"] {
        let (code, body, _) = c.get("h.test", path).await;
        assert_eq!(code, StatusCode::BAD_GATEWAY, "{path}");
        assert!(!body.contains("secret"), "{path}");
    }
    let t = Instant::now();
    let (code, ..) = c.get("h.test", "/silent").await;
    assert_eq!(code, StatusCode::GATEWAY_TIMEOUT);
    assert!(t.elapsed() < Duration::from_secs(5));
    assert_eq!(app.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_service_refuses_and_a_second_target_is_asked() {
    let app = upstream("app").await;
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        l.local_addr().expect("addr")
    };
    let (_gw, c, _) = start(doc(app.addr, dead, &json!({}))).await;
    let (code, ..) = c.get("h.test", "/").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);

    let (auth, _) = service(|_| OK.into()).await;
    let mut d = doc(app.addr, dead, &json!({}));
    d["upstreams"][1]["targets"] =
        json!([{"address": dead.to_string()}, {"address": auth.to_string()}]);
    let (_gw, c, _) = start(d).await;
    for _ in 0..4 {
        assert_eq!(c.get("h.test", "/").await.0, StatusCode::OK);
    }
}

/// The service closes a connection it has kept just when the next question
/// comes on it. That is asked again on a new one, and what is said there
/// decides: nobody gets in because a question was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_lost_with_a_kept_connection_is_asked_again() {
    let app = upstream("app").await;
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let auth = l.local_addr().expect("addr");
    let heads: Heads = Arc::default();
    let seen = heads.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                for kept in [false, true] {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        if s.read_buf(&mut head).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let answer = {
                        let mut seen = seen.lock().expect("lock");
                        seen.push(String::from_utf8_lossy(&head).to_lowercase());
                        match seen.len() {
                            1 => OK,
                            _ => "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
                        }
                    };
                    if !kept {
                        s.write_all(answer.as_bytes()).await.expect("answer");
                    }
                }
            });
        }
    });
    let (_gw, c, _) = start(doc(app.addr, auth, &json!({}))).await;
    assert_eq!(c.get("h.test", "/").await.0, StatusCode::OK);
    assert_eq!(c.get("h.test", "/").await.0, StatusCode::FORBIDDEN);
    let asked = heads.lock().expect("lock").clone();
    assert_eq!(asked.len(), 3);
    assert_eq!(asked[1], asked[2], "the same question");
    assert_eq!(app.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn questions_at_once_are_bounded() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| String::new()).await;
    let (_gw, c, _) = start(doc(
        app.addr,
        auth,
        &json!({"max_in_flight": 1, "timeout_ms": 1500}),
    ))
    .await;
    let first = tokio::spawn({
        let c = c.clone();
        async move { c.get("h.test", "/").await.0 }
    });
    assert!(
        eventually(Duration::from_secs(3), || heads.lock().expect("lock").len()
            == 1)
        .await
    );
    let (code, _, h) = c.get("h.test", "/").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(h.contains_key("retry-after"));
    assert_eq!(first.await.expect("task"), StatusCode::GATEWAY_TIMEOUT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_that_comes_back_is_refused() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| OK.into()).await;
    let (_gw, c, _) = start(doc(app.addr, auth, &json!({}))).await;
    let (code, ..) = c
        .send(
            "h.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("x-ployrix-forward-auth", "1")],
        )
        .await;
    assert_eq!(code, StatusCode::LOOP_DETECTED);
    assert!(heads.lock().expect("lock").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgrade_is_asked_about_and_then_tunnelled() {
    let app = upstream("app").await;
    let (auth, heads) = service(|head| {
        if head.contains("cookie: ok") {
            OK.into()
        } else {
            "HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n".into()
        }
    })
    .await;
    let (_gw, _c, addr) = start(doc(app.addr, auth, &json!({}))).await;
    let ask = |cookie: &str| {
        format!(
            "GET /ws HTTP/1.1\r\nHost: h.test\r\nCookie: {cookie}\r\n\
             Connection: Upgrade\r\nUpgrade: echo\r\n\r\n"
        )
    };
    let r = raw(addr, ask("no").as_bytes(), Duration::from_millis(500)).await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(ask("ok").as_bytes()).await.expect("write");
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.expect("read");
    assert!(buf[..n].starts_with(b"HTTP/1.1 101"));
    s.write_all(b"ping").await.expect("write");
    let mut got = [0u8; 4];
    s.read_exact(&mut got).await.expect("echo");
    assert_eq!(&got, b"ping");
    assert!(
        heads
            .lock()
            .expect("lock")
            .iter()
            .all(|q| !q.contains("upgrade"))
    );
}

/// The client's `Authorization` goes to the service, the service's to the
/// application; without one from the service the application gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_authorization_header_is_replaced() {
    let app = upstream("app").await;
    let (auth, heads) = service(|head| {
        let given = if head.contains("x-forwarded-uri: /headers?with") {
            "Authorization: Basic c2VydmljZQ==\r\n"
        } else {
            ""
        };
        format!("HTTP/1.1 204 No Content\r\n{given}\r\n")
    })
    .await;
    let (_gw, c, _) = start(doc(
        app.addr,
        auth,
        &json!({"response_headers": ["Authorization"]}),
    ))
    .await;
    let mine = [("authorization", "Bearer mine")];
    for (path, want) in [
        ("/headers?with", vec!["Basic c2VydmljZQ=="]),
        ("/headers", vec![]),
    ] {
        let (_, body, _) = c
            .send("h.test", Method::GET, path, Bytes::new(), &mine)
            .await;
        assert_eq!(values(&body, "authorization"), want, "{path}");
    }
    assert!(
        heads
            .lock()
            .expect("lock")
            .iter()
            .all(|q| q.contains("bearer mine"))
    );
}

/// Refused addresses never cost the service a question, and a mirror gets
/// no identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_checks_come_first_and_mirrors_get_no_identity() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| OK.into()).await;
    let mut d = doc(app.addr, auth, &json!({}));
    d["routes"][0]["middlewares"]["ip_allowlist"] = json!(["10.0.0.0/8"]);
    let (_gw, c, _) = start(d).await;
    assert_eq!(c.get("h.test", "/").await.0, StatusCode::FORBIDDEN);
    assert!(heads.lock().expect("lock").is_empty());

    let (shadow, copies) = service(|_| "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()).await;
    let mut d = doc(app.addr, auth, &json!({}));
    d["upstreams"]
        .as_array_mut()
        .expect("list")
        .push(json!({"id": "shadow", "tenant": "t", "targets": [{"address": shadow.to_string()}]}));
    d["routes"][0]["mirror"] = json!({"upstream": "shadow", "percent": 100});
    let (_gw, c, _) = start(d).await;
    assert_eq!(c.get("h.test", "/").await.0, StatusCode::OK);
    assert!(
        eventually(Duration::from_secs(3), || copies
            .lock()
            .expect("lock")
            .len()
            == 1)
        .await
    );
    assert!(!copies.lock().expect("lock")[0].contains("remote-"));
}

/// Requests waiting for the service count toward the tenant's share.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_for_the_service_takes_the_tenants_place() {
    let app = upstream("app").await;
    let (auth, heads) = service(|_| String::new()).await;
    let mut d = doc(app.addr, auth, &json!({"timeout_ms": 1500}));
    d["limits"] = json!({"max_in_flight_per_tenant": 1});
    let (_gw, c, _) = start(d).await;
    let first = tokio::spawn({
        let c = c.clone();
        async move { c.get("h.test", "/").await.0 }
    });
    assert!(
        eventually(Duration::from_secs(3), || heads.lock().expect("lock").len()
            == 1)
        .await
    );
    let (code, ..) = c.get("h.test", "/").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(heads.lock().expect("lock").len(), 1);
    assert_eq!(first.await.expect("task"), StatusCode::GATEWAY_TIMEOUT);
}
