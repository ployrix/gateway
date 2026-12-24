use super::*;

/// One plain HTTP/1.1 request to the gateway's `web` listener.
async fn hit(env: &Env, host: &str) -> StatusCode {
    let addr = env.gw.listener_addr("web").await.expect("listener");
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(conn);
    let req = http::Request::builder()
        .uri("/")
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .expect("request");
    send.send_request(req).await.expect("response").status()
}

fn route<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|r| r["route"] == id)
        .unwrap_or_else(|| panic!("route {id} in {v}"))
}

#[actix_web::test]
async fn per_route_traffic_counts_real_requests_and_needs_a_session() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;

    // Nobody signed in: refused before the gateway is asked.
    let (s, _) = Browser::new(env.addr).get("/api/v1/traffic/routes").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, before) = b.get("/api/v1/traffic/routes").await;
    assert_eq!(s, StatusCode::OK, "{before}");
    assert!(before["at_ms"].as_u64().expect("at_ms") > 0);
    let start_total = before["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|r| r["route"] == "r")
        .map_or(0, |r| r["total"].as_u64().expect("total"));

    // Route r forwards to a closed port: three 5xx. An unknown host: no route.
    for _ in 0..3 {
        assert!(hit(&env, "a.test").await.is_server_error());
    }
    assert_eq!(hit(&env, "nobody.test").await.as_u16() / 100, 4);

    let (s, after) = b.get("/api/v1/traffic/routes").await;
    assert_eq!(s, StatusCode::OK, "{after}");
    let r = route(&after, "r");
    assert_eq!(r["total"].as_u64(), Some(start_total + 3), "{r}");
    assert_eq!(r["requests"]["5xx"].as_u64(), Some(3), "{r}");
    assert!(r["seconds_count"].as_u64().expect("count") >= 3, "{r}");
    assert!(r["p50_ms"].as_f64().is_some(), "{r}");
    let none = route(&after, "none");
    assert!(
        none["requests"]["4xx"].as_u64().expect("4xx") >= 1,
        "{none}"
    );
}

/// An open `GET /traffic/stream`: its answer head, then events as they come.
struct Stream {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Option<hyper::body::Incoming>,
    buf: String,
}

/// Opens the live stream with a session cookie or an API token.
async fn open_stream(env: &Env, cookie: Option<&str>, bearer: Option<&str>) -> Stream {
    let tcp = tokio::net::TcpStream::connect(env.addr)
        .await
        .expect("connect");
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(conn);
    let mut req = http::Request::builder()
        .uri("/api/v1/traffic/stream")
        .header("host", env.addr.to_string())
        .header("accept", "text/event-stream");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(t) = bearer {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = send
        .send_request(req.body(Full::new(Bytes::new())).expect("req"))
        .await
        .expect("send");
    let (parts, body) = resp.into_parts();
    Stream {
        status: parts.status,
        headers: parts.headers,
        body: Some(body),
        buf: String::new(),
    }
}

impl Stream {
    /// The next block (event or comment) within `wait`; `None` once the
    /// server closed the stream.
    async fn block(&mut self, wait: std::time::Duration) -> Option<String> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(i) = self.buf.find("\n\n") {
                let block = self.buf[..i].to_owned();
                self.buf.drain(..i + 2);
                return Some(block);
            }
            let body = self.body.as_mut()?;
            let frame = tokio::time::timeout_at(deadline, body.frame())
                .await
                .expect("an event in time");
            match frame {
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        self.buf.push_str(std::str::from_utf8(&d).expect("utf8"));
                    }
                }
                _ => {
                    // Closed: what is left (an error body) is the last block.
                    self.body = None;
                    return (!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf));
                }
            }
        }
    }

    /// The data of the next `event: {kind}`, skipping comments and other
    /// events.
    async fn event(&mut self, kind: &str, wait: std::time::Duration) -> Value {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let block = self.block(left).await.expect("stream still open");
            if block.lines().any(|l| l == format!("event: {kind}")) {
                let data = block
                    .lines()
                    .find_map(|l| l.strip_prefix("data: "))
                    .expect("data line");
                assert!(
                    block.lines().any(|l| l.starts_with("id: ")) || kind == "end",
                    "{block}"
                );
                return serde_json::from_str(data).expect("json");
            }
        }
    }
}

const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

#[actix_web::test]
async fn the_live_stream_needs_read_and_sends_measured_rates() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;

    // Nobody signed in, or a token without `read`: refused, no stream.
    let s = open_stream(&env, None, None).await;
    assert_eq!(s.status, StatusCode::UNAUTHORIZED);
    let (st, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "audit only", "scopes": ["audit"], "days": 1}),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let audit_only = v["token"].as_str().expect("token").to_owned();
    let s = open_stream(&env, None, Some(&audit_only)).await;
    assert_eq!(s.status, StatusCode::FORBIDDEN);

    // A read token may watch.
    let (st, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "watch", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let mut t = open_stream(&env, None, Some(v["token"].as_str().expect("token"))).await;
    assert_eq!(t.status, StatusCode::OK);

    // The session: an event stream that is not cached, opening at once
    // with the first reading (totals, no rates yet).
    let mut s = open_stream(&env, b.cookie.as_deref(), None).await;
    assert_eq!(s.status, StatusCode::OK);
    assert_eq!(s.headers["content-type"], "text/event-stream");
    assert_eq!(s.headers["cache-control"], "no-store");
    assert!(s.headers.contains_key("content-security-policy"));
    let first = s.event("traffic", WAIT).await;
    assert!(first["at_ms"].as_u64().expect("at_ms") > 0, "{first}");
    let before = first["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|r| r["route"] == "r")
        .map_or(0, |r| r["five_xx"].as_u64().expect("five_xx"));
    if first["interval_ms"].is_null() {
        for r in first["routes"].as_array().expect("routes") {
            assert!(r["rps"].is_null(), "no rate from one reading: {r}");
        }
    }

    // Three 5xx on route r: the next readings count exactly those.
    for _ in 0..3 {
        assert!(hit(&env, "a.test").await.is_server_error());
    }
    let mut counted = 0.0;
    let mut five_xx = before;
    while five_xx < before + 3 {
        let e = s.event("traffic", WAIT).await;
        let interval = e["interval_ms"]
            .as_u64()
            .expect("an interval after the first") as f64;
        assert!(interval > 0.0, "{e}");
        let r = route(&e, "r");
        five_xx = r["five_xx"].as_u64().expect("five_xx");
        let rps = r["rps"].as_f64().expect("a rate for a known route");
        counted += rps * interval / 1000.0;
        if five_xx > before {
            assert!(
                r["by_class"]["5xx"].as_f64().expect("5xx rate") > 0.0,
                "{r}"
            );
            assert!(r["error_share"].as_f64().expect("share") > 0.99, "{r}");
            assert!(r["mean_ms"].as_f64().is_some(), "{r}");
        }
    }
    assert!(
        (counted - 3.0).abs() < 0.01,
        "rates add up to the requests: {counted}"
    );

    // The token's stream got the same shared events.
    let e = t.event("traffic", WAIT).await;
    assert!(e["routes"].is_array(), "{e}");
}

#[actix_web::test]
async fn live_streams_are_limited_and_end_when_the_session_does() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let cookie = b.cookie.clone();

    let mut open = Vec::new();
    for _ in 0..4 {
        let s = open_stream(&env, cookie.as_deref(), None).await;
        assert_eq!(s.status, StatusCode::OK);
        open.push(s);
    }
    let mut extra = open_stream(&env, cookie.as_deref(), None).await;
    assert_eq!(extra.status, StatusCode::TOO_MANY_REQUESTS);
    let msg = extra.block(WAIT).await.expect("an error body");
    assert!(msg.contains("4 live traffic streams"), "{msg}");

    // A closed stream frees its place (once the server notices).
    open.truncate(3);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(25);
    let mut again = loop {
        let s = open_stream(&env, cookie.as_deref(), None).await;
        if s.status == StatusCode::OK {
            break s;
        }
        assert_eq!(s.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            tokio::time::Instant::now() < deadline,
            "the slot was never freed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    };
    again.event("traffic", WAIT).await;

    // Signing out ends the open streams at their next check.
    let (s, _) = b.post("/api/v1/auth/logout", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let end = again.event("end", std::time::Duration::from_secs(25)).await;
    assert!(end["reason"].is_string(), "{end}");
    let mut rest = again.block(WAIT).await;
    while let Some(b) = rest {
        assert!(
            !b.contains("event: traffic"),
            "no events after the end: {b}"
        );
        rest = again.block(WAIT).await;
    }
}

/// Opens the live stream on a Unix socket with no credential at all: on
/// root's socket the connection is the credential.
#[cfg(unix)]
async fn open_unix_stream(path: &std::path::Path) -> Stream {
    let unix = tokio::net::UnixStream::connect(path)
        .await
        .expect("connect");
    let (mut send, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(unix))
            .await
            .expect("handshake");
    tokio::spawn(conn);
    let req = http::Request::builder()
        .uri("/api/v1/traffic/stream")
        .header("host", "localhost")
        .header("accept", "text/event-stream")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = send.send_request(req).await.expect("send");
    let (parts, body) = resp.into_parts();
    Stream {
        status: parts.status,
        headers: parts.headers,
        body: Some(body),
        buf: String::new(),
    }
}

/// `sudo ployrix-gateway manage`'s Traffic screen: the stream on root's
/// socket needs no token, ends when the terminal account is disabled, and
/// another uid on the socket still gets nothing.
#[cfg(unix)]
#[actix_web::test]
async fn the_live_stream_works_on_roots_socket_and_ends_with_the_terminal_account() {
    use ployrix_gateway_admin::web::RootSocket;
    let dir = tmpdir("root-stream");
    let path = std::path::PathBuf::from(format!("/tmp/pgw-rs-{}.sock", std::process::id()));
    let uid = my_uid(&dir);
    let p = path.clone();
    let env = start_full("127.0.0.1", move |panel| {
        panel.root_socket = Some(RootSocket { path: p, uid });
    })
    .await;
    env.state
        .store
        .ensure_terminal_account()
        .await
        .expect("account");

    let mut s = open_unix_stream(&path).await;
    assert_eq!(s.status, StatusCode::OK);
    assert_eq!(s.headers["content-type"], "text/event-stream");
    let first = s.event("traffic", WAIT).await;
    assert!(first["routes"].is_array(), "{first}");
    s.event("traffic", WAIT).await;

    // The account disabled while the stream is open: it ends at the next
    // check, with no more events.
    sqlx::query("UPDATE users SET disabled = 1 WHERE email = ?")
        .bind(ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT)
        .execute(&env.state.store.pool)
        .await
        .expect("disable");
    let end = s.event("end", std::time::Duration::from_secs(25)).await;
    assert!(end["reason"].is_string(), "{end}");
    let mut rest = s.block(WAIT).await;
    while let Some(b) = rest {
        assert!(
            !b.contains("event: traffic"),
            "no events after the end: {b}"
        );
        rest = s.block(WAIT).await;
    }
    // And a new one is refused while it stays disabled.
    let again = open_unix_stream(&path).await;
    assert_ne!(again.status, StatusCode::OK);

    // Another uid on root's socket: refused, no stream.
    let other = std::path::PathBuf::from(format!("/tmp/pgw-ro-{}.sock", std::process::id()));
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
    let stranger = open_unix_stream(&other).await;
    assert_eq!(stranger.status, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&other);
}

/// Runs `ployrix-gateway-admin <args> --url <panel> --token-file <file>`.
pub(super) async fn cli(
    env: &Env,
    token_file: &std::path::Path,
    args: &[&str],
) -> (Option<i32>, String) {
    let url = format!("http://{}", env.addr);
    let token_file = token_file.to_owned();
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let o = tokio::task::spawn_blocking(move || {
        crate::cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .args(&args)
                .args(["--url", &url])
                .arg("--token-file")
                .arg(&token_file)
                .env_remove("PLOYRIX_GATEWAY_TOKEN"),
        )
    })
    .await
    .expect("join");
    (
        o.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

#[actix_web::test]
async fn the_command_line_reads_traffic_audit_labels_and_doctor() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, t) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "cli", "scopes": ["read", "audit"], "days": 1}),
        )
        .await;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("cli-traffic");
    let token = dir.join("token");
    std::fs::write(&token, t["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    // Totals per route after real requests.
    for _ in 0..2 {
        assert!(hit(&env, "a.test").await.is_server_error());
    }
    let (code, out) = cli(&env, &token, &["traffic", "routes"]).await;
    assert_eq!(code, Some(0), "{out}");
    let line = out
        .lines()
        .find(|l| l.starts_with("r "))
        .unwrap_or_else(|| panic!("route r in {out}"));
    assert!(
        line.split_whitespace().nth(5) == Some("2"),
        "5xx column: {line}"
    );

    // Rates over a second, with requests in between.
    let rates = {
        let env_addr = env.gw.listener_addr("web").await.expect("listener");
        let hits = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            for _ in 0..3 {
                let tcp = tokio::net::TcpStream::connect(env_addr)
                    .await
                    .expect("connect");
                let (mut send, conn) =
                    hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                        .await
                        .expect("handshake");
                tokio::spawn(conn);
                let req = http::Request::builder()
                    .uri("/")
                    .header("host", "a.test")
                    .body(Full::new(Bytes::new()))
                    .expect("request");
                let _ = send.send_request(req).await;
            }
        });
        let r = cli(
            &env,
            &token,
            &["traffic", "rates", "--interval", "1", "--json"],
        )
        .await;
        hits.await.expect("hits");
        r
    };
    assert_eq!(rates.0, Some(0), "{}", rates.1);
    let v: Value = serde_json::from_str(rates.1.trim()).expect("json");
    let r = v["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|x| x["route"] == "r")
        .expect("route r");
    assert!(r["requests_per_second"].as_f64().expect("rps") > 0.5, "{v}");
    assert!(
        r["errors_5xx_per_second"].as_f64().expect("5xx") > 0.5,
        "{v}"
    );

    // The audit log names the token that was created.
    let (code, out) = cli(&env, &token, &["security", "audit", "--limit", "20"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("WHEN (UTC)") && out.contains("token"), "{out}");

    // Labels are built by the server; bad choices are refused here.
    let (code, out) = cli(
        &env,
        &token,
        &[
            "container",
            "labels",
            "shop.example.com",
            "--port",
            "8080",
            "--tls",
            "acme",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("ployrix.gateway.enable=true"), "{out}");
    assert!(out.contains("shop.example.com"), "{out}");
    let (code, out) = cli(
        &env,
        &token,
        &["container", "labels", "a.test", "--tls", "maybe"],
    )
    .await;
    assert_eq!(code, Some(2), "{out}");
    let (code, out) = cli(
        &env,
        &token,
        &["container", "labels", "a.test", "--format", "compose"],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("labels:"), "{out}");

    // Doctor through the panel: a summary line, problems listed.
    let (code, out) = cli(&env, &token, &["diagnostics", "run"]).await;
    assert!(matches!(code, Some(0 | 7)), "{out}");
    assert!(
        out.contains("Doctor on version") && out.contains("passed"),
        "{out}"
    );
    // A read-only token may not apply a fix.
    let (code, out) = cli(
        &env,
        &token,
        &["diagnostics", "fix", "CFG-008", "r", "--yes"],
    )
    .await;
    assert_eq!(code, Some(6), "denied: {out}");
}

#[actix_web::test]
async fn requests_are_watched_with_their_own_permission_and_written_down() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, _) = Browser::new(env.addr)
        .post("/api/v1/requests", json!({}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, first) = b.post("/api/v1/requests", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    assert_eq!(first["started"], true);
    hit(&env, "a.test").await;
    hit(&env, "nobody.test").await;
    let (s, seen) = b
        .post("/api/v1/requests", json!({"after": first["last"]}))
        .await;
    assert_eq!(s, StatusCode::OK, "{seen}");
    let list = seen["requests"].as_array().expect("requests");
    assert_eq!(list.len(), 2, "{seen}");
    assert_eq!(
        (&list[0]["route"], &list[0]["host"]),
        (&json!("r"), &json!("a.test"))
    );
    assert_eq!(
        (&list[1]["why"], &list[1]["reason"]),
        (&json!("no_route"), &json!("no route matches"))
    );

    // Said by the gateway, told as it is.
    let (s, e) = b
        .post("/api/v1/requests", json!({"filter": {"status": "9"}}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(
        e["error"].as_str().is_some_and(|m| m.contains("status")),
        "{e}"
    );
    let (s, _) = b.post("/api/v1/requests", json!({"node": "none"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Figures only: a token that reads them does not see visitors.
    for (scopes, want) in [
        (json!(["read"]), StatusCode::FORBIDDEN),
        (json!(["requests"]), StatusCode::OK),
    ] {
        let (s, v) = b
            .post(
                "/api/v1/tokens",
                json!({"name": "t", "scopes": scopes, "days": 1}),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let mut t = Browser::new(env.addr);
        t.bearer = v["token"].as_str().map(str::to_owned);
        let (s, v) = t.post("/api/v1/requests", json!({})).await;
        assert_eq!(s, want, "{v}");
    }

    // Nothing is shown for these, and nothing written down.
    for filter in [json!({"nothing": 1}), json!({"path": "x".repeat(3_000)})] {
        let (s, e) = b.post("/api/v1/requests", json!({"filter": filter})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    }

    // Once per account or token for every question, however often asked.
    let (s, _) = b.post("/api/v1/requests", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, log) = b.get("/api/v1/audit").await;
    let mut asked: Vec<(bool, &Value)> = log
        .as_array()
        .expect("entries")
        .iter()
        .filter(|e| e["action"] == "requests.watched")
        .map(|e| {
            let token = e["actor"].as_str().is_some_and(|w| w.contains("API token"));
            (token, &e["detail"]["filter"])
        })
        .collect();
    asked.reverse();
    assert_eq!(asked, [(false, &json!({})), (true, &json!({}))], "{log}");

    // Each new filter is an entry: only so many in a minute (and the
    // gateway keeps requests for only a few at once).
    let mut refused = 0;
    for i in 0..70 {
        let filter = json!({"path": format!("/x{i}")});
        let (s, _) = b.post("/api/v1/requests", json!({"filter": filter})).await;
        refused += usize::from(s == StatusCode::TOO_MANY_REQUESTS);
    }
    assert!(refused >= 10, "{refused}");
    let (_, log) = b.get("/api/v1/audit").await;
    let entries = log.as_array().expect("entries").iter();
    let written = entries
        .filter(|e| e["action"] == "requests.watched")
        .count();
    assert_eq!(written, 2 + 70 - refused, "one for each that was answered");
    let (s, _) = b.post("/api/v1/requests", json!({})).await;
    assert_eq!(s, StatusCode::OK, "one already written down goes on");
}
