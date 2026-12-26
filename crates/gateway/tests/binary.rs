//! End-to-end tests of the `ployrix-gateway` binary: admin API, reload by
//! SIGHUP, last known good configuration, and draining on SIGTERM.

mod common;

use common::*;
use http::StatusCode;
use serde_json::json;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const TOKEN: &str = "test-token-0123456789abcdef0123456789";

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Proc {
    fn signal(&self, sig: &str) {
        let status = Command::new("kill")
            .args([sig, &self.0.id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success());
    }
}

fn spawn(dir: &TempDir, admin: SocketAddr) -> Proc {
    spawn_logging(dir, admin, "warn", Stdio::null())
}

fn spawn_logging(dir: &TempDir, admin: SocketAddr, filter: &str, log: Stdio) -> Proc {
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).expect("token");
    let child = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
        .arg("--config")
        .arg(dir.path().join("gateway.json"))
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .arg("--admin")
        .arg(admin.to_string())
        .arg("--admin-token-file")
        .arg(&token)
        .arg("--drain-seconds")
        .arg("5")
        .env("RUST_LOG", filter)
        .stdout(log)
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start the gateway binary");
    Proc(child)
}

fn doc(web: SocketAddr, target: SocketAddr, revision: &str) -> serde_json::Value {
    json!({
        "version": 1, "revision": revision,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

async fn admin_get(admin: SocketAddr, path: &str, token: Option<&str>) -> (StatusCode, String) {
    let c = HttpClient::new(admin);
    let headers: Vec<(&str, String)> = token
        .map(|t| ("authorization", format!("Bearer {t}")))
        .into_iter()
        .collect();
    let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (code, body, _) = c
        .send(
            "localhost",
            http::Method::GET,
            path,
            bytes::Bytes::new(),
            &h,
        )
        .await;
    (code, body)
}

async fn admin_put(admin: SocketAddr, body: &serde_json::Value) -> (StatusCode, String) {
    let c = HttpClient::new(admin);
    let auth = format!("Bearer {TOKEN}");
    let (code, body, _) = c
        .send(
            "localhost",
            http::Method::PUT,
            "/config",
            bytes::Bytes::from(serde_json::to_vec(body).expect("json")),
            &[
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
            ],
        )
        .await;
    (code, body)
}

/// One GET of the admin API that never panics: the status line and body,
/// or `None` when nothing answered in time.
async fn admin_try(admin: SocketAddr, path: &str, token: &str) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = async {
        let mut s = tokio::net::TcpStream::connect(admin).await.ok()?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.ok()?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.ok()?;
        Some(String::from_utf8_lossy(&out).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(2), ask)
        .await
        .ok()
        .flatten()
}

/// Starts the binary and waits until this very process serves its
/// document. `command` gets the folder (with `gateway.json` and `token`
/// written), and the web and admin addresses.
///
/// The gateway binds the two ports a moment after they were found free:
/// something else on the machine can take one of them in between. The
/// gateway then stops at start, or starts while a stranger answers on
/// the other port, and a request sent on the word of whoever answered at
/// the admin address meets a process that is going away (a connection
/// reset). So readiness is taken only from an answer that carries this
/// start's own revision, and a start that lost a port is done again on
/// new ones.
async fn start_owned(
    tag: &str,
    target: SocketAddr,
    command: impl Fn(&TempDir, SocketAddr, SocketAddr) -> Command,
) -> (Proc, TempDir, SocketAddr, SocketAddr) {
    for attempt in 0..5 {
        let (web, admin) = (free_port(), free_port());
        let dir = TempDir::new(tag);
        let revision = format!("{tag}-{}-{attempt}-{}", std::process::id(), web.port());
        std::fs::write(
            dir.path().join("gateway.json"),
            serde_json::to_vec(&doc(web, target, &revision)).expect("json"),
        )
        .expect("write");
        std::fs::write(dir.path().join("token"), TOKEN).expect("token");
        let mut gw = Proc(
            command(&dir, web, admin)
                .spawn()
                .expect("start the gateway binary"),
        );
        let mine = format!("\"revision\":\"{revision}\"");
        // Long enough for a first start on a busy machine.
        for _ in 0..2400 {
            if admin_try(admin, "/status", TOKEN)
                .await
                .is_some_and(|answer| answer.contains(&mine))
            {
                return (gw, dir, web, admin);
            }
            if gw.0.try_wait().expect("wait").is_some() {
                break; // it stopped: a port was taken
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    panic!("the gateway did not start on free ports in five tries");
}

async fn wait_ready(admin: SocketAddr) {
    // Long enough for a first start on a busy machine (a CI runner with
    // every test binary running beside this one).
    for _ in 0..1200 {
        if let Ok(Ok(s)) = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(admin),
        )
        .await
        {
            drop(s);
            if admin_get(admin, "/readyz", None).await.0 == StatusCode::OK {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("gateway did not become ready");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serves_reloads_and_falls_back_to_last_known_good() {
    let dir = TempDir::new("bin");
    let (blue, green) = (upstream("blue").await, upstream("green").await);
    let (web, admin) = (free_port(), free_port());
    let cfg_path = dir.path().join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&doc(web, blue.addr, "file-1")).expect("json"),
    )
    .expect("write");

    let gw = spawn(&dir, admin);
    wait_ready(admin).await;
    let c = HttpClient::new(web);
    assert_eq!(c.get("h.test", "/").await.1, "blue");

    // Admin API: open health and metrics, token-protected status and config.
    assert_eq!(admin_get(admin, "/healthz", None).await.0, StatusCode::OK);
    let (code, metrics) = admin_get(admin, "/metrics", None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        metrics.contains("gateway_requests_total{listener=\"web\",route=\"r\",code=\"2xx\"} 1"),
        "{metrics}"
    );
    assert_eq!(
        admin_get(admin, "/status", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        admin_get(
            admin,
            "/status",
            Some("wrong-token-wrong-token-wrong-token")
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (code, status) = admin_get(admin, "/status", Some(TOKEN)).await;
    assert_eq!(code, StatusCode::OK);
    assert!(status.contains("\"revision\":\"file-1\""), "{status}");

    // PUT /config switches to green; a broken document is refused with
    // field errors and traffic stays on green.
    let (code, body) = admin_put(admin, &doc(web, green.addr, "api-2")).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(c.get("h.test", "/").await.1, "green");

    // Readback: the upstream's concrete targets under the live revision.
    let (code, body) = admin_get(admin, "/upstreams/u", Some(TOKEN)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let rb: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(rb["revision"], "api-2");
    assert_eq!(rb["targets"][0]["address"], green.addr.to_string());
    assert_eq!(rb["targets"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        admin_get(admin, "/upstreams/u", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        admin_get(admin, "/upstreams/nope", Some(TOKEN)).await.0,
        StatusCode::NOT_FOUND
    );
    let mut broken = doc(web, green.addr, "api-broken");
    broken["routes"][0]["hosts"] = json!(["bad host"]);
    let (code, body) = admin_put(admin, &broken).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("routes[0].hosts[0]"), "{body}");
    assert_eq!(c.get("h.test", "/").await.1, "green");

    // SIGHUP with a corrupt file: refused and reported, still serving.
    let before = admin_get(admin, "/status", Some(TOKEN)).await.1;
    let refused = |s: &str| {
        serde_json::from_str::<serde_json::Value>(s).expect("json")["last_rejected"].clone()
    };
    std::fs::write(&cfg_path, br#"{"version": "s3cret-value"}"#).expect("write");
    gw.signal("-HUP");
    let mut told = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = admin_get(admin, "/status", Some(TOKEN)).await.1;
        if refused(&now) != refused(&before) {
            assert!(now.contains("not valid JSON"), "{now}");
            assert!(!now.contains("s3cret-value"), "{now}");
            told = true;
            break;
        }
    }
    assert!(told, "/status does not report the reload");
    assert_eq!(c.get("h.test", "/").await.1, "green");

    // Restart with the corrupt file: the last known good document (green,
    // from the API) is used.
    gw.signal("-TERM");
    drop(gw);
    let gw = spawn(&dir, admin);
    wait_ready(admin).await;
    let c = HttpClient::new(web);
    assert_eq!(c.get("h.test", "/").await.1, "green");
    let (_, status) = admin_get(admin, "/status", Some(TOKEN)).await;
    assert!(status.contains("\"revision\":\"api-2\""), "{status}");

    // SIGHUP with a valid file applies it.
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&doc(web, blue.addr, "file-3")).expect("json"),
    )
    .expect("write");
    gw.signal("-HUP");
    let mut switched = false;
    for _ in 0..500 {
        if c.get("h.test", "/").await.1 == "blue" {
            switched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(switched, "SIGHUP did not apply the new file");
}

/// The signal arrives while only the first part of the file can be read.
/// It is read again; a document applied meanwhile is newer and stays; and
/// waiting for the file does not hold up a shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_reads_a_file_again_that_is_not_whole_yet() {
    let dir = TempDir::new("half");
    let (blue, green) = (upstream("blue").await, upstream("green").await);
    let (web, admin) = (free_port(), free_port());
    let path = dir.path().join("gateway.json");
    let bytes = |to, rev| serde_json::to_vec(&doc(web, to, rev)).expect("json");
    std::fs::write(&path, bytes(blue.addr, "1")).expect("write");
    let log = dir.path().join("log");
    let out = std::fs::File::create(&log).expect("log");
    let mut gw = spawn_logging(&dir, admin, "warn,ployrix_gateway=info", out.into());
    wait_ready(admin).await;
    let c = HttpClient::new(web);
    let count = |what: &str| {
        let text = std::fs::read_to_string(&log).expect("log");
        text.matches(what).count()
    };
    let logged = async |what: &str, times: usize| {
        for _ in 0..3_000 {
            if count(what) >= times {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("not logged {times} times: {what}");
    };

    let new = bytes(green.addr, "2");
    std::fs::write(&path, &new[..new.len() - 20]).expect("write");
    gw.signal("-HUP");
    logged("reading it again", 1).await;
    assert_eq!(c.get("h.test", "/").await.1, "blue");
    std::fs::write(&path, &new).expect("write");
    logged("configuration applied", 2).await;
    assert_eq!(c.get("h.test", "/").await.1, "green");

    std::fs::write(&path, b"{").expect("write");
    let before = count("reading it again");
    gw.signal("-HUP");
    logged("reading it again", before + 1).await;
    let (code, body) = admin_put(admin, &doc(web, blue.addr, "api")).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    std::fs::write(&path, &new).expect("write");
    logged("reload given up", 1).await;
    assert_eq!(c.get("h.test", "/").await.1, "blue");

    std::fs::write(&path, b"{").expect("write");
    let before = count("reading it again");
    gw.signal("-HUP");
    logged("reading it again", before + 1).await;
    gw.signal("-TERM");
    let ended = tokio::task::spawn_blocking(move || gw.0.wait().expect("wait"));
    assert!(ended.await.expect("join").success());
    let text = std::fs::read_to_string(&log).expect("log");
    assert!(!text.contains("reload skipped"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_drains_in_flight_requests() {
    let dir = TempDir::new("drain");
    let one = upstream("one").await;
    let (web, admin) = (free_port(), free_port());
    std::fs::write(
        dir.path().join("gateway.json"),
        serde_json::to_vec(&doc(web, one.addr, "d")).expect("json"),
    )
    .expect("write");
    let mut gw = spawn(&dir, admin);
    wait_ready(admin).await;
    let c = HttpClient::new(web);
    let slow = tokio::spawn(async move { c.get("h.test", "/slow").await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    gw.signal("-TERM");
    let (code, body, _) = slow.await.expect("slow request");
    assert_eq!((code, body.as_str()), (StatusCode::OK, "one"));
    let status = tokio::task::spawn_blocking(move || {
        let s = gw.0.wait().expect("wait");
        std::mem::forget(gw);
        s
    })
    .await
    .expect("join");
    assert!(status.success(), "exit status {status:?}");
}

#[test]
fn check_config_accepts_the_examples_and_refuses_bad_documents_and_certificates() {
    let bin = env!("CARGO_BIN_EXE_ployrix-gateway");
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/examples");
    let mut seen = 0;
    for e in std::fs::read_dir(&examples).expect("examples") {
        let path = e.expect("entry").path();
        let out = std::process::Command::new(bin)
            .arg("--check-config")
            .arg(&path)
            .output()
            .expect("run");
        assert!(
            out.status.success(),
            "{}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains(": ok ("));
        seen += 1;
    }
    assert!(seen >= 2);

    let dir = TempDir::new("check-config");
    let good = self_signed(dir.path(), "good", &["a.test"]);
    let write = |name: &str, key_path: &std::path::Path| {
        let p = dir.path().join(name);
        std::fs::write(
            &p,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "listeners": [{"name": "s", "address": "127.0.0.1:0", "protocol": "https"}],
                "certificates": [{"name": "c", "hosts": ["a.test"],
                                  "cert_path": good.cert_path, "key_path": key_path}]
            }))
            .expect("json"),
        )
        .expect("write");
        p
    };
    let run = |p: &std::path::Path| {
        std::process::Command::new(bin)
            .arg("--check-config")
            .arg(p)
            .output()
            .expect("run")
    };
    assert!(run(&write("ok.json", &good.key_path)).status.success());
    // A key that does not match is found before anything is started.
    let other = self_signed(dir.path(), "other", &["a.test"]);
    let out = run(&write("mismatch.json", &other.key_path));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not match"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&write("missing.json", &dir.path().join("nope.key")));
    assert_eq!(out.status.code(), Some(1));
    std::fs::write(
        dir.path().join("broken.json"),
        b"{\"version\": 1, \"listeners\": [",
    )
    .expect("write");
    assert_eq!(run(&dir.path().join("broken.json")).status.code(), Some(1));
}

/// A `--config` file with a route named `none` is refused (it is a new
/// write), and the message names the route and says to rename it.
#[test]
fn check_config_refuses_a_route_named_none_and_says_to_rename_it() {
    let bin = env!("CARGO_BIN_EXE_ployrix-gateway");
    let dir = TempDir::new("check-config-none");
    let p = dir.path().join("none.json");
    std::fs::write(
        &p,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [{"id": "none", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "respond", "status": 204}}]
        }))
        .expect("json"),
    )
    .expect("write");
    let out = std::process::Command::new(bin)
        .arg("--check-config")
        .arg(&p)
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("routes[0].id: route 'none'") && err.contains("rename the route"),
        "{err}"
    );
}

/// `--check-config` of a build without the AI Gateway refuses each use of
/// it and says why.
#[cfg(not(feature = "ai-gateway"))]
#[test]
fn check_config_refuses_the_ai_gateway_in_a_build_without_it() {
    const MSG: &str = "the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)";
    let bin = env!("CARGO_BIN_EXE_ployrix-gateway");
    let dir = TempDir::new("check-config-ai");
    let base = || {
        serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "respond", "status": 204}}]
        })
    };
    let check = |name: &str, doc: serde_json::Value| {
        let p = dir.path().join(name);
        std::fs::write(&p, serde_json::to_vec(&doc).expect("json")).expect("write");
        std::process::Command::new(bin)
            .arg("--check-config")
            .arg(&p)
            .output()
            .expect("run")
    };
    assert!(check("base.json", base()).status.success());
    let mut section = base();
    section["ai_gateway"] = serde_json::json!({
        "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}]
    });
    let mut route = base();
    route["routes"][0]["action"] = serde_json::json!({"type": "ai"});
    let mut switch = base();
    switch["modules"] = serde_json::json!({"ai_gateway": {"enabled": true}});
    for (name, doc, path) in [
        ("section.json", section, "ai_gateway"),
        ("route.json", route, "routes[0].action"),
        ("switch.json", switch, "modules.ai_gateway.enabled"),
    ] {
        let out = check(name, doc);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {err}");
        assert!(err.contains(&format!("{path}: {MSG}")), "{name}: {err}");
    }
    let mut off = base();
    off["modules"] = serde_json::json!({"ai_gateway": {"enabled": false}});
    assert!(check("off.json", off).status.success());
}

/// Requests of a route whose action this build cannot run are refused by
/// that route. They never reach a broader route of the same host (which
/// would serve them without the API key the route asked for) nor another
/// tenant's catch-all.
#[cfg(not(feature = "ai-gateway"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_of_a_route_this_build_cannot_run_reach_no_other_route() {
    use std::os::unix::fs::PermissionsExt;
    let site = upstream("site").await;
    let other = upstream("other-tenant").await;
    let (web, admin) = (free_port(), free_port());
    let stored = json!({
        "version": 1, "revision": "stored",
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}],
        "upstreams": [
            {"id": "u", "tenant": "t", "targets": [{"address": site.addr.to_string()}]},
            {"id": "o", "tenant": "o", "targets": [{"address": other.addr.to_string()}]}
        ],
        "routes": [
            // Guarded AI below /v1 of a host whose other paths are a site.
            {"id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "path_prefix": "/v1", "middlewares": {"api_key": {}},
             "action": {"type": "ai", "models": ["chat"]}},
            {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "action": {"type": "forward", "upstream": "u"}},
            // The tenant's only route of this host.
            {"id": "llm-only", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
             "middlewares": {"api_key": {}}, "action": {"type": "ai", "models": ["chat"]}},
            // Reachable from a private network only (the test client is
            // on loopback).
            {"id": "llm-private", "tenant": "t", "listeners": ["web"], "hosts": ["private.test"],
             "middlewares": {"api_key": {}, "ip_allowlist": ["10.0.0.0/8"]},
             "action": {"type": "ai", "models": ["chat"]}},
            // Another tenant takes every host nobody else does.
            {"id": "rest", "tenant": "o", "listeners": ["web"], "hosts": ["*"],
             "action": {"type": "forward", "upstream": "o"}}
        ],
        "api_gateway": {"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
            {"id": "0123456789abcdef", "hash": format!("sha256:{}", "a".repeat(64))}]}]},
        "ai_gateway": {
            "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
            "models": [{"name": "chat", "capabilities": ["chat"],
                        "targets": [{"provider": "local", "model": "m"}]}]
        },
        "modules": {"ai_gateway": {"enabled": true}}
    });
    let dir = TempDir::new("stored-ai-guard");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).expect("state dir");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("mode");
    std::fs::write(
        state.join("last-known-good.json"),
        serde_json::to_vec_pretty(&stored).expect("json"),
    )
    .expect("write");
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).expect("token");
    let gw = Proc(
        Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
            .arg("--state-dir")
            .arg(&state)
            .arg("--admin")
            .arg(admin.to_string())
            .arg("--admin-token-file")
            .arg(&token)
            .env("RUST_LOG", "off")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start the gateway binary"),
    );
    wait_ready(admin).await;
    let c = HttpClient::new(web);
    // The control: the site and the catch-all answer their own requests.
    assert_eq!(c.get("h.test", "/").await.1, "site");
    assert_eq!(c.get("elsewhere.test", "/").await.1, "other-tenant");
    // No key was sent with any of these.
    for (host, path) in [
        ("h.test", "/v1/chat/completions"),
        ("h.test", "/v1"),
        ("ai.test", "/"),
        ("ai.test", "/v1/chat/completions"),
    ] {
        let (code, body, _) = c.get(host, path).await;
        assert_eq!(
            code,
            StatusCode::SERVICE_UNAVAILABLE,
            "{host}{path}: {body}"
        );
        assert_eq!(
            body, "this route needs a module that is not in this build\n",
            "{host}{path}"
        );
    }
    // A client outside the route's allow list is refused as before the
    // upgrade, and learns nothing about the build.
    let (code, body, _) = c.get("private.test", "/v1/chat/completions").await;
    assert_eq!(code, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.contains("module"), "{body}");
    let (_, body) = admin_get(admin, "/status", Some(TOKEN)).await;
    let status: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(status["routes"], 5, "{status}");
    assert_eq!(status["left_out_total"], 5, "{status}");
    drop(gw);
}

/// A last known good document written by a build that had the AI Gateway
/// (its section, a route with the `ai` action, the module switched on),
/// read at start by this build. Without the module the other routes are
/// served and the missing parts are reported in the log, `/status` and
/// `/modules`; the same document sent as a new write is refused; the
/// stored file is not touched. With the module everything is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_document_that_uses_a_missing_module_serves_the_rest_and_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let app = upstream("site").await;
    let (web, admin) = (free_port(), free_port());
    let mut stored = doc(web, app.addr, "stored");
    stored["routes"].as_array_mut().expect("routes").insert(
        0,
        json!({"id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
               "middlewares": {"api_key": {}}, "action": {"type": "ai", "models": ["chat"]}}),
    );
    stored["api_gateway"] = json!({"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
        {"id": "0123456789abcdef", "hash": format!("sha256:{}", "a".repeat(64))}]}]});
    stored["ai_gateway"] = json!({
        "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
        "models": [{"name": "chat", "capabilities": ["chat"],
                    "targets": [{"provider": "local", "model": "m"}]}]
    });
    stored["modules"] = json!({"ai_gateway": {"enabled": true}});
    let bytes = serde_json::to_vec_pretty(&stored).expect("json");

    let dir = TempDir::new("stored-ai");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).expect("state dir");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("mode");
    let lkg = state.join("last-known-good.json");
    std::fs::write(&lkg, &bytes).expect("write");
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).expect("token");
    let log_path = dir.path().join("log");
    let log = std::fs::File::create(&log_path).expect("log");
    let gw = Proc(
        Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
            .arg("--state-dir")
            .arg(&state)
            .arg("--admin")
            .arg(admin.to_string())
            .arg("--admin-token-file")
            .arg(&token)
            .env("RUST_LOG", "warn")
            .env("NO_COLOR", "1")
            .stdout(log.try_clone().expect("clone"))
            .stderr(log)
            .spawn()
            .expect("start the gateway binary"),
    );
    wait_ready(admin).await;

    // The ordinary site is served either way.
    assert_eq!(HttpClient::new(web).get("h.test", "/").await.1, "site");
    let (_, body) = admin_get(admin, "/status", Some(TOKEN)).await;
    let status: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(status["revision"], "stored", "{status}");
    let (_, body) = admin_get(admin, "/modules", Some(TOKEN)).await;
    let modules: serde_json::Value = serde_json::from_str(&body).expect("json");
    let ai = modules["modules"]
        .as_array()
        .and_then(|l| l.iter().find(|m| m["id"] == "ai_gateway"))
        .expect("listed")
        .clone();
    let logged = std::fs::read_to_string(&log_path).expect("log");

    if cfg!(feature = "ai-gateway") {
        assert_eq!(status["routes"], 2, "{status}");
        assert!(status.get("left_out").is_none(), "{status}");
        assert!(modules.get("left_out").is_none(), "{modules}");
        assert_eq!(ai["state"], "enabled", "{ai}");
        assert!(!logged.contains("not served"), "{logged}");
    } else {
        let left_out = json!([
            {"path": "ai_gateway", "what": "1 providers, 1 models, 0 budgets"},
            {"path": "routes[0].action", "what": "route 'llm'"},
            {"path": "modules.ai_gateway.enabled", "what": "the module's switch"}
        ]);
        // The route whose action is missing is still there and refuses.
        assert_eq!(status["routes"], 2, "{status}");
        assert_eq!(
            HttpClient::new(web).get("ai.test", "/v1/models").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(status["left_out"], left_out, "{status}");
        assert_eq!(status["left_out_total"], 3, "{status}");
        assert_eq!(modules["left_out"], left_out, "{modules}");
        assert_eq!(ai["health"]["status"], "degraded", "{ai}");
        let detail = ai["health"]["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("route 'llm'"), "{ai}");
        // Every part is named at error level.
        assert!(logged.contains("ERROR"), "{logged}");
        for part in [
            "route 'llm'",
            "routes[0].action",
            "modules.ai_gateway.enabled",
        ] {
            assert!(logged.contains(part), "{part}: {logged}");
        }
        assert!(logged.contains("NOT served"), "{logged}");

        // The stored document is as it was, so a build with the module
        // serves all of it again.
        assert_eq!(std::fs::read(&lkg).expect("read"), bytes);
        // As a new write the same document is refused, and nothing changes.
        let (code, body) = admin_put(admin, &stored).await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("not included in this build"), "{body}");
        assert_eq!(std::fs::read(&lkg).expect("read"), bytes);
        let (_, body) = admin_get(admin, "/status", Some(TOKEN)).await;
        assert!(body.contains("\"left_out_total\":3"), "{body}");

        // A document without those parts is an ordinary write: stored, and
        // nothing is reported as left out any more.
        let (code, body) = admin_put(admin, &doc(web, app.addr, "clean")).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let (_, body) = admin_get(admin, "/status", Some(TOKEN)).await;
        assert!(!body.contains("left_out"), "{body}");
        assert_ne!(std::fs::read(&lkg).expect("read"), bytes);
    }
    drop(gw);
}

/// The admin API's bound address from the gateway's log on standard
/// output ("admin API listening ... address=..."); the rest of the log is
/// drained so the process never blocks on a full pipe.
#[cfg(any(feature = "docker", feature = "kubernetes"))]
async fn admin_address_from(log: std::process::ChildStdout) -> SocketAddr {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut tx = Some(tx);
        for line in std::io::BufReader::new(log).lines().map_while(Result::ok) {
            // Without the colour codes a terminal would get.
            let mut plain = String::with_capacity(line.len());
            let mut esc = false;
            for ch in line.chars() {
                match (esc, ch) {
                    (false, '\u{1b}') => esc = true,
                    (true, 'm') => esc = false,
                    (true, _) => {}
                    (false, c) => plain.push(c),
                }
            }
            if plain.contains("admin API listening")
                && let Some(a) = plain.split("address=").nth(1)
                && let Ok(addr) = a
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .parse::<SocketAddr>()
                && let Some(tx) = tx.take()
            {
                let _ = tx.send(addr);
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(10), rx)
        .await
        .expect("admin API never listened")
        .expect("gateway exited before listening")
}

fn quick(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
    c.args(args).env("RUST_LOG", "warn");
    c
}

/// `… | head` closes the pipe when it has its lines. That is no failure to
/// speak of.
#[test]
fn output_that_nobody_reads_any_more_ends_quietly() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let done = quick(&[])
        .arg("--help")
        .stdout(writer)
        .output()
        .expect("start");
    assert_eq!(done.status.code(), Some(141), "{done:?}");
    assert!(done.stderr.is_empty(), "{done:?}");
}

#[tokio::test]
async fn one_flag_serves_a_site_without_a_configuration_file() {
    let a = upstream("a").await;
    let b = upstream("b").await;
    let dir = TempDir::new("quick");
    let web = free_port();
    let admin = free_port();
    let state = dir.path().join("state");
    let child = quick(&[
        "--proxy",
        &format!(":{}={},{}", web.port(), a.addr, b.addr),
        "--bind",
        "127.0.0.1",
        "--admin",
        &admin.to_string(),
        "--state-dir",
    ])
    .arg(&state)
    .stdout(Stdio::null())
    .stderr(Stdio::inherit())
    .spawn()
    .expect("start the gateway binary");
    let _p = Proc(child);
    let client = HttpClient::new(web);
    assert!(
        eventually(Duration::from_secs(10), || std::net::TcpStream::connect(
            web
        )
        .is_ok())
        .await,
        "the site never listened"
    );
    let mut names = Vec::new();
    for _ in 0..4 {
        let (code, body, _) = client.get("any.name", "/").await;
        assert_eq!(code, StatusCode::OK);
        names.push(body);
    }
    names.sort();
    assert_eq!(
        names,
        ["a", "a", "b", "b"],
        "both targets share the traffic"
    );
    // The state directory is the gateway's alone.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&state)
        .expect("state dir")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "state directory mode {mode:o}");
}

#[cfg(feature = "hosting")]
#[tokio::test]
async fn one_flag_serves_a_folder() {
    let dir = TempDir::new("quick-folder");
    let site = dir.path().join("site");
    std::fs::create_dir(&site).expect("mkdir");
    std::fs::write(site.join("index.html"), "<h1>hello</h1>").expect("write");
    std::fs::write(site.join("app.js"), "let a = 1;\n".repeat(500)).expect("write");
    std::fs::write(site.join(".env"), "PASSWORD=x").expect("write");
    let web = free_port();
    let admin = free_port();
    // From the folder the program is started in, as people write it.
    let child = quick(&[
        "--proxy",
        &format!(":{}=./site", web.port()),
        "--bind",
        "127.0.0.1",
        "--admin",
        &admin.to_string(),
        "--state-dir",
        "state",
    ])
    .current_dir(dir.path())
    .stdout(Stdio::null())
    .stderr(Stdio::inherit())
    .spawn()
    .expect("start the gateway binary");
    let _p = Proc(child);
    let client = HttpClient::new(web);
    assert!(
        eventually(Duration::from_secs(10), || std::net::TcpStream::connect(
            web
        )
        .is_ok())
        .await,
        "the site never listened"
    );
    let (code, body, _) = client.get("any.name", "/").await;
    assert_eq!((code, &*body), (StatusCode::OK, "<h1>hello</h1>"));
    let (code, _, headers) = client
        .send(
            "any.name",
            http::Method::GET,
            "/app.js",
            bytes::Bytes::new(),
            &[("accept-encoding", "gzip")],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(headers["content-encoding"], "gzip");
    for path in ["/.env", "/missing", "/%2e%2e/state/last-known-good.json"] {
        let (code, body, _) = client.get("any.name", path).await;
        assert!(code.is_client_error(), "{path}: {code}");
        assert!(!body.contains("PASSWORD"), "{path}");
    }
}

/// What the program has written to its log, once `what` is in it (or after
/// ten seconds without): the lines come a moment after what they tell of.
async fn logged(log: &Path, what: &str) -> String {
    let read = || std::fs::read_to_string(log).expect("log");
    eventually(Duration::from_secs(10), || read().contains(what)).await;
    read()
}

/// A folder of PHP is one whose start page is missing: files are all that is
/// sent from it. What it takes to run them is in the log.
#[cfg(feature = "hosting")]
#[tokio::test]
async fn a_folder_of_php_is_not_run_and_the_log_says_so() {
    let dir = TempDir::new("quick-php");
    let site = dir.path().join("site");
    std::fs::create_dir(&site).expect("mkdir");
    std::fs::write(site.join("index.php"), "<?php phpinfo();").expect("write");
    let web = free_port();
    let log = dir.path().join("log.txt");
    let child = quick(&[
        "--proxy",
        &format!(":{}=./site", web.port()),
        "--bind",
        "127.0.0.1",
        "--admin",
        "127.0.0.1:0",
        "--state-dir",
        "state",
    ])
    .current_dir(dir.path())
    .stdout(std::fs::File::create(&log).expect("log"))
    .stderr(Stdio::inherit())
    .spawn()
    .expect("start the gateway binary");
    let _p = Proc(child);
    assert!(
        eventually(Duration::from_secs(10), || std::net::TcpStream::connect(
            web
        )
        .is_ok())
        .await,
        "the site never listened: {}",
        std::fs::read_to_string(&log).expect("log")
    );
    let (code, _, _) = HttpClient::new(web).get("any.name", "/").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let log = logged(&log, "index.html").await;
    let said = log.lines().find(|l| l.contains("index.html"));
    let said = said.unwrap_or_else(|| panic!("nothing about the start page: {log}"));
    for part in ["index.php", "PHP is not run", "PHP-FPM"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn print_config_writes_a_document_the_gateway_accepts_and_nothing_else() {
    let dir = TempDir::new("quick-print");
    let state = dir.path().join("state");
    let out = quick(&[
        "--proxy",
        "example.com=8080",
        "--proxy",
        "http://intranet.lan=10.0.0.5:80,10.0.0.6:80",
        "--email",
        "ops@example.com",
        "--print-config",
        "--state-dir",
    ])
    .arg(&state)
    .output()
    .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let file = dir.path().join("gateway.json");
    std::fs::write(&file, &out.stdout).expect("write");
    assert!(
        !state.exists(),
        "--print-config created the state directory"
    );
    let check = quick(&["--check-config"])
        .arg(&file)
        .output()
        .expect("check");
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
}

/// What no start serves, no printed document holds either; a folder that is
/// on another machine only may be printed.
#[test]
fn print_config_refuses_the_folders_a_start_refuses() {
    let dir = TempDir::new("quick-print-folder");
    let print = |site: &str| {
        quick(&["--proxy", site, "--print-config", "--state-dir"])
            .arg(dir.path().join("state"))
            .output()
            .expect("run")
    };
    for (site, says) in [
        (":8080=/etc", "a folder of the system"),
        (":8080=/etc/not-on-this-machine", "a folder of the system"),
        (":8080=/home/somebody", "a whole home folder"),
    ] {
        let out = print(site);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(says), "{site}: {err}");
        assert!(out.stdout.is_empty(), "{site}: printed all the same");
    }
    let out = print(":8080=/srv/not-on-this-machine/www");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("/srv/not-on-this-machine/www"));
}

#[test]
fn a_state_directory_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("quick-open");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).expect("mkdir");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let out = quick(&["--proxy", ":1=2", "--bind", "127.0.0.1", "--state-dir"])
        .arg(&state)
        .output()
        .expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("readable by other users"), "{err}");
}

/// A second gateway beside one that runs, for example. Whoever does what the
/// message says gets no further error.
#[test]
fn a_taken_admin_port_is_answered_with_what_to_give_instead() {
    let dir = TempDir::new("quick-taken");
    let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let taken = other.local_addr().expect("address").to_string();
    let out = quick(&["--proxy", &format!(":{}=1", free_port().port())])
        .args(["--bind", "127.0.0.1", "--admin", &taken, "--state-dir"])
        .arg(dir.path().join("state"))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let log = String::from_utf8_lossy(&out.stdout);
    let said = log.lines().find(|l| l.contains("cannot bind"));
    let said = said.unwrap_or_else(|| panic!("nothing about the port: {log}"));
    for part in [
        taken.as_str(),
        "another program has this port",
        "--admin takes another address, or off together with --admin-socket",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn a_mistake_in_the_flags_is_explained_before_anything_starts() {
    for (args, says) in [
        (vec!["--proxy", "example.com"], "expected <from>=<to>"),
        (
            vec!["--proxy", "example.com=1", "--proxy", "example.com=2"],
            "given twice",
        ),
        (
            vec!["--email", "ops@example.com"],
            "--email goes with --proxy",
        ),
        (vec!["--proxy", ":8080=1", "--config", "x.json"], "pick one"),
        // Copied from the documentation as it stands there.
        (vec!["--proxy", "example.com=8080"], "put your own domain"),
        (vec!["--proxy", ":8080=/no/such/folder"], "No such file"),
        // What was probably meant, not a hundred lines of help.
        (vec!["--prox", ":80=1"], "did you mean --proxy?"),
        (vec!["--acme-stagin"], "did you mean --acme-staging?"),
        (vec!["stauts"], "did you mean status?"),
        (
            vec!["--no-such-thing"],
            "unknown option '--no-such-thing'; --help",
        ),
        // The help names these two, but they belong to other programs.
        (
            vec!["--sites-dir=/srv"],
            "unknown option '--sites-dir=…': did you mean --state-dir?",
        ),
        (
            vec!["--target", "3000"],
            "unknown option '--target'; --help",
        ),
        (vec!["example.com=3000"], "needs --proxy before it"),
        (vec!["gateway.json"], "needs --config before it"),
        (
            vec!["--access-log-max-mib", "100"],
            "goes with --access-log-file",
        ),
        (
            vec!["--access-log-file", "a.log", "--access-log-keep", "5"],
            "goes with --access-log-max-mib",
        ),
        (
            vec!["--access-log-file", "a.log", "--access-log-max-mib", "1G"],
            "a number from 0 to",
        ),
    ] {
        let out = quick(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(says), "{args:?}: {err}");
        assert!(
            !err.contains("ERROR") && err.lines().count() == 1,
            "{args:?}: not a plain message: {err}"
        );
    }
}

/// Such a message ends in the journal and in the logs of a pipeline.
#[test]
fn a_mistake_does_not_repeat_a_password_or_a_token() {
    for (args, says) in [
        (
            &["--admin-token=s3cret"][..],
            "unknown option '--admin-token=…': did you mean --admin-token-file?",
        ),
        (
            &["--proxy=example.com=https://me:s3cret@10.0.0.5"],
            "as in `--proxy <value>`",
        ),
        (&["https://me:s3cret@10.0.0.5"], "unknown option"),
        #[cfg(feature = "docker")]
        (
            &["--consul", "http://me:s3cret@127.0.0.1:8500"],
            "give the host and port",
        ),
        #[cfg(feature = "docker")]
        (
            &["--docker", "tcp://me:s3cret@127.0.0.1:2375"],
            "tcp://host:port",
        ),
        #[cfg(feature = "docker")]
        (
            &["--consul", "http://127.0.0.1:1/?token=s3cret"],
            "http://127.0.0.1:1/?…: give the host and port",
        ),
        (
            &["--proxy", "app.test=https://10.0.0.5/?token=s3cret"],
            "--proxy: an address ends before the ?",
        ),
        (
            &["https://10.0.0.5/?token=s3cret"],
            "'https://10.0.0.5/?…' needs --proxy",
        ),
    ] {
        let out = quick(args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(says), "{args:?}: {err}");
        assert!(!err.contains("s3cret"), "{args:?}: {err}");
    }
}

/// `--acme-staging=true` is how some tools write a switch: a word after it
/// would be the next mistake.
#[test]
fn an_option_without_a_value_is_not_shown_with_one() {
    for option in [
        "--acme-staging",
        "--docker-swarm",
        "--healthcheck",
        "--ready",
        "--version",
        "--print-config",
        "--content-php",
    ] {
        let out = quick(&[&format!("{option}=true")]).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{option}");
        let err = String::from_utf8_lossy(&out.stderr);
        let says = format!("{option} takes no value");
        assert!(err.contains(&says), "{option}: {err}");
    }
    for option in ["--proxy", "--config", "--admin", "--docker", "--acme-ca"] {
        let out = quick(&[&format!("{option}=x")]).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{option}");
        let err = String::from_utf8_lossy(&out.stderr);
        let says = format!("as in `{option} <value>`");
        assert!(err.contains(&says), "{option}: {err}");
    }
}

#[test]
fn a_mistake_in_the_environment_is_explained_too() {
    for (name, value) in [
        ("GATEWAY_ACCESS_LOG_MAX_MIB", "1G"),
        ("GATEWAY_ACCESS_LOG_KEEP", "-1"),
    ] {
        let print = ["--print-config", "--proxy", ":8080=3000"];
        let start = |file: &str| {
            let mut gateway = quick(&print);
            gateway.env("GATEWAY_ACCESS_LOG_FILE", file);
            gateway.env(name, value).output().expect("run")
        };
        let out = start("access.log");
        assert_eq!(out.status.code(), Some(2), "{name}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("{name}: a number from 0 to")),
            "{err}"
        );
        assert_eq!(err.lines().count(), 1, "{err}");
        // It is for a file, and there is none.
        assert!(start("").status.success(), "{name}");
    }
}

#[cfg(feature = "docker")]
#[tokio::test]
async fn with_docker_labels_the_admin_api_refuses_a_pushed_configuration() {
    let dir = TempDir::new("docker-owner");
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).expect("token");
    let state = dir.path().join("state");
    // Port 0, read back from the log: a port picked here and released
    // could be taken by another test's process before the gateway binds it.
    let mut child = quick(&[
        "--docker",
        "unix:///nonexistent/docker.sock",
        "--admin",
        "127.0.0.1:0",
        "--admin-token-file",
    ])
    .arg(&token)
    .arg("--state-dir")
    .arg(&state)
    .env("RUST_LOG", "warn,ployrix_gateway=info")
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit())
    .spawn()
    .expect("start");
    let log = child.stdout.take().expect("stdout");
    let _p = Proc(child);
    let admin = admin_address_from(log).await;
    let c = HttpClient::new(admin);
    let auth = format!("Bearer {TOKEN}");
    let (code, body, _) = c
        .send(
            "x",
            http::Method::PUT,
            "/config",
            bytes::Bytes::from_static(b"{\"version\":1}"),
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("Docker labels"), "{body}");
    let mut seen = String::new();
    for _ in 0..50 {
        let (code, body) = admin_get(admin, "/providers", Some(TOKEN)).await;
        assert_eq!(code, StatusCode::OK);
        seen = body;
        // (The address, which has the same word in it, is there at once.)
        let v: serde_json::Value = serde_json::from_str(&seen).expect("json");
        if v["docker"]["last_error"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let v: serde_json::Value = serde_json::from_str(&seen).expect("json");
    assert_eq!(v["docker"]["connected"], false, "{seen}");
    assert!(
        v["docker"]["last_error"]
            .as_str()
            .unwrap_or("")
            .contains("nonexistent"),
        "{seen}"
    );
    let (code, _) = admin_get(admin, "/providers", None).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}

/// The controller applies only when the cluster changes, so a pushed
/// document would stay live: it is refused, also before the cluster has
/// been read (here it never answers).
#[cfg(feature = "kubernetes")]
#[tokio::test]
async fn with_a_cluster_the_admin_api_refuses_a_pushed_configuration() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let dir = TempDir::new("cluster-owner");
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).expect("token");
    let kubeconfig = dir.path().join("kubeconfig");
    std::fs::write(
        &kubeconfig,
        json!({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster":
                {"server": format!("http://{}", silent.local_addr().expect("addr"))}}],
            "users": [{"name": "u", "user": {}}],
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}]
        })
        .to_string(),
    )
    .expect("kubeconfig");
    let mut child = quick(&["--kubernetes-controller", "example.test/gateway"])
        .args(["--admin", "127.0.0.1:0", "--admin-token-file"])
        .arg(&token)
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .env("KUBECONFIG", &kubeconfig)
        .env("RUST_LOG", "warn,ployrix_gateway=info")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start");
    let log = child.stdout.take().expect("stdout");
    let _p = Proc(child);
    let admin = admin_address_from(log).await;
    let (code, body) = admin_put(admin, &json!({"version": 1})).await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("Kubernetes cluster"), "{body}");
    // Alive, but not ready: nothing was read from the cluster yet.
    let probe = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
            .arg("--healthcheck")
            .args(extra)
            .args(["--admin", &admin.to_string()])
            .output()
            .expect("probe")
    };
    assert_eq!(probe(&[]).status.code(), Some(0));
    let ready = probe(&["--ready"]);
    assert_eq!(ready.status.code(), Some(1));
    let err = String::from_utf8_lossy(&ready.stderr);
    assert!(err.contains("GET /readyz") && err.contains("503"), "{err}");
}

#[test]
fn docker_flags_are_checked_before_anything_starts() {
    for (args, says) in [
        (vec!["--docker-network", "web"], "goes with --docker"),
        (
            vec!["--docker", "/var/run/docker.sock"],
            if cfg!(feature = "docker") {
                "unix:///path or tcp://host:port"
            } else {
                "feature `docker`"
            },
        ),
        (
            vec!["--docker", "unix:///s", "--docker-constraint", "novalue"],
            "<label>=<value>",
        ),
        (
            vec!["--docker", "unix:///s", "--print-config"],
            if cfg!(feature = "docker") {
                "--print-config goes with --proxy alone"
            } else {
                "feature `docker`"
            },
        ),
    ] {
        let out = quick(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(says), "{args:?}: {err}");
    }
}

/// Starts the binary with extra flags and the configuration file already
/// written; returns it with its stderr captured.
fn spawn_with(dir: &TempDir, admin: SocketAddr, extra: &[&std::ffi::OsStr]) -> Child {
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).expect("token");
    Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
        .arg("--config")
        .arg(dir.path().join("gateway.json"))
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .arg("--admin")
        .arg(admin.to_string())
        .arg("--admin-token-file")
        .arg(&token)
        .args(extra)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the gateway binary")
}

fn stderr_of(mut child: Child) -> (std::process::ExitStatus, String) {
    use std::io::Read;
    let status = child.wait().expect("wait");
    let mut text = String::new();
    // The start error goes through the log, on whichever stream it uses.
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut text);
    }
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut text);
    }
    (status, text)
}

/// A document that switches observability off cannot start with
/// `--otlp-endpoint`: the error names the module, the flag and the fix;
/// a different last known good document that does start is used instead
/// (and said so), and with none the start fails with that error.
#[cfg(feature = "otel")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_document_that_disables_a_module_the_flags_run_fails_clearly_or_falls_back() {
    let one = upstream("one").await;
    let (web, admin) = (free_port(), free_port());
    let off = {
        let mut d = doc(web, one.addr, "off");
        d["modules"] = json!({"observability": {"enabled": false}});
        d
    };
    // (Nobody answers there: the exporter does not hold up a start.)
    let flags = ["--otlp-endpoint", "http://127.0.0.1:9/v1/traces"].map(std::ffi::OsStr::new);

    // No fallback: a clear error, not a crash and not a silent start.
    let dir = TempDir::new("flags-none");
    std::fs::write(
        dir.path().join("gateway.json"),
        serde_json::to_vec(&off).expect("json"),
    )
    .expect("write");
    let (status, err) = stderr_of(spawn_with(&dir, admin, &flags));
    assert!(!status.success());
    assert!(err.contains("observability"), "{err}");
    assert!(err.contains("--otlp-endpoint"), "{err}");
    assert!(err.contains("either start without"), "{err}");

    // With a good last known good document: it is used, and logged.
    let dir = TempDir::new("flags-lkg");
    let cfg_path = dir.path().join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&doc(web, one.addr, "good")).expect("json"),
    )
    .expect("write");
    let first = spawn(&dir, admin);
    wait_ready(admin).await;
    drop(first);
    std::fs::write(&cfg_path, serde_json::to_vec(&off).expect("json")).expect("write");
    let second = Proc(spawn_with(&dir, admin, &flags));
    wait_ready(admin).await;
    let (_, st) = admin_get(admin, "/status", Some(TOKEN)).await;
    assert!(st.contains("\"revision\":\"good\""), "{st}");
    drop(second);
}

/// Whoever switches observability off closes `/metrics`; the log of requests
/// goes on. An installed gateway always has one, so a document that does
/// this must still start, and must still be taken while it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_are_logged_also_with_observability_switched_off() {
    let one = upstream("one").await;
    let (gw, dir, web, admin) = start_owned("log-no-observability", one.addr, |dir, _, admin| {
        let path = dir.path().join("gateway.json");
        let mut off: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
        off["modules"] = json!({"observability": {"enabled": false}});
        std::fs::write(path, off.to_string()).expect("write");
        let mut cmd = with_log(dir, admin, log_file(dir));
        cmd.arg("--access-log-file")
            .arg(dir.path().join("access.log"));
        cmd
    })
    .await;
    let (code, _) = admin_get(admin, "/metrics", Some(TOKEN)).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, _, _) = HttpClient::new(web).get("h.test", "/off").await;
    assert_eq!(code, StatusCode::OK);
    gw.signal("-TERM");
    assert!(ends(gw).await.0.success());
    let log = std::fs::read_to_string(dir.path().join("access.log")).expect("log");
    assert!(log.contains("\"/off\""), "{log}");
}

/// With `--access-log-file` the requests go to that file only: the process
/// log (the journal under systemd) does not repeat each one unless
/// `RUST_LOG` asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_access_log_file_keeps_requests_out_of_the_process_log_unless_rust_log_asks() {
    let one = upstream("one").await;
    for (rust_log, on_stderr) in [(None, false), (Some("info"), true)] {
        let (gw, dir, web, _admin) = start_owned("access-stderr", one.addr, |dir, _, admin| {
            let out = std::fs::File::create(dir.path().join("log.txt")).expect("log file");
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
            cmd.arg("--config")
                .arg(dir.path().join("gateway.json"))
                .arg("--state-dir")
                .arg(dir.path().join("state"))
                .arg("--admin")
                .arg(admin.to_string())
                .arg("--admin-token-file")
                .arg(dir.path().join("token"))
                .arg("--access-log-file")
                .arg(dir.path().join("access.log"))
                .env_remove("RUST_LOG")
                .stdout(out.try_clone().expect("clone"))
                .stderr(out);
            if let Some(f) = rust_log {
                cmd.env("RUST_LOG", f);
            }
            cmd
        })
        .await;
        let access = dir.path().join("access.log");
        let err_path = dir.path().join("log.txt");
        let (code, _, _) = HttpClient::new(web)
            .send(
                "h.test",
                http::Method::GET,
                "/probe-path",
                bytes::Bytes::new(),
                &[],
            )
            .await;
        assert_eq!(code, StatusCode::OK);
        let mut written = String::new();
        for _ in 0..200 {
            written = std::fs::read_to_string(&access).unwrap_or_default();
            if written.contains("/probe-path") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            written.contains("/probe-path"),
            "access log file: {written}"
        );
        // One that cannot be read is a request too: whoever sends many of
        // them must not fill the journal either.
        let broken = b"GET /x HTTP/1.1\r\nHost: h.test\r\nBad Header: x\r\n\r\n";
        let answer = raw(web, broken, Duration::from_secs(5)).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        // (Told to end, not killed: that writes the last lines first.)
        gw.signal("-TERM");
        ends(gw).await;
        let written = std::fs::read_to_string(&access).expect("access log");
        assert!(written.contains("\"DownstreamStatus\":400"), "{written}");
        let err = std::fs::read_to_string(&err_path).expect("process log");
        assert!(
            err.contains("listening"),
            "the rest of the log stays: {err}"
        );
        for request in ["/probe-path", "unparseable request"] {
            assert_eq!(
                err.contains(request),
                on_stderr,
                "RUST_LOG={rust_log:?}: {err}"
            );
        }
    }
}

/// A target that fails its first health check gets no request, and its
/// visitors see a bare 503. The log names it, with what the check asked and
/// what came back: once, not at every check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_that_fails_its_first_health_check_is_named_in_the_log() {
    use std::sync::atomic::Ordering;
    let app = upstream("app").await;
    app.healthy.store(false, Ordering::SeqCst);
    let (gw, dir, web, admin) = start_owned("first-check", app.addr, |dir, _, admin| {
        let out = std::fs::File::create(dir.path().join("log.txt")).expect("log file");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
        cmd.arg("--config")
            .arg(dir.path().join("gateway.json"))
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--admin")
            .arg(admin.to_string())
            .arg("--admin-token-file")
            .arg(dir.path().join("token"))
            .env_remove("RUST_LOG")
            .stdout(out.try_clone().expect("clone"))
            .stderr(out);
        cmd
    })
    .await;
    let mut checked = doc(web, app.addr, "checked");
    checked["upstreams"][0]["id"] = json!("checked");
    checked["upstreams"][0]["health_check"] =
        json!({"path": "/health", "interval_ms": 500, "timeout_ms": 500});
    checked["routes"][0]["action"]["upstream"] = json!("checked");
    let (code, body) = admin_put(admin, &checked).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let client = HttpClient::new(web);
    assert_eq!(
        client.get("h.test", "/").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // More checks fail, then the application is ready.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    app.healthy.store(true, Ordering::SeqCst);
    let mut code = StatusCode::SERVICE_UNAVAILABLE;
    for _ in 0..200 {
        code = client.get("h.test", "/").await.0;
        if code == StatusCode::OK {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(code, StatusCode::OK);
    let log = logged(&dir.path().join("log.txt"), "target is healthy").await;
    drop(gw);
    let named: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("target is unhealthy"))
        .collect();
    assert_eq!(named.len(), 1, "{log}");
    for part in ["WARN", "checked", "/health", "answered 500"] {
        assert!(named[0].contains(part), "{part}: {}", named[0]);
    }
    assert!(log.contains("target is healthy"), "{log}");
}

/// `--content-dir`: the folder is reported in `/status`, its committed
/// releases listed at `/content`, and a document whose static root lies in
/// it but is not a committed release is refused (the previous one stays).
/// Without the flag the content endpoints say so; a relative folder stops
/// the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_content_folder_guards_static_roots() {
    let one = upstream("one").await;
    let (web, admin) = (free_port(), free_port());
    let dir = TempDir::new("content-flag");
    std::fs::write(
        dir.path().join("gateway.json"),
        serde_json::to_vec(&doc(web, one.addr, "a")).expect("json"),
    )
    .expect("write");
    let content = std::fs::canonicalize(dir.path())
        .expect("real")
        .join("content");
    std::fs::create_dir(&content).expect("content");
    let flag = std::ffi::OsString::from("--content-dir");
    let gw = Proc(spawn_with(
        &dir,
        admin,
        &[flag.as_os_str(), content.as_os_str()],
    ));
    wait_ready(admin).await;
    let (s, st) = admin_get(admin, "/status", Some(TOKEN)).await;
    assert_eq!(s, StatusCode::OK);
    let st: serde_json::Value = serde_json::from_str(&st).expect("json");
    assert_eq!(st["content_dir"], json!(content), "{st}");
    let (s, body) = admin_get(admin, "/content", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "token required: {body}");
    let (s, body) = admin_get(admin, "/content", Some(TOKEN)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("\"releases\":[]"), "{body}");

    let mut d = doc(web, one.addr, "b");
    d["routes"].as_array_mut().expect("routes").push(json!({
        "id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["s.test"],
        "action": {"type": "static", "root": content.join("blog/releases/20261216-120000-0001")}
    }));
    let (s, body) = admin_put(admin, &d).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body.contains("not a release committed on this node"),
        "{body}"
    );
    let (_, st) = admin_get(admin, "/status", Some(TOKEN)).await;
    assert!(st.contains("\"revision\":\"a\""), "{st}");
    drop(gw);

    // Without the flag: the endpoints answer 404 and say why.
    let plain = Proc(spawn_with(&dir, admin, &[]));
    wait_ready(admin).await;
    let (s, body) = admin_get(admin, "/content", Some(TOKEN)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{body}");
    assert!(body.contains("no content folder"), "{body}");
    drop(plain);

    let rel = std::ffi::OsString::from("relative/content");
    let (status, err) = stderr_of(spawn_with(
        &dir,
        admin,
        &[flag.as_os_str(), rel.as_os_str()],
    ));
    assert!(!status.success());
    assert!(err.contains("--content-dir"), "{err}");
}

/// `--healthcheck` asks a running gateway's admin API for `/healthz`, over
/// TCP or the Unix socket: status 0 when it answers 200, 1 with one line
/// when it does not, and it needs neither a configuration nor a state
/// directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_healthcheck_mode_reports_a_running_gateway_and_a_missing_one() {
    let one = upstream("one").await;
    let sock = std::path::PathBuf::from(format!("/tmp/pgw-hc-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let (gw, _dir, _web, admin) = start_owned("healthcheck", one.addr, |dir, _, admin| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
        cmd.arg("--config")
            .arg(dir.path().join("gateway.json"))
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--admin")
            .arg(admin.to_string())
            .arg("--admin-socket")
            .arg(&sock)
            .arg("--admin-token-file")
            .arg(dir.path().join("token"))
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        cmd
    })
    .await;
    let probe = |args: Vec<String>| {
        // Run from an empty folder without HOME: nothing is read.
        let empty = TempDir::new("healthcheck-cwd");
        let out = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
            .arg("--healthcheck")
            .args(&args)
            .current_dir(empty.path())
            .env_clear()
            .output()
            .expect("run the probe");
        assert_eq!(
            std::fs::read_dir(empty.path()).expect("dir").count(),
            0,
            "the probe wrote nothing"
        );
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, out, err) = probe(vec!["--admin".into(), admin.to_string()]);
    assert_eq!((code, out.as_str(), err.as_str()), (Some(0), "", ""));
    let (code, _, err) = probe(vec![
        "--admin-socket".into(),
        sock.to_string_lossy().into_owned(),
    ]);
    assert_eq!((code, err.as_str()), (Some(0), ""));

    let (code, _, err) = probe(vec!["--ready".into(), "--admin".into(), admin.to_string()]);
    assert_eq!((code, err.as_str()), (Some(0), ""));

    // Nothing listens: one line, status 1, well within the limit.
    drop(gw);
    let started = std::time::Instant::now();
    let (code, out, err) = probe(vec!["--admin".into(), admin.to_string()]);
    assert_eq!(code, Some(1), "{err}");
    assert_eq!(out, "");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.starts_with("unhealthy: GET /healthz at "), "{err}");
    let (code, _, err) = probe(vec![
        "--admin-socket".into(),
        "/nonexistent/pgw.sock".into(),
    ]);
    assert_eq!(code, Some(1), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");

    // Something that accepts and never answers: given up after 3 s.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = silent.local_addr().expect("addr");
    let (code, _, err) = probe(vec!["--admin".into(), at.to_string()]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("no answer in time"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    // Something that is not the admin API's plain HTTP, and an answer
    // that is not 200.
    for (answer, says) in [
        (&b"\x15\x03\x03\x00\x02\x02\x46 not http"[..], "not HTTP"),
        (
            &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"[..],
            "status 503",
        ),
    ] {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let at = l.local_addr().expect("addr");
        let other = std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut s, _)) = l.accept() {
                let mut asked = [0u8; 256];
                let _ = s.read(&mut asked);
                let _ = s.write_all(answer);
            }
        });
        let (code, _, err) = probe(vec!["--admin".into(), at.to_string()]);
        other.join().expect("join");
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains(says), "{err}");
        assert_eq!(err.lines().count(), 1, "{err}");
    }

    // Flags it does not take, and an admin API with TLS, are said so.
    for (args, says) in [
        (vec!["--config", "x.json"], "--healthcheck takes"),
        (vec!["--admin"], "needs a value"),
        (vec!["--admin", "nonsense"], "--admin:"),
        (vec!["--admin-tls-cert", "c.pem"], "not one with TLS"),
    ] {
        let (code, _, err) = probe(args.iter().map(|a| (*a).to_owned()).collect());
        assert_eq!(code, Some(2), "{args:?}: {err}");
        assert!(err.contains(says), "{args:?}: {err}");
    }
    let _ = std::fs::remove_file(&sock);
}

/// `--access-log-query` brings queries back, for readers that look for
/// attacks in them; API keys stay masked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_access_log_keeps_queries_only_when_asked() {
    let one = upstream("one").await;
    let (_gw, dir, web, _) = start_owned("log-query", one.addr, |dir, _, admin| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
        cmd.arg("--config")
            .arg(dir.path().join("gateway.json"))
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--admin")
            .arg(admin.to_string())
            .arg("--admin-token-file")
            .arg(dir.path().join("token"))
            .arg("--access-log-query")
            .arg("--access-log-file")
            .arg(dir.path().join("access.log"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    })
    .await;
    assert_eq!(
        HttpClient::new(web).get("h.test", "/p?a=1").await.0,
        StatusCode::OK
    );
    for _ in 0..200 {
        let log = std::fs::read_to_string(dir.path().join("access.log")).unwrap_or_default();
        if log.contains("\"RequestPath\":\"/p?a=1\"") {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no line with the query");
}

/// With `--access-log-max-mib` the gateway puts full files aside by itself;
/// no request is missing from them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_access_log_is_turned_over_when_it_is_full() {
    let one = upstream("one").await;
    let (gw, dir, web, _) = start_owned("log-turn", one.addr, |dir, _, admin| {
        let mut cmd = with_log(dir, admin, log_file(dir));
        cmd.arg("--access-log-file")
            .arg(dir.path().join("access.log"))
            .args(["--access-log-max-mib", "1", "--access-log-keep", "3"]);
        cmd
    })
    .await;
    let text = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
    let names = ["access.log.3", "access.log.2", "access.log.1", "access.log"];
    let all = || -> String { names.iter().map(|name| text(name)).collect() };
    // Some 8 KiB a line: a mebibyte is full after 130 of them. All are
    // written before the next ones are sent, or two files' worth might come
    // at once and stay together.
    let long = "p".repeat(7_900);
    let mut asked = 0;
    while !dir.path().join("access.log.2").exists() {
        assert!(asked < 400, "no second file after {asked} requests");
        let mut asks = tokio::task::JoinSet::new();
        for client in 0..4 {
            let (c, long) = (HttpClient::new(web), long.clone());
            asks.spawn(async move {
                for n in asked..asked + 10 {
                    let (code, _, _) = c.get("h.test", &format!("/{client}-{n}/{long}")).await;
                    assert_eq!(code, StatusCode::OK);
                }
            });
        }
        while let Some(client) = asks.join_next().await {
            client.expect("requests");
        }
        asked += 40;
        for _ in 0..400 {
            if all().lines().count() == asked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    gw.signal("-TERM");
    assert!(ends(gw).await.0.success());
    let all = all();
    for name in ["access.log.1", "access.log.2"] {
        assert!(text(name).len() >= 1024 * 1024, "{name} was not full");
    }
    assert_eq!(all.lines().count(), asked);
    for (client, n) in [(0, 0), (3, 9), (2, asked - 40), (1, asked - 31)] {
        assert!(all.contains(&format!("\"/{client}-{n}/p")), "{client}-{n}");
    }
}

/// The unit of an installed gateway names the file in the environment, where
/// an earlier release does not mind it. What somebody adds to it wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_environment_can_name_the_access_log() {
    const FILE: &str = "GATEWAY_ACCESS_LOG_FILE";
    const MAX: &str = "GATEWAY_ACCESS_LOG_MAX_MIB";
    const KEEP: &str = "GATEWAY_ACCESS_LOG_KEEP";
    let one = upstream("one").await;
    // Full from the start, with an older one beside it.
    let full = "x".repeat(1024 * 1024) + "\n";
    for (changed, flags, written, turned_over) in [
        (None, &[][..], "access.log", true),
        (Some((MAX, "2")), &[], "access.log", false),
        // logrotate sees to it.
        (Some((MAX, "")), &[], "access.log", false),
        (None, &["--access-log-max-mib", "2"], "access.log", false),
        // The numbers are for the file that comes with them.
        (None, &["--access-log-file", "own.log"], "own.log", false),
        // As without any of them.
        (Some((FILE, "")), &[], "log.txt", false),
    ] {
        let case = format!("{changed:?} {flags:?}");
        let (gw, dir, web, _) = start_owned("log-environment", one.addr, |dir, _, admin| {
            for (name, text) in [
                ("access.log", full.as_str()),
                ("access.log.1", "older\n"),
                ("own.log", &full),
            ] {
                std::fs::write(dir.path().join(name), text).expect("write");
            }
            let mut cmd = with_log(dir, admin, log_file(dir));
            cmd.current_dir(dir.path()).args(flags);
            cmd.env(FILE, "access.log").env(MAX, "1").env(KEEP, "1");
            cmd.envs(changed);
            cmd
        })
        .await;
        let text = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
        let (code, _, _) = HttpClient::new(web).get("h.test", "/asked").await;
        assert_eq!(code, StatusCode::OK);
        gw.signal("-TERM");
        assert!(ends(gw).await.0.success());
        // (A full file is put aside after a line, so that one is in it.)
        let access = text("access.log.1") + &text("access.log");
        for (name, text) in [
            ("access.log", access),
            ("own.log", text("own.log")),
            ("log.txt", text("log.txt")),
        ] {
            assert_eq!(text.contains("/asked"), name == written, "{case}: {name}");
        }
        let older = text("access.log.1");
        assert_eq!(older.starts_with('x'), turned_over, "{case}");
        assert_eq!(older == "older\n", !turned_over, "{case}");
        assert_eq!(text("access.log").starts_with('x'), !turned_over, "{case}");
        for name in ["access.log.2", "own.log.1"] {
            assert!(!dir.path().join(name).exists(), "{case}: {name}");
        }
    }
}

/// Threat T14: nothing a visitor or an operator keeps secret reaches the
/// logs, neither the process log at the gateway's most talkative level nor
/// the access log, whether requests succeed, are refused or fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_of_requests_and_the_admin_token_are_never_logged() {
    let one = upstream("one").await;
    for format in ["text", "json"] {
        let (gw, dir, web, admin) = start_owned("log-secrets", one.addr, |dir, _, admin| {
            let out = std::fs::File::create(dir.path().join("log.txt")).expect("log file");
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
            cmd.arg("--config")
                .arg(dir.path().join("gateway.json"))
                .arg("--state-dir")
                .arg(dir.path().join("state"))
                .arg("--admin")
                .arg(admin.to_string())
                .arg("--admin-token-file")
                .arg(dir.path().join("token"))
                .args(["--log-format", format])
                .arg("--access-log-file")
                .arg(dir.path().join("access.log"))
                .env("RUST_LOG", "info,ployrix_gateway=trace")
                .stdout(out.try_clone().expect("clone"))
                .stderr(out);
            cmd
        })
        .await;
        // A route that answers, one that wants a password, one whose
        // application is away.
        let mut d = doc(web, one.addr, "secrets");
        d["upstreams"]
            .as_array_mut()
            .expect("upstreams")
            .push(json!({"id": "away", "tenant": "t", "targets": [{"address": "127.0.0.1:1"}]}));
        for (id, host, upstream, mw) in [
            (
                "locked",
                "locked.test",
                "u",
                json!({"basic_auth": [{"username": "a",
                "hash": "$2b$04$abcdefghijklmnopqrstuuPWd0Z4qkUu0c1dJbTg0m0N5kq1bXv6S"}]}),
            ),
            ("away", "away.test", "away", json!({})),
        ] {
            d["routes"].as_array_mut().expect("routes").push(json!({
                "id": id, "tenant": "t", "listeners": ["web"], "hosts": [host],
                "middlewares": mw, "action": {"type": "forward", "upstream": upstream}}));
        }
        let (code, body) = admin_put(admin, &d).await;
        assert!(code.is_success(), "{code} {body}");
        let (code, _) = admin_get(admin, "/config", Some("wrong-S3CR3T-admin")).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED);
        for (host, want) in [
            ("h.test", 200),
            ("locked.test", 401),
            ("away.test", 502),
            ("no.test", 404),
        ] {
            let (code, _, _) = HttpClient::new(web)
                .send(
                    host,
                    http::Method::POST,
                    "/probe-path?reset=S3CR3T-query",
                    bytes::Bytes::from_static(b"password=S3CR3T-body"),
                    &[
                        // a:S3CR3T-pass
                        ("authorization", "Basic YTpTM0NSM1QtcGFzcw=="),
                        ("cookie", "sid=S3CR3T-cookie"),
                        ("x-api-key", "S3CR3T-key"),
                    ],
                )
                .await;
            assert_eq!(code.as_u16(), want, "{host}");
        }
        let access = dir.path().join("access.log");
        let mut requests = String::new();
        for _ in 0..200 {
            requests = std::fs::read_to_string(&access).unwrap_or_default();
            if requests.matches("/probe-path").count() >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(requests.matches("/probe-path").count(), 4, "{requests}");
        gw.signal("-TERM");
        ends(gw).await;
        let process = std::fs::read_to_string(dir.path().join("log.txt")).expect("process log");
        assert!(
            process.contains("/probe-path"),
            "requests are in it: {process}"
        );
        for log in [&process, &requests] {
            for secret in ["S3CR3T", "YTpTM0NSM1", TOKEN, "$2b$04$"] {
                assert!(!log.contains(secret), "{format}: {secret} in {log}");
            }
        }
    }
}

/// A gateway on its `gateway.json` that writes its log to `log`.
fn with_log(dir: &TempDir, admin: SocketAddr, log: Stdio) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"));
    cmd.arg("--config")
        .arg(dir.path().join("gateway.json"))
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .arg("--admin")
        .arg(admin.to_string())
        .arg("--admin-token-file")
        .arg(dir.path().join("token"))
        .env_remove("RUST_LOG")
        .stdout(log)
        .stderr(Stdio::inherit());
    cmd
}

fn log_file(dir: &TempDir) -> Stdio {
    std::fs::File::create(dir.path().join("log.txt"))
        .expect("log file")
        .into()
}

/// Waits for the process to end; how long it took.
async fn ends(mut gw: Proc) -> (std::process::ExitStatus, Duration) {
    let asked = std::time::Instant::now();
    tokio::task::spawn_blocking(move || {
        let status = gw.0.wait().expect("wait");
        (status, asked.elapsed())
    })
    .await
    .expect("join")
}

/// Each request is a line of the process log, all of them, in the two
/// formats their readers know, with the time of the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_request_is_a_line_of_the_process_log_in_either_format() {
    let one = upstream("one").await;
    for format in ["text", "json"] {
        let (gw, dir, web, _) = start_owned("log-lines", one.addr, |dir, _, admin| {
            let mut cmd = with_log(dir, admin, log_file(dir));
            cmd.args(["--log-format", format]);
            cmd
        })
        .await;
        let clock = || {
            let now = ployrix_gateway::access_log::rfc3339(std::time::SystemTime::now());
            now[..26].to_owned()
        };
        let before = clock();
        let c = HttpClient::new(web);
        let (code, _, _) = c.get("h.test", "/a%20b/%C3%BC\"{}?secret=1").await;
        assert_eq!(code, StatusCode::OK);
        let (code, page, _) = c
            .send(
                "no.test",
                http::Method::POST,
                "/",
                bytes::Bytes::from_static(b"x"),
                &[("accept", "application/json")],
            )
            .await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let page: serde_json::Value = serde_json::from_str(&page).expect("json");
        let id = page["request_id"].as_str().expect("a request id");
        let after = clock();
        gw.signal("-TERM");
        let (status, _) = ends(gw).await;
        assert!(status.success(), "{status:?}");

        let log = std::fs::read_to_string(dir.path().join("log.txt")).expect("log");
        let app = one.addr;
        let (time_at, want) = match format {
            "text" => (
                0,
                [
                    format!(
                        "  INFO access: listener=web peer=127.0.0.1 method=GET path=/a%20b/%C3%BC\"{{}} status=200 route=\"r\" upstream=\"u\" target_addr={app} request_id=\"-\" duration_us=<n>"
                    ),
                    format!(
                        "  INFO access: listener=web peer=127.0.0.1 method=POST path=/ status=404 route=\"-\" upstream=\"-\" target_addr=- request_id=\"{id}\" duration_us=<n>"
                    ),
                ],
            ),
            _ => (
                r#"{"timestamp":""#.len(),
                [
                    format!(
                        r#"","level":"INFO","listener":"web","peer":"127.0.0.1","method":"GET","path":"/a%20b/%C3%BC\"{{}}","status":200,"route":"r","upstream":"u","target_addr":"{app}","request_id":"-","duration_us":<n>,"target":"access"}}"#
                    ),
                    format!(
                        r#"","level":"INFO","listener":"web","peer":"127.0.0.1","method":"POST","path":"/","status":404,"route":"-","upstream":"-","target_addr":"-","request_id":"{id}","duration_us":<n>,"target":"access"}}"#
                    ),
                ],
            ),
        };
        let lines: Vec<&str> = log.lines().filter(|l| l.contains("duration_us")).collect();
        assert_eq!(lines.len(), want.len(), "{format}: {log}");
        for (line, want) in lines.iter().zip(&want) {
            // `2026-12-25T18:06:27.123456Z`.
            let time = &line[time_at..time_at + 27];
            assert!(time.ends_with('Z'), "{format}: {line}");
            assert!(
                before.as_str() <= &time[..26] && &time[..26] <= after.as_str(),
                "{format}: not between {before} and {after}: {line}"
            );
            // How long it took is another number each time.
            let mut line = line[time_at + 27..].to_owned();
            let at = line.find("duration_us").expect("a duration") + "duration_us".len();
            let at = at
                + line[at..]
                    .find(|c: char| c.is_ascii_digit())
                    .expect("a number");
            let digits = line[at..].bytes().take_while(u8::is_ascii_digit).count();
            line.replace_range(at..at + digits, "<n>");
            assert_eq!(line, *want, "{format}");
        }
    }
}

/// Somebody looks at the log in a terminal, which obeys U+009B as it does
/// `ESC [`: a path that holds one is shown and not obeyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_characters_of_a_path_do_not_reach_the_process_log() {
    let one = upstream("one").await;
    for (format, shown) in [
        ("text", "path=/clear\\u{9b}2J "),
        ("json", r#""path":"/clear\u009b2J""#),
    ] {
        let (gw, dir, web, _) = start_owned("log-controls", one.addr, |dir, _, admin| {
            let mut cmd = with_log(dir, admin, log_file(dir));
            cmd.args(["--log-format", format]);
            cmd
        })
        .await;
        let ask = "GET /clear\u{9b}2J HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n";
        let answer = raw(web, ask.as_bytes(), Duration::from_secs(5)).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        gw.signal("-TERM");
        ends(gw).await;
        let log = std::fs::read_to_string(dir.path().join("log.txt")).expect("log");
        assert!(log.contains(shown), "{format}: {log}");
        for line in log.lines() {
            assert!(!line.contains(char::is_control), "{format}: {line:?}");
        }
    }
}

/// Nobody reads the log (a pager that waits, a journal that hangs): that
/// costs lines, never a request, and the gateway still ends when it is told
/// to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_nobody_reads_holds_up_no_request_and_not_the_end() {
    let one = upstream("one").await;
    let (mut gw, _dir, web, _) = start_owned("log-unread", one.addr, |dir, _, admin| {
        with_log(dir, admin, Stdio::piped())
    })
    .await;
    // Held open and never read: a full pipe, not one that is gone.
    let unread = gw.0.stdout.take().expect("its log");
    let c = HttpClient::new(web);
    // A pipe holds 64 KiB, some 400 of these lines.
    for i in 0..3000 {
        let answer = tokio::time::timeout(Duration::from_secs(20), c.get("h.test", "/")).await;
        let (code, _, _) = answer.unwrap_or_else(|_| panic!("request {i} waits for the log"));
        assert_eq!(code, StatusCode::OK);
    }
    drop(c);
    gw.signal("-TERM");
    let ended = tokio::time::timeout(Duration::from_secs(20), ends(gw)).await;
    let (status, took) = ended.expect("the end waits for the log");
    assert!(status.success(), "{status:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    drop(unread);
}

/// PHP that is down fails each visitor of its site: a line for each would
/// fill the log.
#[cfg(feature = "hosting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_fails_every_request_is_told_a_few_times_a_minute() {
    let one = upstream("one").await;
    let (gw, dir, web, _) = start_owned("log-seldom", one.addr, |dir, _, admin| {
        let site = dir.path().join("site");
        std::fs::create_dir(&site).expect("folder");
        std::fs::write(site.join("index.php"), "<?php").expect("script");
        let file = dir.path().join("gateway.json");
        let document = std::fs::read(&file).expect("document");
        let mut document: serde_json::Value = serde_json::from_slice(&document).expect("json");
        let fpm = format!("unix:{}", dir.path().join("none.sock").display());
        document["routes"][0]["action"] =
            serde_json::json!({"type": "php", "root": site, "fpm": fpm});
        std::fs::write(&file, document.to_string()).expect("document");
        with_log(dir, admin, log_file(dir))
    })
    .await;
    let c = HttpClient::new(web);
    for _ in 0..30 {
        let (code, _, _) = c.get("h.test", "/index.php").await;
        assert_eq!(code, StatusCode::BAD_GATEWAY);
    }
    gw.signal("-TERM");
    assert!(ends(gw).await.0.success());
    let log = std::fs::read_to_string(dir.path().join("log.txt")).expect("log");
    let told = log.matches("cannot reach PHP-FPM").count();
    assert_eq!(told, 10, "{log}");
}

/// What waits for a log when the gateway ends is written before it does:
/// the last requests are the ones somebody will look for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_requests_are_in_the_log_when_the_gateway_has_ended() {
    let one = upstream("one").await;
    for to_file in [false, true] {
        let (gw, dir, web, _) = start_owned("log-end", one.addr, |dir, _, admin| {
            let mut cmd = with_log(dir, admin, log_file(dir));
            if to_file {
                cmd.arg("--access-log-file")
                    .arg(dir.path().join("access.log"));
            }
            cmd
        })
        .await;
        // One is still being answered when the signal comes: its line is
        // the last thing the gateway has to say about requests.
        let slow = {
            let c = HttpClient::new(web);
            tokio::spawn(async move { c.get("h.test", "/slow").await })
        };
        for _ in 0..4 {
            let c = HttpClient::new(web);
            for _ in 0..50 {
                assert_eq!(c.get("h.test", "/quick").await.0, StatusCode::OK);
            }
        }
        gw.signal("-TERM");
        assert_eq!(slow.await.expect("slow request").0, StatusCode::OK);
        let (status, _) = ends(gw).await;
        assert!(status.success(), "{status:?}");
        let log = dir
            .path()
            .join(if to_file { "access.log" } else { "log.txt" });
        let log = std::fs::read_to_string(log).expect("log");
        assert_eq!(log.matches("/quick").count(), 200, "to a file: {to_file}");
        assert_eq!(log.matches("/slow").count(), 1, "to a file: {to_file}");
    }
}

/// Lines that nobody has read yet wait for the log when the gateway ends. It
/// gives a reader time for them, and none is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lines_that_wait_when_the_gateway_ends_are_written_before_it_does() {
    let one = upstream("one").await;
    let (mut gw, _dir, web, _) = start_owned("log-late", one.addr, |dir, _, admin| {
        with_log(dir, admin, Stdio::piped())
    })
    .await;
    let mut unread = gw.0.stdout.take().expect("its log");
    // Several times what the pipe and the writer's hands hold.
    let c = HttpClient::new(web);
    for i in 0..2000 {
        let (code, _, _) = c.get("h.test", &format!("/late-{i}-")).await;
        assert_eq!(code, StatusCode::OK);
    }
    drop(c);
    gw.signal("-TERM");
    // It has nothing left to serve, and nobody has read a line.
    while tokio::net::TcpStream::connect(web).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let read = tokio::task::spawn_blocking(move || {
        let mut log = String::new();
        std::io::Read::read_to_string(&mut unread, &mut log).map(|_| log)
    });
    let log = read.await.expect("join").expect("read");
    let (status, _) = ends(gw).await;
    assert!(status.success(), "{status:?}");
    let missing = (0..2000).filter(|i| !log.contains(&format!("/late-{i}- ")));
    assert_eq!(missing.count(), 0, "of 2000 requests");
    assert!(log.contains("all connections closed"), "the last word");
}

/// A download that the end of the grace period cuts off was a request too:
/// it has its line, with what was sent of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_that_the_end_cuts_off_are_in_the_access_log() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Begins a long answer and never ends it.
    let app = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let app_addr = app.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((mut s, _)) = app.accept().await {
            let _ = s.read(&mut [0u8; 4096]).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nbegin";
            let _ = s.write_all(head.as_bytes()).await;
            open.push(s);
        }
    });
    // `0`: connections are served where they are accepted.
    for workers in [None, Some("0")] {
        let (gw, dir, web, admin) = start_owned("log-cut", app_addr, |dir, _, admin| {
            let mut cmd = with_log(dir, admin, log_file(dir));
            cmd.args(["--drain-seconds", "1", "--access-log-file"])
                .arg(dir.path().join("access.log"));
            if let Some(n) = workers {
                cmd.env("GATEWAY_CONNECTION_WORKERS", n);
            }
            cmd
        })
        .await;
        // A file is sent in another way than what an application answers.
        // (Nothing of it is on the disk but its length.)
        let site = dir.path().join("site");
        std::fs::create_dir(&site).expect("site");
        let file = std::fs::File::create(site.join("large.bin")).expect("file");
        file.set_len(256 * 1024 * 1024).expect("length");
        let mut d = doc(web, app_addr, "with-files");
        d["routes"].as_array_mut().expect("routes").push(json!({
            "id": "files", "tenant": "t", "listeners": ["web"], "hosts": ["files.test"],
            "action": {"type": "static", "root": site}}));
        let (code, body) = admin_put(admin, &d).await;
        assert!(code.is_success(), "{code} {body}");

        let mut open = Vec::new();
        for (host, path) in [
            ("h.test", "/cut-1"),
            ("h.test", "/cut-2"),
            ("h.test", "/cut-3"),
            ("files.test", "/large.bin"),
        ] {
            let mut s = tokio::net::TcpStream::connect(web).await.expect("connect");
            let ask = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            s.write_all(ask.as_bytes()).await.expect("ask");
            let mut got = Vec::new();
            let begun = |got: &[u8]| {
                let head = got.windows(4).position(|w| w == b"\r\n\r\n");
                head.is_some_and(|at| got.len() > at + 4)
            };
            while !begun(&got) {
                assert!(s.read_buf(&mut got).await.expect("read") > 0, "{path}");
            }
            open.push(s);
        }
        let tcp = tokio::net::TcpStream::connect(web).await.expect("connect");
        let (mut h2, conn) =
            hyper::client::conn::http2::handshake::<_, _, http_body_util::Empty<bytes::Bytes>>(
                hyper_util::rt::TokioExecutor::new(),
                hyper_util::rt::TokioIo::new(tcp),
            )
            .await
            .expect("HTTP/2");
        tokio::spawn(conn);
        let ask = http::Request::get("http://h.test/cut-h2").body(http_body_util::Empty::new());
        let answer = h2.send_request(ask.expect("request")).await;
        let mut answer = answer.expect("answer").into_body();
        let begin = http_body_util::BodyExt::frame(&mut answer).await;
        let begin = begin.expect("a part").expect("a part").into_data();
        assert_eq!(begin.expect("data"), "begin");

        gw.signal("-TERM");
        let (status, _) = ends(gw).await;
        assert!(status.success(), "{status:?}");
        let log = std::fs::read_to_string(dir.path().join("access.log")).expect("log");
        let mut sent: Vec<(String, u64)> = log
            .lines()
            .map(|line| {
                let line: serde_json::Value = serde_json::from_str(line).expect("a whole line");
                let path = line["RequestPath"].as_str().expect("path").to_owned();
                (path, line["DownstreamContentSize"].as_u64().expect("size"))
            })
            .collect();
        sent.sort();
        let paths: Vec<&str> = sent.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            ["/cut-1", "/cut-2", "/cut-3", "/cut-h2", "/large.bin"],
            "workers: {workers:?}"
        );
        for (path, size) in &sent[..4] {
            assert_eq!(*size, 5, "{path}");
        }
        let large = sent[4].1;
        assert!((1..256 * 1024 * 1024).contains(&large), "{large}");
        drop((open, answer));
    }
}

/// A disk that takes no more lines is told at once, with how many wait for
/// it, and at the end what it has cost: where the requests have a file of
/// their own, they are nowhere else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_is_told_at_once_and_its_cost_at_the_end() {
    const ASKED: usize = 600;
    let one = upstream("one").await;
    let (gw, dir, web, admin) = start_owned("log-full", one.addr, |dir, _, admin| {
        let gw = with_log(dir, admin, Stdio::null());
        // Its files cannot grow over 64 KiB (128 where the shell counts in
        // KiB), which is less than all the lines take: over 200 KiB. The
        // others are less than what the writer keeps in hand, 256 KiB.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "trap '' XFSZ; ulimit -f 128; exec \"$@\"", "sh"])
            .arg(gw.get_program())
            .args(gw.get_args())
            .arg("--access-log-file")
            .arg(dir.path().join("access.log"))
            .env_remove("RUST_LOG")
            .stdout(log_file(dir));
        cmd
    })
    .await;
    let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).expect("read");
    // The number in the last message with these words.
    let told = |words: &str| -> Option<usize> {
        let log = read("log.txt");
        let line = log.lines().rfind(|line| line.contains(words))?;
        assert!(line.contains("os error"), "it says why: {line}");
        let (_, number) = line.split_once(" lines=")?;
        number.split(' ').next()?.parse().ok()
    };
    let c = HttpClient::new(web);
    for i in 0..ASKED {
        let (code, _, _) = c.get("h.test", &format!("/{i}")).await;
        assert_eq!(code, StatusCode::OK);
    }
    drop(c);
    for _ in 0..200 {
        if told("cannot be written").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let waiting = told("the access log cannot be written; its lines wait");
    assert!(waiting.is_some_and(|n| n > 0), "{}", read("log.txt"));
    // None is lost yet.
    let (_, metrics) = admin_get(admin, "/metrics", None).await;
    let none = "gateway_log_lines_lost_total{log=\"access\",reason=\"write_failed\"} 0\n";
    assert!(metrics.contains(none), "{metrics}");

    gw.signal("-TERM");
    let (status, _) = ends(gw).await;
    assert!(status.success(), "{status:?}");
    let access = read("access.log");
    let whole = |line: &&str| serde_json::from_str::<serde_json::Value>(line).is_ok();
    let written = access.lines().filter(whole).count();
    assert!((1..ASKED).contains(&written), "{written}");
    assert_eq!(
        told("requests are missing from the access log"),
        Some(ASKED - written),
        "{}",
        read("log.txt")
    );
}
