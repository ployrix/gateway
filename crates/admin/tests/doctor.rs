//! `ployrix-gateway-admin doctor` end to end: the real binary against
//! document files, against a real gateway behind its admin API, and
//! against a local site for the domain probes.

#[path = "../../gateway/tests/common/ports.rs"]
mod ports;

use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const TOKEN: &str = "doctor-test-admin-token-0123456789abcdef";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-doctor-cli-{tag}-{}-{}",
        std::process::id(),
        ployrix_security::random_token().expect("rng")[..8].to_owned()
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("{e}: {}", self.stdout))
    }
}

fn doctor(args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
        .arg("doctor")
        .args(args)
        .output()
        .expect("run");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn doctor_async(args: Vec<String>) -> Run {
    tokio::task::spawn_blocking(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        doctor(&a)
    })
    .await
    .expect("join")
}

fn good_doc() -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:8088", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

fn bad_doc(dir: &Path) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                      {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}],
        "certificates": [{"name": "main", "hosts": ["a.test"],
                          "cert_path": dir.join("missing.pem"), "key_path": dir.join("missing.key")}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["tls"], "hosts": ["a.test"],
                    "action": {"type": "forward", "upstream": "u"}}],
        "limits": {"idle_connection_timeout_ms": 0}
    })
}

fn ids(v: &Value) -> Vec<(String, String)> {
    v["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| {
            (
                f["id"].as_str().expect("id").to_owned(),
                f["severity"].as_str().expect("severity").to_owned(),
            )
        })
        .collect()
}

fn has(v: &Value, id: &str, sev: &str) -> bool {
    ids(v).iter().any(|(i, s)| i == id && s == sev)
}

/// A script that asks for JSON reads why there is no report, too.
#[test]
fn a_mistake_is_answered_in_json_when_it_is_asked_for() {
    let missing = tmpdir("mistake").join("missing.json");
    let missing = missing.to_str().expect("utf-8");
    for (args, says) in [
        (&[][..], "nothing to examine"),
        (&["--bogus"], "unknown option --bogus"),
        (&["--config", missing], "missing.json: No such file"),
    ] {
        let r = doctor(args);
        assert_eq!(r.code, 3, "{args:?}");
        assert!(r.stdout.is_empty() && r.stderr.contains(says), "{args:?}");
        let r = doctor(&[args, &["--json"]].concat());
        assert_eq!(r.code, 3, "{args:?}");
        assert!(r.stderr.is_empty(), "{args:?}: {}", r.stderr);
        let v = r.json();
        assert_eq!((&v["ok"], &v["exit"]), (&json!(false), &json!(3)), "{v}");
        let error = v["error"].as_str().expect("an error");
        assert!(error.contains(says) && !error.contains("USAGE"), "{v}");
    }
}

#[test]
fn offline_documents_give_ci_exit_codes_and_a_stable_json_schema() {
    let dir = tmpdir("offline");
    let good = dir.join("good.json");
    std::fs::write(&good, good_doc().to_string()).expect("write");
    let r = doctor(&[
        "--config",
        good.to_str().expect("utf-8"),
        "--no-host",
        "--json",
    ]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["schema"], "ployrix-doctor/1");
    for k in ["generated_at_unix", "sources", "summary", "findings"] {
        assert!(v.get(k).is_some(), "{k} in the report");
    }
    let f = &v["findings"][0];
    for k in [
        "id",
        "severity",
        "category",
        "area",
        "subject",
        "title",
        "evidence",
        "expected",
        "explanation",
        "fix",
        "auto_fix",
        "basis",
    ] {
        assert!(f.get(k).is_some(), "{k} in a finding: {f}");
    }
    assert_eq!(v["summary"]["critical"], 0);

    let bad = dir.join("bad.json");
    std::fs::write(&bad, bad_doc(&dir).to_string()).expect("write");
    let r = doctor(&[
        "--config",
        bad.to_str().expect("utf-8"),
        "--no-host",
        "--json",
    ]);
    assert_eq!(r.code, 2, "{}", r.stdout);
    let v = r.json();
    assert!(has(&v, "TLS-001", "critical"), "{v}");
    assert!(has(&v, "CFG-003", "warning"));
    assert!(has(&v, "CFG-004", "recommendation"));
    assert!(has(&v, "CFG-007", "warning"));

    // --security keeps only security checks.
    let r = doctor(&[
        "--config",
        bad.to_str().expect("utf-8"),
        "--no-host",
        "--json",
        "--security",
    ]);
    let v = r.json();
    assert!(
        v["findings"]
            .as_array()
            .expect("f")
            .iter()
            .all(|f| f["area"] == "security")
    );
    assert!(
        !has(&v, "TLS-001", "critical"),
        "TLS-001 is a reliability check"
    );

    // A document that does not validate is critical and named.
    let broken = dir.join("broken.json");
    std::fs::write(&broken, r#"{"version": 1, "listeners": [{"name": "x"}]}"#).expect("write");
    let r = doctor(&[
        "--config",
        broken.to_str().expect("utf-8"),
        "--no-host",
        "--json",
    ]);
    assert_eq!(r.code, 2);
    assert!(has(&r.json(), "CFG-001", "critical"));

    // Usage errors and unreadable input: 3, never a report.
    assert_eq!(doctor(&[]).code, 3);
    assert_eq!(
        doctor(&["--config", dir.join("nope.json").to_str().expect("utf-8")]).code,
        3
    );
    assert_eq!(
        doctor(&["--config", good.to_str().expect("utf-8"), "--fix"]).code,
        3
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn fix_dry_run_prints_a_diff_and_changes_nothing() {
    let dir = tmpdir("fix");
    let bad = dir.join("bad.json");
    let text = bad_doc(&dir).to_string();
    std::fs::write(&bad, &text).expect("write");
    let before = std::fs::metadata(&bad)
        .expect("meta")
        .modified()
        .expect("mtime");
    let r = doctor(&[
        "--config",
        bad.to_str().expect("utf-8"),
        "--no-host",
        "--fix",
        "--dry-run",
    ]);
    assert_eq!(r.code, 2, "the findings still set the exit status");
    assert!(
        r.stdout.contains("Proposed changes (dry run):"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout
            .contains("~ /limits/protection  (unset) -> \"standard\"   [CFG-003]"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout
            .contains("~ /limits/idle_connection_timeout_ms  0 -> 75000   [CFG-007]"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("The changed document validates"),
        "{}",
        r.stdout
    );
    assert_eq!(
        std::fs::read_to_string(&bad).expect("read"),
        text,
        "the file is unchanged"
    );
    assert_eq!(
        std::fs::metadata(&bad)
            .expect("meta")
            .modified()
            .expect("mtime"),
        before
    );
    let entries: Vec<_> = std::fs::read_dir(&dir).expect("dir").flatten().collect();
    assert_eq!(entries.len(), 1, "nothing written beside it");

    let r = doctor(&[
        "--config",
        bad.to_str().expect("utf-8"),
        "--no-host",
        "--fix",
        "--dry-run",
        "--json",
    ]);
    let v = r.json();
    assert_eq!(v["fix"]["valid"], true);
    assert!(v["fix"]["edits"].as_array().expect("edits").len() >= 3);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_gateway_is_read_through_its_admin_api() {
    let dir = tmpdir("live");
    let gw = Gateway::new(None);
    let mut doc = good_doc();
    doc["listeners"][0]["address"] = json!("127.0.0.1:0");
    // A target that refuses connections and an active check: unhealthy.
    doc["upstreams"][0]["health_check"] =
        json!({"path": "/", "interval_ms": 100, "timeout_ms": 100});
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes()).expect("doc"),
    )
    .await
    .expect("apply");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(TOKEN).expect("token")),
    ));
    let token = dir.join("token");
    std::fs::write(&token, TOKEN).expect("token");
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;

    let args = |token: &Path| -> Vec<String> {
        [
            "--gateway-admin",
            &addr.to_string(),
            "--gateway-token-file",
            token.to_str().expect("utf-8"),
            "--no-host",
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
    };
    let r = doctor_async(args(&token)).await;
    assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
    let v = r.json();
    assert!(has(&v, "LIVE-001", "passed"), "{v}");
    assert!(
        has(&v, "LIVE-003", "passed"),
        "listeners compared with GET /config"
    );
    assert!(has(&v, "UPS-001", "critical"), "{v}");
    assert!(
        has(&v, "CFG-001", "passed"),
        "the live document is examined"
    );
    assert!(
        !r.stdout.contains(TOKEN) && !r.stderr.contains(TOKEN),
        "the token is never printed"
    );

    // A wrong token: the admin API refuses, Doctor says so.
    let wrong = dir.join("wrong");
    std::fs::write(&wrong, "x".repeat(40)).expect("write");
    let r = doctor_async(args(&wrong)).await;
    assert_eq!(r.code, 2);
    let v = r.json();
    assert!(has(&v, "LIVE-001", "critical"), "{v}");
    assert!(
        v["findings"][0]["evidence"]
            .as_str()
            .expect("evidence")
            .contains("401"),
        "{v}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_probes_run_against_a_local_site() {
    use http_body_util::Full;
    // Plain HTTP only, no redirect: HTTP-001 warns; HTTPS is closed.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let http_port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                        bytes::Bytes::from_static(b"hello"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let closed = ports::free_port().port();
    let base: Vec<String> = [
        "--domain",
        "localhost",
        "--http-port",
        &http_port.to_string(),
        "--https-port",
        &closed.to_string(),
        "--no-host",
        "--json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    // Without --allow-private, loopback is refused and nothing is probed.
    let r = doctor_async(base.clone()).await;
    let v = r.json();
    assert!(has(&v, "DNS-003", "unknown"), "{v}");
    assert!(!ids(&v).iter().any(|(i, _)| i.starts_with("HTTP")), "{v}");
    let mut allowed = base;
    allowed.push("--allow-private".into());
    let r = doctor_async(allowed).await;
    assert_eq!(r.code, 2, "{}", r.stdout);
    let v = r.json();
    assert!(has(&v, "DNS-001", "passed"), "{v}");
    assert!(has(&v, "TLS-101", "critical"), "{v}");
    assert!(has(&v, "HTTP-001", "warning"), "{v}");
}
