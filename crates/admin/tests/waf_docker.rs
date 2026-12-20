//! The WAF hop against the real WAF (ADR G0009): Ployrix's image
//! `ployrix/waf:4.25.2-r1` (Coraza + OWASP CRS 4.25.2 in Caddy), the
//! standalone gateway in this process, and this crate's control, which
//! loads the WAF's configuration through its Caddy admin socket and reads
//! its log. Everything Docker holds for the test is labelled
//! `dev.ployrix.test=<run>` and removed at the end; nothing is pulled.
//!
//! The WAF runs as in production (`boot.json`: the admin API on a Unix
//! socket, mode 0660 for the shared group). A socket in a container cannot be reached from a
//! macOS host, so a second container of the same image relays it to a
//! loopback port and the test serves a Unix socket of its own in front of
//! that: the control under test still speaks to a Unix socket only.
//!
//! Skipped (with a message) when Docker, `curl` or the images are missing.

use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use ployrix_gateway_admin::gateway::GatewayApi;
use ployrix_gateway_admin::store::Store;
use ployrix_gateway_admin::versions;
use ployrix_gateway_admin::waf::{WafControl, WafOptions};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const WAF: &str = "ployrix/waf:4.25.2-r1";
const WHOAMI: &str = "traefik/whoami:v1.11.0";
const SQLI: &str = "/?id=1%27%20OR%20%271%27%3D%271&token=s3cret";
const GW_TOKEN: &str = "gateway-admin-token-for-waf-tests-0123456789";

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .trim()
            .to_owned(),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn must(args: &[&str]) -> String {
    let (ok, out) = docker(args);
    assert!(ok, "docker {args:?}: {out}");
    out
}

/// Removes every container and volume labelled with the run.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let filter = format!("label=dev.ployrix.test={}", self.0);
        let (_, ids) = docker(&["ps", "-aq", "--filter", &filter]);
        for id in ids.lines().filter(|l| !l.is_empty()) {
            docker(&["rm", "-f", id]);
        }
        let (_, vols) = docker(&["volume", "ls", "-q", "--filter", &filter]);
        for v in vols.lines().filter(|l| !l.is_empty()) {
            docker(&["volume", "rm", "-f", v]);
        }
    }
}

fn bridge_ip(container: &str) -> String {
    must(&[
        "inspect",
        "-f",
        "{{.NetworkSettings.Networks.bridge.IPAddress}}",
        container,
    ])
}

fn published(container: &str, port: &str) -> SocketAddr {
    must(&["port", container, port])
        .lines()
        .find(|l| l.starts_with("127.0.0.1:"))
        .expect("published on loopback")
        .parse()
        .expect("address")
}

/// `curl` against the gateway: status and body.
fn get(web: SocketAddr, host: &str, path: &str, extra: &[&str]) -> (u16, String) {
    let url = format!("http://{web}{path}");
    let host = format!("Host: {host}");
    let mut args = vec![
        "-s",
        "-m",
        "20",
        "-H",
        host.as_str(),
        "-H",
        "Expect:",
        "-w",
        "\n%{http_code}",
    ];
    args.extend_from_slice(extra);
    args.push(&url);
    let o = Command::new("curl").args(&args).output().expect("curl");
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let (body, code) = out.rsplit_once('\n').unwrap_or(("", "0"));
    (code.trim().parse().unwrap_or(0), body.to_owned())
}

/// Waits until `host` answers `want`.
async fn until(web: SocketAddr, host: &str, path: &str, want: u16) -> (u16, String) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let got = get(web, host, path, &[]);
        if got.0 == want {
            return got;
        }
        assert!(
            Instant::now() < deadline,
            "{host}{path}: wanted {want}, still {} {}",
            got.0,
            got.1
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// A Unix socket in `dir` whose connections go to `to` (the relay). While
/// `down` is set, connections are closed at once, as the socket of a
/// stopped WAF refuses them (the relay itself would answer 502).
fn unix_relay(dir: &Path, to: SocketAddr, down: Arc<AtomicBool>) -> PathBuf {
    let path = dir.join("waf-admin.sock");
    let l = tokio::net::UnixListener::bind(&path).expect("bind");
    tokio::spawn(async move {
        loop {
            let Ok((mut a, _)) = l.accept().await else {
                continue;
            };
            if down.load(Ordering::SeqCst) {
                drop(a);
                continue;
            }
            tokio::spawn(async move {
                if let Ok(mut b) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    path
}

fn document(waf_ip: &str, app_ip: &str, shop: Value) -> String {
    json!({
        "version": 1,
        // The test client stands for a proxy in front of the gateway, so a
        // client address it forwards is the one the gateway decides on.
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                       "trusted_proxies": ["127.0.0.1"]}],
        "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": format!("{app_ip}:80")}]}],
        "routes": [
            {"id": "shop", "tenant": "t", "listeners": ["web"], "hosts": ["shop.waf.test"],
             "action": {"type": "forward", "upstream": "app"}, "waf": shop},
            // A detecting site: a client that could pick the site header
            // would choose it to get an attack through.
            {"id": "lenient", "tenant": "t", "listeners": ["web"], "hosts": ["lenient.waf.test"],
             "action": {"type": "forward", "upstream": "app"}, "waf": {"mode": "detect"}},
            {"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.waf.test"],
             "action": {"type": "forward", "upstream": "app"}}
        ],
        "waf": {"address": format!("{waf_ip}:8080"), "health_port": 8081, "check_interval_ms": 500}
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_go_through_the_real_waf_behind_the_standalone_gateway() {
    if !docker(&["info", "--format", "{{.ServerVersion}}"]).0 {
        eprintln!("skipped: Docker is not reachable");
        return;
    }
    for image in [WAF, WHOAMI] {
        if !docker(&["image", "inspect", image]).0 {
            eprintln!("skipped: image {image} is not present (nothing is pulled)");
            return;
        }
    }
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("skipped: curl is missing");
        return;
    }
    let run = ployrix_security::random_token().expect("rng")[..12].to_ascii_lowercase();
    let label = format!("dev.ployrix.test={run}");
    let _cleanup = Cleanup(run.clone());
    let dir = std::env::temp_dir().join(format!("pgw-waf-docker-{run}"));
    std::fs::create_dir_all(&dir).expect("tmp");
    let logs = dir.join("logs");
    std::fs::create_dir_all(&logs).expect("logs");
    {
        use std::os::unix::fs::PermissionsExt;
        // The WAF's account (1000 in the image) writes its log here.
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    }

    // The admin socket's directory, shared by the WAF and the relay and
    // owned by the WAF's account.
    let run_vol = format!("ployrix-test-wafrun-{run}");
    must(&["volume", "create", "--label", &label, &run_vol]);
    let run_mount = format!("{run_vol}:/run/ployrix-waf");
    must(&[
        "run",
        "--rm",
        "--label",
        &label,
        "--user",
        "0",
        "--entrypoint",
        "chown",
        "-v",
        &run_mount,
        WAF,
        "1000:1000",
        "/run/ployrix-waf",
    ]);
    let app = format!("ployrix-test-whoami-{run}");
    // `-verbose`: one log line per request, so hits can be counted.
    must(&[
        "run", "-d", "--name", &app, "--label", &label, WHOAMI, "-verbose",
    ]);
    let waf = format!("ployrix-test-waf-{run}");
    let log_mount = format!("{}:/var/log/ployrix-waf", logs.display());
    must(&[
        "run",
        "-d",
        "--name",
        &waf,
        "--label",
        &label,
        "--user",
        "1000:1000",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,size=256m",
        "--memory",
        "512m",
        "-v",
        &run_mount,
        "-v",
        &log_mount,
        WAF,
    ]);
    let relay = format!("ployrix-test-wafrelay-{run}");
    must(&[
        "run",
        "-d",
        "--name",
        &relay,
        "--label",
        &label,
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,size=64m",
        "-v",
        &run_mount,
        "-p",
        "127.0.0.1::2999",
        WAF,
        "reverse-proxy",
        "--from",
        ":2999",
        "--to",
        "unix//run/ployrix-waf/admin.sock",
    ]);
    let (waf_ip, app_ip) = (bridge_ip(&waf), bridge_ip(&app));
    let waf_down = Arc::new(AtomicBool::new(false));
    let socket = unix_relay(&dir, published(&relay, "2999/tcp"), waf_down.clone());
    // The address this process (the gateway) has as seen from the bridge:
    // the only peer the WAF may serve sites to.
    let gateway_ip = {
        let o = Command::new("curl")
            .args(["-s", "-m", "20", &format!("http://{app_ip}:80/")])
            .output()
            .expect("curl");
        let echo = String::from_utf8_lossy(&o.stdout).into_owned();
        let remote = echo
            .lines()
            .find_map(|l| l.strip_prefix("RemoteAddr: "))
            .unwrap_or_else(|| panic!("no RemoteAddr in {echo}"))
            .trim();
        remote
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| panic!("{remote}"))
            .ip()
    };

    // The standalone gateway and its admin API, as the panel reaches it.
    let gw = Gateway::new(None);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let gw_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(GW_TOKEN).expect("token")),
    ));
    let token_file = dir.join("gw-token");
    std::fs::write(&token_file, GW_TOKEN).expect("token");
    let control = Arc::new(
        WafControl::new(WafOptions {
            socket,
            log: Some(logs.join("waf.log")),
            // Bridge networking: the WAF listens on its container's address.
            bind: "0.0.0.0".parse().expect("ip"),
            trusted_proxies: vec![(gateway_ip, if gateway_ip.is_ipv4() { 32 } else { 128 })],
        })
        .expect("control"),
    );
    let api = GatewayApi::new(gw_addr, token_file)
        .expect("api")
        .with_waf(control.clone());
    let store = Store::open(&dir.join("admin")).await.expect("store");
    let deadline = Instant::now() + Duration::from_secs(30);
    while control.config().await.is_err() {
        assert!(
            Instant::now() < deadline,
            "the WAF's admin socket never answered"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    let mut base = None;
    let mut apply = async |waf_ip: &str, shop: Value| {
        let id = versions::apply(
            &store,
            &api,
            &document(waf_ip, &app_ip, shop),
            base,
            "test",
            "waf",
        )
        .await
        .expect("applied");
        base = Some(id);
    };
    apply(&waf_ip, json!({"mode": "block"})).await;
    assert_eq!(
        control.status().state,
        ployrix_gateway_admin::waf::SyncState::InSync,
        "{:?}",
        control.status()
    );
    let web = gw.listener_addr("web").await.expect("web");

    // Blocking: a normal request reaches the app without the site header,
    // and with the forwarding headers exactly as the gateway set them: the
    // hop is invisible to the application.
    let (_, echo) = until(web, "shop.waf.test", "/", 200).await;
    assert!(
        !echo.to_ascii_lowercase().contains("ployrix-waf-site"),
        "the site header never reaches the app: {echo}"
    );
    let forwarded = |echo: &str| -> Vec<String> {
        let mut v: Vec<String> = echo
            .lines()
            .filter(|l| {
                let l = l.to_ascii_lowercase();
                l.starts_with("x-forwarded-") || l.starts_with("x-real-ip:")
            })
            .map(|l| l.trim().to_ascii_lowercase())
            .collect();
        v.sort();
        v
    };
    let direct = forwarded(&get(web, "plain.waf.test", "/", &[]).1);
    assert_eq!(
        direct,
        [
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-host: plain.waf.test",
            "x-forwarded-proto: http",
            "x-real-ip: 127.0.0.1",
        ],
        "without the hop"
    );
    assert_eq!(
        forwarded(&echo),
        [
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-host: shop.waf.test",
            "x-forwarded-proto: http",
            "x-real-ip: 127.0.0.1",
        ],
        "through the hop: {echo}"
    );
    // A client the gateway learnt from a proxy it trusts: the chain and the
    // client reach the app as the gateway set them.
    let via = ["-H", "X-Forwarded-For: 203.0.113.50"];
    let (_, echo) = get(web, "shop.waf.test", "/", &via);
    assert_eq!(
        forwarded(&echo),
        [
            "x-forwarded-for: 203.0.113.50, 127.0.0.1",
            "x-forwarded-host: shop.waf.test",
            "x-forwarded-proto: http",
            "x-real-ip: 203.0.113.50",
        ],
        "through the hop: {echo}"
    );
    let (code, body) = get(web, "shop.waf.test", SQLI, &via);
    assert_eq!(code, 403, "{body}");
    let proxied_reference = body
        .lines()
        .find_map(|l| l.strip_prefix("Reference: "))
        .unwrap_or_else(|| panic!("no reference in {body}"))
        .trim()
        .to_owned();

    // The WAF serves sites to the gateway only: a container on the same
    // network that names a site gets 421, and the app sees nothing.
    let hits = |app: &str| must(&["logs", app]).lines().count();
    let before = hits(&app);
    let direct = must(&[
        "run",
        "--rm",
        "--label",
        &label,
        "--entrypoint",
        "curl",
        WAF,
        "-s",
        "-m",
        "10",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-H",
        "Host: shop.waf.test",
        "-H",
        "X-Ployrix-Waf-Site: shop",
        &format!("http://{waf_ip}:8080/"),
    ]);
    assert_eq!(direct.trim(), "421", "an untrusted peer picks no site");
    assert_eq!(hits(&app), before, "the application saw no request");
    let (code, body) = get(web, "shop.waf.test", SQLI, &[]);
    assert_eq!(code, 403, "{body}");
    let reference = body
        .lines()
        .find_map(|l| l.strip_prefix("Reference: "))
        .unwrap_or_else(|| panic!("no reference in {body}"))
        .trim()
        .to_owned();
    assert!(!reference.is_empty());
    assert!(
        !body.contains("942") && !body.contains("SQL") && !body.contains("s3cret"),
        "a reference only: {body}"
    );

    // A client cannot choose the detecting site: the gateway replaces the
    // site header, in every spelling, before the WAF routes on it.
    for spoof in [
        "X-Ployrix-Waf-Site: lenient",
        "x-ployrix-waf-site: lenient",
        "X_Ployrix_Waf_Site: lenient",
    ] {
        let (code, body) = get(web, "shop.waf.test", SQLI, &["-H", spoof]);
        assert_eq!(code, 403, "{spoof}: {body}");
    }
    let (code, echo) = get(
        web,
        "shop.waf.test",
        "/",
        &["-H", "X_Ployrix_Waf_Site: lenient"],
    );
    assert_eq!(code, 200);
    assert!(
        !echo.to_ascii_lowercase().contains("ployrix_waf_site"),
        "underscore spellings never reach the app: {echo}"
    );
    // The same attack on the detecting site passes (and is logged).
    let (code, _) = get(web, "lenient.waf.test", SQLI, &[]);
    assert_eq!(code, 200);
    // The route without a policy never sees the WAF.
    let (code, _) = get(web, "plain.waf.test", SQLI, &[]);
    assert_eq!(code, 200);

    // Body attacks are inspected; a large upload passes.
    let (code, _) = get(
        web,
        "shop.waf.test",
        "/",
        &["-d", "q=1' UNION SELECT password FROM users--"],
    );
    assert_eq!(code, 403);
    let big = dir.join("upload.bin");
    std::fs::write(&big, vec![b'a'; 20 * 1024 * 1024]).expect("upload");
    let form = format!("file=@{};type=image/png", big.display());
    let (code, body) = get(web, "shop.waf.test", "/", &["-F", &form]);
    assert_eq!(code, 200, "{body}");

    // The events: the block page's reference, the route, no query string
    // and no matched data.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let reader = control.clone();
    tokio::task::spawn_blocking(move || reader.ingest())
        .await
        .expect("ingest");
    assert_eq!(control.status().log_error, None);
    let events = control.events(1000, None);
    let blocked = events
        .iter()
        .find(|e| e.tx_id == reference)
        .unwrap_or_else(|| panic!("no event for {reference} in {events:?}"));
    assert_eq!(blocked.site, "shop");
    assert_eq!(blocked.action.as_str(), "blocked");
    assert_eq!(blocked.path, "/");
    assert_eq!(
        blocked.client_ip, "127.0.0.1",
        "the client as the gateway saw it, not the gateway: {blocked:?}"
    );
    assert!(blocked.rules.iter().any(|r| r.id == 942_100), "{blocked:?}");
    let proxied = events
        .iter()
        .find(|e| e.tx_id == proxied_reference)
        .unwrap_or_else(|| panic!("no event for {proxied_reference} in {events:?}"));
    assert_eq!(
        proxied.client_ip, "203.0.113.50",
        "the client the gateway decided on: {proxied:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.site == "lenient" && e.action.as_str() == "detected"),
        "{events:?}"
    );
    let text = serde_json::to_string(&events).expect("json");
    assert!(
        !text.contains("s3cret") && !text.contains("token="),
        "{text}"
    );

    // The WAF down: blocking answers 503; detection and fail-open go
    // straight to the application. The socket of a stopped WAF refuses
    // connections (the relay container would answer 502 instead, which
    // counts as a refusal).
    must(&["stop", "-t", "1", &waf]);
    waf_down.store(true, Ordering::SeqCst);
    until(web, "shop.waf.test", "/", 503).await;
    apply(&waf_ip, json!({"mode": "detect"})).await;
    let (_, echo) = until(web, "shop.waf.test", SQLI, 200).await;
    assert!(
        echo.contains("GET /?id="),
        "uninspected, from the app: {echo}"
    );
    apply(&waf_ip, json!({"mode": "block", "fail_mode": "open"})).await;
    until(web, "shop.waf.test", SQLI, 200).await;
    apply(&waf_ip, json!({"mode": "block"})).await;
    until(web, "shop.waf.test", "/", 503).await;

    // Back up with only its boot configuration: reconciling loads it
    // again and blocking resumes.
    must(&["start", &waf]);
    waf_down.store(false, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if control.reconcile(&api, false).await == Ok(true) {
            break;
        }
        assert!(Instant::now() < deadline, "{:?}", control.status());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Docker may give the restarted container another address.
    let restarted = bridge_ip(&waf);
    if restarted != waf_ip {
        apply(&restarted, json!({"mode": "block"})).await;
    }
    until(web, "shop.waf.test", SQLI, 403).await;
    assert_eq!(
        control.reconcile(&api, false).await,
        Ok(false),
        "in sync now"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
