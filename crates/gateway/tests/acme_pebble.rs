//! ACME against Pebble (Let's Encrypt's ACME *test* server, not Let's
//! Encrypt's staging or production CA; nothing here is publicly trusted) in
//! Docker: the gateway registers an account, answers HTTP-01 on its http
//! listener or publishes DNS-01 records, stores the certificate and serves
//! it by SNI, with a chain that verifies against Pebble's issuing root.
//!
//! The lifecycle tests below cover www and apex on one certificate, renewal
//! inside the renewal window and by "renew now", host changes, failed orders
//! and their recovery, the files left in the storage folder, and several
//! orders at once.
//!
//! Needs Docker and the images `ghcr.io/letsencrypt/pebble`,
//! `ghcr.io/letsencrypt/pebble-challtestsrv` and `busybox`. Skipped (passes
//! with a note) when Docker is not reachable. Containers carry the label
//! `ployrix.test.run=<run id>` and are removed by name at the end. Run with
//! `cargo test -p ployrix-gateway --test acme_pebble`.

#![cfg(feature = "acme")]

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::json;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

const PEBBLE: &str = "ghcr.io/letsencrypt/pebble:latest";
const CHALLTESTSRV: &str = "ghcr.io/letsencrypt/pebble-challtestsrv:latest";

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| format!("docker: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "docker {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Removes this run's containers by name.
struct Containers(Vec<String>);

impl Drop for Containers {
    fn drop(&mut self) {
        for name in &self.0 {
            let _ = docker(&["rm", "-f", name]);
        }
    }
}

async fn wait_tcp(addr: SocketAddr) -> bool {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A TLS client trusting exactly `root`.
fn connector(root: &CertificateDer<'static>) -> tokio_rustls::TlsConnector {
    let cert = TestCert {
        cert_path: Default::default(),
        key_path: Default::default(),
        der: root.clone(),
    };
    tls_connector(&[&cert])
}

/// GET over HTTPS trusting exactly `root`; returns the body.
async fn https_get(
    addr: SocketAddr,
    root: &CertificateDer<'static>,
    sni: &str,
    path: &str,
) -> String {
    let (mut send, _) = tls_conn(addr, &connector(root), sni).await;
    let (code, body) = tls_get(&mut send, sni, path).await;
    assert_eq!(code, StatusCode::OK, "{path}: {body}");
    body
}

/// Pebble and its DNS server, started for one test and removed after it.
struct Pebble {
    _containers: Containers,
    dir: TempDir,
    /// Port Pebble validates HTTP-01 on: the gateway's `http` listener.
    http_port: u16,
    /// Port Pebble validates TLS-ALPN-01 on.
    tls_port: u16,
    acme_addr: SocketAddr,
    mgmt_addr: SocketAddr,
    /// challtestsrv's management API (TXT and A records).
    dns_mgmt: SocketAddr,
    dns: String,
    /// The CA of Pebble's own HTTPS endpoint (for `acme.ca_bundle`).
    minica: std::path::PathBuf,
}

/// Starts Pebble and challtestsrv, or `None` without Docker. With
/// `validity_seconds`, certificates last that long (Pebble's default
/// profile). Pebble never reuses an earlier authorization, so every order
/// is validated again.
async fn pebble(tag: &str, validity_seconds: Option<u64>) -> Option<Pebble> {
    if docker(&["info", "--format", "{{.ServerVersion}}"]).is_err() {
        eprintln!("skipped: Docker is not reachable");
        return None;
    }
    let run = format!(
        "pgw-acme-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
    );
    let label = format!("ployrix.test.run={run}");
    let dns = format!("{run}-dns");
    let ca = format!("{run}-ca");
    let containers = Containers(vec![dns.clone(), ca.clone()]);
    let dir = TempDir::new("acme");

    // The address containers use to reach this host.
    let hosts = docker(&[
        "run",
        "--rm",
        "--label",
        &label,
        "--add-host",
        "gw-host:host-gateway",
        "busybox:latest",
        "grep",
        "-w",
        "gw-host",
        "/etc/hosts",
    ])
    .expect("host gateway address");
    let host_ip = hosts.split_whitespace().next().expect("address").to_owned();

    // DNS for Pebble: every name points at this host.
    docker(&[
        "run",
        "-d",
        "--name",
        &dns,
        "--label",
        &label,
        "-p",
        "127.0.0.1::8055",
        CHALLTESTSRV,
        "-defaultIPv4",
        &host_ip,
        "-defaultIPv6",
        "",
        "-http01",
        "",
        "-https01",
        "",
        "-tlsalpn01",
        "",
        "-doh",
        "",
    ])
    .expect("start challtestsrv");
    let dns_ip = docker(&[
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        &dns,
    ])
    .expect("dns ip");

    // Pebble validating HTTP-01 on the gateway's http port.
    let http_port = free_port().port();
    let tls_port = free_port().port();
    let mut pebble_cfg = json!({"pebble": {
        "listenAddress": "0.0.0.0:14000",
        "managementListenAddress": "0.0.0.0:15000",
        "certificate": "test/certs/localhost/cert.pem",
        "privateKey": "test/certs/localhost/key.pem",
        "httpPort": http_port,
        "tlsPort": tls_port,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false,
        "retryAfter": {"authz": 1, "order": 1}
    }});
    if let Some(v) = validity_seconds {
        pebble_cfg["pebble"]["profiles"] =
            json!({"default": {"description": "test", "validityPeriod": v}});
    }
    let cfg_path = dir.path().join("pebble.json");
    std::fs::write(&cfg_path, pebble_cfg.to_string()).expect("pebble config");
    docker(&[
        "create",
        "--name",
        &ca,
        "--label",
        &label,
        "-p",
        "127.0.0.1::14000",
        "-p",
        "127.0.0.1::15000",
        "-e",
        "PEBBLE_VA_NOSLEEP=1",
        "-e",
        "PEBBLE_WFE_NONCEREJECT=0",
        "-e",
        "PEBBLE_AUTHZREUSE=0",
        PEBBLE,
        "-config",
        "/test/config/gw.json",
        "-dnsserver",
        &format!("{dns_ip}:8053"),
    ])
    .expect("create pebble");
    docker(&[
        "cp",
        cfg_path.to_str().expect("utf-8"),
        &format!("{ca}:/test/config/gw.json"),
    ])
    .expect("copy config");
    let minica = dir.path().join("minica.pem");
    docker(&[
        "cp",
        &format!("{ca}:/test/certs/pebble.minica.pem"),
        minica.to_str().expect("utf-8"),
    ])
    .expect("copy CA root");
    docker(&["start", &ca]).expect("start pebble");
    let port = |name: &str, p: &str| -> SocketAddr {
        let mapped = docker(&["port", name, p]).expect("port");
        mapped
            .lines()
            .next()
            .expect("mapping")
            .parse()
            .expect("address")
    };
    let (acme_addr, mgmt_addr) = (port(&ca, "14000"), port(&ca, "15000"));
    let dns_mgmt = port(&dns, "8055");
    assert!(wait_tcp(acme_addr).await, "Pebble did not start");
    // The published port accepts before Pebble listens: wait for its log.
    let mut ready = false;
    for _ in 0..100 {
        let logs = Command::new("docker")
            .args(["logs", &ca])
            .output()
            .expect("logs");
        if String::from_utf8_lossy(&logs.stdout).contains("ACME directory available")
            || String::from_utf8_lossy(&logs.stderr).contains("ACME directory available")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "Pebble did not become ready");
    Some(Pebble {
        _containers: containers,
        dir,
        http_port,
        tls_port,
        acme_addr,
        mgmt_addr,
        dns_mgmt,
        dns,
        minica,
    })
}

impl Pebble {
    /// Pebble's current issuing root (a new one per Pebble start).
    async fn root(&self) -> CertificateDer<'static> {
        let minica = CertificateDer::from_pem_file(&self.minica).expect("minica");
        let pem = https_get(self.mgmt_addr, &minica, "localhost", "/roots/0").await;
        CertificateDer::from_pem_slice(pem.as_bytes()).expect("issuing root")
    }

    /// The `acme` section for this Pebble.
    fn acme(&self, storage: &Path, certificates: serde_json::Value) -> serde_json::Value {
        json!({
            "directory_url": format!("https://localhost:{}/dir", self.acme_addr.port()),
            "agree_to_terms": true,
            "contact": ["mailto:ops@acme-a.test"],
            "storage_dir": storage,
            "ca_bundle": self.minica,
            "renew_before_days": 1,
            "certificates": certificates
        })
    }

    /// Points `host` at an address where nothing answers HTTP-01 (Pebble's
    /// own loopback), so its validation fails.
    async fn break_name(&self, host: &str) {
        challtestsrv(
            self.dns_mgmt,
            "/add-a",
            json!({"host": format!("{host}."), "addresses": ["127.0.0.1"]}),
        )
        .await;
    }

    async fn mend_name(&self, host: &str) {
        challtestsrv(
            self.dns_mgmt,
            "/clear-a",
            json!({"host": format!("{host}.")}),
        )
        .await;
    }
}

/// A gateway with an http listener on Pebble's validation port, an https
/// listener and one route for `hosts` to an upstream answering `app`.
async fn gateway(
    env: &Pebble,
    app: &Upstream,
    hosts: &[&str],
    acme: serde_json::Value,
) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": format!("0.0.0.0:{}", env.http_port), "protocol": "http"},
            {"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}
        ],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["websecure"], "hosts": hosts,
                    "action": {"type": "forward", "upstream": "u"}}],
        "acme": acme
    })))
    .await
    .expect("apply");
    let websecure = gw.listener_addr("websecure").await.expect("websecure");
    (gw, websecure)
}

/// The live document with the certificates and route hosts replaced.
async fn change(gw: &Gateway, hosts: &[&str], certificates: serde_json::Value) {
    let mut cfg = gw.snapshot().config.as_ref().clone();
    let mut acme = cfg.acme.clone().expect("acme");
    acme.certificates = serde_json::from_value(certificates).expect("certificates");
    cfg.acme = Some(acme);
    cfg.routes[0].hosts = hosts.iter().map(|h| (*h).to_owned()).collect();
    gw.apply(cfg).await.expect("apply change");
}

/// Waits (up to 4 minutes) until the status of `name` satisfies `done`.
///
/// The status is written only when an issuance pass ends, so while an order
/// is still being polled the previous status (for example `valid`, no error,
/// no next attempt) stays visible. The library polls an order with a
/// doubling delay (1, 2, 4 ... s), so on a loaded machine a rejected order
/// can be reported tens of seconds after the CA rejected it; the limit must
/// not be the thing that decides. A slow pass is not a failure, a wrong
/// state at the end of the wait is.
async fn wait_status(
    gw: &Gateway,
    name: &str,
    done: impl Fn(&ployrix_gateway::acme::AcmeStatus) -> bool,
) -> ployrix_gateway::acme::AcmeStatus {
    let mut last = None;
    for _ in 0..1200 {
        let s = gw.status().await;
        if let Some(a) = s.acme.iter().find(|a| a.name == name) {
            if done(a) {
                return a.clone();
            }
            last = Some(a.clone());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{name} did not reach the expected state within 240 s: {last:?}");
}

/// What a client sees of the leaf certificate served for `sni`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Served {
    serial: String,
    names: Vec<String>,
}

/// The leaf the gateway presents for `sni` (chain verified against `root`),
/// or the handshake error.
async fn served(
    addr: SocketAddr,
    root: &CertificateDer<'static>,
    sni: &str,
) -> Result<Served, String> {
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("server name");
    let tls = connector(root)
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let leaf = tls.get_ref().1.peer_certificates().expect("peer certs")[0].clone();
    Ok(describe(&leaf))
}

fn describe(der: &CertificateDer<'_>) -> Served {
    let (_, cert) = x509_parser::parse_x509_certificate(der).expect("x509");
    let mut names: Vec<String> = cert
        .subject_alternative_name()
        .expect("SAN")
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(d) => Some((*d).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    Served {
        serial: cert.raw_serial_as_string(),
        names,
    }
}

/// Every entry under `storage` as (relative path, mode), sorted, after
/// checking that folders are 0700 and files 0600.
fn storage_files(storage: &Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).expect("read storage") {
            let e = e.expect("entry");
            let meta = std::fs::symlink_metadata(e.path()).expect("meta");
            let rel = e
                .path()
                .strip_prefix(root)
                .expect("relative")
                .to_string_lossy()
                .into_owned();
            let mode = meta.permissions().mode() & 0o777;
            if meta.is_dir() {
                assert_eq!(mode, 0o700, "{rel} is a 0700 folder");
                walk(root, &e.path(), out);
            } else {
                assert!(meta.is_file(), "{rel} is a regular file");
                assert_eq!(mode, 0o600, "{rel} is a 0600 file");
                out.push(rel);
            }
        }
    }
    let mode = std::fs::metadata(storage)
        .expect("storage")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "the storage folder is 0700");
    let mut out = Vec::new();
    walk(storage, storage, &mut out);
    out.sort();
    out
}

/// The files storage must hold for exactly these certificate names.
fn expected_files(names: &[&str]) -> Vec<String> {
    let mut v = vec!["account.json".to_owned()];
    for n in names {
        for f in ["cert.pem", "directory", "hosts", "key.pem"] {
            v.push(format!("certs/{n}/{f}"));
        }
    }
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificates_are_issued_over_http01_and_served() {
    let Some(env) = pebble("issue", None).await else {
        return;
    };
    let (dir, http_port, acme_addr, minica, dns) = (
        &env.dir,
        env.http_port,
        env.acme_addr,
        env.minica.clone(),
        env.dns.clone(),
    );

    let app = upstream("app").await;
    let storage = dir.path().join("acme");
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": format!("0.0.0.0:{http_port}"), "protocol": "http"},
            {"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}
        ],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["websecure"],
                    "hosts": ["acme-a.test", "acme-b.test"],
                    "action": {"type": "forward", "upstream": "u"}}],
        "acme": {
            "directory_url": format!("https://localhost:{}/dir", acme_addr.port()),
            "agree_to_terms": true,
            "contact": ["mailto:ops@acme-a.test"],
            "storage_dir": storage,
            "ca_bundle": minica,
            "certificates": [{"name": "site", "hosts": ["acme-a.test", "acme-b.test"]}]
        }
    })))
    .await
    .expect("apply");

    let mut status = None;
    for _ in 0..300 {
        let s = gw.status().await;
        if let Some(a) = s.acme.first()
            && a.state != "pending"
        {
            status = Some(a.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let status = status.expect("ACME finished within 60 s");
    assert_eq!(status.state, "valid", "{status:?}");
    assert!(status.not_after_unix.is_some());
    let metrics = gw.metrics().encode();
    assert!(
        metrics.contains(&format!(
            "gateway_acme_certificate_not_after_seconds{{certificate=\"{}\"}} {}",
            status.name,
            status.not_after_unix.expect("expiry")
        )),
        "{metrics}"
    );
    assert!(metrics.contains(&format!(
        "gateway_acme_certificate_failing{{certificate=\"{}\"}} 0",
        status.name
    )));
    assert!(
        gw.snapshot().challenges.is_empty(),
        "tokens removed after issuance"
    );

    // Files are private to the gateway's user.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["account.json", "certs/site/key.pem", "certs/site/cert.pem"] {
            let mode = std::fs::metadata(storage.join(f))
                .expect(f)
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{f} is private");
        }
    }

    // The served chain verifies against Pebble's issuing root.
    let root = env.root().await;
    let websecure = gw.listener_addr("websecure").await.expect("websecure");
    for host in ["acme-a.test", "acme-b.test"] {
        assert_eq!(https_get(websecure, &root, host, "/").await, "app");
    }

    // DNS-01 for a wildcard through a Ployrix-style hook that publishes
    // the TXT records in Pebble's DNS server.
    let dns_mgmt: SocketAddr = docker(&["port", &dns, "8055"])
        .expect("port")
        .lines()
        .next()
        .expect("mapping")
        .parse()
        .expect("address");
    let hook = hook_server(dns_mgmt, "ployrix", "hook-secret").await;
    let password_file = dir.path().join("hook-password");
    std::fs::write(&password_file, "hook-secret\n").expect("password file");
    let mut cfg = gw.snapshot().config.as_ref().clone();
    let mut acme = cfg.acme.clone().expect("acme");
    acme.dns_hook = Some(
        serde_json::from_value(json!({
            "endpoint": format!("http://{}/api/v1/internal/acme-dns", hook.addr),
            "username": "ployrix",
            "password_file": password_file,
            "propagation_seconds": 0
        }))
        .expect("hook"),
    );
    acme.certificates.push(
        serde_json::from_value(json!({
            "name": "wild", "hosts": ["*.wild.test", "wild.test"], "challenge": "dns-01"
        }))
        .expect("certificate"),
    );
    cfg.acme = Some(acme);
    cfg.routes[0]
        .hosts
        .extend(["*.wild.test".to_owned(), "wild.test".to_owned()]);
    gw.apply(cfg).await.expect("apply wildcard");
    let mut wild = None;
    for _ in 0..300 {
        let s = gw.status().await;
        if let Some(a) = s.acme.iter().find(|a| a.name == "wild")
            && a.state != "pending"
        {
            wild = Some(a.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let wild = wild.expect("DNS-01 finished within 60 s");
    assert_eq!(wild.state, "valid", "{wild:?}");
    for host in ["anything.wild.test", "wild.test"] {
        assert_eq!(https_get(websecure, &root, host, "/").await, "app");
    }
    let calls = hook.calls.lock().expect("calls").clone();
    let presents = calls.iter().filter(|c| c.0 == "present").count();
    let cleanups = calls.iter().filter(|c| c.0 == "cleanup").count();
    assert_eq!((presents, cleanups), (2, 2), "{calls:?}");
    assert!(
        calls.iter().all(|c| c.1 == "_acme-challenge.wild.test."),
        "{calls:?}"
    );
    assert_eq!(hook.refused.load(std::sync::atomic::Ordering::SeqCst), 0);

    // DNS-01 through the gateway's own Cloudflare client, against a
    // Cloudflare-shaped API that writes into Pebble's DNS server.
    let cf = cloudflare_server(dns_mgmt).await;
    let token_file = dir.path().join("cf-token");
    std::fs::write(&token_file, "cf-secret\n").expect("token file");
    let mut cfg = gw.snapshot().config.as_ref().clone();
    let mut acme = cfg.acme.clone().expect("acme");
    acme.dns_hook = None;
    acme.dns_provider = Some(
        serde_json::from_value(json!({
            "provider": "cloudflare",
            "api_token_file": token_file,
            "api_url": format!("http://{}/client/v4", cf.addr),
            "propagation_seconds": 0
        }))
        .expect("provider"),
    );
    acme.certificates.push(
        serde_json::from_value(json!({
            "name": "cfwild", "hosts": ["*.cf.test"], "challenge": "dns-01"
        }))
        .expect("certificate"),
    );
    cfg.acme = Some(acme);
    cfg.routes[0].hosts.push("*.cf.test".to_owned());
    gw.apply(cfg).await.expect("apply cloudflare");
    let mut done = None;
    for _ in 0..300 {
        let s = gw.status().await;
        if let Some(a) = s.acme.iter().find(|a| a.name == "cfwild")
            && a.state != "pending"
        {
            done = Some(a.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let done = done.expect("Cloudflare DNS-01 finished within 60 s");
    assert_eq!(done.state, "valid", "{done:?}");
    assert_eq!(https_get(websecure, &root, "x.cf.test", "/").await, "app");
    let calls = cf.calls.lock().expect("calls").clone();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("POST /client/v4/zones/zcf/dns_records")),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("DELETE /client/v4/zones/zcf/dns_records/")),
        "cleaned up: {calls:?}"
    );
    assert_eq!(cf.refused.load(std::sync::atomic::Ordering::SeqCst), 0);

    // A restart with the same storage reuses the account and certificate
    // without a new order.
    let gw2 = Gateway::new(None);
    let mut cfg2 = gw.snapshot().config.as_ref().clone();
    cfg2.listeners[0].address = "127.0.0.1:0".parse().expect("addr");
    gw2.apply(cfg2).await.expect("apply again");
    let websecure2 = gw2.listener_addr("websecure").await.expect("websecure");
    assert_eq!(
        https_get(websecure2, &root, "acme-a.test", "/").await,
        "app"
    );
}

/// Ployrix's `httpreq` endpoint in miniature: checks basic auth, then
/// sets or clears the TXT record in challtestsrv.
struct Hook {
    addr: SocketAddr,
    calls: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    refused: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// While set, `present` publishes a wrong value (the CA then rejects).
    corrupt: Arc<AtomicBool>,
    /// Delay before each answer, in milliseconds.
    delay_ms: Arc<AtomicU64>,
    /// `present` calls received (counted on arrival, before the delay).
    presents_started: Arc<AtomicUsize>,
}

async fn hook_server(dns_mgmt: SocketAddr, user: &str, password: &str) -> Hook {
    use base64::Engine;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let calls: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let refused = Arc::new(AtomicUsize::new(0));
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    );
    let corrupt = Arc::new(AtomicBool::new(false));
    let delay_ms = Arc::new(AtomicU64::new(0));
    let presents_started = Arc::new(AtomicUsize::new(0));
    let (c, r) = (calls.clone(), refused.clone());
    let faults = (corrupt.clone(), delay_ms.clone(), presents_started.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (c, r, expected, faults) = (c.clone(), r.clone(), expected.clone(), faults.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let (c, r, expected, faults) =
                        (c.clone(), r.clone(), expected.clone(), faults.clone());
                    async move {
                        let (corrupt, delay_ms, presents_started) = faults;
                        let action = req.uri().path().rsplit('/').next().unwrap_or("").to_owned();
                        if action == "present" {
                            presents_started.fetch_add(1, Ordering::SeqCst);
                        }
                        tokio::time::sleep(Duration::from_millis(delay_ms.load(Ordering::SeqCst)))
                            .await;
                        let authorized = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .is_some_and(|v| v.as_bytes() == expected.as_bytes());
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
                        let fqdn = v["fqdn"].as_str().unwrap_or("").to_owned();
                        let value = v["value"].as_str().unwrap_or("").to_owned();
                        let status = if !authorized {
                            r.fetch_add(1, Ordering::SeqCst);
                            http::StatusCode::FORBIDDEN
                        } else {
                            let (path, payload) = match action.as_str() {
                                "present" => {
                                    let value = if corrupt.load(Ordering::SeqCst) {
                                        "wrong-value".to_owned()
                                    } else {
                                        value
                                    };
                                    ("/set-txt", json!({"host": fqdn, "value": value}))
                                }
                                _ => ("/clear-txt", json!({"host": fqdn})),
                            };
                            challtestsrv(dns_mgmt, path, payload).await;
                            c.lock().expect("calls").push((action, fqdn));
                            http::StatusCode::OK
                        };
                        let mut resp = http::Response::new(Full::new(bytes::Bytes::new()));
                        *resp.status_mut() = status;
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    Hook {
        addr,
        calls,
        refused,
        corrupt,
        delay_ms,
        presents_started,
    }
}

async fn challtestsrv(addr: SocketAddr, path: &str, payload: serde_json::Value) {
    use http_body_util::{BodyExt, Full};
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<bytes::Bytes>>();
    let req = http::Request::post(format!("http://{addr}{path}"))
        .body(Full::new(bytes::Bytes::from(payload.to_string())))
        .expect("request");
    let resp = client.request(req).await.expect("challtestsrv");
    assert!(
        resp.status().is_success(),
        "challtestsrv {path}: {}",
        resp.status()
    );
    let _ = resp.into_body().collect().await;
}

/// Cloudflare's API v4 in miniature: zone `cf.test` (id `zcf`); records go
/// to challtestsrv. Calls without the token are refused and counted.
async fn cloudflare_server(dns_mgmt: SocketAddr) -> CfApi {
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let log: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let records: Arc<std::sync::Mutex<Vec<(String, String, String)>>> = Arc::default();
    let refused = Arc::new(AtomicUsize::new(0));
    let (l, r) = (log.clone(), refused.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (l, r, records) = (l.clone(), r.clone(), records.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let (l, r, records) = (l.clone(), r.clone(), records.clone());
                    async move {
                        let ok = req
                            .headers()
                            .get("authorization")
                            .is_some_and(|v| v == "Bearer cf-secret");
                        let (method, uri) = (req.method().clone(), req.uri().clone());
                        l.lock().expect("log").push(format!("{method} {uri}"));
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        let res = |v: serde_json::Value| json!({"success": true, "errors": [], "result": v});
                        let (status, answer) = if !ok {
                            r.fetch_add(1, Ordering::SeqCst);
                            (
                                403,
                                json!({"success": false, "errors": [{"message": "bad token"}]}),
                            )
                        } else if uri.path() == "/client/v4/zones" {
                            let hit = uri.query().unwrap_or("").starts_with("name=cf.test&");
                            (
                                200,
                                res(if hit {
                                    json!([{"id": "zcf", "name": "cf.test"}])
                                } else {
                                    json!([])
                                }),
                            )
                        } else if uri.path() == "/client/v4/zones/zcf/dns_records"
                            && method == http::Method::POST
                        {
                            let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
                            let (name, value) = (
                                v["name"].as_str().unwrap_or("").to_owned(),
                                v["content"].as_str().unwrap_or("").to_owned(),
                            );
                            challtestsrv(
                                dns_mgmt,
                                "/set-txt",
                                json!({"host": format!("{name}."), "value": value}),
                            )
                            .await;
                            let id = format!("rec{}", records.lock().expect("records").len());
                            records
                                .lock()
                                .expect("records")
                                .push((id.clone(), name, value));
                            (200, res(json!({"id": id})))
                        } else if uri.path() == "/client/v4/zones/zcf/dns_records" {
                            let list: Vec<serde_json::Value> = records
                                .lock()
                                .expect("records")
                                .iter()
                                .map(|(id, n, v)| json!({"id": id, "name": n, "content": v}))
                                .collect();
                            (200, res(json!(list)))
                        } else if let Some(id) =
                            uri.path().strip_prefix("/client/v4/zones/zcf/dns_records/")
                        {
                            let gone: Vec<_> = records
                                .lock()
                                .expect("records")
                                .iter()
                                .filter(|x| x.0 == id)
                                .cloned()
                                .collect();
                            records.lock().expect("records").retain(|x| x.0 != id);
                            for (_, n, _) in gone {
                                challtestsrv(
                                    dns_mgmt,
                                    "/clear-txt",
                                    json!({"host": format!("{n}.")}),
                                )
                                .await;
                            }
                            (200, res(json!({"id": id})))
                        } else {
                            (
                                404,
                                json!({"success": false, "errors": [{"message": "no route"}]}),
                            )
                        };
                        let mut resp =
                            http::Response::new(Full::new(bytes::Bytes::from(answer.to_string())));
                        *resp.status_mut() = http::StatusCode::from_u16(status).expect("status");
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    CfApi {
        addr,
        calls: log,
        refused,
    }
}

struct CfApi {
    addr: SocketAddr,
    calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    refused: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// Polls (up to `limit`) until the certificate served for `sni` differs
/// from `old` and satisfies `ok`; returns it.
async fn wait_served(
    addr: SocketAddr,
    root: &CertificateDer<'static>,
    sni: &str,
    limit: Duration,
    ok: impl Fn(&Served) -> bool,
) -> Served {
    let deadline = tokio::time::Instant::now() + limit;
    let mut last = None;
    while tokio::time::Instant::now() < deadline {
        match served(addr, root, sni).await {
            Ok(s) if ok(&s) => return s,
            other => last = Some(other),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{sni}: the expected certificate was not served within {limit:?}: {last:?}");
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// www and apex on one certificate (both SNI names get the same leaf, with
/// both names); a host change issues a replacement that drops the removed
/// name, and leaves only the active key in storage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apex_and_www_share_one_certificate_and_a_host_change_replaces_it() {
    let Some(env) = pebble("www", None).await else {
        return;
    };
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let routes = ["example.test", "www.example.test", "shop.example.test"];
    let site = |hosts: &[&str]| json!([{"name": "site", "hosts": hosts}]);
    let (gw, websecure) = gateway(
        &env,
        &app,
        &routes,
        env.acme(&storage, site(&["www.example.test", "example.test"])),
    )
    .await;
    wait_status(&gw, "site", |a| a.state == "valid").await;
    let root = env.root().await;
    let apex = served(websecure, &root, "example.test")
        .await
        .expect("apex");
    let www = served(websecure, &root, "www.example.test")
        .await
        .expect("www");
    assert_eq!(apex, www, "one certificate serves both names");
    assert_eq!(apex.names, ["example.test", "www.example.test"]);
    for host in ["example.test", "www.example.test"] {
        assert_eq!(https_get(websecure, &root, host, "/").await, "app");
    }
    assert!(
        served(websecure, &root, "shop.example.test").await.is_err(),
        "no certificate names shop yet"
    );
    assert_eq!(storage_files(&storage), expected_files(&["site"]));

    // Replacement: www leaves, shop joins.
    change(&gw, &routes, site(&["example.test", "shop.example.test"])).await;
    let new = wait_served(
        websecure,
        &root,
        "shop.example.test",
        Duration::from_secs(240),
        |s| s.serial != apex.serial,
    )
    .await;
    assert_eq!(new.names, ["example.test", "shop.example.test"]);
    assert_eq!(
        served(websecure, &root, "example.test")
            .await
            .expect("apex"),
        new
    );
    let gone = served(websecure, &root, "www.example.test").await;
    assert!(gone.is_err(), "the removed name is not served: {gone:?}");
    let status = wait_status(&gw, "site", |a| a.state == "valid").await;
    assert_eq!(status.hosts, ["example.test", "shop.example.test"]);
    assert_eq!(
        https_get(websecure, &root, "shop.example.test", "/").await,
        "app"
    );
    // The old key was replaced in place: one key, no temporary files.
    assert_eq!(storage_files(&storage), expected_files(&["site"]));
}

/// A renewal the CA rejects (HTTP-01 answered elsewhere) keeps the previous
/// certificate serving and is reported; so is a host change whose new name
/// fails, and a DNS-01 order whose TXT value is wrong. Each recovers once
/// mended, through "renew now" (the back-off is 5 minutes and not
/// configurable). No failed order leaves a key behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_order_keeps_the_previous_certificate_and_recovers() {
    let Some(env) = pebble("fail", None).await else {
        return;
    };
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let hook = hook_server(env.dns_mgmt, "ployrix", "hook-secret").await;
    let password_file = env.dir.path().join("hook-password");
    std::fs::write(&password_file, "hook-secret\n").expect("password file");
    let mut acme = env.acme(&storage, json!([{"name": "site", "hosts": ["keep.test"]}]));
    acme["dns_hook"] = json!({
        "endpoint": format!("http://{}/api/v1/internal/acme-dns", hook.addr),
        "username": "ployrix",
        "password_file": password_file,
        "propagation_seconds": 0
    });
    let routes = ["keep.test", "new.test", "*.wild.test"];
    let (gw, websecure) = gateway(&env, &app, &routes, acme).await;
    wait_status(&gw, "site", |a| a.state == "valid").await;
    let root = env.root().await;
    let mut s1 = served(websecure, &root, "keep.test").await.expect("keep");
    let failing_metric = "gateway_acme_certificate_failing{certificate=\"site\"}";

    // 1. A renewal the CA rejects. (Pebble grants one order in a hundred
    // without a look at the name, see the end of
    // `concurrent_orders_and_renew_now_keep_storage_consistent`: then there
    // is a new certificate, and it is asked again.)
    env.break_name("keep.test").await;
    let limit = Duration::from_secs(240);
    let failed = loop {
        gw.acme_renew_now("site").expect("known certificate");
        s1 = tokio::select! {
            failed = wait_status(&gw, "site", |a| a.state == "failing") => break failed,
            granted = wait_served(websecure, &root, "keep.test", limit, |s| s.serial != s1.serial) => granted,
        };
    };
    let error = failed.last_error.clone().expect("error reported");
    assert!(
        error.contains("Invalid") || error.contains("validation"),
        "{error}"
    );
    let kept = std::fs::read(storage.join("certs/site/cert.pem")).expect("kept");
    let until = ployrix_gateway::acme::not_after(&kept).map(ployrix_gateway::acme::unix);
    assert_eq!(failed.not_after_unix, until, "{failed:?}");
    let next = failed.next_attempt_unix.expect("retry time");
    assert!(
        next >= now_unix() + 250,
        "back-off of 5 minutes: {failed:?}"
    );
    assert!(
        gw.metrics()
            .encode()
            .contains(&format!("{failing_metric} 1"))
    );
    assert_eq!(
        served(websecure, &root, "keep.test").await.expect("keep"),
        s1,
        "the previous certificate keeps serving"
    );
    assert_eq!(https_get(websecure, &root, "keep.test", "/").await, "app");
    assert_eq!(storage_files(&storage), expected_files(&["site"]));
    // Not retried before the back-off ends.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still = wait_status(&gw, "site", |_| true).await;
    assert_eq!(
        (still.state, still.next_attempt_unix),
        ("failing", Some(next))
    );

    // 2. A host change whose new name fails: the names the old certificate
    // covers keep it while the replacement is not issued.
    env.mend_name("keep.test").await;
    env.break_name("new.test").await;
    let both = json!([{"name": "site", "hosts": ["keep.test", "new.test"]}]);
    change(&gw, &routes, both.clone()).await;
    assert_eq!(
        served(websecure, &root, "keep.test").await.expect("keep"),
        s1,
        "kept name served by the old certificate during the change"
    );
    assert!(served(websecure, &root, "new.test").await.is_err());
    gw.acme_renew_now("site").expect("known certificate");
    let failed2 = wait_status(&gw, "site", |a| {
        a.state == "failing"
            && a.hosts.len() == 2
            && a.next_attempt_unix.is_some_and(|t| t > next + 200)
    })
    .await;
    assert!(failed2.last_error.is_some());
    assert_eq!(
        served(websecure, &root, "keep.test").await.expect("keep"),
        s1
    );
    assert_eq!(storage_files(&storage), expected_files(&["site"]));

    // 3. Mended: "renew now" issues at once, past the back-off.
    env.mend_name("new.test").await;
    gw.acme_renew_now("site").expect("known certificate");
    let s2 = wait_served(
        websecure,
        &root,
        "new.test",
        Duration::from_secs(240),
        |s| s.serial != s1.serial,
    )
    .await;
    assert_eq!(s2.names, ["keep.test", "new.test"]);
    assert_eq!(
        served(websecure, &root, "keep.test").await.expect("keep"),
        s2
    );
    let ok = wait_status(&gw, "site", |a| a.state == "valid").await;
    assert_eq!((ok.last_error, ok.next_attempt_unix), (None, None));
    assert!(
        gw.metrics()
            .encode()
            .contains(&format!("{failing_metric} 0"))
    );
    assert_eq!(storage_files(&storage), expected_files(&["site"]));

    // 4. DNS-01 with a wrong TXT value: the first order fails, nothing is
    // stored, the records are cleaned up; mended, it is issued.
    hook.corrupt.store(true, Ordering::SeqCst);
    let mut certs = both.as_array().expect("array").clone();
    certs.push(json!({"name": "wild", "hosts": ["*.wild.test"], "challenge": "dns-01"}));
    change(&gw, &routes, json!(certs)).await;
    let wild = wait_status(&gw, "wild", |a| a.state == "failing").await;
    assert!(
        wild.last_error.is_some() && wild.not_after_unix.is_none(),
        "{wild:?}"
    );
    assert!(served(websecure, &root, "a.wild.test").await.is_err());
    let calls = hook.calls.lock().expect("calls").clone();
    let count = |what: &str| calls.iter().filter(|c| c.0 == what).count();
    assert_eq!((count("present"), count("cleanup")), (1, 1), "{calls:?}");
    assert_eq!(storage_files(&storage), expected_files(&["site"]));
    hook.corrupt.store(false, Ordering::SeqCst);
    gw.acme_renew_now("wild").expect("known certificate");
    wait_status(&gw, "wild", |a| a.state == "valid").await;
    let w = served(websecure, &root, "a.wild.test").await.expect("wild");
    assert_eq!(w.names, ["*.wild.test"]);
    assert_eq!(
        served(websecure, &root, "keep.test").await.expect("keep"),
        s2,
        "other certificates untouched"
    );
    assert_eq!(storage_files(&storage), expected_files(&["site", "wild"]));
}

/// The live document with `acme.directory_url` replaced.
async fn set_directory(gw: &Gateway, url: &str) {
    let mut cfg = gw.snapshot().config.as_ref().clone();
    let mut acme = cfg.acme.clone().expect("acme");
    acme.directory_url = url.to_owned();
    cfg.acme = Some(acme);
    gw.apply(cfg).await.expect("apply directory change");
}

/// Changing `acme.directory_url` (staging to production on a real server)
/// orders a new certificate at once; the previous one keeps serving. A
/// directory that fails backs off like a renewal and never drops the
/// certificate. The second directory is the same Pebble under another URL
/// (a query Pebble ignores): what counts is the URL the certificate
/// records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_directory_change_orders_a_new_certificate_and_a_failing_one_backs_off() {
    let Some(env) = pebble("dir", None).await else {
        return;
    };
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let first_url = format!("https://localhost:{}/dir", env.acme_addr.port());
    let second_url = format!("{first_url}?second");
    let broken_url = format!(
        "https://localhost:{}/no-such-directory",
        env.acme_addr.port()
    );
    let acme = env.acme(&storage, json!([{"name": "site", "hosts": ["dir.test"]}]));
    let (gw, websecure) = gateway(&env, &app, &["dir.test"], acme).await;
    let first = wait_status(&gw, "site", |a| a.state == "valid").await;
    assert_eq!(first.issued_by.as_deref(), Some(first_url.as_str()));
    let root = env.root().await;
    let s1 = served(websecure, &root, "dir.test").await.expect("served");
    let recorded =
        || std::fs::read_to_string(storage.join("certs/site/directory")).expect("directory file");
    assert_eq!(recorded(), format!("{first_url}\n"));

    // 1. Another directory: a new certificate without "renew now".
    set_directory(&gw, &second_url).await;
    let s2 = wait_served(
        websecure,
        &root,
        "dir.test",
        Duration::from_secs(240),
        |s| s.serial != s1.serial,
    )
    .await;
    assert_eq!(s2.names, ["dir.test"]);
    let ok = wait_status(&gw, "site", |a| {
        a.state == "valid" && a.issued_by.as_deref() == Some(second_url.as_str())
    })
    .await;
    assert_eq!((ok.last_error, ok.next_attempt_unix), (None, None));
    assert_eq!(recorded(), format!("{second_url}\n"));
    assert_eq!(storage_files(&storage), expected_files(&["site"]));

    // 2. A directory that fails: the certificate stays, the order backs off.
    set_directory(&gw, &broken_url).await;
    let inventory = gw.certificate_inventory().await;
    let listed = inventory.iter().find(|c| c.name == "site").expect("listed");
    assert!(
        matches!(listed.acme_state, Some("reorder_pending" | "failing")),
        "never listed as valid once the directory changed: {listed:?}"
    );
    assert_eq!(listed.acme_directory.as_deref(), Some(second_url.as_str()));
    let failed = wait_status(&gw, "site", |a| a.state == "failing").await;
    assert_eq!(failed.not_after_unix, ok.not_after_unix, "{failed:?}");
    assert_eq!(failed.issued_by.as_deref(), Some(second_url.as_str()));
    let next = failed.next_attempt_unix.expect("retry time");
    assert!(
        next >= now_unix() + 250,
        "back-off of 5 minutes: {failed:?}"
    );
    assert_eq!(
        served(websecure, &root, "dir.test").await.expect("served"),
        s2,
        "the previous certificate keeps serving"
    );
    assert_eq!(https_get(websecure, &root, "dir.test", "/").await, "app");
    // Not retried before the back-off ends.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still = wait_status(&gw, "site", |_| true).await;
    assert_eq!(
        (still.state, still.next_attempt_unix),
        ("failing", Some(next))
    );
    assert_eq!(recorded(), format!("{second_url}\n"));
    assert_eq!(storage_files(&storage), expected_files(&["site"]));

    // 3. Back to a working directory: the back-off still holds the order,
    // "renew now" overrides it.
    set_directory(&gw, &first_url).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        served(websecure, &root, "dir.test").await.expect("served"),
        s2
    );
    gw.acme_renew_now("site").expect("known certificate");
    let s3 = wait_served(
        websecure,
        &root,
        "dir.test",
        Duration::from_secs(240),
        |s| s.serial != s2.serial,
    )
    .await;
    assert_eq!(s3.names, ["dir.test"]);
    wait_status(&gw, "site", |a| {
        a.state == "valid" && a.issued_by.as_deref() == Some(first_url.as_str())
    })
    .await;
    assert_eq!(recorded(), format!("{first_url}\n"));
    assert_eq!(storage_files(&storage), expected_files(&["site"]));
}

/// With 60-second certificates and `renew_before_days: 1` (longer than the
/// whole lifetime), renewal comes at half the lifetime (30 s), not on
/// every pass; the new serial is served to new connections while a
/// connection opened before keeps working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_inside_the_window_serves_a_new_serial_without_dropping_connections() {
    let Some(env) = pebble("renew", Some(60)).await else {
        return;
    };
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let (gw, websecure) = gateway(
        &env,
        &app,
        &["renew.test"],
        env.acme(&storage, json!([{"name": "site", "hosts": ["renew.test"]}])),
    )
    .await;
    wait_status(&gw, "site", |a| a.state == "valid").await;
    let root = env.root().await;
    let s1 = served(websecure, &root, "renew.test")
        .await
        .expect("served");
    // A connection opened before the renewal, kept busy (one request a
    // second, below the keep-alive timeout) until after it.
    let (mut held, presented) = tls_conn(websecure, &connector(&root), "renew.test").await;
    assert_eq!(describe(&presented), s1);
    let stop = Arc::new(AtomicBool::new(false));
    let busy = {
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut answered = 0usize;
            while !stop.load(Ordering::SeqCst) {
                let (code, body) = tls_get(&mut held, "renew.test", "/").await;
                assert_eq!((code, body.as_str()), (StatusCode::OK, "app"));
                answered += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            answered
        })
    };

    // Not renewed again at once (the window is longer than the lifetime).
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(
        served(websecure, &root, "renew.test")
            .await
            .expect("served"),
        s1,
        "renewed before half the lifetime"
    );
    let s2 = wait_served(
        websecure,
        &root,
        "renew.test",
        Duration::from_secs(60),
        |s| s.serial != s1.serial,
    )
    .await;
    assert_eq!(s2.names, ["renew.test"]);
    // The connection from before the renewal kept working through it.
    tokio::time::sleep(Duration::from_secs(3)).await;
    stop.store(true, Ordering::SeqCst);
    let answered = busy
        .await
        .expect("the old connection answered every request");
    assert!(answered >= 30, "{answered} requests on the old connection");
    // And the new certificate is not replaced again within seconds.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        served(websecure, &root, "renew.test")
            .await
            .expect("served"),
        s2
    );
    assert_eq!(storage_files(&storage), expected_files(&["site"]));
}

/// Three certificates ordered in one pass (two HTTP-01, one DNS-01 with a
/// slow hook), and "renew now" through the admin API while the DNS-01 order
/// is in flight: every name is served its own certificate, the queued
/// renewals happen after it, and storage holds exactly one key per
/// certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_orders_and_renew_now_keep_storage_consistent() {
    use bytes::Bytes;
    use ployrix_gateway::admin::{self, AdminToken};
    let Some(env) = pebble("concurrent", None).await else {
        return;
    };
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let hook = hook_server(env.dns_mgmt, "ployrix", "hook-secret").await;
    hook.delay_ms.store(1_500, Ordering::SeqCst);
    let password_file = env.dir.path().join("hook-password");
    std::fs::write(&password_file, "hook-secret\n").expect("password file");
    let mut acme = env.acme(
        &storage,
        json!([
            {"name": "a", "hosts": ["c1.test", "www.c1.test"]},
            {"name": "b", "hosts": ["c2.test"]},
            {"name": "w", "hosts": ["*.c3.test", "c3.test"], "challenge": "dns-01"}
        ]),
    );
    acme["dns_hook"] = json!({
        "endpoint": format!("http://{}/api/v1/internal/acme-dns", hook.addr),
        "username": "ployrix",
        "password_file": password_file,
        "propagation_seconds": 0
    });
    let (gw, websecure) = gateway(
        &env,
        &app,
        &["c1.test", "www.c1.test", "c2.test", "*.c3.test", "c3.test"],
        acme,
    )
    .await;
    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("admin listener");
    let admin_client = HttpClient::new(l.local_addr().expect("addr"));
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("token")),
    ));
    let auth = format!("Bearer {secret}");
    let renew = |name: &str, with_token: bool| {
        let (c, auth, path) = (
            admin_client.clone(),
            auth.clone(),
            format!("/acme/renew/{name}"),
        );
        async move {
            let headers: Vec<(&str, &str)> = if with_token {
                vec![("authorization", auth.as_str())]
            } else {
                vec![]
            };
            c.send("admin", http::Method::POST, &path, Bytes::new(), &headers)
                .await
        }
    };

    // Wait until the DNS-01 order is in flight (a and b are issued by then).
    assert!(
        eventually(Duration::from_secs(240), || hook
            .presents_started
            .load(Ordering::SeqCst)
            >= 1)
        .await,
        "the DNS-01 order started"
    );
    let root = env.root().await;
    let a1 = served(websecure, &root, "c1.test").await.expect("a");
    let b1 = served(websecure, &root, "c2.test").await.expect("b");
    let (code, body, _) = renew("a", true).await;
    assert_eq!(code, StatusCode::ACCEPTED, "{body}");
    let (code, body, _) = renew("w", true).await;
    assert_eq!(code, StatusCode::ACCEPTED, "{body}");
    assert_eq!(renew("w", false).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(renew("nope", true).await.0, StatusCode::NOT_FOUND);
    gw.acme_renew_now("w").expect("queued twice is once");

    let w1 = wait_served(
        websecure,
        &root,
        "c3.test",
        Duration::from_secs(240),
        |_| true,
    )
    .await;
    let a2 = wait_served(
        websecure,
        &root,
        "www.c1.test",
        Duration::from_secs(240),
        |s| s.serial != a1.serial,
    )
    .await;
    let w2 = wait_served(
        websecure,
        &root,
        "x.c3.test",
        Duration::from_secs(240),
        |s| s.serial != w1.serial,
    )
    .await;
    for name in ["a", "b", "w"] {
        wait_status(&gw, name, |s| s.state == "valid" && s.last_error.is_none()).await;
    }
    // Every name gets the certificate configured for it.
    let expect = [
        ("c1.test", &a2, vec!["c1.test", "www.c1.test"]),
        ("www.c1.test", &a2, vec!["c1.test", "www.c1.test"]),
        ("c2.test", &b1, vec!["c2.test"]),
        ("c3.test", &w2, vec!["*.c3.test", "c3.test"]),
        ("x.c3.test", &w2, vec!["*.c3.test", "c3.test"]),
    ];
    for (sni, want, names) in expect {
        let got = served(websecure, &root, sni).await.expect(sni);
        assert_eq!(&got, want, "{sni}");
        assert_eq!(got.names, names, "{sni}");
        assert_eq!(https_get(websecure, &root, sni, "/").await, "app");
    }
    // The queued "renew now" for w ran once, and b was not renewed: for
    // longer than another order of w would take (two records and two
    // clean-ups through the slow hook, 6 s), no further record is asked
    // for and the certificate stays.
    //
    // Two names are two records per order, so two orders ask for four,
    // unless the CA hands the second order an authorization that is
    // already valid, which needs no record. Pebble does that for one
    // order in a hundred per name even with PEBBLE_AUTHZREUSE=0 (it
    // reuses when `rand.Intn(100) > percent` is false, so on a roll of
    // 0), hence two to four.
    let presents = hook.presents_started.load(Ordering::SeqCst);
    assert!((2..=4).contains(&presents), "{presents}: {:?}", hook.calls);
    let until = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < until {
        assert_eq!(
            hook.presents_started.load(Ordering::SeqCst),
            presents,
            "another order of w started: {:?}",
            hook.calls
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(served(websecure, &root, "x.c3.test").await.expect("w"), w2);
    assert!(gw.snapshot().challenges.is_empty());
    assert_eq!(storage_files(&storage), expected_files(&["a", "b", "w"]));
}

/// Hostinger's DNS API v1 in miniature: zone `hs.test` with unrelated
/// records; `GET /api/dns/v1/zones/hs.test` lists the sets, `POST …/records`
/// appends a value, `DELETE` removes the value its filter names. TXT values
/// go to challtestsrv (all of a name's values, rewritten on each change).
/// Zone-wide calls (`PUT`, `reset`), deletes without a value and anything
/// else are counted as forbidden (the unrelated records can only change
/// through those); calls without the token as refused.
struct HsApi {
    addr: SocketAddr,
    /// (name, value) of the TXT values the gateway added and has not removed.
    txt: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    /// While set, a value is published to DNS wrong (the CA then rejects).
    corrupt: Arc<AtomicBool>,
    forbidden: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    posts: Arc<AtomicUsize>,
    deletes: Arc<AtomicUsize>,
}

async fn hostinger_server(dns_mgmt: SocketAddr) -> HsApi {
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let unrelated = json!([
        {"name": "@", "type": "A", "ttl": 300, "records": [{"content": "192.0.2.10", "is_disabled": false}]},
        {"name": "@", "type": "TXT", "ttl": 3600, "records": [{"content": "\"v=spf1 -all\"", "is_disabled": false}]},
        {"name": "_acme-challenge.other", "type": "TXT", "ttl": 300, "records": [{"content": "\"keep-me\"", "is_disabled": false}]}
    ]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let api = HsApi {
        addr: listener.local_addr().expect("addr"),
        txt: Arc::default(),
        corrupt: Arc::default(),
        forbidden: Arc::default(),
        refused: Arc::default(),
        posts: Arc::default(),
        deletes: Arc::default(),
    };
    let st = (
        api.txt.clone(),
        api.corrupt.clone(),
        api.forbidden.clone(),
        api.refused.clone(),
        api.posts.clone(),
        api.deletes.clone(),
    );
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (st, unrelated) = (st.clone(), unrelated.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let (st, unrelated) = (st.clone(), unrelated.clone());
                    async move {
                        let (txt, corrupt, forbidden, refused, posts, deletes) = st;
                        let ok = req
                            .headers()
                            .get("authorization")
                            .is_some_and(|v| v == "Bearer hs-secret");
                        let (method, path) = (req.method().clone(), req.uri().path().to_owned());
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        let v: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                        // The values at one name, as challtestsrv must serve them.
                        let publish = |name: String| {
                            let host = format!("{name}.hs.test.");
                            let values: Vec<String> = txt
                                .lock()
                                .expect("txt")
                                .iter()
                                .filter(|(n, _)| *n == name)
                                .map(|(_, x)| {
                                    if corrupt.load(Ordering::SeqCst) {
                                        format!("{x}-wrong")
                                    } else {
                                        x.clone()
                                    }
                                })
                                .collect();
                            async move {
                                challtestsrv(dns_mgmt, "/clear-txt", json!({"host": host})).await;
                                for x in values {
                                    challtestsrv(
                                        dns_mgmt,
                                        "/set-txt",
                                        json!({"host": host, "value": x}),
                                    )
                                    .await;
                                }
                            }
                        };
                        let (status, answer) = if !ok {
                            refused.fetch_add(1, Ordering::SeqCst);
                            (
                                401,
                                json!({"message": "Unauthenticated.", "correlation_id": "x"}),
                            )
                        } else if method == http::Method::GET && path == "/api/dns/v1/zones/hs.test"
                        {
                            let mut sets = unrelated.as_array().expect("sets").clone();
                            let mut names: Vec<String> = txt
                                .lock()
                                .expect("txt")
                                .iter()
                                .map(|(n, _)| n.clone())
                                .collect();
                            names.dedup();
                            for n in names {
                                let recs: Vec<serde_json::Value> = txt
                                    .lock()
                                    .expect("txt")
                                    .iter()
                                    .filter(|(m, _)| *m == n)
                                    .map(|(_, x)| json!({"content": format!("\"{x}\""), "is_disabled": false}))
                                    .collect();
                                sets.push(json!({"name": n, "type": "TXT", "ttl": 14400, "records": recs}));
                            }
                            (200, json!(sets))
                        } else if method == http::Method::GET
                            && path.starts_with("/api/dns/v1/zones/")
                        {
                            (404, json!({"message": "Not found"}))
                        } else if method == http::Method::POST
                            && path == "/api/dns/v1/zones/hs.test/records"
                            && v["type"] == "TXT"
                        {
                            posts.fetch_add(1, Ordering::SeqCst);
                            let name = v["name"].as_str().unwrap_or("").to_owned();
                            let value = v["content"].as_str().unwrap_or("").to_owned();
                            txt.lock().expect("txt").push((name.clone(), value));
                            publish(name).await;
                            (200, json!({"message": "Request accepted"}))
                        } else if method == http::Method::DELETE
                            && path == "/api/dns/v1/zones/hs.test"
                            && v["filters"][0]["content"].is_string()
                        {
                            deletes.fetch_add(1, Ordering::SeqCst);
                            let f = &v["filters"][0];
                            let name = f["name"].as_str().unwrap_or("").to_owned();
                            let value = f["content"].as_str().unwrap_or("").to_owned();
                            let found = {
                                let mut t = txt.lock().expect("txt");
                                let at = t.iter().position(|(n, x)| *n == name && *x == value);
                                if let Some(i) = at {
                                    t.remove(i);
                                }
                                at
                            };
                            if found.is_some() {
                                publish(name).await;
                                (200, json!({"message": "Request accepted"}))
                            } else {
                                (404, json!({"message": "Not found"}))
                            }
                        } else {
                            forbidden.fetch_add(1, Ordering::SeqCst);
                            (405, json!({"message": "not allowed in this test"}))
                        };
                        let mut resp =
                            http::Response::new(Full::new(bytes::Bytes::from(answer.to_string())));
                        *resp.status_mut() = http::StatusCode::from_u16(status).expect("status");
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    api
}

/// DNS-01 through the gateway's Hostinger client: one certificate for
/// `hs.test` and `*.hs.test` (two values at one name at once), served;
/// the challenge values removed and the zone's other records untouched;
/// a renewal whose DNS answer is wrong fails, keeps the served certificate
/// and cleans up; mended, "renew now" serves a new serial. No zone-wide
/// call is ever made.
#[tokio::test]
async fn hostinger_dns01_wildcard_issue_renew_recover_and_cleanup() {
    let Some(env) = pebble("hostinger", None).await else {
        return;
    };
    let root = env.root().await;
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let hs = hostinger_server(env.dns_mgmt).await;
    let token_file = env.dir.path().join("hostinger-token");
    std::fs::write(&token_file, "hs-secret\n").expect("token file");
    let mut acme = env.acme(
        &storage,
        json!([{"name": "hs", "hosts": ["*.hs.test", "hs.test"], "challenge": "dns-01"}]),
    );
    acme["dns_provider"] = json!({
        "provider": "hostinger",
        "api_token_file": token_file,
        "api_url": format!("http://{}", hs.addr),
        "propagation_seconds": 0
    });
    let (gw, websecure) = gateway(&env, &app, &["hs.test", "*.hs.test"], acme).await;

    wait_status(&gw, "hs", |a| a.state == "valid").await;
    let first = served(websecure, &root, "x.hs.test")
        .await
        .expect("wildcard");
    let mut names = first.names.clone();
    names.sort();
    assert_eq!(names, ["*.hs.test", "hs.test"]);
    assert_eq!(
        served(websecure, &root, "hs.test").await.expect("apex"),
        first
    );
    assert_eq!(https_get(websecure, &root, "x.hs.test", "/").await, "app");
    assert_eq!(hs.posts.load(Ordering::SeqCst), 2, "one value per name");
    assert_eq!(hs.deletes.load(Ordering::SeqCst), 2, "both removed");
    assert!(
        hs.txt.lock().expect("txt").is_empty(),
        "challenge values left"
    );

    // A renewal the CA rejects: the served certificate stays, the values go.
    hs.corrupt.store(true, Ordering::SeqCst);
    gw.acme_renew_now("hs").expect("known certificate");
    let failing = wait_status(&gw, "hs", |a| a.state == "failing").await;
    assert!(failing.last_error.is_some(), "{failing:?}");
    assert_eq!(
        served(websecure, &root, "x.hs.test").await.expect("kept"),
        first
    );
    assert!(
        hs.txt.lock().expect("txt").is_empty(),
        "cleaned after failure"
    );

    // Mended: renewed at once, a new serial for both names.
    hs.corrupt.store(false, Ordering::SeqCst);
    gw.acme_renew_now("hs").expect("known certificate");
    let renewed = wait_served(
        websecure,
        &root,
        "x.hs.test",
        Duration::from_secs(240),
        |s| s.serial != first.serial,
    )
    .await;
    let mut names = renewed.names.clone();
    names.sort();
    assert_eq!(names, ["*.hs.test", "hs.test"]);
    wait_status(&gw, "hs", |a| a.state == "valid").await;
    assert!(hs.txt.lock().expect("txt").is_empty());

    assert_eq!(
        hs.forbidden.load(Ordering::SeqCst),
        0,
        "zone-wide or unknown calls"
    );
    assert_eq!(hs.refused.load(Ordering::SeqCst), 0);
}

/// What a handshake that offers `alpn` for `sni` ends with: the protocol
/// agreed on, or the error.
async fn agreed(addr: SocketAddr, sni: &str, alpn: &[&str]) -> Result<Option<Vec<u8>>, String> {
    #[derive(Debug)]
    struct Any;
    impl rustls::client::danger::ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            ployrix_gateway::tls::provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(ployrix_gateway::tls::provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("server name");
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    Ok(tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec))
}

/// Only the HTTPS port is open: the CA is answered by the handshake there,
/// also on a name whose route asks for client certificates. Without an
/// order nobody gets anything for the CA's protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificates_are_issued_over_tls_alpn01_without_an_http_listener() {
    let Some(env) = pebble("alpn", None).await else {
        return;
    };
    let app = upstream("app").await;
    let storage = env.dir.path().join("acme");
    let ca = self_signed(env.dir.path(), "clients", &["clients.test"]);
    let ca = std::fs::read_to_string(&ca.cert_path).expect("ca");
    let doc = |certificates: serde_json::Value| {
        config(json!({
            "version": 1,
            "listeners": [{"name": "websecure", "address": format!("0.0.0.0:{}", env.tls_port), "protocol": "https"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
            "routes": [
                {"id": "r", "tenant": "t", "listeners": ["websecure"], "hosts": ["alpn-a.test", "www.alpn-a.test"],
                 "action": {"type": "forward", "upstream": "u"}},
                {"id": "m", "tenant": "t", "listeners": ["websecure"], "hosts": ["alpn-m.test"],
                 "middlewares": {"client_certificate": {"ca": ca}}, "action": {"type": "forward", "upstream": "u"}}
            ],
            "acme": env.acme(&storage, certificates)
        }))
    };
    let gw = Gateway::new(None);
    gw.apply(doc(json!([
        {"name": "site", "hosts": ["alpn-a.test", "www.alpn-a.test"], "challenge": "tls-alpn-01"},
        {"name": "mtls", "hosts": ["alpn-m.test"], "challenge": "tls-alpn-01"}
    ])))
    .await
    .expect("apply");
    for name in ["site", "mtls"] {
        let s = wait_status(&gw, name, |s| s.state != "pending").await;
        assert_eq!(s.state, "valid", "{s:?}");
    }
    assert!(
        gw.snapshot().challenges.is_empty(),
        "the answers are gone after issuance"
    );
    let websecure: SocketAddr = ([127, 0, 0, 1], env.tls_port).into();
    let root = env.root().await;
    let site = served(websecure, &root, "www.alpn-a.test")
        .await
        .expect("site");
    assert_eq!(site.names, ["alpn-a.test", "www.alpn-a.test"]);
    assert_eq!(https_get(websecure, &root, "alpn-a.test", "/").await, "app");
    // The CA's protocol alone: no order, no answer, for any name.
    for name in ["alpn-a.test", "alpn-m.test", "unknown.test"] {
        let got = agreed(websecure, name, &["acme-tls/1"]).await;
        assert!(got.is_err(), "{name}: {got:?}");
    }
    // Beside others it is not the CA's, and a client's own is preferred.
    assert_eq!(
        agreed(websecure, "alpn-a.test", &["acme-tls/1", "http/1.1"]).await,
        Ok(Some(b"http/1.1".to_vec()))
    );
    assert_eq!(storage_files(&storage), expected_files(&["mtls", "site"]));
}

/// The TLS port is a tcp listener: a name with an order of this gateway is
/// validated here, another one is its target's to answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_alpn01_is_answered_on_a_tcp_listener() {
    let Some(env) = pebble("alpntcp", None).await else {
        return;
    };
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let target = echo.local_addr().expect("addr");
    // Counts the connections passed on to it and says nothing.
    let passed = Arc::new(AtomicUsize::new(0));
    let count = passed.clone();
    tokio::spawn(async move {
        while echo.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let storage = env.dir.path().join("acme");
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "tls", "address": format!("0.0.0.0:{}", env.tls_port), "protocol": "tcp"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "tcp_routes": [
            {"id": "here", "tenant": "t", "listeners": ["tls"], "sni": ["db.alpn.test"], "tls": {}, "upstream": "u"},
            {"id": "there", "tenant": "t", "listeners": ["tls"], "sni": ["own.alpn.test"], "upstream": "u"}
        ],
        "acme": env.acme(&storage, json!([{"name": "db", "hosts": ["db.alpn.test"], "challenge": "tls-alpn-01"}]))
    })))
    .await
    .expect("apply");
    let s = wait_status(&gw, "db", |s| s.state != "pending").await;
    assert_eq!(s.state, "valid", "{s:?}");
    assert_eq!(
        passed.load(Ordering::SeqCst),
        0,
        "no validation reached the target"
    );
    let addr: SocketAddr = ([127, 0, 0, 1], env.tls_port).into();
    let root = env.root().await;
    let db = served(addr, &root, "db.alpn.test").await.expect("db");
    assert_eq!(db.names, ["db.alpn.test"]);
    // (Once TLS is there its target is, too.)
    let reached = |n| {
        let passed = passed.clone();
        eventually(Duration::from_secs(10), move || {
            passed.load(Ordering::SeqCst) == n
        })
    };
    assert!(reached(1).await);
    assert!(
        agreed(addr, "own.alpn.test", &["acme-tls/1"])
            .await
            .is_err(),
        "the target hangs up"
    );
    assert!(reached(2).await);
}
