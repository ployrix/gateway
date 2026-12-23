//! The Docker label provider against a real Docker daemon: containers that
//! opt in are routed (Compose replicas share the traffic), bad labels and a
//! host taken by an older container are refused and reported, a stopped
//! container's host goes to the next claimant, and containers without the
//! run's constraint label are never looked at.
//!
//! Needs Docker (DOCKER_HOST or /var/run/docker.sock) and `nginx:alpine`;
//! skipped with a note when Docker is not reachable. Every resource carries
//! `ployrix.test.run=<run id>` and is removed by name at the end.

#![cfg(feature = "docker")]

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use ployrix_gateway::docker::{client, merge, provider};
use serde_json::json;
use std::process::Command;
use std::time::Duration;

const IMAGE: &str = "nginx:alpine";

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

/// `docker` beside the runtime. On a busy host a command can outlast the
/// gateway's idle limit (10 s); a blocked runtime would hide the closed
/// connection from the test's client, which would then send on it.
async fn docker_beside(args: &[&str]) -> Result<String, String> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        docker(&args.iter().map(String::as_str).collect::<Vec<_>>())
    })
    .await
    .expect("docker task")
}

struct Cleanup {
    containers: Vec<String>,
    network: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = docker(&["rm", "-f", c]);
        }
        let _ = docker(&["network", "rm", &self.network]);
    }
}

fn socket() -> String {
    match std::env::var("DOCKER_HOST") {
        Ok(h) if h.starts_with("unix://") => h,
        _ => "unix:///var/run/docker.sock".into(),
    }
}

/// Starts nginx answering `body`, with the run's label and `labels`.
fn start(run: &str, net: &str, name: &str, body: &str, labels: &[(&str, &str)]) {
    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        net.into(),
        "--label".into(),
        format!("ployrix.test.run={run}"),
    ];
    for (k, v) in labels {
        args.push("--label".into());
        args.push(format!("{k}={v}"));
    }
    args.extend([
        IMAGE.into(),
        "sh".into(),
        "-c".into(),
        format!("echo {body} > /usr/share/nginx/html/index.html && exec nginx -g 'daemon off;'"),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    docker(&refs).expect("start a container");
}

async fn body(client: &HttpClient, host: &str) -> (StatusCode, String) {
    let (code, body, _) = client.get(host, "/").await;
    (code, body.trim().to_owned())
}

#[tokio::test]
async fn labelled_containers_are_routed_and_conflicts_reported() {
    if docker(&["version", "--format", "{{.Server.Version}}"]).is_err() {
        eprintln!("skipped: Docker is not reachable");
        return;
    }
    if docker(&["image", "inspect", IMAGE]).is_err() && docker(&["pull", IMAGE]).is_err() {
        eprintln!("skipped: {IMAGE} is not available");
        return;
    }
    let run = format!("pgwdock{}{}", std::process::id(), rand_suffix());
    let net = format!("{run}-net");
    let names: Vec<String> = ["a", "b1", "b2", "bad", "late", "plain", "other"]
        .iter()
        .map(|n| format!("{run}-{n}"))
        .collect();
    let _cleanup = Cleanup {
        containers: names.clone(),
        network: net.clone(),
    };
    docker(&[
        "network",
        "create",
        "--label",
        &format!("ployrix.test.run={run}"),
        &net,
    ])
    .expect("network");
    let on = |k: &'static str, v: &'static str| (k, v);
    start(
        &run,
        &net,
        &names[0],
        "a",
        &[
            on("ployrix.gateway.enable", "true"),
            on("ployrix.gateway.hosts", "a.lan"),
        ],
    );
    let replica = [
        on("ployrix.gateway.enable", "true"),
        on("ployrix.gateway.hosts", "b.lan"),
        on("com.docker.compose.project", "pgwtest"),
        on("com.docker.compose.service", "web"),
    ];
    start(&run, &net, &names[1], "b1", &replica);
    start(&run, &net, &names[2], "b2", &replica);
    start(
        &run,
        &net,
        &names[3],
        "bad",
        &[
            on("ployrix.gateway.enable", "true"),
            on("ployrix.gateway.hosts", "bad.lan"),
            on("ployrix.gateway.port", "http"),
        ],
    );
    // Created a second later: older containers win its host.
    std::thread::sleep(Duration::from_millis(1100));
    start(
        &run,
        &net,
        &names[4],
        "late",
        &[
            on("ployrix.gateway.enable", "true"),
            on("ployrix.gateway.hosts", "a.lan"),
        ],
    );
    start(
        &run,
        &net,
        &names[5],
        "plain",
        &[on("ployrix.gateway.hosts", "plain.lan")],
    );

    let web = free_port();
    let base = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}]
    });
    let gw = Gateway::new(None);
    gw.apply(config(base.clone())).await.expect("base");
    let (_tx, rx) = tokio::sync::watch::channel(base);
    let state = TempDir::new("docker-provider");
    let endpoint = client::endpoint(&socket(), &client::TlsFiles::default()).expect("endpoint");
    let task = tokio::spawn(provider::run(
        provider::Provider {
            endpoint,
            settings: merge::Settings {
                network: Some(net.clone()),
                constraints: vec![("ployrix.test.run".into(), run.clone())],
                bind: "127.0.0.1".parse().unwrap(),
                acme_directory: "https://acme.invalid/directory".into(),
                acme_email: None,
                acme_ca_bundle: None,
                state_dir: state.path().to_path_buf(),
                allow_hosts: Vec::new(),
            },
            base: rx,
            stored_base: None,
            stored_left_out: Vec::new(),
            swarm: false,
            catalog: None,
        },
        gw.clone(),
    ));

    let client = HttpClient::new(web);
    let mut ok = false;
    for _ in 0..100 {
        if body(&client, "a.lan").await == (StatusCode::OK, "a".into()) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ok, "a.lan never routed: {}", gw.provider_reports());

    // (One that was slow to answer the first time is passed over for some
    // seconds, so a few requests in a row may go to the other.)
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..300 {
        let (code, b) = body(&client, "b.lan").await;
        assert_eq!(code, StatusCode::OK);
        seen.insert(b);
        if seen.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["b1", "b2"],
        "replicas share b.lan"
    );
    assert_eq!(
        body(&client, "plain.lan").await.0,
        StatusCode::NOT_FOUND,
        "a container without enable=true is not routed"
    );
    assert_eq!(body(&client, "bad.lan").await.0, StatusCode::NOT_FOUND);

    let report = gw.provider_reports();
    let containers = report["docker"]["containers"]
        .as_array()
        .expect("report")
        .clone();
    let find = |n: &str| {
        containers
            .iter()
            .find(|c| c["container"] == format!("{run}-{n}"))
            .cloned()
            .unwrap_or_else(|| panic!("{n} not in {report}"))
    };
    assert_eq!(report["docker"]["connected"], true);
    assert_eq!(find("bad")["state"], "refused");
    // Discovery: every container of the run (the provider's scope), none
    // other; names, Compose, networks and opt-in only, no other label.
    let seen = report["docker"]["discovered"]
        .as_array()
        .expect("discovered")
        .clone();
    let mut seen_names: Vec<String> = seen
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect();
    seen_names.sort();
    let mut want: Vec<String> = names[..6].to_vec();
    want.sort();
    assert_eq!(seen_names, want, "{report}");
    let entry = |n: &str| {
        seen.iter()
            .find(|c| c["name"] == format!("{run}-{n}"))
            .cloned()
            .expect("entry")
    };
    assert_eq!(entry("plain")["opted_in"], false);
    assert!(
        entry("plain").get("state").is_none(),
        "an unlabelled container is never routed"
    );
    assert_eq!(entry("b1")["compose_project"], "pgwtest");
    assert_eq!(entry("a")["state"], "routed");
    assert!(entry("a")["networks"][&net].is_string(), "{}", entry("a"));
    let text = serde_json::to_string(&seen).unwrap();
    assert!(
        !text.contains("plain.lan") && !text.contains("ployrix.test.run"),
        "{text}"
    );
    assert!(
        find("bad")["reason"]
            .as_str()
            .unwrap()
            .contains("ployrix.gateway.port")
    );
    assert_eq!(find("late")["state"], "refused");
    assert_eq!(find("a")["state"], "routed");
    assert!(
        containers
            .iter()
            .all(|c| c["container"] != format!("{run}-plain"))
    );

    // A container of another run (no constraint label) never claims a host.
    docker_beside(&[
        "run",
        "-d",
        "--name",
        &names[6],
        "--network",
        &net,
        "--label",
        "ployrix.gateway.enable=true",
        "--label",
        "ployrix.gateway.hosts=other.lan",
        IMAGE,
    ])
    .await
    .expect("other");

    // The older container stops: its host goes to the next claimant.
    docker_beside(&["stop", "-t", "1", &names[0]])
        .await
        .expect("stop a");
    let mut took_over = false;
    for _ in 0..100 {
        if body(&client, "a.lan").await == (StatusCode::OK, "late".into()) {
            took_over = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        took_over,
        "a.lan did not move to the remaining container: {}",
        gw.provider_reports()
    );
    assert_eq!(
        body(&client, "other.lan").await.0,
        StatusCode::NOT_FOUND,
        "the constraint keeps other containers out"
    );
    task.abort();
}

/// The same through `tcp://`: a socat container forwards a TCP port to the
/// Docker socket, as a socket proxy would.
#[tokio::test]
async fn a_tcp_endpoint_is_read_like_the_socket() {
    if docker(&["version", "--format", "{{.Server.Version}}"]).is_err()
        || docker(&["image", "inspect", "alpine/socat"]).is_err()
        || docker(&["image", "inspect", IMAGE]).is_err()
    {
        eprintln!("skipped: Docker, alpine/socat or {IMAGE} is not available");
        return;
    }
    let run = format!("pgwtcp{}{}", std::process::id(), rand_suffix());
    let net = format!("{run}-net");
    let (proxy, app) = (format!("{run}-proxy"), format!("{run}-app"));
    let _cleanup = Cleanup {
        containers: vec![proxy.clone(), app.clone()],
        network: net.clone(),
    };
    docker(&[
        "network",
        "create",
        "--label",
        &format!("ployrix.test.run={run}"),
        &net,
    ])
    .expect("network");
    docker(&[
        "run",
        "-d",
        "--name",
        &proxy,
        "--network",
        &net,
        "--label",
        &format!("ployrix.test.run={run}"),
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
        "alpine/socat",
        "tcp-listen:2375,fork,reuseaddr",
        "unix-connect:/var/run/docker.sock",
    ])
    .expect("socat");
    start(
        &run,
        &net,
        &app,
        "tcp",
        &[
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "tcp.lan"),
        ],
    );
    let ip = docker(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}"),
        &proxy,
    ])
    .expect("socat address");

    let web = free_port();
    let base = json!({"version": 1, "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}]});
    let gw = Gateway::new(None);
    gw.apply(config(base.clone())).await.expect("base");
    let (_tx, rx) = tokio::sync::watch::channel(base);
    let state = TempDir::new("docker-tcp");
    let endpoint = client::endpoint(&format!("tcp://{ip}:2375"), &client::TlsFiles::default())
        .expect("endpoint");
    let task = tokio::spawn(provider::run(
        provider::Provider {
            endpoint,
            settings: merge::Settings {
                network: Some(net.clone()),
                constraints: vec![("ployrix.test.run".into(), run.clone())],
                bind: "127.0.0.1".parse().unwrap(),
                acme_directory: "https://acme.invalid/directory".into(),
                acme_email: None,
                acme_ca_bundle: None,
                state_dir: state.path().to_path_buf(),
                allow_hosts: Vec::new(),
            },
            base: rx,
            stored_base: None,
            stored_left_out: Vec::new(),
            swarm: false,
            catalog: None,
        },
        gw.clone(),
    ));
    let client = HttpClient::new(web);
    let mut ok = false;
    for _ in 0..100 {
        if body(&client, "tcp.lan").await == (StatusCode::OK, "tcp".into()) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ok, "tcp.lan never routed: {}", gw.provider_reports());
    assert!(
        gw.provider_reports()["docker"]["endpoint"]
            .as_str()
            .unwrap()
            .starts_with("tcp://")
    );
    task.abort();
}

fn rand_suffix() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() % 100_000)
        .unwrap_or(0)
}
