//! `apply-request` on a temporary root: the panel's host requests are
//! carried out only when they are well formed, and a staged release only
//! when it is signed by the installation's key, newer, and intact.

use base64::Engine;
use ployrix_gateway_admin::gateway::GatewayApi;
use ployrix_gateway_admin::host::{
    self, Catalog, Docker, Envelope, Request, Sources, Status, UpdateSource,
};
use ployrix_gateway_admin::release;
use ployrix_gateway_installer::apply::{self, Health, LeftOut, Live};
use ployrix_gateway_installer::plan::{self, Answers, Manifest, Mode};
use ployrix_gateway_installer::requests::{apply_request, set_sources};
use ployrix_gateway_installer::sys::{Host, Output, Runner, System};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-requests-{tag}-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

fn host(root: &Path) -> Host {
    Host {
        root: root.to_path_buf(),
        runner: Box::new(System),
        live: false,
    }
}

fn keypair() -> (Ed25519KeyPair, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("key");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
    let public = B64.encode(kp.public_key().as_ref());
    (kp, public)
}

/// An installed panel (record and binaries) at release `version`.
fn installed(root: &Path, version: &str, public: &str) {
    let h = host(root);
    let a = Answers {
        mode: Mode::Panel,
        hostname: "gw1".into(),
        admin_email: "owner@example.test".into(),
        update: Some(UpdateSource {
            url: "https://releases.example.test/gateway/".into(),
            public_key: public.into(),
        }),
        ..Answers::default()
    };
    for (p, d) in [
        (plan::BIN_GATEWAY, "\x7fELF gateway old"),
        (plan::BIN_ADMIN, "\x7fELF admin old"),
        (plan::BIN_INSTALLER, "\x7fELF installer old"),
    ] {
        let f = h.path(p);
        std::fs::create_dir_all(f.parent().expect("dir")).expect("dir");
        std::fs::write(f, d).expect("bin");
    }
    let unit = h.path(plan::UNIT_GATEWAY);
    std::fs::create_dir_all(unit.parent().expect("dir")).expect("dir");
    std::fs::write(&unit, plan::gateway_unit(&a)).expect("unit");
    let m = Manifest {
        format: 1,
        installer_version: version.into(),
        installed_at: 0,
        answers: a,
        files: Vec::new(),
        units: vec!["ployrix-gateway.service".into()],
        users_created: Vec::new(),
        user_ids: Default::default(),
        release_version: Some(version.into()),
        extra_units: vec![plan::HOST_PATH_UNIT.into()],
        release_version_unknown: false,
        sites_dir_created: false,
        kept_database: None,
    };
    let rec = h.path(plan::MANIFEST);
    std::fs::create_dir_all(rec.parent().expect("dir")).expect("dir");
    std::fs::write(rec, serde_json::to_vec_pretty(&m).expect("json")).expect("record");
    std::fs::create_dir_all(h.path(plan::HOST_DIR)).expect("host dir");
}

/// Stages a release signed by `kp` the way the panel does.
fn stage(root: &Path, kp: &Ed25519KeyPair, version: &str) -> PathBuf {
    let dir = host(root).path(plan::HOST_DIR).join(host::STAGING_DIR);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("staging");
    let arch = release::arch();
    let mut assets = serde_json::Map::new();
    for part in release::PARTS {
        let file = format!("ployrix-{part}-linux-{arch}");
        let data = format!("\x7fELF {part} {version}");
        assets.insert(
            format!("{part}-linux-{arch}"),
            serde_json::json!({
                "url": format!("https://releases.example.test/gateway/{file}"),
                "sha256": ployrix_security::sha256_hex(data.as_bytes()),
            }),
        );
        std::fs::write(dir.join(&file), data).expect("file");
    }
    let m = serde_json::to_vec_pretty(&serde_json::json!({
        "product": "ployrix-gateway", "version": version, "assets": assets,
    }))
    .expect("json");
    std::fs::write(
        dir.join(release::SIGNATURE),
        B64.encode(kp.sign(&m).as_ref()),
    )
    .expect("sig");
    std::fs::write(dir.join(release::MANIFEST), m).expect("manifest");
    dir
}

fn request(root: &Path, r: Request) {
    let e = Envelope {
        id: "0123456789abcdef0123456789abcdef".into(),
        requested_by: "owner@example.test".into(),
        requested_at: 1,
        request: r,
    };
    std::fs::write(
        host(root).path(plan::HOST_DIR).join(host::REQUEST_FILE),
        serde_json::to_vec(&e).expect("json"),
    )
    .expect("request");
}

fn status(root: &Path) -> Status {
    serde_json::from_slice(&std::fs::read(host(root).path(plan::HOST_STATUS)).expect("status"))
        .expect("status json")
}

fn record(root: &Path) -> Manifest {
    apply::read_manifest(&host(root))
        .expect("read")
        .expect("record")
}

fn gateway_bin(root: &Path) -> String {
    String::from_utf8(std::fs::read(host(root).path(plan::BIN_GATEWAY)).expect("bin"))
        .expect("utf8")
}

#[tokio::test]
async fn a_signed_newer_release_is_installed_from_roots_own_copy() {
    let root = tmp("ok");
    let (kp, public) = keypair();
    installed(&root, "0.1.0", &public);
    stage(&root, &kp, "0.2.0");
    request(
        &root,
        Request::Upgrade {
            version: "0.2.0".into(),
        },
    );
    let h = host(&root);
    let done = apply_request(&h, &Live).await.expect("applied");
    assert!(done.expect("a request").contains("0.2.0"));
    assert_eq!(gateway_bin(&root), "\x7fELF gateway 0.2.0");
    let installer = std::fs::read(h.path(plan::BIN_INSTALLER)).expect("installer");
    assert_eq!(installer, b"\x7fELF gateway-installer 0.2.0");
    assert_eq!(record(&root).release_version.as_deref(), Some("0.2.0"));
    assert!(matches!(status(&root), Status::Done { ok: true, .. }));
    // The request is consumed, the staging and work copies are gone.
    assert!(!h.path(plan::HOST_DIR).join(host::REQUEST_FILE).exists());
    assert!(!h.path(plan::HOST_DIR).join(host::STAGING_DIR).exists());
    assert!(!h.path(plan::HOST_WORK).exists());
    // Nothing pending: nothing happens.
    assert!(apply_request(&h, &Live).await.expect("idle").is_none());
}

#[tokio::test]
async fn unsigned_old_or_tampered_releases_change_nothing() {
    let (kp, public) = keypair();
    let (other, _) = keypair();
    let arch = release::arch();
    type Spoil = Box<dyn Fn(&Path)>;
    let cases: Vec<(&str, &str, Spoil)> = vec![
        ("other key", "0.2.0", Box::new(|_: &Path| {})),
        ("downgrade", "0.0.9", Box::new(|_: &Path| {})),
        ("same version", "0.1.0", Box::new(|_: &Path| {})),
        (
            "changed binary",
            "0.2.0",
            Box::new(move |d: &Path| {
                std::fs::write(
                    d.join(format!("ployrix-gateway-linux-{arch}")),
                    "\x7fELF evil",
                )
                .expect("spoil");
            }),
        ),
        (
            "missing installer",
            "0.2.0",
            Box::new(move |d: &Path| {
                std::fs::remove_file(d.join(format!("ployrix-gateway-installer-linux-{arch}")))
                    .expect("spoil");
            }),
        ),
    ];
    for (what, version, spoil) in cases {
        let root = tmp("bad");
        installed(&root, "0.1.0", &public);
        let signer = if what == "other key" { &other } else { &kp };
        let dir = stage(&root, signer, version);
        spoil(&dir);
        request(
            &root,
            Request::Upgrade {
                version: version.into(),
            },
        );
        let r = apply_request(&host(&root), &Live).await;
        assert!(r.is_err(), "{what}: {r:?}");
        assert_eq!(gateway_bin(&root), "\x7fELF gateway old", "{what}");
        assert_eq!(
            record(&root).release_version.as_deref(),
            Some("0.1.0"),
            "{what}"
        );
        assert!(
            matches!(status(&root), Status::Done { ok: false, .. }),
            "{what}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn links_planted_by_the_panel_are_not_followed() {
    let (kp, public) = keypair();
    // A staging directory that is a link to elsewhere.
    let root = tmp("link-dir");
    installed(&root, "0.1.0", &public);
    let real = stage(&root, &kp, "0.2.0");
    let elsewhere = tmp("elsewhere");
    std::fs::rename(&real, elsewhere.join("s")).expect("move");
    std::os::unix::fs::symlink(elsewhere.join("s"), &real).expect("link");
    request(
        &root,
        Request::Upgrade {
            version: "0.2.0".into(),
        },
    );
    assert!(apply_request(&host(&root), &Live).await.is_err());
    assert_eq!(gateway_bin(&root), "\x7fELF gateway old");

    // A request file that is a link (to a file root can read).
    let root = tmp("link-req");
    installed(&root, "0.1.0", &public);
    let target = tmp("target").join("secret");
    std::fs::write(&target, "{}").expect("target");
    std::os::unix::fs::symlink(
        &target,
        host(&root).path(plan::HOST_DIR).join(host::REQUEST_FILE),
    )
    .expect("link");
    assert!(apply_request(&host(&root), &Live).await.is_err());
    // The link is gone (the path unit must not fire again), the target
    // is untouched.
    let req = host(&root).path(plan::HOST_DIR).join(host::REQUEST_FILE);
    assert!(std::fs::symlink_metadata(&req).is_err());
    assert_eq!(std::fs::read(&target).expect("target"), b"{}");
}

/// A FIFO or a directory where the request belongs neither hangs nor
/// stops the root service: refused and removed.
#[cfg(unix)]
#[tokio::test]
async fn a_fifo_or_directory_request_is_refused_and_removed() {
    let (_, public) = keypair();
    for kind in ["fifo", "dir"] {
        let root = tmp(kind);
        installed(&root, "0.1.0", &public);
        let f = host(&root).path(plan::HOST_DIR).join(host::REQUEST_FILE);
        if kind == "fifo" {
            let ok = std::process::Command::new("mkfifo")
                .arg(&f)
                .status()
                .expect("mkfifo")
                .success();
            assert!(ok);
        } else {
            std::fs::create_dir_all(f.join("x")).expect("dir");
        }
        // Were the open to wait for a writer, this thread becomes one after
        // 10 s, so the test fails instead of hanging.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let done = Arc::new(AtomicBool::new(false));
        let rescued = Arc::new(AtomicBool::new(false));
        let rescuer = {
            let (done, rescued, f) = (done.clone(), rescued.clone(), f.clone());
            std::thread::spawn(move || {
                for _ in 0..100 {
                    if done.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                rescued.store(true, Ordering::SeqCst);
                let _ = std::fs::OpenOptions::new().write(true).open(&f);
            })
        };
        let r = apply_request(&host(&root), &Live).await;
        done.store(true, Ordering::SeqCst);
        rescuer.join().expect("rescuer");
        assert!(
            !rescued.load(Ordering::SeqCst),
            "the request open waited on a FIFO"
        );
        assert!(r.is_err(), "{kind}");
        assert!(std::fs::symlink_metadata(&f).is_err(), "{kind} consumed");
    }
}

#[tokio::test]
async fn malformed_and_oversized_requests_are_refused() {
    let (_, public) = keypair();
    for body in [
        br#"{"id":"0123456789abcdef0123456789abcdef","requested_by":"o","requested_at":1,"request":{"action":"exec","cmd":"id"}}"#.to_vec(),
        br#"not json"#.to_vec(),
        vec![b' '; (host::MAX_REQUEST + 1) as usize],
    ] {
        let root = tmp("malformed");
        installed(&root, "0.1.0", &public);
        let f = host(&root).path(plan::HOST_DIR).join(host::REQUEST_FILE);
        std::fs::write(&f, &body).expect("request");
        assert!(apply_request(&host(&root), &Live).await.is_err());
        assert!(matches!(status(&root), Status::Done { ok: false, .. }));
        assert!(!f.exists(), "a refused request is consumed");
    }
}

/// systemd starts a service five times in ten seconds and then no more until
/// `reset-failed`, also when somebody asked for each of the starts.
#[derive(Clone, Default)]
struct StartLimit(Arc<Mutex<BTreeMap<String, u32>>>);

impl Runner for StartLimit {
    fn run(&self, _: &str, args: &[&str]) -> Output {
        let mut starts = self.0.lock().expect("lock");
        let mut ok = true;
        match args {
            ["reset-failed", unit] => {
                starts.remove(*unit);
            }
            ["restart", unit] => {
                let n = starts.entry((*unit).to_owned()).or_default();
                *n += 1;
                ok = *n <= 5;
            }
            _ => {}
        }
        Output {
            ok,
            ..Output::default()
        }
    }
}

/// A refused start leaves the service stopped: with one restart too many the
/// sites would be down.
#[tokio::test]
async fn systemd_refuses_no_restart_that_was_asked_for() {
    let (_, public) = keypair();
    let root = tmp("restarts");
    installed(&root, env!("CARGO_PKG_VERSION"), &public);
    let server = Host {
        runner: Box::new(StartLimit::default()),
        live: true,
        ..host(&root)
    };
    let (healthy, _) = Systemd::server(&root, || {});
    for _ in 0..6 {
        request(&root, Request::RestartGateway);
        let done = apply_request(&server, &healthy).await;
        done.expect("restarted by the panel");
    }
    let mut m = record(&root);
    m.answers.mode = Mode::Headless;
    let text = serde_json::to_vec(&m).expect("json");
    std::fs::write(server.path(plan::MANIFEST), text).expect("record");
    for _ in 0..6 {
        let done = apply::repair(&server, &healthy, &mut |_| {}).await;
        done.expect("repaired");
    }
}

#[tokio::test]
async fn route_sources_rewrite_the_gateway_unit() {
    let (_, public) = keypair();
    let root = tmp("sources");
    installed(&root, "0.1.0", &public);
    let docker = Sources::Docker(Docker {
        endpoint: "unix:///var/run/docker.sock".into(),
        swarm: true,
        network: Some("web".into()),
        constraints: vec!["ployrix.expose=true".into()],
        allow_hosts: vec![],
        tls_ca: None,
        tls_cert: None,
        tls_key: None,
    });
    // The panel never turns Docker labels on (the docker group is root).
    request(
        &root,
        Request::Sources {
            sources: docker.clone(),
        },
    );
    let e = apply_request(&host(&root), &Live).await.unwrap_err();
    assert!(e.contains("sudo ployrix-gateway-installer sources"), "{e}");
    let unit = std::fs::read_to_string(host(&root).path(plan::UNIT_GATEWAY)).expect("unit");
    assert!(!unit.contains("docker"), "{unit}");
    // Root does, with the installer.
    set_sources(&host(&root), &docker, false, &Live, &mut |_| {})
        .await
        .expect("root");
    let unit = std::fs::read_to_string(host(&root).path(plan::UNIT_GATEWAY)).expect("unit");
    assert!(
        unit.contains("--docker unix:///var/run/docker.sock"),
        "{unit}"
    );
    assert!(unit.contains("--docker-network web"));
    assert!(unit.contains("--docker-swarm"));
    assert!(unit.contains("SupplementaryGroups=docker"), "{unit}");
    assert_eq!(record(&root).answers.sources, docker);

    // The panel may tune that engine, never point it elsewhere.
    let Sources::Docker(mut tuned) = docker.clone() else {
        unreachable!()
    };
    tuned.network = Some("edge".into());
    request(
        &root,
        Request::Sources {
            sources: Sources::Docker(tuned.clone()),
        },
    );
    apply_request(&host(&root), &Live).await.expect("tuned");
    tuned.endpoint = "tcp://203.0.113.9:2375".into();
    request(
        &root,
        Request::Sources {
            sources: Sources::Docker(tuned),
        },
    );
    assert!(apply_request(&host(&root), &Live).await.is_err());
    // A catalog token from another secret file is refused.
    request(
        &root,
        Request::Sources {
            sources: Sources::Consul(Catalog {
                url: "http://203.0.113.9:80".into(),
                token_file: Some("/etc/ployrix-gateway/admin-token".into()),
                tls_ca: None,
            }),
        },
    );
    assert!(apply_request(&host(&root), &Live).await.is_err());
    let unit = std::fs::read_to_string(host(&root).path(plan::UNIT_GATEWAY)).expect("unit");
    assert!(unit.contains("--docker-network edge"), "{unit}");

    // Back to none: the flags and the group go.
    request(
        &root,
        Request::Sources {
            sources: Sources::None,
        },
    );
    apply_request(&host(&root), &Live).await.expect("applied");
    let unit = std::fs::read_to_string(host(&root).path(plan::UNIT_GATEWAY)).expect("unit");
    assert!(
        !unit.contains("--docker") && !unit.contains("docker"),
        "{unit}"
    );
}

/// A server whose systemd goes on with the unit it has read until it is
/// told to read again, and does not start one that has crashed too often.
/// Its gateway has no Docker provider.
#[derive(Clone)]
struct Systemd {
    root: PathBuf,
    gateway: Arc<Mutex<Unit>>,
    /// Called at each start of the gateway.
    on_restart: fn(),
}

impl Systemd {
    /// The server under `root` with this systemd.
    fn server(root: &Path, on_restart: fn()) -> (Self, Host) {
        let systemd = Self {
            root: root.to_path_buf(),
            gateway: Arc::default(),
            on_restart,
        };
        let server = Host {
            runner: Box::new(systemd.clone()),
            live: true,
            ..host(root)
        };
        (systemd, server)
    }
}

/// Route sources that the gateway of [`Systemd`] does not start with.
fn local_docker() -> Sources {
    Sources::Docker(Docker {
        endpoint: "unix:///var/run/docker.sock".into(),
        swarm: false,
        network: None,
        constraints: Vec::new(),
        allow_hosts: Vec::new(),
        tls_ca: None,
        tls_cert: None,
        tls_key: None,
    })
}

#[derive(Default)]
struct Unit {
    /// As it was read, and as it was started.
    read: String,
    started: String,
    crashed: bool,
}

impl Runner for Systemd {
    fn run(&self, _: &str, args: &[&str]) -> Output {
        let mut unit = self.gateway.lock().expect("lock");
        let mut ok = true;
        match args {
            ["daemon-reload"] => {
                let file = host(&self.root).path(plan::UNIT_GATEWAY);
                unit.read = std::fs::read_to_string(file).expect("unit");
            }
            ["reset-failed", "ployrix-gateway.service"] => unit.crashed = false,
            ["restart", "ployrix-gateway.service"] if unit.crashed => ok = false,
            ["restart", "ployrix-gateway.service"] => {
                unit.started = unit.read.clone();
                unit.crashed = unit.started.contains("--docker");
                (self.on_restart)();
            }
            _ => {}
        }
        Output {
            ok,
            ..Output::default()
        }
    }
}

impl Health for Systemd {
    async fn gateway(&self, _: &GatewayApi) -> Result<(), String> {
        if self.gateway.lock().expect("lock").crashed {
            return Err("this build has no Docker provider".into());
        }
        Ok(())
    }
    async fn gateway_configured(&self, _: &GatewayApi, _: u32) -> Result<(), String> {
        Ok(())
    }
    async fn gateway_left_out(&self, _: &GatewayApi) -> Result<LeftOut, String> {
        Ok(LeftOut::default())
    }
    async fn panel_route(&self, _: &GatewayApi) -> Result<(), String> {
        Ok(())
    }
    async fn http(&self, _: u16, _: &str) -> Result<(), String> {
        Ok(())
    }
    async fn socket(&self, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// A gateway that does not start with new route sources runs with those of
/// before again: systemd reads the unit that was put back.
#[tokio::test]
async fn sources_a_gateway_does_not_start_with_are_undone() {
    let (_, public) = keypair();
    let root = tmp("sources-undone");
    installed(&root, "0.1.0", &public);
    let before = std::fs::read_to_string(host(&root).path(plan::UNIT_GATEWAY)).expect("unit");
    let (systemd, server) = Systemd::server(&root, || {});
    let e = set_sources(&server, &local_docker(), false, &systemd, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("no Docker provider"), "{e}");
    assert!(e.contains("the gateway is healthy again"), "{e}");
    assert_eq!(systemd.gateway.lock().expect("lock").started, before);
    assert_eq!(record(&root).answers.sources, Sources::None);
}

/// Ctrl-C, a closed terminal and a plain kill while the gateway starts with
/// new route sources: ended there, a gateway that does not start with them
/// would stay down with every site.
#[cfg(unix)]
#[tokio::test]
async fn a_change_of_the_sources_that_has_begun_is_not_ended_by_a_signal() {
    use rustix::process::{Signal, getpid, kill_process};
    let (_, public) = keypair();
    let root = tmp("sources-signals");
    installed(&root, "0.1.0", &public);
    let before = std::fs::read_to_string(host(&root).path(plan::UNIT_GATEWAY)).expect("unit");
    let (systemd, server) = Systemd::server(&root, || {
        for s in [Signal::INT, Signal::HUP, Signal::TERM] {
            kill_process(getpid(), s).expect("sent");
        }
    });
    let mut said = Vec::new();
    let r = set_sources(&server, &local_docker(), false, &systemd, &mut |m| {
        said.push(m.to_owned());
    })
    .await;
    assert!(r.expect_err("undone").contains("healthy again"));
    assert_eq!(systemd.gateway.lock().expect("lock").started, before);
    // Before anything is changed, so that nobody waits for Ctrl-C to work.
    assert!(said[0].contains("Ctrl-C does not stop"), "{said:?}");
}

/// A step that cannot be shown, because the terminal is closed, ends
/// nothing half-way either.
#[cfg(unix)]
#[test]
fn sources_are_changed_to_the_end_without_a_terminal() {
    let (_, public) = keypair();
    let root = tmp("sources-no-terminal");
    installed(&root, "0.1.0", &public);
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["sources", "--json"])
        .arg(serde_json::to_string(&local_docker()).expect("json"))
        .arg("--root")
        .arg(&root)
        .stdout(writer)
        .stderr(std::process::Stdio::null())
        .status()
        .expect("runs");
    assert_eq!(record(&root).answers.sources, local_docker());
}
