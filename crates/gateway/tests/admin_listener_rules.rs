//! How the admin API may be started: its address and its token file.
//!
//! Beyond loopback the TCP admin API needs a bearer token; without one
//! the gateway does not start. On loopback a token stays optional.
//!
//! A token file that group or others can read is used with a warning,
//! not refused: a secret mounted into a container is readable by them as
//! a rule. The test that asks for a refusal is kept, ignored, as the
//! record of that decision.

#![cfg(unix)]

use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn free_port() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
}

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A stricter rule than the gateway has: a token file that group or
/// others can read would be refused at startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "by design: a token file that group or others can read is used with a warning, not refused (a secret mounted into a container is readable by them as a rule)"]
async fn a_world_readable_admin_token_file_is_refused() {
    let dir = std::env::temp_dir().join(format!("pgw-token-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod dir");

    // A valid minimal configuration.
    let admin = free_port();
    let web = free_port();
    let cfg = dir.join("gateway.json");
    let doc = serde_json::json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    });
    std::fs::write(&cfg, doc.to_string()).expect("cfg");

    // A token file readable by group and others (0644).
    let token = dir.join("token");
    {
        let mut f = std::fs::File::create(&token).expect("token");
        f.write_all(b"test-token-0123456789abcdef0123456789")
            .expect("w");
    }
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).expect("chmod token");

    let child = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
        .arg("--config")
        .arg(&cfg)
        .arg("--state-dir")
        .arg(dir.join("state"))
        .arg("--admin")
        .arg(admin.to_string())
        .arg("--admin-token-file")
        .arg(&token)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _proc = Proc(child);

    // Did it come up and serve the admin API with a leaky token file?
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(Ok(s)) = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(admin),
        )
        .await
        {
            // A socket connected to itself (Linux, nothing listening, the
            // kernel picked this port as the source) is not the gateway.
            if s.local_addr().ok() != s.peer_addr().ok() {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ready,
        "the gateway started and served its admin API with a group/other-readable token file"
    );
}

/// Runs the gateway with `args` until it exits (at most 10 s): whether
/// it failed, and what it wrote (its log goes to standard output).
fn run_to_exit(args: &[&std::ffi::OsStr]) -> Option<(bool, String)> {
    use std::io::Read as _;
    let mut child = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
        .args(args)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let mut proc = Proc(child);
    for _ in 0..100 {
        if let Some(status) = proc.0.try_wait().expect("wait") {
            let mut text = String::new();
            let _ = stdout.read_to_string(&mut text);
            let _ = stderr.read_to_string(&mut text);
            return Some((!status.success(), text));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// The admin API on an address other machines reach needs a token:
/// without one it could not be administered through and would only show
/// health and metrics to that network. Refused at startup, before any
/// socket is opened.
#[test]
fn a_plain_admin_listener_beyond_loopback_needs_a_token() {
    let dir = std::env::temp_dir().join(format!("pgw-admin-bind-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let web = free_port();
    let cfg = dir.join("gateway.json");
    let doc = serde_json::json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}]
    });
    std::fs::write(&cfg, doc.to_string()).expect("cfg");
    let state = dir.join("state");
    for address in ["0.0.0.0", "[::]", "192.0.2.1", "[::ffff:192.0.2.1]"] {
        let admin = format!("{address}:{}", free_port().port());
        let (failed, said) = run_to_exit(&[
            "--config".as_ref(),
            cfg.as_os_str(),
            "--state-dir".as_ref(),
            state.as_os_str(),
            "--admin".as_ref(),
            admin.as_ref(),
        ])
        .expect("the gateway exits instead of serving");
        assert!(failed, "{admin}: {said}");
        assert!(
            said.contains("is not a loopback address and needs --admin-token-file"),
            "{admin}: {said}"
        );
        // Nothing of the document was started either.
        assert!(std::net::TcpStream::connect(web).is_err(), "{admin}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// On loopback the admin API starts without a token, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loopback_admin_listener_starts_without_a_token() {
    let dir = std::env::temp_dir().join(format!("pgw-admin-loopback-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let admin = free_port();
    let web = free_port();
    let cfg = dir.join("gateway.json");
    let doc = serde_json::json!({
        "version": 1,
        "listeners": [{"name": "web", "address": web.to_string(), "protocol": "http"}]
    });
    std::fs::write(&cfg, doc.to_string()).expect("cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway"))
        .arg("--config")
        .arg(&cfg)
        .arg("--state-dir")
        .arg(dir.join("state"))
        .arg("--admin")
        .arg(admin.to_string())
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _proc = Proc(child);
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(s) = tokio::net::TcpStream::connect(admin).await
            && s.local_addr().ok() != s.peer_addr().ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ready, "the admin API did not come up on loopback");
}
