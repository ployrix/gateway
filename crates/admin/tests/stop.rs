//! What a panel that is stopped leaves behind.
#![cfg(unix)]

use ployrix_gateway_admin::store::{DB_FILE, Store};
use std::io::BufRead;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Its database is one file, with everything in it: whoever copies it (an
/// upgrade, a person) has it all, also without knowing of a log beside it.
#[tokio::test]
async fn a_stopped_panel_leaves_its_database_in_one_file() {
    let dir = std::env::temp_dir().join(format!(
        "pgw-stop-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    let data = dir.join("data");
    std::fs::create_dir_all(&dir).expect("dir");
    let token = dir.join("token");
    std::fs::write(&token, "stop-admin-token-0123456789abcdef").expect("token");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("mode");
    }
    let mut panel = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(&data)
        .arg("--gateway-token-file")
        .arg(&token)
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("start");
    // It listens right after this line, with its first settings written.
    let mut said = std::io::BufReader::new(panel.stderr.take().expect("stderr"));
    let mut line = String::new();
    while !line.contains("admin panel") {
        line.clear();
        assert!(said.read_line(&mut line).expect("read") > 0, "it ended");
    }
    let log = data.join(format!("{DB_FILE}-wal"));
    let size = |p: &std::path::Path| std::fs::metadata(p).map_or(0, |m| m.len());
    assert!(size(&log) > 0, "a panel that runs writes to its log");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let id = i32::try_from(panel.id()).expect("id");
    let id = rustix::process::Pid::from_raw(id).expect("id");
    rustix::process::kill_process(id, rustix::process::Signal::TERM).expect("stop");
    std::thread::spawn(move || std::io::copy(&mut said, &mut std::io::sink()));
    assert!(panel.wait().expect("stopped").success());
    assert_eq!(size(&log), 0, "nothing is left in the log");

    let alone = dir.join("alone");
    std::fs::create_dir(&alone).expect("dir");
    for f in [DB_FILE, ployrix_gateway_admin::store::KEY_FILE] {
        std::fs::copy(data.join(f), alone.join(f)).expect("copy");
    }
    let s = Store::open_read_only(&alone).await.expect("open");
    let url = s.setting("public_url").await.expect("read");
    assert_eq!(url.as_deref(), Some("http://127.0.0.1:0"));
    s.pool.close().await;
    std::fs::remove_dir_all(&dir).expect("clean");
}

/// A backup can go into a folder without a database: a new server, or an
/// older release that begins with a backup of its own. Nothing is replaced
/// then, and no file is named that is not there.
#[tokio::test]
async fn a_restore_names_the_database_it_replaced_only_if_there_was_one() {
    let dir = std::env::temp_dir().join(format!(
        "pgw-restore-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    let run = |args: &[&str]| {
        let done = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
            .args(args)
            .arg("--data-dir")
            .arg(&dir)
            .output()
            .expect("run");
        assert!(done.status.success(), "{done:?}");
        String::from_utf8(done.stdout).expect("text")
    };
    let history = async || {
        let s = Store::open_read_only(&dir).await.expect("open");
        let said: String =
            sqlx::query_scalar("SELECT detail FROM audit WHERE action = 'backup.restored'")
                .fetch_one(&s.pool)
                .await
                .expect("history");
        s.pool.close().await;
        said
    };
    run(&["user", "create", "owner@example.com", "--role", "owner"]);
    let file = run(&["backup", "create"]);
    std::fs::remove_file(dir.join(DB_FILE)).expect("no database");
    let said = run(&["backup", "restore", file.trim()]);
    assert!(said.starts_with("Restored"), "{said}");
    assert!(!said.contains("previous database"), "{said}");
    assert_eq!(history().await, r#"{"previous_database":null}"#);

    let said = run(&["backup", "restore", file.trim()]);
    let kept = said
        .lines()
        .find_map(|l| l.strip_prefix("The previous database is kept as "))
        .expect("named")
        .trim_end_matches('.');
    assert!(std::path::Path::new(kept).exists(), "{said}");
    let noted = history().await;
    assert!(
        noted.contains(kept.rsplit('/').next().expect("name")),
        "{noted}"
    );
    std::fs::remove_dir_all(&dir).expect("clean");
}

/// The program holds the checksum of each step it takes a database through
/// as the database records it. The installer looks for them before it goes
/// back to a release.
#[tokio::test]
async fn the_program_says_which_databases_it_opens() {
    let dir = std::env::temp_dir().join(format!(
        "pgw-steps-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    let s = Store::open(&dir).await.expect("store");
    let mut steps: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&s.pool)
            .await
            .expect("steps");
    s.pool.close().await;
    let program = std::fs::read(env!("CARGO_BIN_EXE_ployrix-gateway-admin")).expect("program");
    assert!(ployrix_gateway_admin::earlier::opens(&program, &steps));
    let mut other = steps[0].1.clone();
    other.reverse();
    steps.push((9999, other));
    assert!(!ployrix_gateway_admin::earlier::opens(&program, &steps));
    std::fs::remove_dir_all(&dir).expect("clean");
}
