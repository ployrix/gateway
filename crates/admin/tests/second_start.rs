//! Starts that end at once, and what they leave alone.

use std::process::Command;

/// It ends at once and changes nothing: neither the database, nor the
/// address links are made with, nor the token the first owner is made with,
/// nor a site that is being uploaded.
#[test]
fn a_second_panel_leaves_the_folder_as_it_is() {
    let dir = std::env::temp_dir().join(format!(
        "pgw-second-{}-{}",
        std::process::id(),
        ployrix_security::random_token().expect("rng")[..8].to_owned()
    ));
    let data = dir.join("data");
    let lock = ployrix_gateway_admin::store::lock(&data).expect("the running panel's lock");
    let before = names(&data);
    let sites = dir.join("sites");
    let staging = sites.join("shop/.staging-1");
    std::fs::create_dir_all(&staging).expect("staging");
    std::fs::create_dir_all(sites.join(".uploads")).expect("uploads");
    for f in [staging.join("index.html"), sites.join(".uploads/part")] {
        std::fs::write(f, "half").expect("upload");
    }
    let token = dir.join("token");
    std::fs::write(&token, "second-start-admin-token-0123456789").expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("mode");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(&data)
        .arg("--gateway-token-file")
        .arg(&token)
        .arg("--sites-dir")
        .arg(&sites)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("the panel is running"), "{said}");
    assert_eq!(names(&data), before);
    assert!(staging.join("index.html").is_file());
    assert!(sites.join(".uploads/part").is_file());
    drop(lock);
    std::fs::remove_dir_all(&dir).expect("clean");
}

/// A sites folder that is refused is not tidied up first.
#[test]
fn a_refused_sites_folder_is_left_as_it_is() {
    let dir = std::env::temp_dir().join(format!(
        "pgw-refused-{}-{}",
        std::process::id(),
        ployrix_security::random_token().expect("rng")[..8].to_owned()
    ));
    let data = dir.join("data");
    let staging = data.join("sites/shop/.staging-1");
    std::fs::create_dir_all(&staging).expect("staging");
    let dir = std::fs::canonicalize(&dir).expect("real path");
    let token = dir.join("token");
    std::fs::write(&token, "second-start-admin-token-0123456789").expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (p, mode) in [(&token, 0o600), (&dir.join("data"), 0o700)] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("mode");
        }
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(dir.join("data"))
        .arg("--gateway-token-file")
        .arg(&token)
        .arg("--sites-dir")
        .arg(dir.join("data/sites"))
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("overlaps a protected place"), "{said}");
    assert!(staging.is_dir());
    std::fs::remove_dir_all(&dir).expect("clean");
}

fn names(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .expect("dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    all.sort();
    all
}

/// `… | head` closes the pipe when it has its lines. That is no failure to
/// speak of.
#[test]
fn output_that_nobody_reads_any_more_ends_quietly() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let done = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
        .arg("--help")
        .stdout(writer)
        .output()
        .expect("start");
    assert_eq!(done.status.code(), Some(141), "{done:?}");
    assert!(done.stderr.is_empty(), "{done:?}");
}
