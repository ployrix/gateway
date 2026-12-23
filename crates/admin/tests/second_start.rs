//! A second panel on the same data folder.

use std::process::Command;

/// It ends at once and changes nothing: neither the database, nor the
/// address links are made with, nor the token the first owner is made with.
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
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("the panel is running"), "{said}");
    assert_eq!(names(&data), before);
    drop(lock);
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
