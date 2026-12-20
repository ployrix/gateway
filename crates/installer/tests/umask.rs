//! Its own test program: it changes the process's umask.
#![cfg(unix)]
use ployrix_gateway_installer::apply::Tx;
use ployrix_gateway_installer::sys::{Host, System};
use std::os::unix::fs::PermissionsExt;

/// A root who installs under a private umask (077) still gets directories
/// the services' accounts can pass through; what is private has its own
/// mode.
#[test]
fn directories_made_on_the_way_do_not_take_the_callers_umask() {
    let root = std::env::temp_dir().join(format!(
        "pgw-installer-umask-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    std::fs::create_dir_all(&root).expect("tmp");
    let host = Host {
        root: root.clone(),
        runner: Box::new(System),
        live: false,
    };
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let mut tx = Tx::new(&host);
    let made = tx.new_tree("/etc/ployrix-gateway/sub/tree");
    rustix::process::umask(old);
    made.expect("tree");
    for d in ["etc", "etc/ployrix-gateway", "etc/ployrix-gateway/sub"] {
        let mode = std::fs::metadata(root.join(d))
            .expect("dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "{d}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
