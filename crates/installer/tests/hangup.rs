//! A terminal that goes away (a closed window, a dropped SSH connection)
//! ends the full-screen programs. The terminal library reads a dead
//! terminal again and again without returning; without a check of our own
//! the program stayed behind with one core busy.
#![cfg(unix)]

use std::io::Read;
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Starts the installer binary with `args` on a new terminal. Not in a
/// session of its own, so the kernel sends no hangup signal: the program
/// has to notice by itself.
fn on_a_terminal(args: &[&str]) -> (Child, OwnedFd) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("terminal");
    // Not for the program: with a copy of this end in its own hands the
    // terminal would never go away.
    rustix::io::fcntl_setfd(&ours, rustix::io::FdFlags::CLOEXEC).expect("flag");
    grantpt(&ours).expect("grant");
    unlockpt(&ours).expect("unlock");
    let name = ptsname(&ours, Vec::new()).expect("name");
    let theirs = std::fs::File::options()
        .read(true)
        .write(true)
        .open(name.to_str().expect("path"))
        .expect("its end");
    rustix::termios::tcsetwinsize(
        &theirs,
        rustix::termios::Winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )
    .expect("size");
    let child = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(args)
        .env("TERM", "xterm-256color")
        .stdin(Stdio::from(theirs.try_clone().expect("stdin")))
        .stdout(Stdio::from(theirs.try_clone().expect("stdout")))
        .stderr(Stdio::from(theirs))
        .spawn()
        .expect("start");
    (child, ours)
}

/// Takes what the program draws until it has drawn its first screen and
/// then nothing for a while: it now waits for a key. (Left unread, its
/// output would hold it in a write, which a closed terminal ends anyway.)
fn first_screen(ours: &OwnedFd) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut f = std::fs::File::from(ours.try_clone().expect("reader"));
    let started = Instant::now();
    let quiet = Timespec {
        tv_sec: 0,
        tv_nsec: 400_000_000,
    };
    let mut seen = 0;
    let mut buf = [0u8; 4096];
    loop {
        assert!(started.elapsed() < Duration::from_secs(20), "no screen");
        let ready = poll(&mut [PollFd::new(ours, PollFlags::IN)], Some(&quiet)).expect("wait");
        if ready == 0 {
            if seen > 2000 {
                return;
            }
            continue;
        }
        let n = f.read(&mut buf).expect("output");
        assert!(n > 0, "ended early");
        seen += n;
    }
}

fn ends_after_a_hangup(args: &[&str]) {
    let (mut child, ours) = on_a_terminal(args);
    first_screen(&ours);
    assert!(child.try_wait().expect("state").is_none(), "ended early");
    drop(ours);
    let hung_up = Instant::now();
    loop {
        if child.try_wait().expect("state").is_some() {
            return;
        }
        if hung_up.elapsed() > Duration::from_secs(5) {
            child.kill().expect("stop");
            let _ = child.wait();
            panic!("still running 5 s after its terminal went away");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_setup_wizard_ends_with_its_terminal() {
    let root = std::env::temp_dir().join(format!("pgw-hangup-root-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("folder");
    // A test build has no release key to check a release with.
    ends_after_a_hangup(&["--allow-unsigned", "--root", root.to_str().expect("path")]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_management_screen_ends_with_its_terminal() {
    let dir = std::env::temp_dir().join(format!("pgw-hangup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("folder");
    let token = dir.join("token");
    std::fs::write(&token, "test-token-of-a-panel-that-is-not-there").expect("token");
    #[allow(clippy::permissions_set_readonly_false)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("mode");
    }
    ends_after_a_hangup(&[
        "manage",
        "--url",
        "http://127.0.0.1:9",
        "--token-file",
        token.to_str().expect("path"),
    ]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `… | head` closes the pipe when it has its lines. That is no failure to
/// speak of.
#[test]
fn output_that_nobody_reads_any_more_ends_quietly() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let done = Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .arg("--help")
        .stdout(writer)
        .output()
        .expect("start");
    assert_eq!(done.status.code(), Some(141), "{done:?}");
    assert!(done.stderr.is_empty(), "{done:?}");
}
