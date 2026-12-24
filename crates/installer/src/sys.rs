//! The installer's only ways to change the system: files under a root
//! directory and typed commands (no shell). Tests swap in a fake runner and
//! a temporary root.

use std::path::{Path, PathBuf};

/// What a command printed and how it ended.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs programs with typed arguments.
pub trait Runner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Output;
}

/// The one variable of the installer's own environment that commands
/// inherit (see [`System`]).
pub const IGNORE_CHROOT: &str = "SYSTEMD_IGNORE_CHROOT";

/// The real system: `PATH` limited to the system directories, those the
/// distribution fills first (`/usr/local` may belong to a group), the rest
/// of the environment cleared, nothing read from the terminal.
#[derive(Debug, Default)]
pub struct System;

impl Runner for System {
    fn run(&self, program: &str, args: &[&str]) -> Output {
        let mut c = std::process::Command::new(program);
        c.args(args)
            .env_clear()
            .env(
                "PATH",
                "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
            )
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null());
        // The host-request unit sets this for `systemctl`: without
        // CAP_SYS_PTRACE it cannot compare its root with PID 1's, and older
        // systemd then takes the service for a chroot and ignores commands.
        if std::env::var_os(IGNORE_CHROOT).is_some_and(|v| v == "1") {
            c.env(IGNORE_CHROOT, "1");
        }
        let r = c.output();
        match r {
            Ok(o) => Output {
                ok: o.status.success(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            },
            Err(e) => Output {
                ok: false,
                stdout: String::new(),
                stderr: format!("{program}: {e}"),
            },
        }
    }
}

/// The system the installer works on: a root directory (`/` normally) and
/// a runner. Paths given to it are absolute system paths.
pub struct Host {
    pub root: PathBuf,
    pub runner: Box<dyn Runner>,
    /// Commands that change services (`systemctl`, `useradd`) run only
    /// when the root is `/`; with another root they are recorded instead.
    pub live: bool,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Host({}, live={})", self.root.display(), self.live)
    }
}

impl Host {
    pub fn real() -> Self {
        Self {
            root: PathBuf::from("/"),
            runner: Box::new(System),
            live: true,
        }
    }

    /// `path` (absolute) under the root.
    pub fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn exists(&self, path: &str) -> bool {
        self.path(path).exists()
    }

    pub fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(self.path(path))
    }

    pub fn run(&self, program: &str, args: &[&str]) -> Output {
        self.runner.run(program, args)
    }

    /// Runs and fails with the command's own message.
    pub fn must(&self, program: &str, args: &[&str]) -> Result<Output, String> {
        let o = self.run(program, args);
        if o.ok {
            Ok(o)
        } else {
            Err(format!("{program} {}: {}", args.join(" "), o.stderr.trim()))
        }
    }
}

/// Writes `data` to `path` atomically (temporary file, fsync, rename) with
/// `mode`.
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no parent directory"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        std::process::id()
    ));
    let written = (|| {
        // One left by a killed run goes; whatever else is there, a link
        // above all, is never written through.
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(mode);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        // No stray temporary file next to the target.
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-sys-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    /// A link in the temporary file's place is replaced, not followed.
    #[cfg(unix)]
    #[test]
    fn a_planted_link_is_not_written_through() {
        let dir = tmp("planted");
        let (target, victim) = (dir.join("unit"), dir.join("victim"));
        std::fs::write(&victim, "keep").expect("victim");
        let name = format!(".unit.tmp-{}", std::process::id());
        std::os::unix::fs::symlink(&victim, dir.join(name)).expect("link");
        write_file(&target, b"new", 0o644).expect("written");
        assert_eq!(std::fs::read(&victim).expect("victim"), b"keep");
        assert_eq!(std::fs::read(&target).expect("target"), b"new");
        assert!(
            !std::fs::symlink_metadata(&target)
                .expect("meta")
                .is_symlink()
        );
        std::fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file_behind() {
        let d = tmp("write");
        // A directory where the file should go: the rename fails.
        let target = d.join("unit.service");
        std::fs::create_dir(&target).expect("dir");
        assert!(write_file(&target, b"data", 0o644).is_err());
        let names: Vec<_> = std::fs::read_dir(&d)
            .expect("list")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("unit.service")]);
        assert!(target.is_dir(), "what was there is left alone");

        // A normal write replaces the file with the asked mode.
        let file = d.join("token");
        std::fs::write(&file, b"old").expect("old");
        write_file(&file, b"new", 0o640).expect("write");
        assert_eq!(std::fs::read(&file).expect("read"), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&file).expect("meta").permissions().mode();
            assert_eq!(m & 0o777, 0o640);
        }
        std::fs::remove_dir_all(&d).expect("clean");
    }

    #[test]
    fn host_paths_stay_under_the_root() {
        let h = Host {
            root: PathBuf::from("/tmp/root"),
            runner: Box::new(System),
            live: false,
        };
        assert_eq!(
            h.path("/etc/ployrix-gateway/gateway.json"),
            PathBuf::from("/tmp/root/etc/ployrix-gateway/gateway.json")
        );
        assert_eq!(format!("{h:?}"), "Host(/tmp/root, live=false)");
    }
}
