//! `ployrix-gateway <command>` for management: the proxy binary hands the
//! command to the installer or the admin binary installed next to it, so
//! users learn one command name while the proxy itself carries none of the
//! management code (no terminal UI, no HTTP client, no database).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The binary a management command belongs to, and the arguments it gets.
#[derive(Debug, PartialEq, Eq)]
pub struct Handoff {
    pub binary: &'static str,
    pub args: Vec<String>,
}

const ADMIN: &str = "ployrix-gateway-admin";
const INSTALLER: &str = "ployrix-gateway-installer";

/// The management command in `args` (the process arguments without the
/// program name), if the first one is one. Proxy options start with `-`,
/// so they never collide with these words.
pub fn handoff(args: &[String]) -> Option<Handoff> {
    let (first, rest) = args.split_first()?;
    let to = |binary, mut head: Vec<String>| {
        head.extend(rest.iter().cloned());
        Some(Handoff { binary, args: head })
    };
    match first.as_str() {
        "setup" => to(INSTALLER, Vec::new()),
        // The management center lives with the installer's terminal UI.
        "manage" => to(INSTALLER, vec!["manage".into()]),
        "update" | "upgrade" => to(INSTALLER, vec!["upgrade".into()]),
        "uninstall" => to(INSTALLER, vec!["uninstall".into()]),
        "status" | "config" | "route" | "domain" | "app" | "middleware" | "container"
        | "certificate" | "cache" | "doctor" | "backup" | "user" | "security" | "rollout"
        | "migrate" | "site" | "node" | "diagnostics" | "traffic" | "upstream" | "topology"
        | "alert" | "settings" => to(ADMIN, vec![first.clone()]),
        _ => None,
    }
}

/// The sibling binary next to this executable. Only that directory is
/// searched, never `PATH`, so a writable directory early in `PATH` cannot
/// substitute another program.
///
/// The executable's path is canonicalized first (no `..`, no symlinks), so
/// "next to" means next to the real file. The helper must then be a regular
/// file (not a symlink) owned by the same user as this program, and neither
/// it nor any directory from its own up to `/` may be owned by anyone but
/// that user or root, or be writable by group or others (sticky or not).
/// With every component protected this way, nobody but that user or root
/// can swap the helper between this check and `exec`; anything else fails
/// closed with a message naming the path.
fn sibling(binary: &str, exe: &Path) -> Result<PathBuf, String> {
    let exe = std::fs::canonicalize(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let dir = exe.parent().ok_or("this program has no directory")?;
    let p = dir.join(binary);
    let meta = std::fs::symlink_metadata(&p)
        .map_err(|_| format!("{binary} is not installed next to {}", exe.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", p.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&exe)
            .map_err(|e| format!("{}: {e}", exe.display()))?
            .uid();
        if let Some(why) = node_problem(meta.uid(), meta.mode(), owner) {
            return Err(format!("{}: {why}; refusing to run it", p.display()));
        }
        directories_problem(dir, owner).map_err(|e| format!("{e}; refusing to run {binary}"))?;
    }
    Ok(p)
}

/// Checks `dir` and every directory above it with [`node_problem`].
#[cfg(unix)]
fn directories_problem(dir: &Path, owner: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for d in dir.ancestors() {
        let m = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if let Some(why) = node_problem(m.uid(), m.mode(), owner) {
            return Err(format!("{}: {why}", d.display()));
        }
    }
    Ok(())
}

/// Why a path component on the way to a helper is unsafe, if it is: owned
/// by someone other than `owner` or root, or writable by group/others.
#[cfg(unix)]
fn node_problem(uid: u32, mode: u32, owner: u32) -> Option<String> {
    if uid != owner && uid != 0 {
        return Some(format!("owned by uid {uid}, not by uid {owner} or root"));
    }
    // No exception for sticky directories: in one, another user can still
    // create the helper's name before it exists, and an installation that
    // lives under /tmp is not one to run privileged helpers from.
    if mode & 0o022 != 0 {
        return Some("writable by group or other users".into());
    }
    None
}

/// Runs the handoff, replacing this process where the platform allows.
pub fn run(h: &Handoff) -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot locate this program: {e}");
            return ExitCode::from(1);
        }
    };
    let path = match sibling(h.binary, &exe) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let args: Vec<OsString> = h.args.iter().map(OsString::from).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&path).args(&args).exec();
        eprintln!("{}: {err}", path.display());
        ExitCode::from(1)
    }
    #[cfg(not(unix))]
    {
        match std::process::Command::new(&path).args(&args).status() {
            Ok(s) => ExitCode::from(u8::try_from(s.code().unwrap_or(1)).unwrap_or(1)),
            Err(e) => {
                eprintln!("{}: {e}", path.display());
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn management_words_go_to_their_binary() {
        assert_eq!(
            handoff(&s(&["config", "diff", "a.json"])),
            Some(Handoff {
                binary: ADMIN,
                args: s(&["config", "diff", "a.json"])
            })
        );
        assert_eq!(handoff(&s(&["setup"])).unwrap().binary, INSTALLER);
        assert_eq!(
            handoff(&s(&["update", "--yes"])).unwrap().args,
            s(&["upgrade", "--yes"])
        );
        assert_eq!(handoff(&s(&["doctor", "--json"])).unwrap().binary, ADMIN);
        for w in ["site", "node"] {
            assert_eq!(handoff(&s(&[w, "list"])).unwrap().binary, ADMIN, "{w}");
        }
    }

    #[test]
    fn proxy_options_and_unknown_words_are_not_handed_off() {
        assert_eq!(handoff(&s(&["--config", "g.json"])), None);
        assert_eq!(handoff(&s(&["--proxy", "a=b"])), None);
        assert_eq!(handoff(&s(&["serve"])), None);
        assert_eq!(handoff(&[]), None);
    }

    #[cfg(unix)]
    #[test]
    fn path_component_rules() {
        assert_eq!(node_problem(1000, 0o40755, 1000), None);
        assert_eq!(node_problem(0, 0o40755, 1000), None);
        assert!(
            node_problem(0, 0o41777, 1000).is_some(),
            "sticky /tmp is refused too"
        );
        assert!(
            node_problem(1001, 0o40755, 1000).is_some(),
            "another user's dir"
        );
        assert!(
            node_problem(1000, 0o40775, 1000).is_some(),
            "group-writable"
        );
        assert!(
            node_problem(0, 0o40777, 1000).is_some(),
            "world-writable, no sticky"
        );
    }

    /// The supported layouts: the installer and packages put the binaries
    /// in `/usr/local/bin` (root-owned, 755, like `/usr/bin` below), the
    /// container image at `/` (root-owned). A user install keeps the
    /// binaries in a directory of its own (the test below, under `$HOME`).
    #[cfg(unix)]
    #[test]
    fn root_owned_install_layouts_pass() {
        use std::os::unix::fs::MetadataExt;
        for dir in ["/usr/bin", "/usr/local/bin", "/"] {
            let d = Path::new(dir);
            let Ok(m) = std::fs::metadata(d) else {
                continue;
            };
            // Only meaningful where the system keeps it root-owned (Homebrew
            // hands /usr/local/bin to a user on macOS).
            if m.uid() != 0 || m.mode() & 0o022 != 0 {
                continue;
            }
            assert_eq!(
                directories_problem(d, 0),
                Ok(()),
                "{dir}, root-owned binaries"
            );
            assert_eq!(
                directories_problem(d, 1000),
                Ok(()),
                "{dir}, binaries of a service user in a root-owned directory"
            );
        }
        // In the scratch container image only the proxy is installed: a
        // management command fails closed with a message naming the helper
        // (here with /bin/sh standing in for the proxy).
        if Path::new("/bin/sh").exists() {
            let e = sibling(ADMIN, Path::new("/bin/sh")).expect_err("no helper there");
            assert!(e.contains("is not installed next to"), "{e}");
        }
    }

    #[test]
    fn only_the_executables_directory_is_searched() {
        // Not under the system temp directory: /tmp is world-writable
        // (sticky) and is refused as an ancestor on purpose.
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        let dir = Path::new(&home).join(format!(".pgw-sub-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("ployrix-gateway");
        std::fs::write(&exe, b"").unwrap();
        assert!(sibling(ADMIN, &exe).is_err());
        std::fs::write(dir.join(ADMIN), b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set = |p: &Path, m| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
            };
            set(&dir, 0o755);
            set(&dir.join(ADMIN), 0o755);
            assert_eq!(
                sibling(ADMIN, &exe),
                Ok(std::fs::canonicalize(&dir).unwrap().join(ADMIN))
            );
            set(&dir.join(ADMIN), 0o777);
            assert!(sibling(ADMIN, &exe).is_err(), "world-writable helper");
            set(&dir.join(ADMIN), 0o755);
            set(&dir, 0o777);
            assert!(sibling(ADMIN, &exe).is_err(), "world-writable directory");
            set(&dir, 0o755);
            let link = dir.join(INSTALLER);
            std::os::unix::fs::symlink(dir.join(ADMIN), &link).unwrap();
            assert!(sibling(INSTALLER, &exe).is_err(), "symlinked helper");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
