//! The directory explorer behind the document-root pickers: names of
//! folders and files under roots the operator allow-listed with
//! `--browse-root`, nothing else. No file is ever read.
//!
//! Confinement is by file descriptor, not by path strings: the root is
//! opened, then each component with `openat(O_NOFOLLOW | O_DIRECTORY)`, so a
//! symbolic link anywhere (even one swapped in during the walk) ends the
//! walk instead of leaving the root, and `..` never reaches the kernel.
//! Listed entries are examined with `fstatat(AT_SYMLINK_NOFOLLOW)`.
//!
//! Never listed (and never entered): hidden names (`.env`, `.git`,
//! `.ssh`), names that look like keys, credentials, dumps or backups, files
//! with more than one hard link (one may be the same file as a secret
//! elsewhere), and sockets, pipes and devices. Links are listed as links
//! and cannot be opened.

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::Serialize;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

/// Entries returned at most per folder.
pub const MAX_ENTRIES: usize = 1_000;
/// Folders below a root, at most.
const MAX_DEPTH: usize = 32;
/// Bytes of the relative path, at most.
const MAX_PATH: usize = 1_024;

/// System trees never offered as a root, and folders too broad to be one.
const REFUSED_TREES: [&str; 9] = [
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/run",
    "/private/etc",
    "/private/var/root",
];
const REFUSED_EXACT: [&str; 6] = ["/", "/usr", "/var", "/home", "/private", "/Users"];

/// An allow-listed root: canonical (no link in it), an existing folder,
/// outside the system trees. `serve` also refuses a root that overlaps the
/// guard's protected places (`guard::Protected::refuses_root`), so the
/// picker never offers a folder a configuration may not use.
pub fn root(p: &Path) -> Result<PathBuf, String> {
    if !p.is_absolute() {
        return Err(format!("--browse-root {}: an absolute path", p.display()));
    }
    let c = std::fs::canonicalize(p).map_err(|e| format!("--browse-root {}: {e}", p.display()))?;
    if !c.is_dir() {
        return Err(format!("--browse-root {}: not a folder", c.display()));
    }
    if REFUSED_EXACT.iter().any(|r| c == Path::new(r))
        || REFUSED_TREES.iter().any(|r| c.starts_with(r))
    {
        return Err(format!(
            "--browse-root {}: too broad or a system folder; give the folder holding the sites, such as /var/www",
            c.display()
        ));
    }
    Ok(c)
}

/// Names never listed nor entered.
pub fn secret_name(name: &str) -> bool {
    const SUFFIXES: [&str; 31] = [
        ".key",
        ".pem",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".gpg",
        ".ppk",
        ".bak",
        ".backup",
        ".old",
        ".orig",
        ".save",
        ".swp",
        ".swo",
        "~",
        ".sql",
        ".dump",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".tar",
        ".tgz",
        ".gz",
        ".bz2",
        ".xz",
        ".zst",
        ".zip",
        ".7z",
        ".rar",
    ];
    const PREFIXES: [&str; 4] = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    const WORDS: [&str; 7] = [
        "secret",
        "credential",
        "password",
        "passwd",
        "backup",
        "htpasswd",
        "private",
    ];
    let n = name.to_ascii_lowercase();
    n.starts_with('.')
        || n == "env"
        || SUFFIXES.iter().any(|s| n.ends_with(s))
        || PREFIXES.iter().any(|p| n.starts_with(p))
        || WORDS.iter().any(|w| n.contains(w))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Dir,
    File,
    Link,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// One folder's listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listing {
    pub root: usize,
    /// Relative to the root, `/`-separated; empty for the root.
    pub path: String,
    /// The folder as the server sees it (for a document root field).
    pub absolute: String,
    /// Folders first, then by name.
    pub entries: Vec<Entry>,
    /// Entries not shown (hidden, secret-looking, special or linked files).
    pub omitted: usize,
    pub truncated: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BrowseError {
    /// The request itself (bad component, unknown root).
    Bad(String),
    NotFound,
    /// A link, or not a folder.
    NotAFolder,
    Denied,
    Io(String),
}

impl std::fmt::Display for BrowseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bad(m) => f.write_str(m),
            Self::NotFound => f.write_str("no such folder"),
            Self::NotAFolder => f.write_str("not a folder (links are not followed)"),
            Self::Denied => f.write_str("the panel may not read this folder"),
            Self::Io(m) => write!(f, "cannot read the folder: {m}"),
        }
    }
}

fn errno(e: Errno) -> BrowseError {
    match e {
        Errno::NOENT => BrowseError::NotFound,
        Errno::LOOP | Errno::NOTDIR => BrowseError::NotAFolder,
        Errno::ACCESS | Errno::PERM => BrowseError::Denied,
        other => BrowseError::Io(other.to_string()),
    }
}

/// The path's components, each checked; `..`, `.`, hidden and
/// secret-looking names are refused before anything is opened.
fn components(rel: &str) -> Result<Vec<&str>, BrowseError> {
    if rel.len() > MAX_PATH {
        return Err(BrowseError::Bad("the path is too long".into()));
    }
    let parts: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    if parts.len() > MAX_DEPTH {
        return Err(BrowseError::Bad("the path is too deep".into()));
    }
    for c in &parts {
        if *c == "." || *c == ".." || c.contains(['\0', '\\']) || c.len() > 255 {
            return Err(BrowseError::Bad(format!("{c:?} is not a folder name")));
        }
        if secret_name(c) {
            return Err(BrowseError::Bad(format!("{c:?} is not shown")));
        }
    }
    Ok(parts)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Lists `rel` under root number `root` of `roots`.
pub fn list(roots: &[PathBuf], root: usize, rel: &str) -> Result<Listing, BrowseError> {
    let base = roots
        .get(root)
        .ok_or_else(|| BrowseError::Bad("no such root".into()))?;
    let parts = components(rel)?;
    let mut fd: OwnedFd = rustix::fs::open(base, DIR_FLAGS, Mode::empty()).map_err(errno)?;
    for c in &parts {
        fd = rustix::fs::openat(&fd, *c, DIR_FLAGS, Mode::empty()).map_err(errno)?;
    }
    let mut entries = Vec::new();
    let mut omitted = 0usize;
    let mut truncated = false;
    let dir = Dir::read_from(&fd).map_err(errno)?;
    for item in dir {
        let item = item.map_err(errno)?;
        let raw = item.file_name();
        let bytes = raw.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let Ok(name) = std::str::from_utf8(bytes) else {
            omitted += 1;
            continue;
        };
        if secret_name(name) || name.chars().any(char::is_control) {
            omitted += 1;
            continue;
        }
        let Ok(st) = rustix::fs::statat(&fd, raw, AtFlags::SYMLINK_NOFOLLOW) else {
            omitted += 1;
            continue;
        };
        let entry = match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => Entry {
                name: name.to_owned(),
                kind: Kind::Dir,
                size: None,
            },
            FileType::RegularFile if st.st_nlink <= 1 => Entry {
                name: name.to_owned(),
                kind: Kind::File,
                size: u64::try_from(st.st_size).ok(),
            },
            FileType::Symlink => Entry {
                name: name.to_owned(),
                kind: Kind::Link,
                size: None,
            },
            _ => {
                omitted += 1;
                continue;
            }
        };
        if entries.len() == MAX_ENTRIES {
            truncated = true;
            break;
        }
        entries.push(entry);
    }
    entries.sort_by(|a, b| (a.kind != Kind::Dir, &a.name).cmp(&(b.kind != Kind::Dir, &b.name)));
    let path = parts.join("/");
    let absolute = if path.is_empty() {
        base.display().to_string()
    } else {
        base.join(&path).display().to_string()
    };
    Ok(Listing {
        root,
        path,
        absolute,
        entries,
        omitted,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(tag: &str) -> Scratch {
        let base = std::env::temp_dir().join(format!(
            "pgw-browse-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        Scratch(fs::canonicalize(&base).unwrap())
    }

    #[test]
    fn folders_and_plain_files_are_listed_secrets_never() {
        let s = scratch("list");
        let www = s.0.join("www");
        fs::create_dir_all(www.join("shop/public")).unwrap();
        fs::create_dir_all(www.join(".git")).unwrap();
        fs::create_dir_all(www.join("backups")).unwrap();
        for f in [
            "index.html",
            ".env",
            "site.sql",
            "db.sql.gz",
            "server.key",
            "wp-config.php.bak",
            "id_rsa",
        ] {
            fs::write(www.join(f), "x").unwrap();
        }
        // A hard link to a file outside the root.
        let outside = s.0.join("outside.txt");
        fs::write(&outside, "secret").unwrap();
        fs::hard_link(&outside, www.join("linked.txt")).unwrap();
        std::os::unix::fs::symlink("/etc", www.join("etc")).unwrap();
        let roots = vec![root(&www).unwrap()];
        let l = list(&roots, 0, "").unwrap();
        let names: Vec<(&str, &Kind)> = l
            .entries
            .iter()
            .map(|e| (e.name.as_str(), &e.kind))
            .collect();
        assert_eq!(
            names,
            [
                ("shop", &Kind::Dir),
                ("etc", &Kind::Link),
                ("index.html", &Kind::File)
            ]
        );
        assert_eq!(l.omitted, 9, "{l:?}");
        assert_eq!(l.absolute, roots[0].display().to_string());
        let shop = list(&roots, 0, "shop/").unwrap();
        assert_eq!(shop.path, "shop");
        assert_eq!(shop.entries[0].name, "public");
    }

    #[test]
    fn links_dot_dot_and_hidden_names_never_leave_the_root() {
        let s = scratch("escape");
        let www = s.0.join("www");
        fs::create_dir_all(www.join("site")).unwrap();
        fs::create_dir_all(s.0.join("private-area")).unwrap();
        std::os::unix::fs::symlink(s.0.join("private-area"), www.join("away")).unwrap();
        std::os::unix::fs::symlink("../..", www.join("site/up")).unwrap();
        let roots = vec![root(&www).unwrap()];
        assert_eq!(list(&roots, 0, "away"), Err(BrowseError::NotAFolder));
        assert_eq!(list(&roots, 0, "site/up"), Err(BrowseError::NotAFolder));
        assert!(matches!(list(&roots, 0, ".."), Err(BrowseError::Bad(_))));
        assert!(matches!(
            list(&roots, 0, "site/../.."),
            Err(BrowseError::Bad(_))
        ));
        assert!(matches!(list(&roots, 0, ".git"), Err(BrowseError::Bad(_))));
        assert!(matches!(
            list(&roots, 0, "backups"),
            Err(BrowseError::Bad(_))
        ));
        assert_eq!(list(&roots, 0, "missing"), Err(BrowseError::NotFound));
        assert!(matches!(list(&roots, 1, ""), Err(BrowseError::Bad(_))));
        assert!(matches!(
            list(&roots, 0, &"a/".repeat(40)),
            Err(BrowseError::Bad(_))
        ));
    }

    #[test]
    fn broad_and_system_roots_are_refused() {
        for p in ["/", "/etc", "/etc/nginx", "/usr", "relative"] {
            assert!(root(Path::new(p)).is_err(), "{p}");
        }
        let s = scratch("root");
        assert!(root(&s.0).is_ok());
        assert!(root(&s.0.join("missing")).is_err());
    }

    #[test]
    fn secret_looking_names() {
        for n in [
            ".env",
            "env",
            "db.sqlite3",
            "site-backup",
            "ID_RSA.pub",
            "dump.tar.gz",
            "my.key",
            "notes~",
        ] {
            assert!(secret_name(n), "{n}");
        }
        for n in ["public", "index.php", "wp-content", "app.js", "logo.svg"] {
            assert!(!secret_name(n), "{n}");
        }
    }
}
