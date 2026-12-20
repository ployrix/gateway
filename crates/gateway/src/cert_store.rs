//! Certificate inventory and PEM import for the admin API.
//!
//! The inventory lists every certificate the live document serves (files
//! named in `certificates` and ACME certificates on disk) with what the
//! certificate itself says: names, issuer, validity. It reads certificate
//! files only, never key files.
//!
//! An import validates a certificate chain and its key (they must match and
//! the certificate must be valid now) and stores them owner-only under the
//! state directory, in a new folder per import: a certificate already
//! served is never changed under a running document. The caller then
//! points a `certificates` entry at the returned paths through the normal
//! change path (preview, `base`, audit).

use std::path::Path;
#[cfg(feature = "acme")]
use std::path::PathBuf;
#[cfg(feature = "acme")]
use std::time::SystemTime;

use ployrix_gateway_config::GatewayConfig;
use serde::Serialize;

use crate::acme::AcmeStatus;
use crate::cert_watch::CertFileProblem;

/// Largest PEM accepted in an import, per part: a long chain is a few tens
/// of KiB.
pub const MAX_IMPORT_PEM: usize = 64 * 1024;

/// What a certificate says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Parsed {
    /// DNS names from the subject alternative names.
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub self_signed: bool,
}

/// One served certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertInfo {
    pub name: String,
    /// `file` (a `certificates` entry) or `acme`.
    pub source: &'static str,
    /// The host names the document serves with it.
    pub hosts: Vec<String>,
    pub default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<String>,
    /// Read from the certificate file; absent when it could not be read
    /// (see `problem`) or the build has no certificate parser.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Parsed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// ACME state: `valid`, `pending`, `reorder_pending` (issued by another
    /// ACME directory than the configured one; served until the new one is
    /// issued) or `failing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_state: Option<&'static str>,
    /// The ACME directory the stored certificate was issued by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_attempt_unix: Option<u64>,
}

/// Reads the first certificate of a PEM chain.
#[cfg(feature = "acme")]
pub fn parse(cert_pem: &[u8]) -> Result<Parsed, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use x509_parser::extensions::GeneralName;
    let der = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or("no certificate in the PEM")?
        .map_err(|e| format!("bad PEM: {e}"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| "cannot parse the certificate".to_owned())?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                names.push(d.to_ascii_lowercase());
            }
        }
    }
    let secs = |t: i64| u64::try_from(t).unwrap_or(0);
    Ok(Parsed {
        names,
        issuer: cert.issuer().to_string(),
        not_before_unix: secs(cert.validity().not_before.timestamp()),
        not_after_unix: secs(cert.validity().not_after.timestamp()),
        self_signed: cert.issuer() == cert.subject(),
    })
}

#[cfg(not(feature = "acme"))]
pub fn parse(_cert_pem: &[u8]) -> Result<Parsed, String> {
    Err("this build has no certificate parser (the acme feature)".into())
}

fn read_cert(path: &Path) -> (Option<Parsed>, Option<String>) {
    match crate::tls::read_pem_file(path, false) {
        Ok((pem, _)) => match parse(&pem) {
            Ok(p) => (Some(p), None),
            Err(e) if cfg!(feature = "acme") => (None, Some(e)),
            Err(_) => (None, None),
        },
        Err(e) => (None, Some(format!("{}: {e}", path.display()))),
    }
}

/// Every certificate the document serves. Blocking: reads files.
pub fn inventory(
    cfg: &GatewayConfig,
    acme: &[AcmeStatus],
    problems: &[CertFileProblem],
) -> Vec<CertInfo> {
    let mut out = Vec::new();
    for c in &cfg.certificates {
        let (certificate, mut problem) = read_cert(&c.cert_path);
        if let Some(p) = problems.iter().find(|p| p.name == c.name) {
            problem = Some(p.error.clone());
        }
        out.push(CertInfo {
            name: c.name.clone(),
            source: "file",
            hosts: c.hosts.clone(),
            default: c.default,
            cert_path: Some(c.cert_path.display().to_string()),
            certificate,
            problem,
            acme_state: None,
            acme_directory: None,
            last_error: None,
            next_attempt_unix: None,
        });
    }
    #[cfg(feature = "acme")]
    if let Some(a) = &cfg.acme {
        for c in &a.certificates {
            let stored = crate::acme::stored(a, c);
            let (certificate, problem) = match &stored {
                Some(s) => read_cert(&s.cert_path),
                None => (None, None),
            };
            let live = acme.iter().find(|s| s.name == c.name);
            // Read now, not at the last issuance pass: right after a change
            // of directory the certificate shows as due before a pass ran.
            let state = match live.map_or("pending", |s| s.state) {
                "valid" if crate::acme::from_another_directory(a, c) => "reorder_pending",
                s => s,
            };
            out.push(CertInfo {
                name: c.name.clone(),
                source: "acme",
                hosts: c.hosts.clone(),
                default: false,
                cert_path: stored.map(|s| s.cert_path.display().to_string()),
                certificate,
                problem,
                acme_state: Some(state),
                acme_directory: crate::acme::issued_by_shown(a, c),
                last_error: live.and_then(|s| s.last_error.clone()),
                next_attempt_unix: live.and_then(|s| s.next_attempt_unix),
            });
        }
    }
    #[cfg(not(feature = "acme"))]
    let _ = acme;
    out
}

/// A PEM pair to store. The key never appears in `Debug`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub name: String,
    pub cert_pem: String,
    pub key_pem: String,
    /// Hosts the entry will serve: each must be one of the certificate's
    /// names, checked before anything is written.
    #[serde(default)]
    pub hosts: Option<Vec<String>>,
}

impl Drop for ImportRequest {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key_pem);
    }
}

impl std::fmt::Debug for ImportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportRequest")
            .field("name", &self.name)
            .field("cert_pem", &format_args!("{} bytes", self.cert_pem.len()))
            .field("key_pem", &"<redacted>")
            .field("hosts", &self.hosts)
            .finish()
    }
}

/// Where an imported pair was stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Imported {
    pub name: String,
    pub cert_path: String,
    pub key_path: String,
    pub certificate: Parsed,
    /// Worth knowing, not blocking: self-signed, expiring soon.
    pub warnings: Vec<String>,
}

/// A certificate name usable as a folder name: what the configuration
/// accepts as an id, kept to lower-case letters, digits, `-`, `_` and `.`.
#[cfg(feature = "acme")]
fn safe_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
    if ok {
        Ok(())
    } else {
        Err("name: 1 to 64 of a-z, 0-9, '-', '_', '.', not starting with '.'".into())
    }
}

/// Validates and stores a PEM pair under `<state_dir>/certificates/<name>/<stamp>/`.
#[cfg(feature = "acme")]
pub fn import(
    state_dir: &Path,
    req: &ImportRequest,
    provider: &rustls::crypto::CryptoProvider,
    now: SystemTime,
) -> Result<Imported, String> {
    safe_name(&req.name)?;
    if req.cert_pem.len() > MAX_IMPORT_PEM || req.key_pem.len() > MAX_IMPORT_PEM {
        return Err(format!(
            "certificate and key are at most {MAX_IMPORT_PEM} bytes each"
        ));
    }
    let parsed = parse(req.cert_pem.as_bytes())?;
    if parsed.names.is_empty() {
        return Err("the certificate names no DNS host (subject alternative names)".into());
    }
    if let Some(wanted) = &req.hosts {
        if wanted.is_empty() {
            return Err("hosts: list at least one, or leave it out for all".into());
        }
        for h in wanted {
            let h = h.trim().to_ascii_lowercase();
            if !parsed.names.contains(&h) {
                return Err(format!("hosts: the certificate does not name '{h}'"));
            }
        }
    }
    // Checks the key matches and the certificate covers its own names.
    crate::tls::load_pem(
        &req.name,
        &parsed.names,
        req.cert_pem.as_bytes(),
        req.key_pem.as_bytes(),
        provider,
    )
    .map_err(|e| e.to_string())?;
    let now_unix = crate::acme::unix(now);
    if parsed.not_after_unix <= now_unix {
        return Err("the certificate has expired".into());
    }
    if parsed.not_before_unix > now_unix {
        return Err("the certificate is not valid yet".into());
    }
    let mut warnings = Vec::new();
    if parsed.self_signed {
        warnings.push("self-signed: browsers will not trust it".to_owned());
    }
    let days = (parsed.not_after_unix - now_unix) / 86_400;
    if days < 14 {
        warnings.push(format!("expires in {days} days"));
    }
    // Written into a staging folder and published by one rename: a crash
    // or a failed write leaves no pair under the name, and a staging
    // folder is removed on the next start or prune.
    let base = state_dir.join("certificates");
    crate::acme::private_dir(&base)?;
    let _held = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let named = base.join(&req.name);
    crate::acme::private_dir(&named)?;
    let (stage, dir) = fresh_dir(&base, &named, now)?;
    let published = (|| {
        crate::acme::write_private(&stage.join("key.pem"), req.key_pem.as_bytes())?;
        crate::acme::write_private(&stage.join("cert.pem"), req.cert_pem.as_bytes())?;
        sync_dir(&stage)?;
        #[cfg(test)]
        if let Some(fail) = FAIL_PUBLISH.with(|f| f.take()) {
            return Err(fail);
        }
        std::fs::rename(&stage, &dir).map_err(|e| format!("publish {}: {e}", dir.display()))?;
        sync_dir(&named)
    })();
    if let Err(e) = published {
        // Never a key left behind: the staging folder goes, whatever failed.
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    Ok(Imported {
        name: req.name.clone(),
        cert_path: cert_path.display().to_string(),
        key_path: key_path.display().to_string(),
        certificate: parsed,
        warnings,
    })
}

/// Imports and prunes take turns, so a prune never removes a staging
/// folder an import is writing.
#[cfg(feature = "acme")]
static STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(all(test, feature = "acme"))]
thread_local! {
    /// Makes the next publish fail after the pair was written (tests).
    static FAIL_PUBLISH: std::cell::Cell<Option<String>> = const { std::cell::Cell::new(None) };
}

/// Staging folders start with this; certificate names cannot (no leading
/// `.`).
#[cfg(feature = "acme")]
const STAGING: &str = ".staging-";

/// A new staging folder (created owner-only) and the folder it will be
/// published as, which no earlier import used (never an existing one: a
/// live certificate entry may point there).
#[cfg(feature = "acme")]
fn fresh_dir(base: &Path, named: &Path, now: SystemTime) -> Result<(PathBuf, PathBuf), String> {
    let nanos = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for n in 0..100u32 {
        let stamp = format!("{nanos}-{n}");
        let dir = named.join(&stamp);
        if std::fs::symlink_metadata(&dir).is_ok() {
            continue;
        }
        let stage = base.join(format!("{STAGING}{stamp}"));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        match b.create(&stage) {
            Ok(()) => return Ok((stage, dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("create {}: {e}", stage.display())),
        }
    }
    Err("could not create a new certificate folder".into())
}

/// Makes a folder's entries durable (a rename into it survives a crash).
#[cfg(feature = "acme")]
fn sync_dir(p: &Path) -> Result<(), String> {
    std::fs::File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync {}: {e}", p.display()))
}

/// What [`prune`] did.
#[cfg(feature = "acme")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Pruned {
    /// Imported pairs removed.
    pub removed: usize,
    /// Staging folders of interrupted imports removed.
    pub staging: usize,
    /// Imported pairs kept: referenced, or younger than the cutoff.
    pub kept: usize,
}

/// The time an import folder (`<nanos>-<n>`) was made.
#[cfg(feature = "acme")]
fn stamp_time(dir: &Path) -> Option<SystemTime> {
    let name = dir.file_name()?.to_str()?;
    let nanos: u64 = name.split_once('-')?.0.parse().ok()?;
    Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(nanos))
}

/// Removes imported pairs under `<state_dir>/certificates` that no path in
/// `keep` names (a certificate or key file of the running configuration or
/// of a version that may be applied again) and that were imported before
/// `cutoff`; with `only`, just that import folder (a pair the caller could
/// not use). Staging folders of interrupted imports go too (not with
/// `only`). Links are never followed and nothing outside the folder is
/// touched.
#[cfg(feature = "acme")]
pub fn prune(
    state_dir: &Path,
    keep: &std::collections::HashSet<PathBuf>,
    cutoff: SystemTime,
    only: Option<&Path>,
) -> Result<Pruned, String> {
    let base = state_dir.join("certificates");
    let mut done = Pruned::default();
    if std::fs::symlink_metadata(&base).map_or(true, |m| !m.is_dir()) {
        return Ok(done);
    }
    let _held = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let real_base = canonical(&base);
    let only = match only {
        None => None,
        Some(o) => {
            let o = canonical(o);
            if o.parent().and_then(Path::parent) != Some(real_base.as_path()) {
                return Err("only: not a folder of an imported certificate".into());
            }
            Some(o)
        }
    };
    let keep: std::collections::HashSet<PathBuf> = keep
        .iter()
        .flat_map(|p| [p.clone(), canonical(p)])
        .collect();
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    let entries = std::fs::read_dir(&base).map_err(|e| format!("read {}: {e}", base.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_dir(&path) {
            continue;
        }
        if name.starts_with(STAGING) {
            if only.is_none() {
                std::fs::remove_dir_all(&path)
                    .map_err(|e| format!("remove {}: {e}", path.display()))?;
                done.staging += 1;
            }
            continue;
        }
        if safe_name(&name).is_err() {
            continue;
        }
        let Ok(stamps) = std::fs::read_dir(&path) else {
            continue;
        };
        for stamp in stamps.flatten() {
            let dir = stamp.path();
            if !is_dir(&dir) {
                continue;
            }
            let real = canonical(&dir);
            let used = ["cert.pem", "key.pem"]
                .iter()
                .any(|f| keep.contains(&dir.join(f)) || keep.contains(&real.join(f)));
            let target = only.as_ref().is_none_or(|o| *o == real);
            // A folder not named by an import is never removed by age.
            let old = stamp_time(&dir).is_some_and(|t| t < cutoff);
            if used || !target || (only.is_none() && !old) {
                if !used && !target {
                    continue;
                }
                done.kept += 1;
                continue;
            }
            std::fs::remove_dir_all(&dir).map_err(|e| format!("remove {}: {e}", dir.display()))?;
            done.removed += 1;
        }
        // A name without imports left is removed with them.
        let _ = std::fs::remove_dir(&path);
    }
    Ok(done)
}

#[cfg(all(test, feature = "acme"))]
mod tests {
    use super::*;

    fn pair(names: &[&str]) -> (String, String) {
        let params = rcgen::CertificateParams::new(
            names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .expect("params");
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("cert");
        (cert.pem(), key.serialize_pem())
    }

    fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
        crate::tls::provider()
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("ployrix-cert-store-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("scratch");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn names_are_folder_safe() {
        for good in ["shop", "a.b-c_d", "x1"] {
            assert!(safe_name(good).is_ok(), "{good}");
        }
        for bad in ["", ".hidden", "../x", "a/b", "A", "a b", &"x".repeat(65)] {
            assert!(safe_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_import_is_checked_and_stored_owner_only_in_a_new_folder() {
        let dir = Scratch::new("ok");
        let (cert, key) = pair(&["shop.example", "www.shop.example"]);
        let req = ImportRequest {
            name: "shop".into(),
            cert_pem: cert.clone(),
            key_pem: key.clone(),
            hosts: None,
        };
        let now = SystemTime::now();
        let a = import(dir.path(), &req, &provider(), now).expect("import");
        assert_eq!(a.certificate.names, ["shop.example", "www.shop.example"]);
        assert!(a.certificate.self_signed);
        assert!(a.warnings.iter().any(|w| w.contains("self-signed")));
        assert_eq!(std::fs::read_to_string(&a.cert_path).unwrap(), cert);
        assert_eq!(std::fs::read_to_string(&a.key_path).unwrap(), key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &str| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&a.key_path), 0o600);
            let parent = Path::new(&a.key_path)
                .parent()
                .unwrap()
                .display()
                .to_string();
            assert_eq!(mode(&parent), 0o700);
        }
        // The same name again: a new folder, the first pair untouched.
        let b = import(dir.path(), &req, &provider(), now).expect("again");
        assert_ne!(a.cert_path, b.cert_path);
        assert!(Path::new(&a.cert_path).exists());
    }

    #[test]
    fn mismatched_expired_or_oversized_pairs_are_refused_and_nothing_is_written() {
        let dir = Scratch::new("bad");
        let (cert, _) = pair(&["a.example"]);
        let (_, other_key) = pair(&["a.example"]);
        let bad = ImportRequest {
            name: "a".into(),
            cert_pem: cert.clone(),
            key_pem: other_key,
            hosts: None,
        };
        let e = import(dir.path(), &bad, &provider(), SystemTime::now()).unwrap_err();
        assert!(e.contains("does not match"), "{e}");
        assert!(!dir.path().join("certificates").exists());

        let mut params =
            rcgen::CertificateParams::new(vec!["a.example".to_owned()]).expect("params");
        params.not_after = rcgen::date_time_ymd(2001, 1, 31);
        let k = rcgen::KeyPair::generate().expect("key");
        let (cert2, key2) = (
            params.self_signed(&k).expect("cert").pem(),
            k.serialize_pem(),
        );
        let ok = ImportRequest {
            name: "a".into(),
            cert_pem: cert2,
            key_pem: key2,
            hosts: None,
        };
        let e = import(dir.path(), &ok, &provider(), SystemTime::now()).unwrap_err();
        assert!(e.contains("expired"), "{e}");

        let big = ImportRequest {
            name: "a".into(),
            cert_pem: "x".repeat(MAX_IMPORT_PEM + 1),
            key_pem: String::new(),
            hosts: None,
        };
        assert!(import(dir.path(), &big, &provider(), SystemTime::now()).is_err());
        let traversal = ImportRequest {
            name: "../etc".into(),
            cert_pem: cert,
            key_pem: String::new(),
            hosts: None,
        };
        assert!(import(dir.path(), &traversal, &provider(), SystemTime::now()).is_err());
        assert!(format!("{traversal:?}").contains("<redacted>"));
    }

    /// Every file under `dir` (recursively), as paths relative to it.
    fn files(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                    todo.push(p);
                } else {
                    out.push(
                        p.strip_prefix(dir)
                            .expect("under dir")
                            .display()
                            .to_string(),
                    );
                }
            }
        }
        out.sort();
        out
    }

    fn keys_under(dir: &Path) -> usize {
        files(dir).iter().filter(|f| f.ends_with("key.pem")).count()
    }

    fn request(name: &str, names: &[&str]) -> ImportRequest {
        let (cert, key) = pair(names);
        ImportRequest {
            name: name.into(),
            cert_pem: cert,
            key_pem: key,
            hosts: None,
        }
    }

    #[test]
    fn hosts_the_certificate_does_not_name_are_refused_before_writing() {
        let dir = Scratch::new("hosts");
        let mut req = request("shop", &["shop.example"]);
        req.hosts = Some(vec!["other.example".into()]);
        let e = import(dir.path(), &req, &provider(), SystemTime::now()).unwrap_err();
        assert!(e.contains("does not name 'other.example'"), "{e}");
        req.hosts = Some(vec![]);
        assert!(import(dir.path(), &req, &provider(), SystemTime::now()).is_err());
        assert_eq!(keys_under(dir.path()), 0);
        req.hosts = Some(vec!["SHOP.example ".into()]);
        import(dir.path(), &req, &provider(), SystemTime::now()).expect("covered");
        assert_eq!(keys_under(dir.path()), 1);
    }

    #[test]
    fn repeated_invalid_imports_leave_no_key_behind() {
        let dir = Scratch::new("repeat");
        let (cert, _) = pair(&["a.example"]);
        for _ in 0..20 {
            let (_, other) = pair(&["a.example"]);
            let bad = ImportRequest {
                name: "a".into(),
                cert_pem: cert.clone(),
                key_pem: other,
                hosts: None,
            };
            assert!(import(dir.path(), &bad, &provider(), SystemTime::now()).is_err());
            let garbage = ImportRequest {
                name: "a".into(),
                cert_pem: "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"
                    .into(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".into(),
                hosts: None,
            };
            assert!(import(dir.path(), &garbage, &provider(), SystemTime::now()).is_err());
        }
        assert!(files(dir.path()).is_empty(), "{:?}", files(dir.path()));
    }

    #[test]
    fn a_failure_after_the_key_was_written_removes_it() {
        let dir = Scratch::new("publish");
        FAIL_PUBLISH.with(|f| f.set(Some("disk full (test)".into())));
        let e = import(
            dir.path(),
            &request("a", &["a.example"]),
            &provider(),
            SystemTime::now(),
        )
        .unwrap_err();
        assert!(e.contains("disk full"), "{e}");
        assert_eq!(keys_under(dir.path()), 0, "{:?}", files(dir.path()));
        assert!(
            !files(dir.path()).iter().any(|f| f.contains(".staging-")),
            "no staging folder left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_permission_failure_leaves_nothing_behind() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = Scratch::new("perm");
        let named = dir.path().join("certificates/a");
        std::fs::create_dir_all(&named).unwrap();
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Root ignores the mode; nothing to show there.
        let probe = named.join("probe");
        if std::fs::create_dir(&probe).is_ok() {
            let _ = std::fs::remove_dir(&probe);
            std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let r = import(
            dir.path(),
            &request("a", &["a.example"]),
            &provider(),
            SystemTime::now(),
        );
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.is_err());
        assert_eq!(keys_under(dir.path()), 0, "{:?}", files(dir.path()));
    }

    #[test]
    fn an_interrupted_import_is_cleaned_up_and_published_pairs_stay() {
        let dir = Scratch::new("crash");
        let kept = import(
            dir.path(),
            &request("a", &["a.example"]),
            &provider(),
            SystemTime::now(),
        )
        .expect("import");
        // A crash between writing the key and publishing it.
        let stage = dir.path().join("certificates/.staging-1-0");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("key.pem"), "secret").unwrap();
        // What a restart runs (the gateway knows no configuration yet).
        let p = prune(
            dir.path(),
            &std::collections::HashSet::new(),
            SystemTime::UNIX_EPOCH,
            None,
        )
        .expect("prune");
        assert_eq!((p.staging, p.removed), (1, 0));
        assert!(!stage.exists());
        assert!(
            Path::new(&kept.key_path).exists(),
            "published pairs are not touched"
        );
    }

    #[test]
    fn prune_keeps_referenced_and_recent_pairs_only() {
        let dir = Scratch::new("prune");
        let hour = std::time::Duration::from_secs(3600);
        let old = SystemTime::now() - 3 * hour;
        let used = import(dir.path(), &request("a", &["a.example"]), &provider(), old).expect("a");
        let unused =
            import(dir.path(), &request("a", &["a.example"]), &provider(), old).expect("b");
        let fresh = import(
            dir.path(),
            &request("b", &["b.example"]),
            &provider(),
            SystemTime::now(),
        )
        .expect("c");
        let keep: std::collections::HashSet<PathBuf> = [PathBuf::from(&used.key_path)].into();
        let p = prune(dir.path(), &keep, SystemTime::now() - hour, None).expect("prune");
        assert_eq!((p.removed, p.kept), (1, 2), "{p:?}");
        assert!(Path::new(&used.key_path).exists());
        assert!(!Path::new(&unused.key_path).exists());
        assert!(
            Path::new(&fresh.key_path).exists(),
            "younger than the cutoff"
        );

        // `only`: just that folder, whatever its age, never a referenced one.
        let folder = |i: &Imported| Path::new(&i.key_path).parent().unwrap().to_path_buf();
        let p = prune(
            dir.path(),
            &keep,
            SystemTime::UNIX_EPOCH,
            Some(&folder(&fresh)),
        )
        .expect("only");
        assert_eq!(p.removed, 1);
        assert!(!Path::new(&fresh.key_path).exists());
        assert!(
            !dir.path().join("certificates/b").exists(),
            "an emptied name goes too"
        );
        let p = prune(
            dir.path(),
            &keep,
            SystemTime::UNIX_EPOCH,
            Some(&folder(&used)),
        )
        .expect("used");
        assert_eq!((p.removed, p.kept), (0, 1));
        assert!(prune(dir.path(), &keep, SystemTime::UNIX_EPOCH, Some(dir.path())).is_err());
        assert!(
            prune(
                dir.path(),
                &keep,
                SystemTime::UNIX_EPOCH,
                Some(Path::new("/etc/ssl"))
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn prune_never_follows_links_or_touches_other_folders() {
        let dir = Scratch::new("links");
        let outside = Scratch::new("links-outside");
        let victim = outside.path().join("1-0");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("key.pem"), "other").unwrap();
        let base = dir.path().join("certificates");
        std::fs::create_dir_all(base.join("a")).unwrap();
        std::os::unix::fs::symlink(outside.path(), base.join("linked")).unwrap();
        std::os::unix::fs::symlink(&victim, base.join("a/2-0")).unwrap();
        std::fs::create_dir_all(base.join("a/not-a-stamp")).unwrap();
        let p = prune(
            dir.path(),
            &std::collections::HashSet::new(),
            SystemTime::now(),
            None,
        )
        .expect("prune");
        assert_eq!(p.removed, 0, "{p:?}");
        assert!(victim.join("key.pem").exists());
        assert!(
            base.join("a/not-a-stamp").exists(),
            "only import folders age out"
        );
    }
}
