//! Certificate files named by the document (and those ACME stored):
//! readable, not expired, a complete chain, a private key that matches and
//! that only its owner can read. Files are read with a size bound and only
//! when they are regular files; keys are never printed and are wiped from
//! memory after the check.

use crate::finding::{Finding, Severity};
use ployrix_gateway_config::GatewayConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use zeroize::Zeroizing;

/// Largest certificate or key file read.
pub const MAX_PEM: u64 = 1024 * 1024;
/// Under this many days to expiry a certificate is critical.
pub const CRITICAL_DAYS: i64 = 7;
/// Under this many days it is a warning (ACME renews 30 days ahead, so a
/// managed certificate this close has failed to renew for over a week).
pub const WARNING_DAYS: i64 = 21;

/// Why a file was not read; `denied` when this account may not read it
/// (the gateway's own files are mode 0600 and its account's, so Doctor
/// run as another account meets this for every certificate imported
/// through the panel).
struct ReadError {
    message: String,
    denied: bool,
}

fn read_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>, ReadError> {
    use std::io::Read;
    let fail = |e: std::io::Error| ReadError {
        denied: e.kind() == std::io::ErrorKind::PermissionDenied,
        message: format!("{}: {e}", path.display()),
    };
    let plain = |message: String| ReadError {
        message,
        denied: false,
    };
    let meta = std::fs::metadata(path).map_err(fail)?;
    if !meta.is_file() {
        return Err(plain(format!("{}: not a regular file", path.display())));
    }
    if meta.len() > MAX_PEM {
        return Err(plain(format!(
            "{}: larger than {MAX_PEM} bytes",
            path.display()
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .map_err(fail)?
        .take(MAX_PEM)
        .read_to_end(&mut buf)
        .map_err(fail)?;
    Ok(buf)
}

/// What a certificate's leaf says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    pub not_after_unix: i64,
    pub self_issued: bool,
    pub subject: String,
    pub issuer: String,
}

/// Reads the leaf of a DER certificate.
pub fn leaf(der: &[u8]) -> Option<Leaf> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(Leaf {
        not_after_unix: cert.validity().not_after.timestamp(),
        self_issued: cert.subject() == cert.issuer(),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
    })
}

/// The expiry finding (`id` is `TLS-002` for files, `TLS-102` for a
/// served certificate).
pub fn expiry(id: &'static str, subject: &str, not_after: i64, now: i64) -> Finding {
    let days = (not_after - now).div_euclid(86_400);
    let sev = if days < CRITICAL_DAYS {
        Severity::Critical
    } else if days < WARNING_DAYS {
        Severity::Warning
    } else {
        Severity::Passed
    };
    let title = if not_after <= now {
        "the certificate has expired".to_owned()
    } else {
        format!("the certificate expires in {days} days")
    };
    let f = Finding::new(id, sev, subject, title).evidence(format!("notAfter {not_after} (unix)"));
    if sev == Severity::Passed {
        return f;
    }
    f.expected(format!("more than {WARNING_DAYS} days left"))
        .explain("Clients refuse an expired certificate outright; the site is unreachable over HTTPS.")
        .fix("Renew the certificate (for ACME certificates see ACME-001 and the gateway's log), then replace the files; the gateway picks them up within certificate_watch_interval_ms.")
}

/// The chain finding (`TLS-003` for files, `TLS-103` for a served chain).
pub fn chain(id: &'static str, subject: &str, len: usize, leaf: &Leaf) -> Finding {
    if leaf.self_issued {
        return Finding::new(id, Severity::Warning, subject, "a self-signed certificate")
            .evidence(format!("subject and issuer are both {}", leaf.subject))
            .expected("a certificate issued by a public CA for names on the internet")
            .explain("Browsers and API clients refuse it unless they were told to trust it.")
            .fix("Use a certificate from a public CA (ACME in the gateway does this), or keep self-signed certificates to internal names whose clients trust them.");
    }
    if len < 2 {
        return Finding::new(id, Severity::Warning, subject, "the chain has no intermediate certificate")
            .evidence(format!("1 certificate, issued by {}", leaf.issuer))
            .expected("the leaf followed by its intermediate certificate(s)")
            .explain("Clients that do not fetch missing intermediates themselves (many non-browser clients, older Android) cannot verify the certificate.")
            .fix("Use the full chain file from the CA (fullchain.pem), leaf first.");
    }
    Finding::new(
        id,
        Severity::Passed,
        subject,
        format!("{len} certificates in the chain"),
    )
}

fn check_one(subject: &str, cert_path: &Path, key_path: &Path, now: i64, out: &mut Vec<Finding>) {
    let unreadable = |what: &str, e: String| {
        Finding::new("TLS-001", Severity::Critical, subject, format!("the {what} cannot be read"))
            .evidence(e)
            .expected("a readable PEM file")
            .explain("The gateway refuses a document whose certificate it cannot load, or keeps the old certificate when a watched file breaks.")
            .fix("Check the path, the file's owner and its contents (PEM).")
    };
    let pem = match read_bounded(cert_path) {
        Ok(b) => b,
        // Not a problem of the certificate: the file is the gateway's and
        // this account may not read it. The gateway's own view of what it
        // serves is in TLS-101 to TLS-103 (with the host checks).
        Err(e) if e.denied => {
            out.push(
                Finding::new(
                    "TLS-001",
                    Severity::Unknown,
                    subject,
                    "the certificate file is not readable by this account",
                )
                .evidence(e.message)
                .explain("The gateway keeps its certificate files readable only by its own account; that says nothing about the certificate. The served certificate is checked over HTTPS (TLS-101 to TLS-103).")
                .fix("Run Doctor as the gateway's user (or root) to check the files too; do not make them readable by others."),
            );
            return;
        }
        Err(e) => {
            out.push(unreadable("certificate", e.message));
            return;
        }
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
        .filter_map(Result::ok)
        .collect();
    let Some(info) = certs.first().and_then(|c| leaf(c)) else {
        out.push(unreadable(
            "certificate",
            format!("{}: no PEM certificate", cert_path.display()),
        ));
        return;
    };
    out.push(Finding::new(
        "TLS-001",
        Severity::Passed,
        subject,
        "certificate readable",
    ));
    out.push(expiry("TLS-002", subject, info.not_after_unix, now));
    out.push(chain("TLS-003", subject, certs.len(), &info));
    out.push(key_permissions(subject, key_path));
    out.push(key_match(subject, key_path, certs));
}

fn key_permissions(subject: &str, key_path: &Path) -> Finding {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(key_path) else {
            return Finding::new(
                "TLS-004",
                Severity::Unknown,
                subject,
                "the key file's permissions are not readable",
            )
            .evidence(format!("{}: cannot stat", key_path.display()));
        };
        let mode = meta.permissions().mode() & 0o777;
        let ev = format!("{} has mode {mode:04o}", key_path.display());
        if mode & 0o007 != 0 {
            return Finding::new(
                "TLS-004",
                Severity::Warning,
                subject,
                "the private key is readable by every user",
            )
            .evidence(ev)
            .expected("mode 0600 (or 0640 with the gateway's group)")
            .explain(
                "Anyone with an account on the host can copy the key and impersonate the site.",
            )
            .fix(format!("chmod 600 {}", key_path.display()));
        }
        if mode & 0o070 != 0 {
            return Finding::new(
                "TLS-004",
                Severity::Recommendation,
                subject,
                "the private key is readable by its group",
            )
            .evidence(ev)
            .expected("mode 0600 unless the group is the gateway's own")
            .explain("Every member of the file's group can read the key.")
            .fix(format!(
                "chmod 600 {} if the gateway runs as the file's owner",
                key_path.display()
            ));
        }
        Finding::new(
            "TLS-004",
            Severity::Passed,
            subject,
            "the private key is readable by its owner only",
        )
    }
    #[cfg(not(unix))]
    {
        let _ = key_path;
        Finding::new(
            "TLS-004",
            Severity::Unknown,
            subject,
            "permissions are not checked on this system",
        )
    }
}

fn key_match(subject: &str, key_path: &Path, certs: Vec<CertificateDer<'static>>) -> Finding {
    let key = match read_bounded(key_path) {
        Ok(k) => k,
        Err(e) => {
            return Finding::new("TLS-005", Severity::Unknown, subject, "the private key is not readable here")
                .evidence(e.message)
                .fix("Run Doctor as the gateway's user (or root) to compare the key with the certificate.");
        }
    };
    let Ok(der) = PrivateKeyDer::from_pem_slice(&key) else {
        return Finding::new(
            "TLS-005",
            Severity::Critical,
            subject,
            "the key file holds no private key",
        )
        .evidence(format!("{}: no PEM private key", key_path.display()))
        .expected("a PEM private key (PKCS#8, PKCS#1 or SEC1)")
        .fix("Point key_path at the certificate's private key.");
    };
    #[allow(deprecated)] // ring: the provider the rest of the gateway uses
    let signer = rustls::crypto::ring::sign::any_supported_type(&der);
    let Ok(signer) = signer else {
        return Finding::new(
            "TLS-005",
            Severity::Critical,
            subject,
            "the private key type is not supported",
        )
        .evidence(format!(
            "{}: not an RSA, ECDSA or Ed25519 key",
            key_path.display()
        ))
        .fix("Use an RSA (2048+), ECDSA P-256/P-384 or Ed25519 key.");
    };
    match rustls::sign::CertifiedKey::new(certs, signer).keys_match() {
        Ok(()) => Finding::new(
            "TLS-005",
            Severity::Passed,
            subject,
            "the key matches the certificate",
        ),
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
            Finding::new(
                "TLS-005",
                Severity::Critical,
                subject,
                "the key does not belong to the certificate",
            )
            .evidence(format!(
                "the public key of {} differs from the certificate's",
                key_path.display()
            ))
            .expected("the private key the certificate was issued for")
            .explain("No TLS handshake can complete with this pair; the gateway refuses it.")
            .fix("Use the key file that was created with the certificate request.")
        }
        Err(e) => Finding::new(
            "TLS-005",
            Severity::Unknown,
            subject,
            "the key could not be compared",
        )
        .evidence(e.to_string()),
    }
}

/// Checks every certificate of the document, those it shows to
/// applications included, and every certificate ACME has stored under `acme.storage_dir`. `now` is the current Unix time.
pub fn check(cfg: &GatewayConfig, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in &cfg.certificates {
        check_one(
            &format!("certificate {}", c.name),
            &c.cert_path,
            &c.key_path,
            now,
            &mut out,
        );
    }
    for u in &cfg.upstreams {
        if let Some(c) = u.tls.as_ref().and_then(|t| t.client_certificate.as_ref()) {
            check_one(
                &format!("client certificate of upstream {}", u.id),
                &c.cert_path,
                &c.key_path,
                now,
                &mut out,
            );
        }
    }
    if let Some(acme) = &cfg.acme {
        for c in &acme.certificates {
            let dir = acme.storage_dir.join("certs").join(&c.name);
            let cert = dir.join("cert.pem");
            if !cert.exists() {
                continue;
            }
            check_one(
                &format!("acme {}", c.name),
                &cert,
                &dir.join("key.pem"),
                now,
                &mut out,
            );
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    pub struct Issued {
        pub chain_pem: String,
        pub key_pem: String,
        pub ca_pem: String,
    }

    /// A leaf for `host` signed by a test CA, valid for `days`.
    pub fn issue(host: &str, days: i64) -> Issued {
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca.distinguished_name
            .push(DnType::CommonName, "Doctor Test CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).expect("ca");
        let key = KeyPair::generate().expect("key");
        let mut p = CertificateParams::new(vec![host.to_owned()]).expect("params");
        p.distinguished_name.push(DnType::CommonName, host);
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        let (y, m, d) = ymd(now().div_euclid(86_400) + days + 1);
        p.not_after = rcgen::date_time_ymd(y, m, d);
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let leaf = p.signed_by(&key, &issuer).expect("leaf");
        Issued {
            chain_pem: format!("{}{}", leaf.pem(), ca_cert.pem()),
            key_pem: key.serialize_pem(),
            ca_pem: ca_cert.pem(),
        }
    }

    /// Midnight UTC of a day counted from 1970-01-01 (civil calendar).
    fn ymd(days: i64) -> (i32, u8, u8) {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        (y as i32, m as u8, d as u8)
    }

    pub fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn tmp(tag: &str) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "pgw-doctor-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    fn write(
        dir: &Path,
        cert: &str,
        key: &str,
        mode: u32,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let c = dir.join("cert.pem");
        let k = dir.join("key.pem");
        std::fs::write(&c, cert).expect("cert");
        std::fs::write(&k, key).expect("key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&k, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
        let _ = mode;
        (c, k)
    }

    fn run(cert: &Path, key: &Path) -> Vec<Finding> {
        let mut out = Vec::new();
        check_one("t", cert, key, now(), &mut out);
        out
    }

    fn sev(out: &[Finding], id: &str) -> Severity {
        out.iter()
            .find(|f| f.id == id)
            .map(|f| f.severity)
            .expect(id)
    }

    #[test]
    fn a_good_pair_passes_every_file_check() {
        let d = tmp("good");
        let i = issue("a.example.com", 90);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o600);
        let out = run(&c, &k);
        for id in ["TLS-001", "TLS-002", "TLS-003", "TLS-004", "TLS-005"] {
            assert_eq!(sev(&out, id), Severity::Passed, "{id}: {out:?}");
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tls_001_unreadable_or_not_a_certificate() {
        let d = tmp("unreadable");
        let out = run(&d.join("missing.pem"), &d.join("key.pem"));
        assert_eq!(sev(&out, "TLS-001"), Severity::Critical);
        std::fs::write(d.join("junk.pem"), "not pem").expect("write");
        assert_eq!(
            sev(&run(&d.join("junk.pem"), &d.join("k")), "TLS-001"),
            Severity::Critical
        );
        // A directory in place of the file is refused without reading.
        assert_eq!(sev(&run(&d, &d), "TLS-001"), Severity::Critical);
        let _ = std::fs::remove_dir_all(d);
    }

    /// A file the gateway keeps to itself (mode 0600, another account's)
    /// is not a certificate problem.
    #[cfg(unix)]
    #[test]
    fn a_certificate_file_this_account_may_not_read_is_not_critical() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("denied");
        let i = issue("a.example.com", 90);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o600);
        std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        if std::fs::read(&c).is_ok() {
            // root reads every file: nothing to see here.
            let _ = std::fs::remove_dir_all(d);
            return;
        }
        let out = run(&c, &k);
        let f = out.iter().find(|f| f.id == "TLS-001").expect("TLS-001");
        assert_eq!(f.severity, Severity::Unknown, "{out:?}");
        assert!(f.title.contains("not readable by this account"), "{f:?}");
        assert!(
            out.iter().all(|f| f.severity != Severity::Critical),
            "{out:?}"
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tls_002_expiry() {
        let d = tmp("expiry");
        let i = issue("a.example.com", 3);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o600);
        assert_eq!(sev(&run(&c, &k), "TLS-002"), Severity::Critical);
        let i = issue("a.example.com", 14);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o600);
        assert_eq!(sev(&run(&c, &k), "TLS-002"), Severity::Warning);
        let i = issue("a.example.com", -2);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o600);
        let out = run(&c, &k);
        assert_eq!(sev(&out, "TLS-002"), Severity::Critical);
        assert!(out.iter().any(|f| f.title.contains("expired")));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tls_003_leaf_without_intermediate_and_self_signed() {
        let d = tmp("chain");
        let i = issue("a.example.com", 90);
        let leaf_only: String = i
            .chain_pem
            .split_inclusive("-----END CERTIFICATE-----\n")
            .next()
            .expect("leaf")
            .to_owned();
        let (c, k) = write(&d, &leaf_only, &i.key_pem, 0o600);
        assert_eq!(sev(&run(&c, &k), "TLS-003"), Severity::Warning);
        let key = KeyPair::generate().expect("key");
        let s = CertificateParams::new(vec!["a.example.com".into()])
            .expect("p")
            .self_signed(&key)
            .expect("self");
        let (c, k) = write(&d, &s.pem(), &key.serialize_pem(), 0o600);
        let out = run(&c, &k);
        assert_eq!(sev(&out, "TLS-003"), Severity::Warning);
        assert!(out.iter().any(|f| f.title.contains("self-signed")));
        let _ = std::fs::remove_dir_all(d);
    }

    #[cfg(unix)]
    #[test]
    fn tls_004_key_readable_by_others() {
        let d = tmp("perm");
        let i = issue("a.example.com", 90);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o644);
        let out = run(&c, &k);
        assert_eq!(sev(&out, "TLS-004"), Severity::Warning);
        let (c, k) = write(&d, &i.chain_pem, &i.key_pem, 0o640);
        assert_eq!(sev(&run(&c, &k), "TLS-004"), Severity::Recommendation);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tls_005_key_of_another_certificate() {
        let d = tmp("mismatch");
        let i = issue("a.example.com", 90);
        let other = KeyPair::generate().expect("other");
        let (c, k) = write(&d, &i.chain_pem, &other.serialize_pem(), 0o600);
        let out = run(&c, &k);
        assert_eq!(sev(&out, "TLS-005"), Severity::Critical);
        // The key never appears in a finding.
        let text = serde_json::to_string(&out).expect("json");
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn acme_certificates_in_storage_are_checked() {
        let d = tmp("acme");
        let i = issue("a.example.com", 5);
        let dir = d.join("certs").join("site");
        std::fs::create_dir_all(&dir).expect("dir");
        write(&dir, &i.chain_pem, &i.key_pem, 0o600);
        let cfg = GatewayConfig::from_json(
            serde_json::json!({"version": 1,
                "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
                "acme": {
                "directory_url": "https://acme.example.com/directory", "agree_to_terms": true,
                "storage_dir": d, "certificates": [{"name": "site", "hosts": ["a.example.com"]}]}})
            .to_string()
            .as_bytes(),
        )
        .expect("doc");
        let out = check(&cfg, now());
        let f = out.iter().find(|f| f.id == "TLS-002").expect("expiry");
        assert_eq!(
            (f.severity, f.subject.as_str()),
            (Severity::Critical, "acme site")
        );
        let _ = std::fs::remove_dir_all(d);
    }
}
