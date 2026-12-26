//! Release folders, manifests, signatures and keys that must be refused,
//! tried against `install`, `upgrade` and the panel-request path.
//!
//! Keys are made here and thrown away. The tests of a keyed build's
//! command line need the private half of the throwaway key the build was
//! given: `PGW_TEST_RELEASE_KEY_PEM` names its PEM file (in a temporary folder).

use base64::Engine;
use ployrix_gateway_admin::host::{self, Envelope, Request, Sources, UpdateSource};
use ployrix_gateway_admin::release;
use ployrix_gateway_installer::apply::{self, Live, Secrets, Trust};
use ployrix_gateway_installer::plan::{self, Answers, Manifest, Mode, Owned};
use ployrix_gateway_installer::requests::{apply_request, set_sources};
use ployrix_gateway_installer::sys::{Host, System};
use ployrix_gateway_installer::tui::App;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const INSTALLER: &str = env!("CARGO_BIN_EXE_ployrix-gateway-installer");

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-fixval-{tag}-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

fn host(root: &Path) -> Host {
    Host {
        root: root.to_path_buf(),
        runner: Box::new(System),
        live: false,
    }
}

fn keypair() -> (Ed25519KeyPair, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("key");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
    let public = B64.encode(kp.public_key().as_ref());
    (kp, public)
}

fn trusting(public: &str) -> Trust {
    Trust {
        key: Some(release::parse_public(public).expect("key")),
        ..Trust::default()
    }
}

fn unverified() -> Trust {
    Trust {
        allow_unsigned: true,
        ..Trust::default()
    }
}

fn program(part: &str) -> String {
    format!("ployrix-{part}-linux-{}", release::arch())
}

/// The gateway's unit as the release before wrote it: without the log of
/// requests.
fn unit_before(a: &Answers) -> String {
    let unit = plan::gateway_unit(a);
    let of_the_log = [
        "# The log of requests",
        "LogsDirectory",
        "Environment=GATEWAY_ACCESS_LOG_",
    ];
    let before = unit
        .lines()
        .filter(|l| !of_the_log.iter().any(|of| l.starts_with(of)));
    before.flat_map(|l| [l, "\n"]).collect()
}

/// An installed panel at `version`, as `release_verification.rs` makes it.
fn installed(root: &Path, version: &str, public: &str) {
    let h = host(root);
    let a = Answers {
        mode: Mode::Panel,
        hostname: "gw1".into(),
        admin_email: "owner@example.test".into(),
        update: (!public.is_empty()).then(|| UpdateSource {
            url: "https://releases.example.test/gateway/".into(),
            public_key: public.into(),
        }),
        ..Answers::default()
    };
    for (p, d) in [
        (plan::BIN_GATEWAY, format!("\x7fELF gateway {version}")),
        (plan::BIN_ADMIN, format!("\x7fELF admin {version}")),
        (plan::BIN_INSTALLER, format!("\x7fELF installer {version}")),
    ] {
        let f = h.path(p);
        std::fs::create_dir_all(f.parent().expect("dir")).expect("dir");
        std::fs::write(f, d).expect("bin");
    }
    let unit = unit_before(&a);
    let file = h.path(plan::UNIT_GATEWAY);
    std::fs::create_dir_all(file.parent().expect("dir")).expect("dir");
    std::fs::write(&file, &unit).expect("unit");
    let m = Manifest {
        format: 1,
        installer_version: version.into(),
        installed_at: 0,
        answers: a,
        files: vec![Owned {
            path: plan::UNIT_GATEWAY.into(),
            sha256: ployrix_security::sha256_hex(unit.as_bytes()),
        }],
        units: vec!["ployrix-gateway.service".into()],
        users_created: Vec::new(),
        user_ids: Default::default(),
        release_version: Some(version.into()),
        extra_units: vec![plan::HOST_PATH_UNIT.into()],
        release_version_unknown: false,
        sites_dir_created: false,
        kept_database: None,
    };
    let rec = h.path(plan::MANIFEST);
    std::fs::create_dir_all(rec.parent().expect("dir")).expect("dir");
    std::fs::write(rec, serde_json::to_vec_pretty(&m).expect("json")).expect("record");
    std::fs::create_dir_all(h.path(plan::HOST_DIR)).expect("host dir");
}

fn record(root: &Path) -> Manifest {
    apply::read_manifest(&host(root))
        .expect("read")
        .expect("record")
}

fn bin(root: &Path, path: &str) -> String {
    String::from_utf8_lossy(&std::fs::read(host(root).path(path)).expect("bin")).into_owned()
}

fn unchanged(root: &Path, version: &str) -> bool {
    [plan::BIN_GATEWAY, plan::BIN_ADMIN, plan::BIN_INSTALLER]
        .iter()
        .all(|p| bin(root, p).ends_with(version))
        && record(root).release_version.as_deref() == Some(version)
}

fn untouched(root: &Path) -> bool {
    let h = host(root);
    [
        plan::BIN_GATEWAY,
        plan::BIN_ADMIN,
        plan::BIN_INSTALLER,
        plan::MANIFEST,
    ]
    .iter()
    .all(|p| !h.path(p).exists())
}

/// Writes the three programs (bytes carry `tag`) and returns the manifest's
/// `assets` object for them, as JSON text.
fn programs(dir: &Path, tag: &str) -> String {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("folder");
    let arch = release::arch();
    let mut assets = serde_json::Map::new();
    for part in release::PARTS {
        let file = program(part);
        let data = format!("\x7fELF {part} {tag}");
        assets.insert(
            format!("{part}-linux-{arch}"),
            serde_json::json!({
                "url": format!("https://releases.example.test/gateway/{file}"),
                "sha256": ployrix_security::sha256_hex(data.as_bytes()),
            }),
        );
        std::fs::write(dir.join(&file), data).expect("file");
    }
    serde_json::to_string(&assets).expect("json")
}

/// Puts `manifest` (these exact bytes) and its signature by `kp` in `dir`.
fn sign(dir: &Path, manifest: &[u8], kp: &Ed25519KeyPair) {
    std::fs::write(dir.join(release::MANIFEST), manifest).expect("manifest");
    std::fs::write(
        dir.join(release::SIGNATURE),
        B64.encode(kp.sign(manifest).as_ref()),
    )
    .expect("sig");
}

/// A well-formed signed release folder.
fn folder(dir: &Path, version: &str, tag: &str, kp: &Ed25519KeyPair) {
    let assets = programs(dir, tag);
    let m = format!(r#"{{"product":"ployrix-gateway","version":"{version}","assets":{assets}}}"#);
    sign(dir, m.as_bytes(), kp);
}

async fn upgrade(root: &Path, bundle: &Path, trust: &Trust) -> Result<(), String> {
    apply::upgrade(&host(root), bundle, trust, &Live, &mut |_| {}).await
}

async fn install(root: &Path, bundle: &Path, trust: &Trust) -> Result<Manifest, String> {
    let a = Answers {
        mode: Mode::Panel,
        hostname: "gw1".into(),
        admin_email: "owner@example.test".into(),
        breached_passwords: "off".into(),
        ..Answers::default()
    };
    let s = Secrets {
        admin_password: Zeroizing::new("a long and unusual passphrase".into()),
        ..Secrets::default()
    };
    apply::install(&host(root), &a, &s, bundle, trust, &Live, &mut |_| {}).await
}

/// Runs `upgrade` on its own thread; `None` if it has not finished in 5 s.
fn upgrade_with_deadline(root: &Path, bundle: &Path, trust: Trust) -> Option<Result<(), String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (root, bundle) = (root.to_path_buf(), bundle.to_path_buf());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let _ = tx.send(rt.block_on(upgrade(&root, &bundle, &trust)));
    });
    rx.recv_timeout(Duration::from_secs(5)).ok()
}

#[cfg(unix)]
fn mkfifo(p: &Path) {
    let _ = std::fs::remove_file(p);
    assert!(
        std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .expect("mkfifo")
            .success()
    );
}

/// Lets a reader blocked in `open` on the FIFO go (no-op if none waits).
#[cfg(unix)]
fn release_fifo(p: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(p);
}

fn all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("list").flatten() {
        let p = e.path();
        if p.is_dir() {
            all_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

// ---------------------------------------------------------------- A: bytes

/// Files the signed manifest does not list are never placed, whatever
/// they are called.
#[tokio::test]
async fn files_the_manifest_does_not_list_are_never_placed() {
    let (kp, public) = keypair();
    let b = tmp("unlisted-bundle");
    folder(&b, "1.0.0", "1.0.0", &kp);
    for extra in [
        "ployrix-gateway.service",
        "ployrix-gateway-host.service",
        "ployrix-gateway-extra",
        "gateway.json",
        "install.json",
        "admin-token",
    ] {
        std::fs::write(b.join(extra), b"\x7fELF UNLISTED-MARKER").expect("extra");
    }
    let root = tmp("unlisted-root");
    install(&root, &b, &trusting(&public))
        .await
        .expect("a genuine release installs");
    let mut files = Vec::new();
    all_files(&root, &mut files);
    for f in files {
        let data = std::fs::read(&f).unwrap_or_default();
        assert!(
            !data.windows(15).any(|w| w == b"UNLISTED-MARKER".as_slice()),
            "{} came from an unlisted file",
            f.display()
        );
    }
}

/// The short name (`ployrix-gateway`) is read before the release name; it
/// is held to the same signed hash.
#[tokio::test]
async fn bare_named_program_beside_the_release_is_held_to_the_signed_hash() {
    let (kp, public) = keypair();
    let root = tmp("bare-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("bare-bundle");
    folder(&b, "1.1.0", "1.1.0", &kp);
    std::fs::write(b.join("ployrix-gateway"), b"\x7fELF planted").expect("planted");
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("planted program");
    assert!(e.contains("SHA-256"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

/// A link in the folder is followed (the operator chose the folder), but
/// what it leads to is what is hashed and what is installed.
#[cfg(unix)]
#[tokio::test]
async fn linked_program_is_judged_and_installed_by_its_content() {
    let (kp, public) = keypair();
    let root = tmp("link-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("link-bundle");
    folder(&b, "1.1.0", "1.1.0", &kp);
    let outside = tmp("link-outside");
    let gw = b.join(program("gateway"));
    let genuine = std::fs::read(&gw).expect("gateway");

    std::fs::write(outside.join("other"), b"\x7fELF other").expect("other");
    std::fs::remove_file(&gw).expect("rm");
    std::os::unix::fs::symlink(outside.join("other"), &gw).expect("link");
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("link to other bytes");
    assert!(e.contains("SHA-256"), "{e}");
    assert!(unchanged(&root, "1.0.0"));

    std::fs::write(outside.join("same"), &genuine).expect("same");
    std::fs::remove_file(&gw).expect("rm");
    std::os::unix::fs::symlink(outside.join("same"), &gw).expect("link");
    upgrade(&root, &b, &trusting(&public))
        .await
        .expect("the genuine bytes");
    assert_eq!(
        std::fs::read(host(&root).path(plan::BIN_GATEWAY)).expect("bin"),
        genuine
    );
    assert!(
        !host(&root)
            .path(plan::BIN_GATEWAY)
            .symlink_metadata()
            .expect("meta")
            .file_type()
            .is_symlink(),
        "a file is placed, not the link"
    );
}

/// A FIFO where a program should be is "not there", not a read that never
/// ends.
#[cfg(unix)]
#[test]
fn fifo_in_place_of_a_program_does_not_hang_the_installer() {
    let (kp, public) = keypair();
    let root = tmp("fifo-prog-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("fifo-prog-bundle");
    folder(&b, "1.1.0", "1.1.0", &kp);
    let gw = b.join(program("gateway"));
    mkfifo(&gw);
    let r = upgrade_with_deadline(&root, &b, trusting(&public));
    release_fifo(&gw);
    assert!(matches!(r, Some(Err(_))), "{r:?}");
    assert!(unchanged(&root, "1.0.0"));
}

/// PENDING (low): `read_small` opens `manifest.json` (and the signature)
/// with a blocking `open` before it looks at the file type, so a FIFO
/// there stops root's installer for ever. `requests::read_untrusted`
/// already opens with `O_NONBLOCK`.
#[cfg(unix)]
#[test]
fn fifo_in_place_of_the_manifest_does_not_hang_the_installer() {
    let (kp, public) = keypair();
    let root = tmp("fifo-man-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("fifo-man-bundle");
    folder(&b, "1.1.0", "1.1.0", &kp);
    let m = b.join(release::MANIFEST);
    mkfifo(&m);
    let r = upgrade_with_deadline(&root, &b, trusting(&public));
    release_fifo(&m);
    assert!(
        matches!(r, Some(Err(_))),
        "the installer must refuse a FIFO at once, it was still waiting after 5 s: {r:?}"
    );
    assert!(unchanged(&root, "1.0.0"));
}

/// PENDING (low): programs are read with an unbounded `std::fs::read`
/// (the panel's download and `verify_dir` stop at `release::MAX_BINARY`).
/// A file one byte over that limit is read whole and only then refused by
/// its hash; a far larger (sparse) one ends root's installer in an
/// out-of-memory abort.
#[tokio::test]
async fn program_larger_than_a_release_binary_is_refused_by_its_size() {
    let (kp, public) = keypair();
    let root = tmp("huge-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("huge-bundle");
    folder(&b, "1.1.0", "1.1.0", &kp);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(b.join(program("gateway")))
        .expect("open");
    f.set_len(release::MAX_BINARY as u64 + 1).expect("sparse");
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("too large");
    assert!(
        e.contains("larger than"),
        "refused by size before it is read whole, not by: {e}"
    );
    assert!(unchanged(&root, "1.0.0"));
}

// ------------------------------------------------------------- B: manifest

/// Validly signed manifests that must still be refused: what is verified
/// is what is parsed, and the parse is strict.
#[tokio::test]
async fn signed_but_malformed_or_foreign_manifests_are_refused() {
    let (kp, public) = keypair();
    let root = tmp("shapes-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("shapes-bundle");
    let assets = programs(&b, "9.9.9");
    let arch = release::arch();
    let other_arch = if arch == "x86_64" {
        "aarch64"
    } else {
        "x86_64"
    };
    let good = format!(r#"{{"product":"ployrix-gateway","version":"9.9.9","assets":{assets}}}"#);
    let with_version =
        |v: &str| format!(r#"{{"product":"ployrix-gateway","version":"{v}","assets":{assets}}}"#);
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "two version keys",
            format!(
                r#"{{"product":"ployrix-gateway","version":"0.0.1","version":"9.9.9","assets":{assets}}}"#
            )
            .into_bytes(),
        ),
        (
            "two product keys",
            format!(
                r#"{{"product":"other","product":"ployrix-gateway","version":"9.9.9","assets":{assets}}}"#
            )
            .into_bytes(),
        ),
        ("data after the document", format!("{good}{{}}").into_bytes()),
        (
            "a byte-order mark",
            [b"\xef\xbb\xbf".as_slice(), good.as_bytes()].concat(),
        ),
        (
            "another product",
            good.replace(r#""product":"ployrix-gateway""#, r#""product":"ployrix""#)
                .into_bytes(),
        ),
        (
            "product in another case",
            good.replace("\"ployrix-gateway\",", "\"Ployrix-Gateway\",")
                .into_bytes(),
        ),
        ("a leading v", with_version("v9.9.9").into_bytes()),
        ("build metadata", with_version("9.9.9+build.1").into_bytes()),
        ("two parts", with_version("9.9").into_bytes()),
        (
            "a number past the limit",
            with_version("99999999999999999999.0.0").into_bytes(),
        ),
        ("a signed number", with_version("-1.0.0").into_bytes()),
        ("an empty version", with_version("").into_bytes()),
        (
            "assets of the other architecture only",
            good.replace(&format!("-linux-{arch}"), &format!("-linux-{other_arch}"))
                .into_bytes(),
        ),
        (
            "asset keys in another case",
            good.replace("\"gateway-linux-", "\"GATEWAY-linux-")
                .into_bytes(),
        ),
        (
            "an asset that names another file",
            good.replace(
                &format!("/gateway/{}\"", program("gateway")),
                "/gateway/../../etc/shadow\"",
            )
            .into_bytes(),
        ),
        ("not an object", b"[]".to_vec()),
    ];
    // A hash that is not one.
    let sha = ployrix_security::sha256_hex(b"\x7fELF gateway 9.9.9");
    cases.push(("a hash that is none", good.replace(&sha, "zz").into_bytes()));
    for (what, manifest) in cases {
        assert_ne!(
            manifest,
            good.as_bytes(),
            "{what}: the case changes nothing"
        );
        sign(&b, &manifest, &kp);
        let r = upgrade(&root, &b, &trusting(&public)).await;
        assert!(r.is_err(), "{what}: accepted");
        assert!(unchanged(&root, "1.0.0"), "{what}: something was placed");
    }
    // The untouched one is fine: the cases above failed for their own reason.
    sign(&b, good.as_bytes(), &kp);
    upgrade(&root, &b, &trusting(&public))
        .await
        .expect("the well-formed manifest");
    assert!(unchanged(&root, "9.9.9"));
}

/// Unknown fields are allowed (signed), and none of them is a path or a
/// flag the installer acts on.
#[tokio::test]
async fn unknown_signed_fields_change_nothing() {
    let (kp, public) = keypair();
    let root = tmp("unknown-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("unknown-bundle");
    let assets = programs(&b, "0.9.0");
    let m = format!(
        r#"{{"product":"ployrix-gateway","version":"0.9.0","allow_downgrade":true,"allow_unsigned":true,"release_version_unknown":true,"install":[{{"path":"/etc/cron.d/x","data":"x"}}],"assets":{assets}}}"#
    );
    sign(&b, m.as_bytes(), &kp);
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("still older");
    assert!(e.contains("older"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
    assert!(!host(&root).path("/etc/cron.d/x").exists());
}

/// Installing the version that is installed again is no downgrade, but the
/// programs must still be the ones the signed manifest names.
#[tokio::test]
async fn a_same_version_reinstall_must_match_the_signed_manifest() {
    let (kp, public) = keypair();
    let root = tmp("same-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("same-bundle");
    folder(&b, "1.0.0", "1.0.0", &kp);
    std::fs::write(b.join(program("gateway-admin")), b"\x7fELF admin other").expect("swap");
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("other bytes");
    assert!(e.contains("SHA-256"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
    // An unsigned manifest for the same version does not help.
    let assets = programs(&b, "1.0.0-evil");
    std::fs::write(
        b.join(release::MANIFEST),
        format!(r#"{{"product":"ployrix-gateway","version":"1.0.0","assets":{assets}}}"#),
    )
    .expect("manifest");
    assert!(upgrade(&root, &b, &trusting(&public)).await.is_err());
    assert!(unchanged(&root, "1.0.0"));
}

/// Pre-releases order as numbers, and a pre-release is older than its
/// release: neither is put over the newer one without the flag.
#[tokio::test]
async fn pre_release_order_decides_a_downgrade() {
    let (kp, public) = keypair();
    let b = tmp("pre-bundle");
    for (installed_v, offered, refused) in [
        ("0.1.0-beta.10", "0.1.0-beta.2", true),
        ("0.1.0", "0.1.0-beta.10", true),
        ("0.1.0", "0.1.0-rc.1", true),
        ("0.1.0-beta.2", "0.1.0-beta.10", false),
        ("0.1.0-beta.10", "0.1.0", false),
        ("0.1.0-beta", "0.1.0-beta.1", false),
        ("0.9.0", "0.10.0", false),
        ("0.10.0", "0.9.9", true),
    ] {
        let root = tmp("pre-root");
        installed(&root, installed_v, &public);
        folder(&b, offered, offered, &kp);
        let r = upgrade(&root, &b, &trusting(&public)).await;
        assert_eq!(r.is_err(), refused, "{installed_v} -> {offered}: {r:?}");
        assert!(unchanged(
            &root,
            if refused { installed_v } else { offered }
        ));
    }
}

/// An old, genuinely signed release cannot be made to look new: its
/// version is inside what was signed.
#[tokio::test]
async fn an_old_signed_manifest_cannot_be_relabelled() {
    let (kp, public) = keypair();
    let root = tmp("relabel-root");
    installed(&root, "2.0.0", &public);
    let b = tmp("relabel-bundle");
    folder(&b, "1.0.0", "1.0.0", &kp);
    let old = std::fs::read_to_string(b.join(release::MANIFEST)).expect("manifest");
    std::fs::write(
        b.join(release::MANIFEST),
        old.replace("\"1.0.0\"", "\"3.0.0\""),
    )
    .expect("relabel");
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("relabelled");
    assert!(e.contains("not signed"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
}

// ------------------------------------------------------------ C: signature

#[tokio::test]
async fn only_an_exact_ed25519_signature_over_the_exact_bytes_is_accepted() {
    let (kp, public) = keypair();
    let root = tmp("sig-root");
    installed(&root, "1.0.0", &public);
    let b = tmp("sig-bundle");
    folder(&b, "1.1.0", "1.1.0", &kp);
    let manifest = std::fs::read(b.join(release::MANIFEST)).expect("manifest");
    let raw = kp.sign(&manifest).as_ref().to_vec();
    let url_safe = base64::engine::general_purpose::URL_SAFE.encode(&raw);
    let mut high_s = raw.clone();
    high_s[63] |= 0x80;
    let bad: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("63 bytes", B64.encode(&raw[..63]).into_bytes()),
        (
            "65 bytes",
            B64.encode([raw.as_slice(), &[0]].concat()).into_bytes(),
        ),
        (
            "twice",
            B64.encode([raw.as_slice(), &raw].concat()).into_bytes(),
        ),
        ("hex", hex::encode(&raw).into_bytes()),
        ("raw bytes", raw.clone()),
        ("all zero", B64.encode([0u8; 64]).into_bytes()),
        ("S out of range", B64.encode(&high_s).into_bytes()),
        (
            "two signatures in the file",
            format!("{0}\n{0}", B64.encode(&raw)).into_bytes(),
        ),
    ];
    for (what, sig) in bad {
        std::fs::write(b.join(release::SIGNATURE), sig).expect("sig");
        assert!(
            upgrade(&root, &b, &trusting(&public)).await.is_err(),
            "{what}: accepted"
        );
        assert!(unchanged(&root, "1.0.0"), "{what}");
    }
    if url_safe != B64.encode(&raw) {
        std::fs::write(b.join(release::SIGNATURE), &url_safe).expect("sig");
        assert!(upgrade(&root, &b, &trusting(&public)).await.is_err());
    }
    // The right signature, but one byte of white space more in the manifest.
    std::fs::write(b.join(release::SIGNATURE), B64.encode(&raw)).expect("sig");
    std::fs::write(
        b.join(release::MANIFEST),
        [manifest.as_slice(), b"\n"].concat(),
    )
    .expect("manifest");
    assert!(upgrade(&root, &b, &trusting(&public)).await.is_err());
    assert!(unchanged(&root, "1.0.0"));
    std::fs::write(b.join(release::MANIFEST), &manifest).expect("manifest");
    upgrade(&root, &b, &trusting(&public))
        .await
        .expect("the untouched release");
}

#[test]
fn a_release_key_is_exactly_32_bytes_of_standard_base64() {
    for n in [0usize, 1, 16, 31, 33, 64] {
        assert!(
            release::parse_public(&B64.encode(vec![7u8; n])).is_err(),
            "{n} bytes"
        );
    }
    let k = [0xfbu8; 32];
    assert!(release::parse_public(&B64.encode(k)).is_ok());
    assert!(release::parse_public(&hex::encode(k)).is_err());
    assert!(
        release::parse_public(&base64::engine::general_purpose::URL_SAFE.encode(k)).is_err(),
        "the URL alphabet"
    );
    assert!(
        release::parse_public(B64.encode(k).trim_end_matches('=')).is_err(),
        "no padding"
    );
    // 44 characters that pass the build script's pattern but leave bits
    // over: not a key (the installer then refuses everything).
    assert!(release::parse_public(&format!("{}B=", "A".repeat(42))).is_err());
}

/// The points of small order on the curve, as Ed25519 public keys.
fn small_order_keys() -> Vec<[u8; 32]> {
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut minus_one = [0xffu8; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    vec![one, [0u8; 32], minus_one]
}

/// PENDING (low, hardening): `parse_public` takes any 32 bytes, also the
/// curve's points of small order (the neutral element `01 00…00`, the
/// all-zero key). `ring` does not refuse them, and for such a key a
/// signature anyone can write (`R` = neutral element, `S` = 0) holds for
/// EVERY manifest. A build or an `update-source --public-key` given such a
/// value by mistake would accept any folder as a signed release.
#[tokio::test]
async fn a_key_of_small_order_is_not_a_release_key() {
    // With the neutral element as the key, this forged signature verifies
    // a manifest nobody signed.
    let neutral = small_order_keys()[0];
    let root = tmp("weak-root");
    installed(&root, "1.0.0", "");
    let b = tmp("weak-bundle");
    let assets = programs(&b, "6.6.6");
    std::fs::write(
        b.join(release::MANIFEST),
        format!(r#"{{"product":"ployrix-gateway","version":"6.6.6","assets":{assets}}}"#),
    )
    .expect("manifest");
    let mut forged = [0u8; 64];
    forged[0] = 1;
    std::fs::write(b.join(release::SIGNATURE), B64.encode(forged)).expect("sig");
    let trust = Trust {
        key: Some(neutral),
        ..Trust::default()
    };
    let r = upgrade(&root, &b, &trust).await;
    assert!(
        r.is_err() && unchanged(&root, "1.0.0"),
        "a release nobody signed was installed: gateway is now {:?}",
        bin(&root, plan::BIN_GATEWAY)
    );
    for k in small_order_keys() {
        assert!(
            release::parse_public(&B64.encode(k)).is_err(),
            "{} is accepted as a release key",
            hex::encode(k)
        );
    }
}

// --------------------------------------------------------------- D: policy

#[test]
fn the_default_policy_trusts_nothing() {
    let none = Trust::default();
    assert!(none.key.is_none() && !none.allow_unsigned && !none.allow_downgrade);
    assert!(none.usable().is_err());
    // The wizard starts from it.
    let app = App::new(host(&tmp("app-root")), tmp("app-bundle"));
    assert!(app.trust.key.is_none() && !app.trust.allow_unsigned && !app.trust.allow_downgrade);
    assert!(app.trust.usable().is_err());

    // This build's own policy.
    let plain = Trust::of_this_build(false, false).expect("policy");
    let flagged = Trust::of_this_build(true, false).expect("policy");
    match plan::release_key() {
        None => {
            assert!(plain.key.is_none() && plain.usable().is_err());
            assert!(flagged.usable().is_ok());
        }
        Some(k) => {
            assert_eq!(plain.key, Some(release::parse_public(k).expect("key")));
            assert!(plain.usable().is_ok());
            assert!(flagged.usable().is_err(), "a keyed build never skips");
        }
    }
}

fn cli(
    root: &Path,
    bundle: &Path,
    cmd: &str,
    flags: &[&str],
    env: &[(&str, &str)],
) -> (bool, String) {
    let mut c = std::process::Command::new(INSTALLER);
    c.args([cmd, "--root"])
        .arg(root)
        .arg("--bundle")
        .arg(bundle)
        .args(flags);
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().expect("installer runs");
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// The key is the one compiled in: nothing in the environment the program
/// is started with makes another key trusted, or the check go away.
#[test]
fn the_environment_at_run_time_cannot_change_the_trusted_key() {
    let (attacker, attacker_public) = keypair();
    let root = tmp("env-root");
    installed(&root, "1.0.0", "");
    let b = tmp("env-bundle");
    folder(&b, "1.1.0", "1.1.0", &attacker);
    let env = [
        ("PLOYRIX_GATEWAY_RELEASE_KEY", attacker_public.as_str()),
        ("PLOYRIX_GATEWAY_UNSIGNED_DEV_BUILD", "1"),
        ("PLOYRIX_GATEWAY_ALLOW_UNSIGNED", "1"),
        ("PLOYRIX_GATEWAY_ALLOW_DOWNGRADE", "1"),
    ];
    let (ok, out) = cli(&root, &b, "upgrade", &[], &env);
    assert!(!ok, "{out}");
    assert!(unchanged(&root, "1.0.0"), "{out}");
    let key = std::process::Command::new(INSTALLER)
        .arg("release-key")
        .env("PLOYRIX_GATEWAY_RELEASE_KEY", &attacker_public)
        .output()
        .expect("installer runs");
    assert_eq!(
        String::from_utf8_lossy(&key.stdout).trim(),
        plan::release_key().unwrap_or("none")
    );
    // The unattended install takes the same road.
    let fresh = tmp("env-install");
    let answers = tmp("env-answers").join("answers.json");
    std::fs::write(
        &answers,
        serde_json::to_vec(&Answers {
            mode: Mode::Headless,
            hostname: "gw1".into(),
            ..Answers::default()
        })
        .expect("json"),
    )
    .expect("answers");
    let (ok, out) = cli(
        &fresh,
        &b,
        "install",
        &["--answers", &answers.to_string_lossy()],
        &env,
    );
    assert!(!ok && untouched(&fresh), "{out}");
    assert!(
        out.contains("without a release public key") || out.contains("not signed"),
        "refused for the release, not for something else: {out}"
    );
}

fn request(root: &Path, json: &[u8]) {
    std::fs::write(
        host(root).path(plan::HOST_DIR).join(host::REQUEST_FILE),
        json,
    )
    .expect("request");
}

fn upgrade_request(version: &str) -> Vec<u8> {
    serde_json::to_vec(&Envelope {
        id: "0123456789abcdef0123456789abcdef".into(),
        requested_by: "owner@example.test".into(),
        requested_at: 1,
        request: Request::Upgrade {
            version: version.into(),
        },
    })
    .expect("json")
}

/// The panel's account chooses the staged files and the request, nothing
/// else: no flag, no key. The key is the one in root's record.
#[tokio::test]
async fn a_panel_request_carries_neither_flags_nor_a_key() {
    let (kp, public) = keypair();
    let (other, other_public) = keypair();
    let root = tmp("panel-root");
    installed(&root, "2.0.0", &public);
    let staging = host(&root).path(plan::HOST_DIR).join(host::STAGING_DIR);

    // Flags or a key in the request: the request is not one.
    for extra in [
        r#""allow_downgrade":true"#,
        r#""allow_unsigned":true"#,
        &format!(r#""public_key":"{other_public}""#),
    ] {
        folder(&staging, "1.0.0", "1.0.0", &kp);
        for body in [
            format!(
                r#"{{"id":"0123456789abcdef0123456789abcdef","requested_by":"o@example.test","requested_at":1,{extra},"request":{{"action":"upgrade","version":"1.0.0"}}}}"#
            ),
            format!(
                r#"{{"id":"0123456789abcdef0123456789abcdef","requested_by":"o@example.test","requested_at":1,"request":{{"action":"upgrade","version":"1.0.0",{extra}}}}}"#
            ),
        ] {
            request(&root, body.as_bytes());
            let r = apply_request(&host(&root), &Live).await;
            assert!(r.is_err(), "{extra}: {r:?}");
            assert!(unchanged(&root, "2.0.0"));
        }
    }
    // An older, genuine release: refused, with no way to say otherwise.
    folder(&staging, "1.0.0", "1.0.0", &kp);
    request(&root, &upgrade_request("1.0.0"));
    let r = apply_request(&host(&root), &Live).await;
    assert!(r.as_ref().is_err_and(|e| e.contains("downgrades")), "{r:?}");
    assert!(unchanged(&root, "2.0.0"));
    // A newer release signed by a key the panel's account made, shipped
    // with that key in every place the account can write.
    folder(&staging, "3.0.0", "3.0.0", &other);
    std::fs::write(staging.join("public-key"), &other_public).expect("key");
    std::fs::write(
        host(&root).path(plan::HOST_DIR).join("install.json"),
        serde_json::to_vec(&serde_json::json!({"answers":{"update":{"url":"https://x.example.test/","public_key":other_public}}})).expect("json"),
    )
    .expect("decoy record");
    request(&root, &upgrade_request("3.0.0"));
    let r = apply_request(&host(&root), &Live).await;
    assert!(r.as_ref().is_err_and(|e| e.contains("not signed")), "{r:?}");
    assert!(unchanged(&root, "2.0.0"));
    // The genuine newer one goes through.
    folder(&staging, "3.0.0", "3.0.0", &kp);
    request(&root, &upgrade_request("3.0.0"));
    apply_request(&host(&root), &Live)
        .await
        .expect("a genuine newer release");
    assert!(unchanged(&root, "3.0.0"));
}

// ------------------------------------------------------------ E: downgrade

/// The "version unknown" mark lives in root's record; a request of the
/// panel that rewrites the record (route sources) keeps it, and the panel
/// stays locked out of updates.
#[tokio::test]
async fn a_panel_request_cannot_clear_the_unknown_version_mark() {
    let (kp, public) = keypair();
    let root = tmp("mark-root");
    installed(&root, "1.0.0", &public);
    let mut m = record(&root);
    m.release_version = None;
    m.release_version_unknown = true;
    std::fs::write(
        host(&root).path(plan::MANIFEST),
        serde_json::to_vec_pretty(&m).expect("json"),
    )
    .expect("record");

    request(
        &root,
        &serde_json::to_vec(&Envelope {
            id: "0123456789abcdef0123456789abcdef".into(),
            requested_by: "owner@example.test".into(),
            requested_at: 1,
            request: Request::Sources {
                sources: Sources::None,
            },
        })
        .expect("json"),
    );
    apply_request(&host(&root), &Live)
        .await
        .expect("sources request");
    assert!(record(&root).release_version_unknown, "the mark is kept");

    let staging = host(&root).path(plan::HOST_DIR).join(host::STAGING_DIR);
    folder(&staging, "0.5.0", "0.5.0", &kp);
    request(&root, &upgrade_request("0.5.0"));
    let r = apply_request(&host(&root), &Live).await;
    assert!(
        r.as_ref().is_err_and(|e| e.contains("version is unknown")),
        "{r:?}"
    );
    assert!(record(&root).release_version_unknown);
}

/// A failed upgrade puts the previous programs back and leaves the record
/// (and so the downgrade baseline) as it was.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_upgrade_restores_programs_and_keeps_the_baseline() {
    let (kp, public) = keypair();
    let root = tmp("rollback-root");
    installed(&root, "2.0.0", &public);
    // The installer's place is a directory: placing it fails after the
    // gateway and the panel were replaced.
    let inst = host(&root).path(plan::BIN_INSTALLER);
    std::fs::remove_file(&inst).expect("rm");
    std::fs::create_dir(&inst).expect("dir");
    let b = tmp("rollback-bundle");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("fails half way");
    assert!(e.contains("restored") || e.contains("left as it is"), "{e}");
    assert!(bin(&root, plan::BIN_GATEWAY).ends_with("2.0.0"));
    assert!(bin(&root, plan::BIN_ADMIN).ends_with("2.0.0"));
    let m = record(&root);
    assert_eq!(m.release_version.as_deref(), Some("2.0.0"));
    assert!(!m.release_version_unknown);
}

/// Commands succeed without running anything.
struct NoCommands;

impl ployrix_gateway_installer::sys::Runner for NoCommands {
    fn run(&self, _: &str, _: &[&str]) -> ployrix_gateway_installer::sys::Output {
        ployrix_gateway_installer::sys::Output {
            ok: true,
            ..Default::default()
        }
    }
}

/// Services that answer their health checks; the gateway serves a
/// configuration for the first `configured` questions only, after
/// `misses` questions that go unanswered, and reports `left_out` parts
/// (one entry per question, the last one from then on).
#[derive(Default)]
struct Services {
    configured: std::sync::Mutex<u32>,
    misses: std::sync::Mutex<u32>,
    left_out: std::sync::Mutex<Vec<u64>>,
    /// `/status` questions left unanswered first (a stopped gateway).
    status_misses: std::sync::Mutex<u32>,
}

impl apply::Health for Services {
    async fn gateway(&self, _: &ployrix_gateway_admin::gateway::GatewayApi) -> Result<(), String> {
        Ok(())
    }
    async fn panel_route(
        &self,
        _: &ployrix_gateway_admin::gateway::GatewayApi,
    ) -> Result<(), String> {
        Ok(())
    }
    async fn gateway_configured(
        &self,
        _: &ployrix_gateway_admin::gateway::GatewayApi,
        tries: u32,
    ) -> Result<(), String> {
        // Asked `tries` times, as the real check does; an unanswered
        // question uses one up.
        for _ in 0..tries {
            let mut misses = self.misses.lock().expect("lock");
            if *misses > 0 {
                *misses -= 1;
                continue;
            }
            let mut left = self.configured.lock().expect("lock");
            *left = left
                .checked_sub(1)
                .ok_or("answered 503 Service Unavailable")?;
            return Ok(());
        }
        Err("no answer in 5 s".into())
    }
    async fn gateway_left_out(
        &self,
        _: &ployrix_gateway_admin::gateway::GatewayApi,
    ) -> Result<apply::LeftOut, String> {
        {
            let mut misses = self.status_misses.lock().expect("lock");
            if *misses > 0 {
                *misses -= 1;
                return Err("connection refused".into());
            }
        }
        let mut l = self.left_out.lock().expect("lock");
        let total = match l.len() {
            0 => 0,
            1 => l[0],
            _ => l.remove(0),
        };
        Ok(apply::LeftOut {
            total,
            parts: (0..total.min(2))
                .map(|i| format!("routes[{i}].action (route 'llm-{i}')"))
                .collect(),
        })
    }
    async fn http(&self, _: u16, _: &str) -> Result<(), String> {
        Ok(())
    }
    async fn socket(&self, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// A gateway that served its stored configuration before an upgrade and
/// starts with none after it (the new program cannot load the document)
/// is a failed upgrade although `/healthz` answers: the previous programs
/// come back. Without a stored document there is nothing to lose and the
/// upgrade stands.
#[tokio::test]
async fn an_upgrade_that_loses_the_stored_configuration_is_rolled_back() {
    let (kp, public) = keypair();
    let b = tmp("lost-config-bundle");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let live = |root: &Path| Host {
        root: root.to_path_buf(),
        runner: Box::new(NoCommands),
        live: true,
    };
    let services = |configured| Services {
        configured: std::sync::Mutex::new(configured),
        ..Services::default()
    };

    let root = tmp("lost-config-root");
    installed(&root, "2.0.0", &public);
    let lkg = host(&root).path(plan::GATEWAY_LAST_KNOWN_GOOD);
    std::fs::create_dir_all(lkg.parent().expect("dir")).expect("dir");
    std::fs::write(&lkg, br#"{"version":1}"#).expect("stored");
    // Configured before, not after.
    let e = apply::upgrade(
        &live(&root),
        &b,
        &trusting(&public),
        &services(1),
        &mut |_| {},
    )
    .await
    .expect_err("refused");
    assert!(e.contains("started without a configuration"), "{e}");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
    assert_eq!(std::fs::read(&lkg).expect("read"), br#"{"version":1}"#);

    // Configured before and after: the upgrade stands.
    apply::upgrade(
        &live(&root),
        &b,
        &trusting(&public),
        &services(2),
        &mut |_| {},
    )
    .await
    .expect("upgrades");
    assert!(unchanged(&root, "3.0.0"));

    // Nothing stored (a gateway that waits for its first configuration):
    // not asked at all.
    let root = tmp("no-config-root");
    installed(&root, "2.0.0", &public);
    apply::upgrade(
        &live(&root),
        &b,
        &trusting(&public),
        &services(0),
        &mut |_| {},
    )
    .await
    .expect("upgrades");
    assert!(unchanged(&root, "3.0.0"));
}

/// A release that has no module for parts of the stored configuration
/// starts and serves the rest, and those parts' routes answer 503. That
/// is not kept silently: the upgrade is rolled back and says which parts
/// and what to do, unless the operator accepted it. Parts that were
/// already left out before the upgrade do not count against it.
#[tokio::test]
async fn an_upgrade_that_stops_serving_parts_of_the_configuration_needs_consent() {
    let (kp, public) = keypair();
    let b = tmp("left-out-bundle");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let live = |root: &Path| Host {
        root: root.to_path_buf(),
        runner: Box::new(NoCommands),
        live: true,
    };
    // Served whole before (0 parts left out), three parts left out after.
    let services = |left_out: &[u64]| Services {
        configured: std::sync::Mutex::new(2),
        left_out: std::sync::Mutex::new(left_out.to_vec()),
        ..Services::default()
    };
    let root = tmp("left-out-root");
    installed(&root, "2.0.0", &public);
    let lkg = host(&root).path(plan::GATEWAY_LAST_KNOWN_GOOD);
    std::fs::create_dir_all(lkg.parent().expect("dir")).expect("dir");
    std::fs::write(&lkg, br#"{"version":1}"#).expect("stored");

    let e = apply::upgrade(
        &live(&root),
        &b,
        &trusting(&public),
        &services(&[0, 3]),
        &mut |_| {},
    )
    .await
    .expect_err("rolled back");
    assert!(e.contains("3 part(s)") && e.contains("answer 503"), "{e}");
    assert!(e.contains("routes[0].action (route 'llm-0')"), "{e}");
    assert!(e.contains("and 1 more"), "{e}");
    assert!(
        e.contains("ployrix-gateway config remove-unavailable") && e.contains("--accept-left-out"),
        "{e}"
    );
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(unchanged(&root, "2.0.0"));

    // Accepted: the release stays, and the operator is told again.
    let mut said = Vec::new();
    apply::upgrade(
        &live(&root),
        &b,
        &Trust {
            accept_left_out: true,
            ..trusting(&public)
        },
        &services(&[0, 3]),
        &mut |m| said.push(m.to_owned()),
    )
    .await
    .expect("upgrades");
    assert!(unchanged(&root, "3.0.0"));
    assert!(
        said.iter()
            .any(|m| m.contains("3 part(s)") && m.contains("remove-unavailable")),
        "{said:?}"
    );

    // Left out before and after alike (a degraded installation taking the
    // next release): nothing new is lost, the upgrade stands.
    let b4 = tmp("left-out-bundle-4");
    folder(&b4, "4.0.0", "4.0.0", &kp);
    apply::upgrade(
        &live(&root),
        &b4,
        &trusting(&public),
        &services(&[3]),
        &mut |_| {},
    )
    .await
    .expect("upgrades");
    assert!(unchanged(&root, "4.0.0"));
}

/// A gateway that was stopped before the upgrade (so it neither served
/// the stored configuration nor told what it left out) is asked after it
/// all the same: a release that leaves parts of the stored configuration
/// out is rolled back without `--accept-left-out`.
#[tokio::test]
async fn an_upgrade_of_a_stopped_gateway_that_leaves_parts_out_needs_consent() {
    let (kp, public) = keypair();
    let b = tmp("stopped-bundle");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let root = tmp("stopped-root");
    installed(&root, "2.0.0", &public);
    let lkg = host(&root).path(plan::GATEWAY_LAST_KNOWN_GOOD);
    std::fs::create_dir_all(lkg.parent().expect("dir")).expect("dir");
    std::fs::write(&lkg, br#"{"version":1}"#).expect("stored");
    let live = Host {
        root: root.clone(),
        runner: Box::new(NoCommands),
        live: true,
    };
    let stopped = || Services {
        configured: std::sync::Mutex::new(1),
        // Every question before the upgrade goes unanswered.
        misses: std::sync::Mutex::new(4),
        status_misses: std::sync::Mutex::new(1),
        left_out: std::sync::Mutex::new(vec![3]),
    };
    let e = apply::upgrade(&live, &b, &trusting(&public), &stopped(), &mut |_| {})
        .await
        .expect_err("rolled back");
    assert!(
        e.contains("3 part(s)") && e.contains("--accept-left-out"),
        "{e}"
    );
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(unchanged(&root, "2.0.0"));

    apply::upgrade(
        &live,
        &b,
        &Trust {
            accept_left_out: true,
            ..trusting(&public)
        },
        &stopped(),
        &mut |_| {},
    )
    .await
    .expect("accepted");
    assert!(unchanged(&root, "3.0.0"));
}

/// The new gateway's status read is asked again when one answer is
/// missed (a gateway busy for a moment after its start): an upgrade that
/// serves everything is not rolled back for it.
#[tokio::test]
async fn a_missed_status_answer_after_the_upgrade_is_asked_again() {
    let (kp, public) = keypair();
    let b = tmp("status-retry-bundle");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let root = tmp("status-retry-root");
    installed(&root, "2.0.0", &public);
    let lkg = host(&root).path(plan::GATEWAY_LAST_KNOWN_GOOD);
    std::fs::create_dir_all(lkg.parent().expect("dir")).expect("dir");
    std::fs::write(&lkg, br#"{"version":1}"#).expect("stored");
    let live = Host {
        root: root.clone(),
        runner: Box::new(NoCommands),
        live: true,
    };
    let services = Services {
        configured: std::sync::Mutex::new(2),
        // The question before the upgrade and the first one after it go
        // unanswered; the second one after it answers: nothing left out.
        status_misses: std::sync::Mutex::new(2),
        left_out: std::sync::Mutex::new(vec![0]),
        ..Services::default()
    };
    apply::upgrade(&live, &b, &trusting(&public), &services, &mut |_| {})
        .await
        .expect("upgrades");
    assert!(unchanged(&root, "3.0.0"));
    assert_eq!(*services.status_misses.lock().expect("lock"), 0);
}

/// One unanswered question before the upgrade does not switch the check
/// after it off: the gateway is asked again, and a release that then
/// starts without the stored configuration is still rolled back.
#[tokio::test]
async fn a_missed_answer_before_the_upgrade_does_not_disable_the_check() {
    let (kp, public) = keypair();
    let b = tmp("missed-bundle");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let root = tmp("missed-root");
    installed(&root, "2.0.0", &public);
    let lkg = host(&root).path(plan::GATEWAY_LAST_KNOWN_GOOD);
    std::fs::create_dir_all(lkg.parent().expect("dir")).expect("dir");
    std::fs::write(&lkg, br#"{"version":1}"#).expect("stored");
    let e = apply::upgrade(
        &Host {
            root: root.clone(),
            runner: Box::new(NoCommands),
            live: true,
        },
        &b,
        &trusting(&public),
        &Services {
            configured: std::sync::Mutex::new(1),
            misses: std::sync::Mutex::new(1),
            ..Services::default()
        },
        &mut |_| {},
    )
    .await
    .expect_err("rolled back");
    assert!(e.contains("started without a configuration"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
}

/// PENDING (low; developer builds with `--allow-unsigned` only): `upgrade`
/// from a folder that names no version marks the record "version unknown",
/// but `install` from the same kind of folder records the INSTALLER's own
/// version as the release's, as a known fact. The panel's updates are then
/// measured against a number nothing vouches for.
#[tokio::test]
async fn an_install_from_a_folder_naming_no_version_records_it_as_unknown() {
    let root = tmp("noversion-root");
    let b = tmp("noversion-bundle");
    programs(&b, "7.0.0");
    install(&root, &b, &unverified())
        .await
        .expect("allowed explicitly");
    let m = record(&root);
    assert!(
        m.release_version_unknown && m.release_version.is_none(),
        "recorded release {:?}, unknown: {}",
        m.release_version,
        m.release_version_unknown
    );
}

// ----------------------------------------- the keyed build's command line

/// The throwaway key this build was given, if the test run names it.
fn build_key() -> Option<Ed25519KeyPair> {
    let pinned = plan::release_key()?;
    let pem = std::fs::read_to_string(std::env::var_os("PGW_TEST_RELEASE_KEY_PEM")?).ok()?;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = B64.decode(body.trim()).ok()?;
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).ok()?;
    (B64.encode(kp.public_key().as_ref()) == pinned).then_some(kp)
}

/// With a key compiled in, the program itself: installs what that key
/// signed, refuses another key's release, an unsigned folder, the override
/// flag and an older release.
#[test]
fn keyed_build_the_program_installs_only_what_its_key_signed() {
    let Some(kp) = build_key() else {
        eprintln!("skipped: not a keyed build with PGW_TEST_RELEASE_KEY_PEM");
        return;
    };
    let (other, _) = keypair();
    let root = tmp("keyed-root");
    installed(&root, "1.0.0", "");
    let b = tmp("keyed-bundle");

    folder(&b, "1.1.0", "1.1.0", &other);
    let (ok, out) = cli(&root, &b, "upgrade", &[], &[]);
    assert!(
        !ok && out.contains("not signed") && unchanged(&root, "1.0.0"),
        "{out}"
    );
    for flags in [
        &["--allow-unsigned"][..],
        &["--allow-unsigned", "--allow-downgrade"][..],
    ] {
        let (ok, out) = cli(&root, &b, "upgrade", flags, &[]);
        assert!(!ok && out.contains("--allow-unsigned is refused"), "{out}");
        assert!(unchanged(&root, "1.0.0"));
    }
    let (ok, out) = cli(&root, &b, "upgrade", &["--allow-downgrade"], &[]);
    assert!(!ok && unchanged(&root, "1.0.0"), "{out}");

    programs(&b, "1.1.0");
    let (ok, out) = cli(&root, &b, "upgrade", &["--allow-downgrade"], &[]);
    assert!(!ok && unchanged(&root, "1.0.0"), "bare folder: {out}");

    folder(&b, "1.1.0", "1.1.0", &kp);
    let (ok, out) = cli(&root, &b, "upgrade", &[], &[]);
    assert!(ok && unchanged(&root, "1.1.0"), "{out}");

    folder(&b, "1.0.5", "1.0.5", &kp);
    let (ok, out) = cli(&root, &b, "upgrade", &[], &[]);
    assert!(
        !ok && out.contains("older") && unchanged(&root, "1.1.0"),
        "{out}"
    );
    let (ok, out) = cli(&root, &b, "upgrade", &["--allow-downgrade"], &[]);
    assert!(ok && unchanged(&root, "1.0.5"), "{out}");

    // The unattended install.
    let fresh = tmp("keyed-install");
    let answers = tmp("keyed-answers").join("answers.json");
    std::fs::write(
        &answers,
        serde_json::to_vec(&Answers {
            mode: Mode::Headless,
            hostname: "gw1".into(),
            ..Answers::default()
        })
        .expect("json"),
    )
    .expect("answers");
    let a = answers.to_string_lossy().into_owned();
    folder(&b, "1.1.0", "1.1.0", &other);
    let (ok, out) = cli(&fresh, &b, "install", &["--answers", &a], &[]);
    assert!(!ok && untouched(&fresh), "{out}");
    let (ok, out) = cli(
        &fresh,
        &b,
        "install",
        &["--answers", &a, "--allow-unsigned"],
        &[],
    );
    assert!(!ok && untouched(&fresh), "{out}");
    folder(&b, "1.1.0", "1.1.0", &kp);
    let (ok, out) = cli(&fresh, &b, "install", &["--answers", &a], &[]);
    assert!(ok, "{out}");
    assert!(bin(&fresh, plan::BIN_GATEWAY).ends_with("1.1.0"));
    assert_eq!(record(&fresh).release_version.as_deref(), Some("1.1.0"));
}

// ------------------------------------------- the panel's database in an undo

/// A server whose panel really opens its database. `systemctl restart` of
/// the panel starts the program in place: this build stands for 3.0.0, and
/// the panel of 2.0.0 is one without its last migration, which refuses a
/// database that has it. The gateway starts with the unit systemd read last,
/// and one from before 3.0.0 ends at once if that has an option it does not
/// know. The health checks answer by what runs.
#[cfg(unix)]
#[derive(Clone)]
struct Server(std::sync::Arc<Machine>);

#[cfg(unix)]
struct Machine {
    root: PathBuf,
    /// The `systemctl` commands, in order.
    ran: std::sync::Mutex<Vec<String>>,
    /// Whether the panel is up, or why not.
    panel: std::sync::Mutex<Result<(), String>>,
    /// The gateway's unit as systemd read it last.
    unit: std::sync::Mutex<String>,
    /// Whether the gateway is up, or why not.
    gateway: std::sync::Mutex<Result<(), String>>,
    /// Programs (their last bytes) that start but never answer.
    mute: Vec<&'static str>,
    /// Parts the gateway of 3.0.0 leaves out.
    left_out: u64,
    /// The panel can be stopped once only (systemd does not answer later).
    one_stop: bool,
    /// The panel (its last bytes) whose check never ends, and that it is
    /// being checked: a run dropped then is one that was killed.
    hangs: Option<&'static str>,
    checking: tokio::sync::Notify,
    /// The restart of the gateway after which it serves no configuration
    /// (1: that of the upgrade, 2: that of its undo).
    no_config: Option<usize>,
    /// The run ends at this step (a command, or a line it says; counted from
    /// 0) as one that is killed.
    dies_at: Option<usize>,
    steps: std::sync::atomic::AtomicUsize,
    /// systemd starts a panel that crashed no more until `reset-failed`.
    start_limit: bool,
    crashed: std::sync::Mutex<bool>,
    /// What every restart of the gateway does.
    on_restart: fn(),
    /// What the server would not have started from, had it been cut off at
    /// one of the commands.
    dead_ends: std::sync::Mutex<Vec<String>>,
}

#[cfg(unix)]
impl Server {
    fn new(root: &Path, mute: &[&'static str], left_out: u64) -> Self {
        Self::with(Machine {
            mute: mute.to_vec(),
            left_out,
            ..Machine::of(root)
        })
    }

    fn with(m: Machine) -> Self {
        Self(std::sync::Arc::new(m))
    }

    /// The run `r` ends without a word when the panel that hangs is
    /// checked, as one that is killed does.
    async fn killed_at_the_check<T: std::fmt::Debug>(&self, r: impl Future<Output = T>) {
        tokio::select! {
            r = r => panic!("it ended by itself: {r:?}"),
            () = self.0.checking.notified() => {}
        }
    }

    fn host(&self) -> Host {
        Host {
            root: self.0.root.clone(),
            runner: Box::new(self.clone()),
            live: true,
        }
    }

    fn ran(&self) -> Vec<String> {
        self.0.ran.lock().expect("lock").clone()
    }

    /// The versions of the panel that were started, in order.
    fn panels_started(&self) -> Vec<String> {
        self.ran()
            .iter()
            .filter_map(|c| c.strip_prefix("started panel ").map(str::to_owned))
            .collect()
    }

    fn answers(&self, path: &str) -> Result<(), String> {
        let program = bin(&self.0.root, path);
        if self.0.mute.iter().any(|m| program.ends_with(m)) {
            Err("no answer".into())
        } else {
            Ok(())
        }
    }

    fn gateway_answers(&self) -> Result<(), String> {
        self.0.gateway.lock().expect("lock").clone()?;
        self.answers(plan::BIN_GATEWAY)
    }

    fn start_gateway(&self) -> Result<(), String> {
        let newer = bin(&self.0.root, plan::BIN_GATEWAY).ends_with("3.0.0");
        let unit = self.0.unit.lock().expect("lock");
        let mut options = unit.split_whitespace().filter(|w| w.starts_with("--"));
        match options.find(|o| !newer && !KNOWN_BEFORE.contains(o)) {
            Some(option) => Err(format!("unknown option '{option}'")),
            None => Ok(()),
        }
    }

    fn panel_answers(&self) -> Result<(), String> {
        self.0.panel.lock().expect("lock").clone()?;
        self.answers(plan::BIN_ADMIN)
    }

    /// One more step of a run, unless it is the one it ends at.
    fn step(&self) {
        let n = self
            .0
            .steps
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.0.dies_at == Some(n) {
            // Without the message of a panic.
            std::panic::resume_unwind(Box::new("killed"));
        }
    }

    /// How often the gateway was restarted.
    fn gateway_restarts(&self) -> usize {
        self.ran()
            .iter()
            .filter(|c| c.contains("restart ployrix-gateway.service"))
            .count()
    }

    /// The version of the panel in place.
    fn panel(&self) -> String {
        let program = bin(&self.0.root, plan::BIN_ADMIN);
        program.rsplit(' ').next().unwrap_or_default().to_owned()
    }

    /// Whether the panel in place would start with the database in place
    /// and find its data, looked at in a copy. Once for the same files: a
    /// look writes a database to the disk, and a run has many commands.
    fn would_start(&self) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        type Looks = std::collections::BTreeMap<String, Result<(), String>>;
        static LOOKS: std::sync::Mutex<Looks> = std::sync::Mutex::new(Looks::new());
        let data = host(&self.0.root).path(plan::ADMIN_DATA_DIR);
        let version = self.panel();
        let files = ["admin.db", "admin.db-wal", "admin.key"];
        let seen = files.map(|name| {
            let file = data.join(name);
            let mode = std::fs::metadata(&file).ok()?.permissions().mode();
            Some((
                mode,
                ployrix_security::sha256_hex(&std::fs::read(file).ok()?),
            ))
        });
        let seen = format!("{version} {seen:?}");
        if let Some(known) = LOOKS.lock().expect("lock").get(&seen) {
            return known.clone();
        }
        let copy = tmp("look");
        for name in files {
            let _ = std::fs::copy(data.join(name), copy.join(name));
        }
        let r = std::thread::spawn({
            let copy = copy.clone();
            move || block_on(has_account_in(&version, &copy))
        })
        .join()
        .expect("look");
        let _ = std::fs::remove_dir_all(copy);
        LOOKS.lock().expect("lock").insert(seen, r.clone());
        r
    }

    fn start_panel(&self) -> Result<(), String> {
        let data = host(&self.0.root).path(plan::ADMIN_DATA_DIR);
        let version = self.panel();
        std::thread::spawn(move || {
            block_on(async {
                opened(&version, &data).await?.close().await;
                Ok(())
            })
        })
        .join()
        .expect("start")
    }
}

#[cfg(unix)]
impl ployrix_gateway_installer::sys::Runner for Server {
    fn run(&self, program: &str, args: &[&str]) -> ployrix_gateway_installer::sys::Output {
        let failed = |why: &str| ployrix_gateway_installer::sys::Output {
            stderr: why.into(),
            ..Default::default()
        };
        self.step();
        self.0
            .ran
            .lock()
            .expect("lock")
            .push(format!("{program} {}", args.join(" ")));
        if let Err(e) = self.would_start() {
            self.0
                .dead_ends
                .lock()
                .expect("lock")
                .push(format!("at {program} {}: {e}", args.join(" ")));
        }
        match args {
            ["stop", "ployrix-gateway-admin.service"] => {
                let stops = self.ran().iter().filter(|c| c.contains(" stop ")).count();
                if self.0.one_stop && stops > 1 {
                    return failed("Connection timed out");
                }
                *self.0.panel.lock().expect("lock") = Err("stopped".into());
            }
            ["reset-failed", "ployrix-gateway-admin.service"] => {
                *self.0.crashed.lock().expect("lock") = false;
            }
            ["restart", "ployrix-gateway-admin.service"] => {
                let mut crashed = self.0.crashed.lock().expect("lock");
                if self.0.start_limit && *crashed {
                    return failed("Start request repeated too quickly.");
                }
                *crashed = self.answers(plan::BIN_ADMIN).is_err();
                self.0
                    .ran
                    .lock()
                    .expect("lock")
                    .push(format!("started panel {}", self.panel()));
                let started = self.start_panel();
                *self.0.panel.lock().expect("lock") = started;
            }
            ["daemon-reload"] => {
                *self.0.unit.lock().expect("lock") = gateways_unit(&self.0.root);
            }
            ["restart", "ployrix-gateway.service"] => {
                (self.0.on_restart)();
                let started = self.start_gateway();
                *self.0.gateway.lock().expect("lock") = started;
            }
            _ => {}
        }
        ployrix_gateway_installer::sys::Output {
            ok: true,
            ..Default::default()
        }
    }
}

#[cfg(unix)]
impl apply::Health for Server {
    async fn gateway(&self, _: &ployrix_gateway_admin::gateway::GatewayApi) -> Result<(), String> {
        self.gateway_answers()
    }
    async fn panel_route(
        &self,
        _: &ployrix_gateway_admin::gateway::GatewayApi,
    ) -> Result<(), String> {
        Ok(())
    }
    async fn gateway_configured(
        &self,
        _: &ployrix_gateway_admin::gateway::GatewayApi,
        _: u32,
    ) -> Result<(), String> {
        if self.0.no_config == Some(self.gateway_restarts()) {
            return Err("answered 503 Service Unavailable".into());
        }
        Ok(())
    }
    async fn gateway_left_out(
        &self,
        _: &ployrix_gateway_admin::gateway::GatewayApi,
    ) -> Result<apply::LeftOut, String> {
        let newer = bin(&self.0.root, plan::BIN_GATEWAY).ends_with("3.0.0");
        Ok(apply::LeftOut {
            total: if newer { self.0.left_out } else { 0 },
            parts: Vec::new(),
        })
    }
    async fn http(&self, _: u16, _: &str) -> Result<(), String> {
        if let Some(v) = self.0.hangs
            && bin(&self.0.root, plan::BIN_ADMIN).ends_with(v)
        {
            self.0.checking.notify_one();
            std::future::pending::<()>().await;
        }
        self.panel_answers()
    }
    async fn socket(&self, _: &str, _: &str) -> Result<(), String> {
        self.panel_answers()
    }
}

#[cfg(unix)]
impl Machine {
    fn of(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            ran: Default::default(),
            panel: std::sync::Mutex::new(Ok(())),
            unit: std::sync::Mutex::new(gateways_unit(root)),
            gateway: std::sync::Mutex::new(Ok(())),
            mute: Vec::new(),
            left_out: 0,
            one_stop: false,
            hangs: None,
            checking: Default::default(),
            no_config: None,
            dies_at: None,
            steps: Default::default(),
            start_limit: false,
            crashed: Default::default(),
            on_restart: || {},
            dead_ends: Default::default(),
        }
    }
}

#[cfg(unix)]
fn block_on<T>(f: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

/// The steps that the panel of `version` takes a database through: 3.0.0
/// all that this build has, every other one not the last.
#[cfg(unix)]
async fn steps_of(version: &str) -> sqlx::migrate::Migrator {
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("../admin/migrations");
    let mut files: Vec<PathBuf> = std::fs::read_dir(all)
        .expect("the steps")
        .flatten()
        .map(|e| e.path())
        .collect();
    files.sort();
    if version != "3.0.0" {
        files.pop();
    }
    let dir = tmp("steps");
    for f in files {
        std::fs::copy(&f, dir.join(f.file_name().expect("name"))).expect("a step");
    }
    let steps = sqlx::migrate::Migrator::new(dir.as_path()).await;
    let _ = std::fs::remove_dir_all(dir);
    steps.expect("steps")
}

/// The database in `data`, opened as the panel of `version` does at its
/// start, or why that one does not start.
#[cfg(unix)]
async fn opened(version: &str, data: &Path) -> Result<sqlx::SqlitePool, String> {
    if version == "3.0.0" {
        return match ployrix_gateway_admin::store::Store::open(data).await {
            Ok(s) => Ok(s.pool),
            Err(e) => Err(e.to_string()),
        };
    }
    let pool = raw(data, true).await?;
    match steps_of(version).await.run(&pool).await {
        Ok(()) => Ok(pool),
        Err(e) => {
            pool.close().await;
            Err(e.to_string())
        }
    }
}

/// The database in `data` as it is.
#[cfg(unix)]
async fn raw(data: &Path, make: bool) -> Result<sqlx::SqlitePool, String> {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
    let options = SqliteConnectOptions::new()
        .filename(data.join("admin.db"))
        .create_if_missing(make)
        .journal_mode(SqliteJournalMode::Wal);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|e| e.to_string())
}

/// The panel is used: the setting `key` is made, and its entry in the
/// history. Answers its database, open.
#[cfg(unix)]
async fn used(data: &Path, key: &'static str) -> sqlx::SqlitePool {
    let pool = raw(data, false).await.expect("the database");
    for sql in [
        "INSERT INTO settings (key, value) VALUES (?, '')",
        "INSERT INTO audit (at, actor, action, target) VALUES (1, 'owner', 'settings.changed', ?)",
    ] {
        sqlx::query(sql)
            .bind(key)
            .execute(&pool)
            .await
            .expect("a change in the panel");
    }
    pool
}

/// How many rows the query `sql` counts.
#[cfg(unix)]
async fn count(pool: &sqlx::SqlitePool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// That the panel of `version` opens the database in `data` and finds its
/// account there.
#[cfg(unix)]
async fn has_account_in(version: &str, data: &Path) -> Result<(), String> {
    let pool = opened(version, data).await?;
    let owner = "SELECT COUNT(*) FROM users WHERE email = 'owner@example.test'";
    let found = count(&pool, owner).await;
    pool.close().await;
    match found {
        1 => Ok(()),
        _ => Err("it opens, but its account is not there".into()),
    }
}

/// [`has_account_in`] for the panel of 2.0.0.
#[cfg(unix)]
async fn has_account(data: &Path) -> Result<(), String> {
    has_account_in("2.0.0", data).await
}

/// A release folder whose panel holds the checksums of the steps it knows,
/// as a real one does.
#[cfg(unix)]
async fn folder_of_a_panel(dir: &Path, version: &str, kp: &Ed25519KeyPair) {
    folder(dir, version, version, kp);
    let file = dir.join(program("gateway-admin"));
    let mut real = b"\x7fELF ".to_vec();
    for step in steps_of(version).await.iter() {
        real.extend_from_slice(&step.checksum);
    }
    real.extend(format!(" gateway-admin {version}").into_bytes());
    let manifest = std::fs::read_to_string(dir.join(release::MANIFEST)).expect("manifest");
    let named = ployrix_security::sha256_hex(&std::fs::read(&file).expect("program"));
    let manifest = manifest.replace(&named, &ployrix_security::sha256_hex(&real));
    std::fs::write(&file, real).expect("program");
    sign(dir, manifest.as_bytes(), kp);
}

/// The folder of 2.0.0 beside the one of 3.0.0 that [`panel_with_data`]
/// answers.
#[cfg(unix)]
fn of_before(bundle: &Path) -> PathBuf {
    bundle.with_extension("before")
}

/// A folder of 3.0.1, with the programs that are in the one of 3.0.0.
#[cfg(unix)]
fn of_3_0_1(bundle: &Path) -> (PathBuf, Trust) {
    let (kp, public) = keypair();
    let next = tmp("3-0-1");
    for e in std::fs::read_dir(bundle).expect("list").flatten() {
        std::fs::copy(e.path(), next.join(e.file_name())).expect("copy");
    }
    let manifest = std::fs::read_to_string(next.join(release::MANIFEST)).expect("manifest");
    let manifest = manifest.replace(r#""version":"3.0.0""#, r#""version":"3.0.1""#);
    sign(&next, manifest.as_bytes(), &kp);
    (next, trusting(&public))
}

/// Puts the database of the closed panel back as its files were while it
/// was open, as after a stop that did not close it; answers the sizes of
/// the database and of its log.
#[cfg(unix)]
async fn close_leaving_the_log(data: &Path, pool: sqlx::SqlitePool) -> [usize; 2] {
    let files = ["admin.db", "admin.db-wal"].map(|n| {
        (
            n,
            std::fs::read(data.join(n)).expect("a file of the open database"),
        )
    });
    pool.close().await;
    for (name, bytes) in &files {
        std::fs::write(data.join(name), bytes).expect("write");
        as_the_panel_makes_it(&data.join(name));
    }
    files.map(|(_, bytes)| bytes.len())
}

/// The mode without which the panel does not open its database.
#[cfg(unix)]
fn as_the_panel_makes_it(file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).expect("mode");
}

/// The database of the panel of 2.0.0 with an account in it, open.
#[cfg(unix)]
async fn with_account(data: &Path) -> sqlx::SqlitePool {
    let pool = opened("2.0.0", data).await.expect("the panel of 2.0.0");
    as_the_panel_makes_it(&data.join("admin.db"));
    sqlx::query("INSERT INTO users (email, password_hash, role, created_at, password_changed_at) VALUES ('owner@example.test', '-', 'owner', 0, 0)")
        .execute(&pool)
        .await
        .expect("its data");
    sqlx::query("INSERT INTO audit (at, actor, action) VALUES (0, 'installer', 'user.created')")
        .execute(&pool)
        .await
        .expect("its history");
    pool
}

/// [`panel_with_data`], stopped with its log beside the database.
#[cfg(unix)]
async fn panel_with_log(tag: &str) -> (PathBuf, PathBuf, Trust, PathBuf) {
    let (root, b, trust, data) = panel_with_data(tag).await;
    std::fs::remove_file(data.join("admin.db")).expect("rm");
    let pool = with_account(&data).await;
    let [db, log] = close_leaving_the_log(&data, pool).await;
    assert!(db < log, "nearly everything is in the log");
    (root, b, trust, data)
}

/// An installed panel at 2.0.0 with a database and a stored configuration,
/// a release 3.0.0 beside it, and the panel's data folder.
#[cfg(unix)]
async fn panel_with_data(tag: &str) -> (PathBuf, PathBuf, Trust, PathBuf) {
    let (kp, public) = keypair();
    let b = tmp(&format!("{tag}-bundle"));
    folder_of_a_panel(&b, "3.0.0", &kp).await;
    folder_of_a_panel(&of_before(&b), "2.0.0", &kp).await;
    let root = tmp(&format!("{tag}-root"));
    installed(&root, "2.0.0", &public);
    // As the real ones, it tells which databases it opens.
    give_panel(&root, &of_before(&b));
    let mut m = record(&root);
    m.units = vec![
        "ployrix-gateway.service".into(),
        "ployrix-gateway-admin.service".into(),
    ];
    keep_record(&root, &m);
    record_panel(&root, "2.0.0");
    let data = host(&root).path(plan::ADMIN_DATA_DIR);
    // The key is the same for both; it comes with a first database.
    let first = opened("3.0.0", &data).await.expect("a first start");
    first.close().await;
    std::fs::remove_file(data.join("admin.db")).expect("rm");
    with_account(&data).await.close().await;
    let lkg = host(&root).path(plan::GATEWAY_LAST_KNOWN_GOOD);
    std::fs::create_dir_all(lkg.parent().expect("dir")).expect("dir");
    std::fs::write(&lkg, br#"{"version":1}"#).expect("stored");
    (root, b, trusting(&public), data)
}

/// The options in the unit of the release before.
#[cfg(unix)]
const KNOWN_BEFORE: [&str; 8] = [
    "--config",
    "--state-dir",
    "--admin",
    "--admin-socket",
    "--admin-token-file",
    "--node-id",
    "--drain-seconds",
    "--log-format",
];

fn gateways_unit(root: &Path) -> String {
    std::fs::read_to_string(host(root).path(plan::UNIT_GATEWAY)).unwrap_or_default()
}

/// An upgrade brings the unit of the new release, and one that is undone puts
/// the old one back and has systemd read it. The same without a panel.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_and_its_undoing_change_the_gateways_unit_with_the_program() {
    for mode in [Mode::Panel, Mode::Headless] {
        let (root, b, trust, _) = panel_with_data("unit").await;
        let mut m = record(&root);
        if mode == Mode::Headless {
            m.units.retain(|u| u == "ployrix-gateway.service");
        }
        m.answers.mode = mode;
        let older = unit_before(&m.answers);
        let newer = plan::gateway_unit(&m.answers);
        assert_ne!(older, newer);
        std::fs::write(host(&root).path(plan::UNIT_GATEWAY), &older).expect("unit");
        m.files[0].sha256 = ployrix_security::sha256_hex(older.as_bytes());
        let text = serde_json::to_vec_pretty(&m).expect("json");
        std::fs::write(host(&root).path(plan::MANIFEST), text).expect("record");

        // The new gateway starts, and never answers.
        let server = Server::new(&root, &["3.0.0"], 0);
        let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect_err("undone");
        assert!(e.contains("previous binaries were restored"), "{e}");
        assert!(!e.contains("did not come up"), "{e}");
        assert_eq!(gateways_unit(&root), older);
        assert_eq!(*server.0.unit.lock().expect("lock"), older, "reloaded");
        server.gateway_answers().expect("the older gateway runs");

        // It answers: the new unit stays, and the record knows it.
        let server = Server::new(&root, &[], 0);
        let notes = apply::upgrade_noting(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect("upgrades");
        let of_the_unit = notes.iter().find(|n| n.contains(plan::UNIT_GATEWAY));
        assert_eq!(of_the_unit, None, "nobody changed it by hand");
        assert_eq!(gateways_unit(&root), newer);
        assert_eq!(*server.0.unit.lock().expect("lock"), newer, "reloaded");
        server.gateway_answers().expect("runs");
        let sha = ployrix_security::sha256_hex(newer.as_bytes());
        assert!(record(&root).files.iter().any(|f| f.sha256 == sha));

        if mode == Mode::Panel {
            continue; // Its database is the newer panel's now.
        }
        // Back to an earlier release: with its own installer, which leaves
        // the unit, or with its program put in the place by hand.
        std::fs::write(host(&root).path(plan::BIN_GATEWAY), "\x7fELF gateway 2.0.0").expect("bin");
        let restart = ["restart", "ployrix-gateway.service"];
        assert!(server.host().run("systemctl", &restart).ok);
        server.gateway_answers().expect("the older gateway runs");
        // With the newer one.
        let (kp, public) = keypair();
        let earlier = tmp("unit-earlier");
        folder(&earlier, "2.5.0", "2.5.0", &kp);
        let back = Trust {
            allow_downgrade: true,
            ..trusting(&public)
        };
        apply::upgrade(&server.host(), &earlier, &back, &server, &mut |_| {})
            .await
            .expect("goes back");
        server.gateway_answers().expect("runs");
    }
}

/// What an operator wrote into the unit may be what a site needs, and the
/// new gateway knows those options too: an upgrade leaves such a unit as it
/// is, and says what is missing from it.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_leaves_a_gateways_unit_that_was_changed_by_hand() {
    let (root, _, _, _) = panel_with_data("unit-by-hand").await;
    let (kp, public) = keypair();
    let b = tmp("unit-by-hand-new");
    folder(&b, "3.0.0", "3.0.0", &kp);
    let by_hand = gateways_unit(&root).replace("ProtectHome=yes", "ProtectHome=read-only");
    std::fs::write(host(&root).path(plan::UNIT_GATEWAY), &by_hand).expect("edit");
    let server = Server::new(&root, &[], 0);
    let notes = apply::upgrade_noting(&server.host(), &b, &trusting(&public), &server, &mut |_| {})
        .await
        .expect("upgrades");
    assert_eq!(gateways_unit(&root), by_hand);
    let note = notes
        .iter()
        .find(|n| n.contains(plan::UNIT_GATEWAY))
        .unwrap_or_else(|| panic!("{notes:?}"));
    // (Without the folder, the variables would keep it from starting.)
    let lacks = "that yours has not: LogsDirectory=ployrix-gateway, LogsDirectoryMode=0750, Environment=GATEWAY_ACCESS_LOG_FILE=/var/log/ployrix-gateway/access.log, Environment=GATEWAY_ACCESS_LOG_MAX_MIB=100, Environment=GATEWAY_ACCESS_LOG_KEEP=5.";
    assert!(note.contains("repair") && note.contains(lacks), "{note}");
    // The record does not take it for the installer's.
    let sha = ployrix_security::sha256_hex(by_hand.as_bytes());
    assert!(record(&root).files.iter().all(|f| f.sha256 != sha));
}

/// Puts the panel's program of the release in `folder` in its place.
#[cfg(unix)]
fn give_panel(root: &Path, folder: &Path) {
    let (from, to) = (program("gateway-admin"), host(root).path(plan::BIN_ADMIN));
    std::fs::copy(folder.join(from), to).expect("panel");
}

/// The record says that the panel in place is the installed one, of the
/// release `version`.
#[cfg(unix)]
fn record_panel(root: &Path, version: &str) {
    let mut m = record(root);
    let panel = std::fs::read(host(root).path(plan::BIN_ADMIN)).expect("panel");
    m.files.retain(|f| f.path != plan::BIN_ADMIN);
    m.files.push(plan::Owned {
        path: plan::BIN_ADMIN.into(),
        sha256: ployrix_security::sha256_hex(&panel),
    });
    m.release_version = Some(version.into());
    keep_record(root, &m);
}

/// Writes the record of the installation under `root`.
fn keep_record(root: &Path, m: &Manifest) {
    std::fs::write(
        host(root).path(plan::MANIFEST),
        serde_json::to_vec_pretty(m).expect("json"),
    )
    .expect("record");
}

/// The names in the panel's data folder that an upgrade made.
#[cfg(unix)]
fn copies(data: &Path) -> Vec<String> {
    let mut all: Vec<String> = std::fs::read_dir(data)
        .expect("list")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !["admin.db", "admin.db-wal", "admin.db-shm"].contains(&n.as_str()))
        .filter(|n| n.starts_with("admin.db"))
        .collect();
    all.sort();
    all
}

/// The names of the copy that is kept of the database of `release`.
#[cfg(unix)]
fn kept(release: &str) -> [String; 2] {
    ["admin.db-wal", "admin.db"].map(|n| format!("{n}.release-{release}"))
}

/// A newer panel brings its database up to date as soon as it starts. When
/// its checks fail and the upgrade is undone, the panel put back finds the
/// database as it was, with its data, and starts.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_that_is_undone_leaves_a_panel_that_starts() {
    let (root, b, trust, data) = panel_with_data("undone").await;
    let before = std::fs::read(data.join("admin.db")).expect("database");
    let server = Server::new(&root, &["admin 3.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(!e.contains("journalctl"), "everything came back: {e}");
    assert!(unchanged(&root, "2.0.0"));
    assert_eq!(server.panels_started(), ["3.0.0", "2.0.0"]);
    server.panel_answers().expect("the panel that was put back");
    assert!(
        std::fs::read(data.join("admin.db")).expect("database") == before,
        "the database is the one of before the upgrade"
    );
    assert_eq!(copies(&data), [""; 0]);
    has_account(&data).await.expect("its data is there");
}

/// The gateway is restarted and checked first: a release refused for what
/// its gateway does not serve never starts its panel, so the database is
/// not touched at all.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_refused_for_the_gateway_never_starts_the_new_panel() {
    for (tag, mute, left_out) in [
        ("refused-parts", &[][..], 3),
        ("refused-gateway", &["gateway 3.0.0"][..], 0),
    ] {
        let (root, b, trust, data) = panel_with_data(tag).await;
        let before = std::fs::read(data.join("admin.db")).expect("database");
        let server = Server::new(&root, mute, left_out);
        let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect_err("undone");
        assert!(e.contains("previous binaries were restored"), "{e}");
        assert!(unchanged(&root, "2.0.0"));
        assert_eq!(server.panels_started(), ["2.0.0"], "{tag}");
        server.panel_answers().expect("the panel runs again");
        assert!(std::fs::read(data.join("admin.db")).expect("database") == before);
        assert_eq!(copies(&data), [""; 0]);
    }
}

/// What does not come up after the undo is said, each service with the
/// command that shows why.
#[cfg(unix)]
#[tokio::test]
async fn a_service_that_stays_down_after_the_undo_is_said() {
    let (root, b, trust, _) = panel_with_data("down-panel").await;
    let server = Server::new(&root, &["admin 3.0.0", "admin 2.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(e.contains("previous admin panel did not come up"), "{e}");
    assert!(e.contains("journalctl -u ployrix-gateway-admin"), "{e}");
    assert!(!e.contains("previous gateway did not come up"), "{e}");

    let (root, b, trust, _) = panel_with_data("down-gateway").await;
    let server = Server::new(&root, &["gateway 3.0.0", "gateway 2.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("previous gateway did not come up"), "{e}");
    assert!(e.contains("journalctl -u ployrix-gateway"), "{e}");
    // A gateway that stays down does not keep the panel from starting.
    assert_eq!(server.panels_started(), ["2.0.0"]);
}

/// A database that cannot be put back is said, with the place of its copy,
/// which stays; so does the panel that refuses the newer database.
#[cfg(unix)]
#[tokio::test]
async fn a_database_that_is_not_put_back_is_said_and_its_copy_stays() {
    let (root, b, trust, data) = panel_with_data("not-back").await;
    let before = std::fs::read(data.join("admin.db")).expect("database");
    let server = Server::with(Machine {
        mute: vec!["admin 3.0.0"],
        one_stop: true,
        ..Machine::of(&root)
    });
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    let copy = data.join("admin.db.before-upgrade-from-2.0.0");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(e.contains("database was NOT put back"), "{e}");
    assert!(e.contains(&copy.display().to_string()), "{e}");
    assert!(e.contains("previous admin panel did not come up"), "{e}");
    assert!(std::fs::read(&copy).expect("the copy") == before);
}

/// The panel is stopped before its database is copied, and that before the
/// new one starts: only then the copy is whole. The one copy that stays
/// after an upgrade is what the release before left, for going back to it.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_that_stands_keeps_the_database_of_the_release_before() {
    let (root, b, trust, data) = panel_with_log("stands").await;
    // Of other releases, and what a run that was cut off began.
    for left in ["release-1.0.0", "release-3.0.0", "release-unknown", "next"] {
        for name in ["admin.db", "admin.db-wal"] {
            std::fs::write(data.join(format!("{name}.{left}")), b"older").expect("left");
        }
    }
    let server = Server::new(&root, &[], 0);
    let notes = apply::upgrade_noting(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect("upgrades");
    assert!(unchanged(&root, "3.0.0"));
    assert_eq!(server.panels_started(), ["3.0.0"]);
    assert_eq!(copies(&data), kept("2.0.0"));
    assert_eq!(record(&root).kept_database.as_deref(), Some("2.0.0"));
    let place = data.join("admin.db.release-2.0.0").display().to_string();
    let note = notes.iter().find(|n| n.contains(&place)).expect("a note");
    assert!(
        note.contains("release 2.0.0") && note.contains("KiB"),
        "{note}"
    );
    let look = tmp("stands-look");
    for name in ["admin.db", "admin.db-wal"] {
        let copy = data.join(format!("{name}.release-2.0.0"));
        std::fs::copy(copy, look.join(name)).expect("copy");
    }
    has_account(&look).await.expect("2.0.0 opens it");
    let ran = server.ran();
    let at = |what: &str| ran.iter().position(|c| c == what).expect("ran");
    assert!(at("systemctl stop ployrix-gateway-admin.service") < at("started panel 3.0.0"));
}

/// A database that cannot be copied aside ends the upgrade before the new
/// panel starts; the panel that was there runs again. What can be seen
/// before is said with nothing stopped.
#[cfg(unix)]
#[tokio::test]
async fn a_database_that_cannot_be_copied_ends_the_upgrade_before_the_new_panel_starts() {
    type Case = (&'static str, fn(&Path), &'static [&'static str]);
    let cases: [Case; 2] = [
        // Nothing the installer makes: it is not removed, so no copy fits.
        (
            "admin.db.before-upgrade-from-2.0.0",
            |data| {
                std::fs::create_dir(data.join("admin.db.before-upgrade-from-2.0.0")).expect("dir");
            },
            &[],
        ),
        (
            "2 names",
            |data| {
                std::fs::hard_link(data.join("admin.db"), data.join("second")).expect("hard link");
            },
            &["2.0.0"],
        ),
    ];
    for (why, make, started) in cases {
        let (root, b, trust, data) = panel_with_data("no-copy").await;
        let before = std::fs::read(data.join("admin.db")).expect("database");
        make(&data);
        let server = Server::new(&root, &[], 0);
        let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect_err("no copy");
        assert!(e.contains(why), "{e}");
        assert!(e.contains("Nothing was installed"), "{e}");
        assert!(unchanged(&root, "2.0.0"));
        assert_eq!(server.panels_started(), started, "{why}");
        // Nothing of the gateway was replaced, so it is left running.
        assert_eq!(server.gateway_restarts(), 0);
        server.panel_answers().expect("it runs");
        assert!(std::fs::read(data.join("admin.db")).expect("database") == before);
    }
}

/// The data folder belongs to the panel's account, and the upgrade runs as
/// root: a link there is never followed. One in the database's place ends
/// the upgrade; one in the copy's place is removed, not written through.
#[cfg(unix)]
#[tokio::test]
async fn a_link_in_the_panels_folder_is_never_followed_by_an_upgrade() {
    use std::os::unix::fs::symlink;
    let outside = tmp("db-link-outside").join("secret");
    std::fs::write(&outside, b"not the panel's").expect("outside");

    let (root, b, trust, data) = panel_with_data("db-link").await;
    std::fs::remove_file(data.join("admin.db")).expect("rm");
    symlink(&outside, data.join("admin.db")).expect("link");
    let server = Server::new(&root, &[], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("a link");
    assert!(e.contains("symbolic link"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
    assert!(!server.panels_started().contains(&"3.0.0".to_owned()));
    assert_eq!(copies(&data), [""; 0]);

    for mute in [&[][..], &["admin 3.0.0"][..]] {
        let (root, b, trust, data) = panel_with_data("copy-link").await;
        let copy = data.join("admin.db.before-upgrade-from-2.0.0");
        symlink(&outside, copy).expect("link");
        let server = Server::new(&root, mute, 0);
        let r = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {}).await;
        assert_eq!(r.is_ok(), mute.is_empty(), "{r:?}");
        server.panel_answers().expect("the panel runs");
        let made = copies(&data);
        let of_before = r.map_or_else(|_| Vec::new(), |()| kept("2.0.0").to_vec());
        assert_eq!(made, of_before);
        for name in made.iter().map(String::as_str).chain(["admin.db"]) {
            let kind = data.join(name).symlink_metadata().expect("a file");
            assert!(kind.is_file(), "{name}");
        }
    }
    assert_eq!(
        std::fs::read(&outside).expect("outside"),
        b"not the panel's"
    );
}

/// Nearly everything a panel wrote may be in its log when it has stopped.
/// After an undo it is all there, and wherever the run is cut off, what is
/// in place starts: the older panel never meets the newer one's database.
#[cfg(unix)]
#[tokio::test]
async fn an_undo_brings_back_what_is_in_the_log_and_never_passes_a_dead_end() {
    let (root, b, trust, data) = panel_with_log("undo-log").await;
    let server = Server::new(&root, &["admin 3.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
    server.panel_answers().expect("the panel runs again");
    has_account(&data).await.expect("with its data");
    assert_eq!(*server.0.dead_ends.lock().expect("lock"), [""; 0]);
    assert_eq!(copies(&data), [""; 0]);
}

/// Until the undo has put the previous program back, a command of root's (a
/// timer's `ployrix-gateway-admin backup create`) runs the new one, and that
/// brings the database which was just put back to its own form. The previous
/// panel gets it as it was all the same.
#[cfg(unix)]
#[tokio::test]
async fn a_command_in_the_middle_of_an_undo_does_not_cost_the_database() {
    let (root, b, trust, data) = panel_with_log("undo-command").await;
    let server = Server::new(&root, &["admin 3.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |line| {
        if line.contains("Putting the previous programs") {
            server.start_panel().expect("the new program opens it");
        }
    })
    .await
    .expect_err("undone");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(!e.contains("did not come up"), "{e}");
    server.panel_answers().expect("the panel runs again");
    has_account(&data).await.expect("with its data");
    assert_eq!(copies(&data), [""; 0], "nothing is left to put right");
}

/// What a command of the older program does that comes in the moment in which
/// the place of the database is empty: it makes a new one there.
#[cfg(unix)]
fn a_new_one_is_made(data: &Path) {
    for name in ["admin.db", "admin.db-wal", "admin.db-shm"] {
        let _ = std::fs::remove_file(data.join(name));
    }
    std::thread::spawn({
        let data = data.to_owned();
        move || {
            block_on(async {
                let new = opened("2.0.0", &data).await.expect("a new one");
                new.close().await;
            });
        }
    })
    .join()
    .expect("made");
    as_the_panel_makes_it(&data.join("admin.db"));
}

/// A command of root's can also come while the database is put back, or end
/// only then. SQLite finds a log by its name, so the log of the one may go
/// with the other. The older panel opens what comes of it, but the accounts
/// are not there: before the copy goes, the database in its place is
/// compared with it.
#[cfg(unix)]
#[tokio::test]
async fn an_undo_does_not_end_with_another_database_than_the_one_of_before() {
    for (line, noticed) in [
        ("Putting the previous programs", true),
        ("Starting ployrix-gateway-admin.service again", false),
    ] {
        let (root, b, trust, data) = panel_with_log("undo-another").await;
        let server = Server::new(&root, &["admin 3.0.0"], 0);
        let mut said = |l: &str| {
            if l.contains(line) {
                a_new_one_is_made(&data);
            }
        };
        let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut said)
            .await
            .expect_err("undone");
        assert!(e.contains("previous binaries were restored"), "{e}");
        server.panel_answers().expect("the panel runs again");
        if noticed {
            has_account(&data).await.expect("with its data");
            assert_eq!(copies(&data), [""; 0], "{e}");
            continue;
        }
        // Too late to put it back once more: the panel has it open.
        let way = "upgrade --bundle <folder of release 2.0.0> --allow-downgrade`";
        assert!(
            e.contains("admin.db.before-upgrade") && e.contains(way),
            "{e}"
        );
        let back = Trust {
            allow_downgrade: true,
            ..trust
        };
        let server = Server::new(&root, &[], 0);
        apply::upgrade(&server.host(), &of_before(&b), &back, &server, &mut |_| {})
            .await
            .expect("puts it back");
        has_account(&data).await.expect("with its data");
    }
}

/// A command of root's that has the panel's database open, in a process of
/// its own: this program once more, with this test alone.
#[cfg(unix)]
struct Command {
    process: std::process::Child,
}

#[cfg(unix)]
impl Command {
    const HAS_IT_OPEN: &str = "PGW_TEST_HAS_THE_DATABASE_OPEN";

    /// Where such a process begins, and ends when it is told to; the test
    /// `test` itself goes on.
    async fn here(test: &str) {
        let Some(data) = std::env::var_os(Self::HAS_IT_OPEN) else {
            return;
        };
        let pool = raw(Path::new(&data), false).await.expect("the database");
        count(&pool, "SELECT COUNT(*) FROM users").await;
        eprintln!("{test} has it open");
        let _ = std::io::read_to_string(std::io::stdin());
        pool.close().await;
        std::process::exit(0);
    }

    fn start(test: &str, data: &Path) -> Self {
        use std::io::BufRead;
        use std::process::Stdio;
        let mut process = std::process::Command::new(std::env::current_exe().expect("this"))
            .args(["--exact", test, "--nocapture"])
            .env(Self::HAS_IT_OPEN, data)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("a process");
        let said = std::io::BufReader::new(process.stderr.take().expect("its words"));
        let mut lines = said.lines().map_while(Result::ok);
        assert!(lines.any(|l| l.contains("has it open")), "it has not");
        Self { process }
    }

    fn ends(mut self) {
        drop(self.process.stdin.take());
        assert!(self.process.wait().expect("its end").success());
    }
}

/// A command of root's that has the panel's database open gets to end before
/// that is replaced, in an undo and in going back: what it does at its end
/// is for the one it opened.
#[cfg(unix)]
#[tokio::test]
async fn a_command_that_has_the_database_open_gets_to_end_first() {
    const ME: &str = "a_command_that_has_the_database_open_gets_to_end_first";
    Command::here(ME).await;
    for (undone, before) in [
        (true, "Putting the admin panel's database back"),
        (false, "Putting the admin panel's kept database in place"),
    ] {
        let (u, mute, folder, trust);
        if undone {
            u = Upgraded::not_yet("open-elsewhere").await;
            (mute, folder, trust) = (&["admin 3.0.0"][..], u.bundle.clone(), u.trust.clone());
        } else {
            u = Upgraded::new("open-elsewhere-back").await;
            (mute, folder, trust) = (&[][..], of_before(&u.bundle), u.back());
        }
        let server = Server::new(&u.root, mute, 0);
        let mut command = Some(Command::start(ME, &u.data));
        let mut said: Vec<String> = Vec::new();
        let waits = |line: &str| line.starts_with("Waiting for process ");
        let mut progress = |line: &str| {
            if waits(line) {
                command.take().expect("it runs").ends();
            }
            said.push(line.to_owned());
        };
        let r = apply::upgrade(&server.host(), &folder, &trust, &server, &mut progress).await;
        assert_eq!(r.is_err(), undone, "{r:?}");
        let n = said.iter().position(|l| waits(l)).expect("it waited");
        assert_eq!(said[n - 1], before);
        server.panel_answers().expect("the panel of 2.0.0 runs");
        has_account(&u.data).await.expect("with its data");
    }
}

/// Where the panel's program is written before it gets its name: with a
/// folder there it cannot be, as on a full disk.
#[cfg(unix)]
fn in_the_way_of_the_panel(root: &Path) -> PathBuf {
    let program = host(root).path(plan::BIN_ADMIN);
    let name = program.file_name().expect("name").to_string_lossy();
    program.with_file_name(format!(".{name}.tmp-{}", std::process::id()))
}

/// The panel's program cannot be put back (a full disk, for example): the
/// new one starts with the database that was put back, and changes it. The
/// copy stays then, and is named with the command that puts both back.
#[cfg(unix)]
#[tokio::test]
async fn a_program_that_is_not_put_back_leaves_the_copy_of_the_database() {
    let (root, b, trust, data) = panel_with_log("undo-stuck").await;
    let place = in_the_way_of_the_panel(&root);
    let server = Server::new(&root, &[], 3);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |line| {
        if line.contains("Putting the previous programs") {
            std::fs::create_dir(&place).expect("in the way");
        }
    })
    .await
    .expect_err("refused for what the gateway leaves out");
    assert!(e.contains("restored except: "), "{e}");
    assert_eq!(server.panels_started(), ["3.0.0"]);
    has_account(&data).await.expect_err("it was changed");
    let way = "upgrade --bundle <folder of release 2.0.0> --allow-downgrade`";
    assert!(
        e.contains("admin.db.before-upgrade") && e.contains(way),
        "{e}"
    );

    std::fs::remove_dir(&place).expect("room again");
    let back = Trust {
        allow_downgrade: true,
        ..trust
    };
    apply::upgrade(&server.host(), &of_before(&b), &back, &server, &mut |_| {})
        .await
        .expect("goes back");
    assert!(unchanged(&root, "2.0.0"));
    server.panel_answers().expect("the panel of 2.0.0 runs");
    has_account(&data).await.expect("with its data");
}

/// An upgrade that was killed after the new panel had started, run again as
/// the page says: the copy of the first run is the only database the older
/// panel opens. The second run keeps it, also when it is undone itself.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_killed_and_run_again_keeps_the_copy_of_the_first_run() {
    let (root, b, trust, data) = panel_with_log("killed").await;
    let look = async |named: &str| {
        let look = tmp("killed-look");
        for name in ["admin.db", "admin.db-wal"] {
            let first_copy = data.join(format!("{name}.{named}2.0.0"));
            std::fs::copy(first_copy, look.join(name)).expect("the first copy");
        }
        has_account(&look).await.expect("2.0.0 opens it");
    };
    // The second one is killed as well: its copy is another one.
    for _ in 0..2 {
        let killed = Server::with(Machine {
            hangs: Some("3.0.0"),
            ..Machine::of(&root)
        });
        killed
            .killed_at_the_check(apply::upgrade(
                &killed.host(),
                &b,
                &trust,
                &killed,
                &mut |_| {},
            ))
            .await;
        assert_eq!(killed.panels_started(), ["3.0.0"]);
    }

    let undone = Server::new(&root, &["admin 3.0.0"], 0);
    let mut said = Vec::new();
    let e = apply::upgrade(&undone.host(), &b, &trust, &undone, &mut |m| {
        said.push(m.to_owned());
    })
    .await
    .expect_err("undone");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(
        said.iter().any(|s| s.contains("admin.db.release-unknown")),
        "{said:?}"
    );
    assert_eq!(
        copies(&data),
        [
            "admin.db-wal.before-upgrade-from-2.0.0",
            "admin.db-wal.release-unknown",
            "admin.db.before-upgrade-from-2.0.0",
            "admin.db.release-unknown"
        ]
    );
    look("before-upgrade-from-").await;

    let server = Server::new(&root, &[], 0);
    apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect("comes to its end");
    assert_eq!(copies(&data), kept("2.0.0"));
    look("release-").await;
}

/// Whether the database in use went on from the copy that a cut-off run
/// left cannot be told (here: no place to look at them; a full disk is the
/// same). That is said, with its reason, and not that something is missing,
/// which would lead to the older one. When it can be told, the same command
/// comes to its end.
#[cfg(unix)]
#[tokio::test]
async fn databases_that_cannot_be_compared_are_not_said_to_differ() {
    for cuts in [1, 2] {
        let (root, b, trust, data) = panel_with_log("not-compared").await;
        for _ in 0..cuts {
            let killed = Server::with(Machine {
                hangs: Some("3.0.0"),
                ..Machine::of(&root)
            });
            killed
                .killed_at_the_check(apply::upgrade(
                    &killed.host(),
                    &b,
                    &trust,
                    &killed,
                    &mut |_| {},
                ))
                .await;
        }
        used(&data, "later").await.close().await;
        let work = host(&root).path(plan::HOST_STATE_DIR);
        std::fs::remove_dir_all(&work).expect("rm");
        std::fs::write(&work, "in the way").expect("no folder");
        let held = || {
            let mut all: Vec<Vec<u8>> = (copies(&data).iter())
                .map(|name| std::fs::read(data.join(name)).expect("a copy"))
                .collect();
            all.sort();
            all
        };
        let (before, server) = (held(), Server::new(&root, &[], 0));
        let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect_err("it cannot tell");
        assert!(e.contains("could not be compared"), "{e}");
        assert!(e.contains(&work.display().to_string()), "{e}");
        assert!(e.contains("Nothing was installed"), "{e}");
        assert!(!e.contains("--allow-downgrade"), "{e}");
        assert!(!e.contains("does not have all"), "{e}");
        assert_eq!(server.ran(), [""; 0], "nothing was stopped");
        assert!(held() == before, "every copy is there");

        std::fs::remove_file(&work).expect("rm");
        apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect("comes to its end");
        assert!(has_setting(&data, "later").await, "it went on with it");
        assert_eq!(copies(&data), kept("2.0.0"));
    }
}

// ------------------------------------------- going back to the release before

/// A server that an upgrade brought from 2.0.0 to 3.0.0 and whose panel was
/// used since.
#[cfg(unix)]
struct Upgraded {
    server: Server,
    root: PathBuf,
    data: PathBuf,
    /// The folder of 3.0.0 ([`of_before`]: that of 2.0.0).
    bundle: PathBuf,
    trust: Trust,
}

#[cfg(unix)]
impl Upgraded {
    /// The same server before that.
    async fn not_yet(tag: &str) -> Self {
        let (root, bundle, trust, data) = panel_with_log(tag).await;
        Self {
            server: Server::new(&root, &[], 0),
            root,
            data,
            bundle,
            trust,
        }
    }

    async fn new(tag: &str) -> Self {
        let (root, bundle, trust, data) = panel_with_log(tag).await;
        let server = Server::new(&root, &[], 0);
        apply::upgrade(&server.host(), &bundle, &trust, &server, &mut |_| {})
            .await
            .expect("upgrades");
        let pool = used(&data, "since").await;
        let [_, log] = close_leaving_the_log(&data, pool).await;
        assert!(log > 0, "the change is in the log");
        Self {
            server: Server::new(&root, &[], 0),
            root,
            data,
            bundle,
            trust,
        }
    }

    /// The same server once more, in a folder of its own.
    fn again(&self) -> Self {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).expect("dir");
            for e in std::fs::read_dir(from).expect("list").flatten() {
                let (from, to) = (e.path(), to.join(e.file_name()));
                if from.is_dir() {
                    copy(&from, &to);
                } else {
                    std::fs::copy(from, to).expect("copy");
                }
            }
        }
        let root = tmp("again");
        copy(&self.root, &root);
        Self {
            server: Server::new(&root, &[], 0),
            data: host(&root).path(plan::ADMIN_DATA_DIR),
            root,
            bundle: self.bundle.clone(),
            trust: self.trust.clone(),
        }
    }

    fn back(&self) -> Trust {
        Trust {
            allow_downgrade: true,
            ..self.trust.clone()
        }
    }

    /// An upgrade to the release in `folder` on `server`: its notes and what
    /// it said.
    async fn to(
        &self,
        server: &Server,
        folder: &Path,
        trust: &Trust,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let mut said = Vec::new();
        let notes = apply::upgrade_noting(&server.host(), folder, trust, server, &mut |m| {
            said.push(m.to_owned());
        })
        .await?;
        Ok((notes, said))
    }

    /// `upgrade --allow-downgrade` to 2.0.0.
    async fn go_back(&self, server: &Server) -> Result<(Vec<String>, Vec<String>), String> {
        self.to(server, &of_before(&self.bundle), &self.back())
            .await
    }

    /// An upgrade to the release in `folder`, killed when it says `line`.
    fn cut_at(&self, folder: &Path, trust: &Trust, line: &'static str) {
        let ended = std::thread::spawn({
            let (server, to, trust) = (self.server.clone(), folder.to_owned(), trust.clone());
            move || {
                let host = server.host();
                let mut said = |l: &str| {
                    if l == line {
                        std::panic::resume_unwind(Box::new("killed"));
                    }
                };
                block_on(apply::upgrade(&host, &to, &trust, &server, &mut said))
            }
        })
        .join();
        assert!(ended.is_err(), "it was cut off");
    }

    /// The same, killed at its step `n`; it answers what the run did if that
    /// came to its end before. The panel of the release `fails` does not
    /// answer.
    fn cut_at_step(
        &self,
        n: usize,
        folder: &Path,
        trust: &Trust,
        fails: Option<&str>,
    ) -> (Server, std::thread::Result<Result<(), String>>) {
        let cut = Server::with(Machine {
            dies_at: Some(n),
            mute: match fails {
                None => Vec::new(),
                Some("2.0.0") => vec!["admin 2.0.0"],
                Some(_) => vec!["admin 3.0.0"],
            },
            ..Machine::of(&self.root)
        });
        let ended = std::thread::spawn({
            let (server, at, trust) = (cut.clone(), folder.to_owned(), trust.clone());
            move || {
                let host = server.host();
                let mut line = |_: &str| server.step();
                block_on(apply::upgrade(&host, &at, &trust, &server, &mut line))
            }
        })
        .join();
        (cut, ended)
    }

    /// The release `version` in `folder` is installed by a program that knows
    /// nothing of kept databases, as that of 0.1.0-beta.1: the database in
    /// use goes along, and the record names none that is kept.
    fn installed_without_a_word(&self, folder: &Path, version: &str) {
        for (part, place) in [
            ("gateway", plan::BIN_GATEWAY),
            ("gateway-admin", plan::BIN_ADMIN),
            ("gateway-installer", plan::BIN_INSTALLER),
        ] {
            let to = host(&self.root).path(place);
            std::fs::copy(folder.join(program(part)), to).expect("a program");
        }
        record_panel(&self.root, version);
        let mut m = record(&self.root);
        m.kept_database = None;
        keep_record(&self.root, &m);
        self.server.start_panel().expect("its panel starts");
    }

    /// Whether the database in place has what was changed since the upgrade.
    async fn has_what_came_since(&self) -> bool {
        self.has("since").await
    }

    /// Whether the database in place has the setting `key`.
    async fn has(&self, key: &'static str) -> bool {
        self.has_in("", key).await
    }

    /// A folder with a copy of the database whose names end in `ending`, if
    /// there is one.
    fn look(&self, ending: &str) -> PathBuf {
        let look = tmp("look");
        for name in ["admin.db", "admin.db-wal"] {
            let _ = std::fs::copy(self.data.join(format!("{name}{ending}")), look.join(name));
        }
        let _ = std::fs::copy(self.data.join("admin.key"), look.join("admin.key"));
        look
    }

    async fn has_in(&self, ending: &str, key: &'static str) -> bool {
        let look = self.look(ending);
        let found = has_setting(&look, key).await;
        let _ = std::fs::remove_dir_all(look);
        found
    }
}

/// Whether there is a database in `data` with the setting `key`.
#[cfg(unix)]
async fn has_setting(data: &Path, key: &'static str) -> bool {
    let Ok(pool) = raw(data, false).await else {
        return false;
    };
    let found: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM settings WHERE key = ?")
        .bind(key)
        .fetch_one(&pool)
        .await
        .expect("count");
    pool.close().await;
    found == 1
}

/// Going back gives the older panel the database it left, with what was in
/// its log, and keeps the newer one's: going forward again gives that back.
/// What it costs is said before anything is done.
#[cfg(unix)]
#[tokio::test]
async fn going_back_and_forward_again_gives_each_panel_its_own_database() {
    let u = Upgraded::new("back").await;
    let (notes, said) = u.go_back(&u.server).await.expect("goes back");
    let at = |what: &str| {
        said.iter()
            .position(|s| s.contains(what))
            .unwrap_or_else(|| panic!("{what}: {said:?}"))
    };
    assert!(at("everybody signs in again") < at("Stopping the admin panel"));
    assert!(at("removed since then is valid again") < at("Stopping the admin panel"));
    assert!(unchanged(&u.root, "2.0.0"));
    u.server.panel_answers().expect("the panel of 2.0.0 runs");
    has_account(&u.data).await.expect("with its data");
    assert!(!u.has_what_came_since().await);
    assert_eq!(copies(&u.data), kept("3.0.0"));
    assert_eq!(record(&u.root).kept_database.as_deref(), Some("3.0.0"));
    assert!(
        notes.iter().any(|n| n.contains("admin.db.release-3.0.0")),
        "{notes:?}"
    );

    u.to(&u.server, &u.bundle, &u.back())
        .await
        .expect("goes forward");
    assert!(unchanged(&u.root, "3.0.0"));
    u.server.panel_answers().expect("the panel of 3.0.0 runs");
    assert!(u.has_what_came_since().await);
    assert_eq!(copies(&u.data), kept("2.0.0"));
    assert_eq!(*u.server.0.dead_ends.lock().expect("lock"), [""; 0]);

    // Without the option an upgrade takes the database in use along.
    u.go_back(&u.server).await.expect("goes back once more");
    let (_, said) = u
        .to(&u.server, &u.bundle, &u.trust)
        .await
        .expect("goes forward");
    assert!(
        said.iter()
            .any(|s| s.contains("goes on with the database in use")),
        "{said:?}"
    );
    assert!(!u.has_what_came_since().await);
    assert_eq!(copies(&u.data), kept("2.0.0"));
    assert_eq!(*u.server.0.dead_ends.lock().expect("lock"), [""; 0]);
}

/// Somebody starts the panel after it was stopped for the copy: it is
/// stopped again before its database is replaced.
#[cfg(unix)]
#[tokio::test]
async fn a_panel_started_meanwhile_does_not_lose_its_database_under_it() {
    let u = Upgraded::new("started-meanwhile").await;
    let ran = || u.server.0.ran.lock().expect("lock");
    let start = "somebody starts the panel";
    apply::upgrade(
        &u.server.host(),
        &of_before(&u.bundle),
        &u.back(),
        &u.server,
        &mut |line| {
            if line.contains("kept database in place") {
                ran().push(start.into());
            }
        },
    )
    .await
    .expect("goes back");
    let after: Vec<String> = ran()
        .iter()
        .skip_while(|c| *c != start)
        .skip(1)
        .cloned()
        .collect();
    let next = after.first().expect("one more command");
    assert_eq!(next, "systemctl stop ployrix-gateway-admin.service");
}

/// The same when the newer program is the one that cannot be put back: its
/// database does not go under the older panel, which would not open it.
#[cfg(unix)]
#[tokio::test]
async fn an_older_program_that_stays_keeps_the_database_it_opens() {
    let u = Upgraded::new("back-stuck").await;
    let place = in_the_way_of_the_panel(&u.root);
    let server = Server::new(&u.root, &["gateway 2.0.0"], 0);
    let e = apply::upgrade(
        &server.host(),
        &of_before(&u.bundle),
        &u.back(),
        &server,
        &mut |line| {
            if line.contains("Putting the previous programs") {
                std::fs::create_dir(&place).expect("in the way");
            }
        },
    )
    .await
    .expect_err("the older gateway does not answer");
    assert!(e.contains("restored except: "), "{e}");
    assert!(!e.contains("admin panel did not come up"), "{e}");
    assert_eq!(server.panels_started(), ["2.0.0"]);
    server.panel_answers().expect("it runs with its own");
    let way = "upgrade --bundle <folder of release 3.0.0> --allow-downgrade`";
    assert!(
        e.contains("admin.db.before-upgrade") && e.contains(way),
        "{e}"
    );

    std::fs::remove_dir(&place).expect("room again");
    u.to(&u.server, &u.bundle, &u.back())
        .await
        .expect("back to 3.0.0");
    assert!(unchanged(&u.root, "3.0.0"));
    assert!(u.has_what_came_since().await);
}

/// The database in use is gone (removed by hand, or lost): the kept one is
/// put in its place all the same. When that is undone there is none again,
/// and the kept one stays.
#[cfg(unix)]
#[tokio::test]
async fn the_kept_database_is_put_in_an_empty_place_too() {
    let u = Upgraded::new("back-empty").await;
    for name in ["admin.db", "admin.db-wal"] {
        std::fs::remove_file(u.data.join(name)).expect("rm");
    }
    let undone = Server::new(&u.root, &["gateway 2.0.0"], 0);
    let e = u.go_back(&undone).await.expect_err("undone");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(unchanged(&u.root, "3.0.0"));
    assert!(!u.data.join("admin.db").exists(), "as it was before");
    assert_eq!(copies(&u.data), kept("2.0.0"));

    u.go_back(&u.server).await.expect("goes back");
    assert!(unchanged(&u.root, "2.0.0"));
    has_account(&u.data).await.expect("with its data");
}

/// The same can happen to the kept database when it is put in its place. It
/// is not given up for what the older panel started with then.
#[cfg(unix)]
#[tokio::test]
async fn going_back_does_not_end_with_another_database_than_the_kept_one() {
    let u = Upgraded::new("back-another").await;
    let e = apply::upgrade(
        &u.server.host(),
        &of_before(&u.bundle),
        &u.back(),
        &u.server,
        &mut |line| {
            if line.contains("Installing the new binaries") {
                a_new_one_is_made(&u.data);
            }
        },
    )
    .await
    .expect_err("not the kept one");
    assert!(e.contains("previous binaries were restored"), "{e}");
    assert!(unchanged(&u.root, "3.0.0"));
    assert!(u.has_what_came_since().await);
    assert_eq!(copies(&u.data), kept("2.0.0"));

    u.go_back(&u.server).await.expect("goes back");
    has_account(&u.data).await.expect("with its data");
}

/// Two releases can have the very same panel program. Which of them is
/// installed, and whether a run was cut off, is then not to be seen in it.
#[cfg(unix)]
#[tokio::test]
async fn going_back_to_a_release_with_the_same_panel_gives_it_its_database() {
    let u = Upgraded::new("same-panel").await;
    let (next, trust) = of_3_0_1(&u.bundle);
    u.to(&u.server, &next, &trust).await.expect("upgrades");
    assert_eq!(record(&u.root).release_version.as_deref(), Some("3.0.1"));
    used(&u.data, "later").await.close().await;

    u.to(&u.server, &u.bundle, &u.back())
        .await
        .expect("goes back");
    assert_eq!(record(&u.root).release_version.as_deref(), Some("3.0.0"));
    assert!(u.has("since").await && !u.has("later").await);
    assert!(u.has_in(".release-3.0.1", "later").await, "kept in turn");
}

/// The older gateway may not read what the newer one stored, and the older
/// panel may not start: everything is put back, the database that was in
/// use too, and the way back stays open.
#[cfg(unix)]
#[tokio::test]
async fn going_back_that_fails_leaves_the_newer_release_as_it_was() {
    for (no_config, mute, why) in [
        (Some(1), &[][..], "started without a configuration"),
        (None, &["admin 2.0.0"][..], "no answer"),
    ] {
        let u = Upgraded::new("back-undone").await;
        let server = Server::with(Machine {
            no_config,
            mute: mute.to_vec(),
            ..Machine::of(&u.root)
        });
        let e = u.go_back(&server).await.expect_err("undone");
        assert!(e.contains(why), "{e}");
        assert!(e.contains("previous binaries were restored"), "{e}");
        assert!(!e.contains("did not come up"), "{e}");
        assert!(unchanged(&u.root, "3.0.0"), "{why}");
        server.panel_answers().expect("the panel of 3.0.0 runs");
        assert!(u.has_what_came_since().await, "{why}");
        assert_eq!(copies(&u.data), kept("2.0.0"));
        assert_eq!(record(&u.root).kept_database.as_deref(), Some("2.0.0"));
        assert_eq!(*server.0.dead_ends.lock().expect("lock"), [""; 0]);
        u.go_back(&u.server).await.expect("goes back after all");
        has_account(&u.data).await.expect("with its data");
    }
}

/// A change of release, cut off at any step of it, or of its undo when it
/// `fails`: what is in place starts, and the same command typed again comes
/// to the end, or is cut off there again (`twice`). `way`: up to 3.0.0 for
/// the first time, 2.0.0 once more, back to 2.0.0, or up again.
#[cfg(unix)]
async fn cut_off_anywhere(way: &'static str, fails: bool, twice: bool) {
    let before = match way {
        "up" | "the same" => Upgraded::not_yet("cut-up").await,
        _ => Upgraded::new("cut").await,
    };
    if way == "up again" {
        before.go_back(&before.server).await.expect("goes back");
    }
    let mut n = 0;
    loop {
        let u = before.again();
        let (folder, version, other) = match way {
            "back" | "the same" => (of_before(&u.bundle), "2.0.0", "3.0.0"),
            _ => (u.bundle.clone(), "3.0.0", "2.0.0"),
        };
        let trust = match way {
            "up" | "the same" => u.trust.clone(),
            _ => u.back(),
        };
        let cut_off = || u.cut_at_step(n, &folder, &trust, fails.then_some(version));
        let (cut, ended) = cut_off();
        let whole = ended.is_ok();
        if let Ok(r) = ended {
            assert_eq!(r.is_err(), fails, "{way}: {r:?}");
            assert!(n > 10, "{way}: it was cut off a few times: {n}");
            if fails {
                return;
            }
            // Cut off after all that, before the record says so.
            keep_record(&u.root, &record(&before.root));
        }
        let at = format!("{way}, fails: {fails}, at step {n}");
        cut.would_start().unwrap_or_else(|e| panic!("{at}: {e}"));

        // The machine comes up: its panel starts with what is there, and is
        // used.
        let again = Server::new(&u.root, &[], 0);
        again.start_panel().expect("starts");
        // The program that is asked for is there, with its own database.
        let there_already = again.panel() == version && (way != "up again" || u.has("since").await);
        used(&u.data, "later").await.close().await;
        let elsewhere = tmp("elsewhere");
        if twice && cut_off().1.is_err() {
            cut.would_start().unwrap_or_else(|e| panic!("{at}: {e}"));
            again.start_panel().expect("starts");
            used(&u.data, "later still").await.close().await;
        }
        let mut last = u.to(&again, &folder, &trust).await;
        if let Err(e) = &last
            && twice
            && e.contains("keep that copy elsewhere")
        {
            // As it says.
            for name in ["admin.db", "admin.db-wal"] {
                let copy = u.data.join(format!("{name}.before-upgrade-from-unknown"));
                assert!(e.contains(&copy.display().to_string()), "{at}: {e}");
                std::fs::rename(copy, elsewhere.join(name)).expect("mv");
            }
            last = u.to(&again, &folder, &trust).await;
        }
        last.unwrap_or_else(|e| panic!("{at}: {e}"));
        assert!(unchanged(&u.root, version), "{at}");
        again.panel_answers().expect("runs");
        has_account_in(version, &u.data)
            .await
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(*again.0.dead_ends.lock().expect("lock"), [""; 0], "{at}");
        if way == "the same" {
            // The one in use has all that was in the copy.
            assert!(u.has("later").await, "{at}: it went on with it");
            assert_eq!(copies(&u.data), [""; 0], "{at}");
        } else {
            // The database of before is there to go back to.
            let names = copies(&u.data);
            assert!(kept(other).iter().all(|k| names.contains(k)), "{names:?}");
            assert_eq!(record(&u.root).kept_database.as_deref(), Some(other));
            let look = u.look(&format!(".release-{other}"));
            has_account_in(other, &look)
                .await
                .unwrap_or_else(|e| panic!("{at}: {other} does not open its own: {e}"));
            let _ = std::fs::remove_dir_all(look);
            if way != "up" {
                assert_eq!(u.has("since").await, way == "up again", "{at}");
            }
            // What was changed in the panel of the release that is asked for
            // is not taken back.
            if there_already {
                assert!(u.has("later").await, "{at}: it went on with it");
            }
        }
        // Whatever happened: nothing went without another word.
        let mut keys = vec!["later"];
        if way != "up" && way != "the same" {
            keys.push("since");
        }
        for key in keys {
            let mut found = u.has(key).await || has_setting(&elsewhere, key).await;
            for of in ["release-3.0.0", "release-2.0.0", "release-unknown"] {
                found |= u.has_in(&format!(".{of}"), key).await;
            }
            assert!(found, "{at}: {key} is gone: {:?}", copies(&u.data));
        }
        let _ = std::fs::remove_dir_all(&u.root);
        if whole {
            return;
        }
        n += 1;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("up", false, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn an_undone_upgrade_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("up", true, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn the_same_release_once_more_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("the same", false, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn the_same_release_undone_and_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("the same", true, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn going_back_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("back", false, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn going_back_undone_and_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("back", true, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn going_forward_again_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("up again", false, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn going_forward_again_undone_and_cut_off_anywhere_is_ended_by_the_same_command() {
    cut_off_anywhere("up again", true, false).await;
}

/// Cut off at the same step twice: the copy of the second run is one more.
/// It is not given up either while something is only in it.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_cut_off_anywhere_twice_is_ended_by_the_same_command() {
    cut_off_anywhere("up", false, true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn going_back_cut_off_anywhere_twice_is_ended_by_the_same_command() {
    cut_off_anywhere("back", false, true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn going_forward_again_cut_off_anywhere_twice_is_ended_by_the_same_command() {
    cut_off_anywhere("up again", false, true).await;
}

/// A change of release, cut off at any step of it, or of its undo when it
/// `fails`, and then not wanted any more: the release of before is taken
/// again and has its database, with all that it had. With `repaired` a
/// `repair` was run first, which brings the database up to date when the
/// newer panel is in place.
#[cfg(unix)]
async fn cut_off_anywhere_and_taken_back(way: &'static str, fails: bool, repaired: bool) {
    let before = match way {
        "up" => Upgraded::not_yet("taken-up").await,
        _ => Upgraded::new("taken").await,
    };
    if way == "up again" {
        before.go_back(&before.server).await.expect("goes back");
    }
    used(&before.data, "of before").await.close().await;
    for n in 0.. {
        let u = before.again();
        let older = of_before(&u.bundle);
        let (folder, version, back, installed) = match way {
            "back" => (&older, "2.0.0", &u.bundle, "3.0.0"),
            _ => (&u.bundle, "3.0.0", &older, "2.0.0"),
        };
        let trust = if way == "up" {
            u.trust.clone()
        } else {
            u.back()
        };
        let (cut, ended) = u.cut_at_step(n, folder, &trust, fails.then_some(version));
        let at = format!("{way}, fails: {fails}, repaired: {repaired}, at step {n}");
        cut.would_start().unwrap_or_else(|e| panic!("{at}: {e}"));
        let again = Server::new(&u.root, &[], 0);
        again.start_panel().expect("starts");
        used(&u.data, "later").await.close().await;
        if repaired {
            let own = std::env::current_exe().expect("this program");
            std::fs::copy(own, host(&u.root).path(plan::BIN_INSTALLER)).expect("installed");
            let r = apply::repair(&host(&u.root), &Live, &mut |_| {}).await;
            assert_eq!(r.is_ok(), again.panel() == "3.0.0", "{at}: {r:?}");
            cut.would_start().unwrap_or_else(|e| panic!("{at}: {e}"));
        }
        u.to(&again, back, &u.back())
            .await
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert!(unchanged(&u.root, installed), "{at}");
        again.panel_answers().expect("runs");
        has_account_in(installed, &u.data)
            .await
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert!(u.has("of before").await, "{at}: {:?}", copies(&u.data));
        assert_eq!(*again.0.dead_ends.lock().expect("lock"), [""; 0], "{at}");
        let _ = std::fs::remove_dir_all(&u.root);
        if ended.is_ok() {
            assert!(n > 10, "{way}: it was cut off a few times: {n}");
            return;
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_cut_off_anywhere_can_be_taken_back() {
    for repaired in [false, true] {
        cut_off_anywhere_and_taken_back("up", false, repaired).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_undone_upgrade_cut_off_anywhere_can_be_taken_back() {
    for repaired in [false, true] {
        cut_off_anywhere_and_taken_back("up", true, repaired).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn going_back_cut_off_anywhere_can_be_taken_back() {
    for fails in [false, true] {
        cut_off_anywhere_and_taken_back("back", fails, false).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn going_forward_again_cut_off_anywhere_can_be_taken_back() {
    for (fails, repaired) in [(false, false), (true, false), (false, true)] {
        cut_off_anywhere_and_taken_back("up again", fails, repaired).await;
    }
}

/// Without the database that release left there is nothing its panel opens:
/// that is said at once, with nothing stopped, and not after a minute when
/// everything is undone. Without the option the refusal says that it is
/// there, and as of when.
#[cfg(unix)]
#[tokio::test]
async fn going_back_is_refused_at_once_when_it_cannot_work() {
    let u = Upgraded::new("back-refused").await;
    let e = u
        .to(&u.server, &of_before(&u.bundle), &u.trust)
        .await
        .expect_err("needs the option");
    assert!(e.contains("is older than the installed 3.0.0"), "{e}");
    assert!(e.contains("with --allow-downgrade it is put back"), "{e}");
    assert!(e.contains("as it was on 20"), "{e}");
    assert!(e.contains("Nothing was installed"), "{e}");

    for name in kept("2.0.0") {
        std::fs::remove_file(u.data.join(name)).expect("rm");
    }
    let e = u.go_back(&u.server).await.expect_err("no database for it");
    assert!(e.contains("does not open the database in use"), "{e}");
    assert!(e.contains("no copy is kept"), "{e}");
    assert!(e.contains("Nothing was installed"), "{e}");
    assert_eq!(u.server.ran(), [""; 0], "nothing was stopped");
    assert!(unchanged(&u.root, "3.0.0"));
    assert!(u.has_what_came_since().await);

    // As the page it names says: the panel begins with an empty one.
    for name in ["admin.db", "admin.db-wal"] {
        std::fs::remove_file(u.data.join(name)).expect("moved away");
    }
    u.go_back(&u.server).await.expect("goes back");
    assert!(unchanged(&u.root, "2.0.0"));
    let pool = raw(&u.data, false).await.expect("the database");
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM users").await, 0);
    pool.close().await;
    let named = record(&u.root).kept_database;
    assert_eq!(named, None, "nothing was there to keep");
}

/// An older installer does not know the form of a newer release's database:
/// it leaves that to the newer one's, which is named, with nothing stopped.
#[cfg(unix)]
#[tokio::test]
async fn the_database_of_a_newer_release_is_put_back_by_that_releases_installer() {
    let u = Upgraded::new("back-newer").await;
    let pool = raw(&u.data, false).await.expect("the database");
    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (9999, 'of a later release', 1, x'00', 0)")
        .execute(&pool)
        .await
        .expect("a step this build has not");
    pool.close().await;
    u.go_back(&u.server).await.expect("goes back");
    let ran = u.server.ran();
    let e = u
        .to(&u.server, &u.bundle, &u.back())
        .await
        .expect_err("not by this one");
    assert!(e.contains("of a newer release than this program"), "{e}");
    assert!(e.contains("Run this in the folder of release 3.0.0"), "{e}");
    assert!(e.contains("Nothing was installed"), "{e}");
    assert_eq!(u.server.ran(), ran, "nothing was stopped");
    assert_eq!(copies(&u.data), kept("3.0.0"));
}

/// After an upgrade that was cut off, the release of before can be taken
/// again: the panel gets the database it left.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_that_was_killed_can_be_taken_back() {
    let (root, bundle, trust, data) = panel_with_log("killed-back").await;
    let first = Server::with(Machine {
        hangs: Some("3.0.0"),
        ..Machine::of(&root)
    });
    first
        .killed_at_the_check(apply::upgrade(
            &first.host(),
            &bundle,
            &trust,
            &first,
            &mut |_| {},
        ))
        .await;

    let server = Server::new(&root, &[], 0);
    let said = apply::database_status(&server.host(), &record(&root));
    assert!(
        said.len() == 1
            && said[0].contains("cut off")
            && said[0].contains("admin.db.before-upgrade")
            && said[0].contains("release 2.0.0"),
        "{said:?}"
    );
    let folder = of_before(&bundle);
    // Which of the two databases counts is not decided without a word.
    let e = apply::upgrade(&server.host(), &folder, &trust, &server, &mut |_| {})
        .await
        .expect_err("needs the option");
    assert!(e.contains("with --allow-downgrade it is put back"), "{e}");
    let back = Trust {
        allow_downgrade: true,
        ..trust
    };
    apply::upgrade(&server.host(), &folder, &back, &server, &mut |_| {})
        .await
        .expect("goes back");
    assert!(unchanged(&root, "2.0.0"));
    has_account(&data).await.expect("with its data");
    // What was in use at last does not go without a word.
    assert_eq!(copies(&data), kept("unknown"));
}

/// Going back, cut off when the kept database was in its place already: the
/// panel that is still there goes on with that one. Neither the same release
/// once more nor a later one passes over what was taken out.
#[cfg(unix)]
#[tokio::test]
async fn what_a_cut_off_going_back_took_out_is_not_passed_over() {
    let u = Upgraded::new("back-cut").await;
    u.cut_at(
        &of_before(&u.bundle),
        &u.back(),
        "Installing the new binaries",
    );
    u.server.start_panel().expect("the panel of 3.0.0 starts");
    assert!(!u.has_what_came_since().await, "with the kept one");

    let (next, trust_next) = of_3_0_1(&u.bundle);
    for (folder, trust, puts_it_back) in [
        (
            &next,
            &trust_next,
            "<folder of release 3.0.0> --allow-downgrade` puts it back",
        ),
        (&u.bundle, &u.trust, "with --allow-downgrade it is put back"),
    ] {
        let e = u
            .to(&u.server, folder, trust)
            .await
            .expect_err("not without a word");
        assert!(
            e.contains("admin.db.before-upgrade-from-3.0.0") && e.contains(puts_it_back),
            "{e}"
        );
        assert!(unchanged(&u.root, "3.0.0"));
    }
    u.to(&u.server, &u.bundle, &u.back())
        .await
        .expect("puts it back");
    assert!(u.has_what_came_since().await);
    u.to(&u.server, &next, &trust_next).await.expect("upgrades");
    assert!(u.has_what_came_since().await);
}

/// An upgrade cut off before it replaced a program: the older panel goes on
/// with its database. When the upgrade is run again, that is the one to go
/// back to, as it is by then, and not the copy of the first run.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_cut_off_early_keeps_what_came_after_it() {
    // Also when the name that the first copy would get is taken, and when a
    // second run is cut off as well, with the newer panel in place.
    for (taken, cut_late) in [(false, false), (true, false), (false, true)] {
        let u = Upgraded::not_yet("cut-early").await;
        if taken {
            std::fs::write(u.data.join("admin.db.release-unknown"), "odd").expect("write");
        }
        u.cut_at(&u.bundle, &u.trust, "Installing the new binaries");
        u.server.start_panel().expect("the panel of 2.0.0 starts");
        used(&u.data, "weeks later").await.close().await;
        if cut_late {
            u.cut_at(&u.bundle, &u.trust, "Rewriting the admin panel's service");
            u.server.start_panel().expect("the panel of 3.0.0 starts");
            used(&u.data, "after that").await.close().await;
        }

        u.to(&u.server, &u.bundle, &u.trust)
            .await
            .expect("comes to its end");
        assert_eq!(copies(&u.data), kept("2.0.0"));
        assert!(u.has_in(".release-2.0.0", "weeks later").await);
        assert_eq!(u.has("after that").await, cut_late);
        u.go_back(&u.server).await.expect("goes back");
        has_account(&u.data).await.expect("with its data");
        assert!(u.has("weeks later").await);
    }
}

/// After going back, a program that knows nothing of kept databases brings
/// the newer release in again. What is kept of that one is an older
/// database then. No run was cut off, so none is said to have been, and
/// nothing is asked: the next upgrade puts the present one in its place.
#[cfg(unix)]
#[tokio::test]
async fn an_older_database_of_the_installed_release_is_no_sign_of_a_cut() {
    let u = Upgraded::new("older-kept").await;
    u.go_back(&u.server).await.expect("goes back");
    used(&u.data, "after going back").await.close().await;
    u.installed_without_a_word(&u.bundle, "3.0.0");
    assert_eq!(copies(&u.data), kept("3.0.0"));

    let own = std::env::current_exe().expect("this program");
    std::fs::copy(own, host(&u.root).path(plan::BIN_INSTALLER)).expect("installed");
    let notes = apply::repair(&host(&u.root), &Live, &mut |_| {})
        .await
        .expect("repairs");
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    for said in [notes, said] {
        let of_it: Vec<&String> = (said.iter())
            .filter(|s| s.contains("admin.db.release-3.0.0"))
            .collect();
        assert!(
            of_it.len() == 1 && of_it[0].contains("next upgrade"),
            "{said:?}"
        );
        assert!(!said.iter().any(|s| s.contains("cut off")), "{said:?}");
    }

    let (next, trust) = of_3_0_1(&u.bundle);
    u.to(&u.server, &next, &trust).await.expect("asks nothing");
    assert!(u.has("after going back").await);
    assert_eq!(copies(&u.data), kept("3.0.0"));
    assert!(u.has_in(".release-3.0.0", "after going back").await);
    assert_eq!(record(&u.root).kept_database.as_deref(), Some("3.0.0"));
}

/// The same after `uninstall` and `install` over the kept data. The one that
/// is kept of another release is still there to go back to, and the new
/// record names it.
#[cfg(unix)]
#[tokio::test]
async fn an_install_over_kept_data_records_the_kept_database() {
    let over = async |u: &Upgraded| {
        apply::uninstall(&host(&u.root), false, &mut |_| {}).expect("uninstalls");
        let a = Answers {
            mode: Mode::Panel,
            hostname: "gw1".into(),
            admin_email: "owner@example.test".into(),
            breached_passwords: "off".into(),
            ..Answers::default()
        };
        apply::install_with(
            &host(&u.root),
            &a,
            &Secrets::default(),
            &u.bundle,
            &u.trust,
            &Live,
            &mut |_| {},
            apply::Reinstall {
                keep_accounts: true,
                ..Default::default()
            },
        )
        .await
        .expect("installs 3.0.0")
    };
    let u = Upgraded::new("reinstalled").await;
    assert_eq!(over(&u).await.kept_database.as_deref(), Some("2.0.0"));
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    assert!(
        said.len() == 1 && said[0].contains("release 2.0.0 is kept for going back to it"),
        "{said:?}"
    );

    let u = Upgraded::new("reinstalled-back").await;
    u.go_back(&u.server).await.expect("goes back");
    used(&u.data, "after going back").await.close().await;
    assert_eq!(over(&u).await.kept_database, None, "the installed one's");
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    assert!(
        said.len() == 1 && !said[0].contains("cut off") && said[0].contains("next upgrade"),
        "{said:?}"
    );
    let (next, trust) = of_3_0_1(&u.bundle);
    u.to(&u.server, &next, &trust).await.expect("asks nothing");
    assert!(u.has("after going back").await);
}

/// Without a kept database going back begins with a backup that the older
/// release made. That is the older release's database then, whatever is
/// installed: it is not kept as the newer one's, which would get it when
/// the server goes forward again.
#[cfg(unix)]
#[tokio::test]
async fn a_restored_backup_is_not_kept_as_the_newer_releases_database() {
    let u = Upgraded::new("restored").await;
    let mut m = record(&u.root);
    m.kept_database = None;
    keep_record(&u.root, &m);
    // As the page says: all of the newer one's is moved away.
    let elsewhere = tmp("panel-database");
    for e in std::fs::read_dir(&u.data).expect("list").flatten() {
        if e.file_name().to_string_lossy().starts_with("admin.db") {
            std::fs::rename(e.path(), elsewhere.join(e.file_name())).expect("mv");
        }
    }
    with_account(&u.data).await.close().await;

    let (notes, _) = u.go_back(&u.server).await.expect("goes back");
    has_account(&u.data).await.expect("with the backup");
    assert_eq!(copies(&u.data), [""; 0]);
    assert_eq!(record(&u.root).kept_database, None);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("no database") && n.contains("3.0.0")),
        "{notes:?}"
    );

    used(&u.data, "weeks later").await.close().await;
    u.to(&u.server, &u.bundle, &u.back())
        .await
        .expect("goes forward");
    assert!(u.has("weeks later").await, "with the database in use");
}

/// The panel's account can be in the way of the name a copy is kept by. The
/// upgrade stands all the same, and what is said about the copy is right: it
/// is the one to go back to, and no run was cut off.
#[cfg(unix)]
#[tokio::test]
async fn a_copy_that_does_not_get_its_name_is_still_there_to_go_back_to() {
    let u = Upgraded::not_yet("no-name").await;
    std::fs::create_dir(u.data.join("admin.db.release-2.0.0")).expect("in the way");
    let (notes, _) = u
        .to(&u.server, &u.bundle, &u.trust)
        .await
        .expect("it stands");
    let named = |n: &String| n.contains("in order") && n.contains("admin.db.release-2.0.0");
    assert!(notes.iter().any(named), "{notes:?}");
    assert_eq!(record(&u.root).kept_database.as_deref(), Some("2.0.0"));
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    assert!(
        said.len() == 1
            && said[0].contains("release 2.0.0 is kept for going back to it")
            && said[0].contains("upgrade --bundle <folder of release 2.0.0> --allow-downgrade"),
        "{said:?}"
    );

    // The next upgrade does not need it.
    let other = u.again();
    let (next, trust) = of_3_0_1(&u.bundle);
    other
        .to(&other.server, &next, &trust)
        .await
        .expect("asks nothing");
    let mut names = kept("3.0.0").to_vec();
    names.insert(1, "admin.db.release-2.0.0".into());
    assert_eq!(copies(&other.data), names);

    u.go_back(&u.server).await.expect("goes back");
    has_account(&u.data).await.expect("with its data");
}

/// `status` says what each kept database is for, and while a run is at work
/// that one is, not that its copy was left.
#[cfg(unix)]
#[tokio::test]
async fn the_status_names_the_kept_databases() {
    let u = Upgraded::new("status").await;
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("release 2.0.0 is kept for going back to it"));
    assert!(
        said[0].contains("upgrade --bundle <folder of release 2.0.0> --allow-downgrade"),
        "{said:?}"
    );
    std::fs::write(u.data.join("admin.db.release-1.0.0"), "older").expect("another");
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    assert!(
        said.len() == 2 && said[0].contains("removes it"),
        "{said:?}"
    );

    let server = Server::with(Machine {
        hangs: Some("3.0.0"),
        ..Machine::of(&u.root)
    });
    let host = server.host();
    let mut quiet = |_: &str| {};
    let mut run = std::pin::pin!(apply::upgrade(
        &host, &u.bundle, &u.trust, &server, &mut quiet
    ));
    tokio::select! {
        r = &mut run => panic!("it ended by itself: {r:?}"),
        () = server.0.checking.notified() => {}
    }
    let said = apply::database_status(&host, &record(&u.root));
    assert!(
        said.len() == 1 && said[0].contains("Another run") && said[0].contains("upgrade"),
        "{said:?}"
    );

    // Of a newer release: that one's own installer knows its form.
    let u = Upgraded::new("status-back").await;
    u.go_back(&u.server).await.expect("goes back");
    let said = apply::database_status(&u.server.host(), &record(&u.root));
    assert!(
        said.len() == 1
            && said[0].contains("in the folder of release 3.0.0")
            && said[0].contains(
                "sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade --allow-downgrade"
            ),
        "{said:?}"
    );
}

// --------------------------------------------- one run at a time, to its end

/// While one run is at work every other one that changes the server ends at
/// once, says so, and changes nothing. The panel's own requests get the same
/// answer.
#[cfg(unix)]
#[tokio::test]
async fn a_second_run_changes_nothing_while_the_first_is_at_work() {
    let (root, b, trust, data) = panel_with_data("two-runs").await;
    let server = Server::with(Machine {
        hangs: Some("3.0.0"),
        ..Machine::of(&root)
    });
    let h = server.host();
    let mut quiet = |_: &str| {};
    let mut run = std::pin::pin!(apply::upgrade(&h, &b, &trust, &server, &mut quiet));
    tokio::select! {
        r = &mut run => panic!("it ended by itself: {r:?}"),
        () = server.0.checking.notified() => {}
    }
    let (ran, files) = (server.ran(), copies(&data));
    let q = &mut |_: &str| {};
    request(&root, &upgrade_request("4.0.0"));
    let refused = async {
        [
            apply::upgrade(&h, &b, &trust, &server, q).await.err(),
            apply::repair(&h, &server, q).await.err(),
            apply::set_site_uploads(&h, true, &server, q).await.err(),
            apply::uninstall(&h, false, q).err(),
            set_sources(&h, &Sources::None, false, &server, q)
                .await
                .err(),
            install(&root, &b, &trust).await.err(),
            apply_request(&h, &server).await.err(),
        ]
    };
    let refused = tokio::time::timeout(Duration::from_secs(60), refused)
        .await
        .expect("none of them waits");
    for (n, e) in refused.into_iter().enumerate() {
        let e = e.unwrap_or_else(|| panic!("run {n} went on"));
        assert!(e.contains("another run of the installer"), "{n}: {e}");
        assert!(e.contains("upgrade, process"), "{n}: {e}");
        assert!(e.contains("Nothing was changed"), "{n}: {e}");
    }
    let shown: host::Status = serde_json::from_slice(
        &std::fs::read(h.path(plan::HOST_STATUS)).expect("the panel is told"),
    )
    .expect("a status");
    assert!(
        matches!(&shown, host::Status::Done { ok: false, message, .. } if message.contains("another run")),
        "{shown:?}"
    );
    let changed: Vec<String> = server.ran()[ran.len()..]
        .iter()
        .filter(|c| c.starts_with("systemctl"))
        .cloned()
        .collect();
    assert_eq!(changed, [""; 0]);
    assert_eq!(copies(&data), files);
}

/// From the moment the panel is stopped, Ctrl-C, a closed terminal and a
/// plain kill do not end an upgrade, nor its undo.
#[cfg(unix)]
#[tokio::test]
async fn an_upgrade_that_has_begun_is_not_ended_by_a_signal() {
    use rustix::process::{Signal, getpid, kill_process};
    for mute in [vec![], vec!["admin 3.0.0"]] {
        let (root, b, trust, data) = panel_with_log("signals").await;
        let undone = !mute.is_empty();
        let server = Server::with(Machine {
            mute,
            on_restart: || {
                for s in [Signal::INT, Signal::HUP, Signal::TERM] {
                    kill_process(getpid(), s).expect("sent");
                }
            },
            ..Machine::of(&root)
        });
        let mut said = Vec::new();
        let r = apply::upgrade(&server.host(), &b, &trust, &server, &mut |m| {
            said.push(m.to_owned());
        })
        .await;
        assert_eq!(r.is_err(), undone, "{r:?}");
        assert!(
            said.iter().any(|s| s.contains("Ctrl-C does not stop")),
            "{said:?}"
        );
        server.panel_answers().expect("a panel runs");
        if undone {
            has_account(&data).await.expect("with its data");
        }
    }
}

// ------------------------------------------------- what an undo starts again

/// A panel that crashed again and again has used up the starts systemd
/// allows in a row; the one that is put back gets its own.
#[cfg(unix)]
#[tokio::test]
async fn the_panel_put_back_starts_after_one_that_crashed_again_and_again() {
    let (root, b, trust, _) = panel_with_data("start-limit").await;
    let server = Server::with(Machine {
        mute: vec!["admin 3.0.0"],
        start_limit: true,
        ..Machine::of(&root)
    });
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(!e.contains("journalctl"), "everything came back: {e}");
    server.panel_answers().expect("the panel runs again");
}

/// The panel was stopped for the copy, so it is started again also when an
/// older record does not name its service.
#[cfg(unix)]
#[tokio::test]
async fn a_panel_the_record_does_not_name_is_started_again() {
    let (root, b, trust, _) = panel_with_data("unnamed").await;
    let mut m = record(&root);
    m.units.retain(|u| !u.contains("admin"));
    keep_record(&root, &m);
    let server = Server::new(&root, &["gateway 3.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(!e.contains("journalctl"), "everything came back: {e}");
    assert_eq!(server.panels_started(), ["2.0.0"]);
    server.panel_answers().expect("the panel runs again");
}

/// `/healthz` also answers when a gateway started with nothing: the one that
/// is put back must serve its sites again, or that is said.
#[cfg(unix)]
#[tokio::test]
async fn a_gateway_put_back_that_serves_nothing_is_said() {
    let (root, b, trust, _) = panel_with_data("back-empty").await;
    let server = Server::with(Machine {
        mute: vec!["admin 3.0.0"],
        no_config: Some(2),
        ..Machine::of(&root)
    });
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("previous gateway did not come up"), "{e}");
    assert!(e.contains("without the configuration it served"), "{e}");
    assert!(!e.contains("previous admin panel did not come up"), "{e}");
}

/// What was changed in the new panel while it was checked goes with the
/// database, and the gateway keeps it: said only when that panel ran.
#[cfg(unix)]
#[tokio::test]
async fn an_undo_says_what_goes_with_the_new_panels_database() {
    let (root, b, trust, _) = panel_with_data("goes-with").await;
    let server = Server::new(&root, &["admin 3.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(e.contains("a second controller"), "{e}");

    let (root, b, trust, _) = panel_with_data("goes-without").await;
    let server = Server::new(&root, &["gateway 3.0.0"], 0);
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect_err("undone");
    assert!(!e.contains("a second controller"), "{e}");
}

/// A panel with its data elsewhere: its database is not copied and not put
/// back. That is said, before and after.
#[cfg(unix)]
#[tokio::test]
async fn a_panel_without_a_database_in_its_folder_is_said() {
    let (root, b, trust, data) = panel_with_data("elsewhere").await;
    std::fs::remove_file(data.join("admin.db")).expect("rm");
    let server = Server::new(&root, &["gateway 3.0.0"], 0);
    let mut said = Vec::new();
    let e = apply::upgrade(&server.host(), &b, &trust, &server, &mut |m| {
        said.push(m.to_owned());
    })
    .await
    .expect_err("undone");
    let no = "is not copied and not put back";
    assert!(said.iter().any(|s| s.contains(no)), "{said:?}");
    assert!(e.contains(no), "{e}");
}

/// Without its service the panel cannot be stopped: the command that writes
/// it again is named.
#[cfg(unix)]
#[tokio::test]
async fn a_missing_panel_service_ends_the_upgrade_with_the_command_that_helps() {
    let (root, b, trust, _) = panel_with_data("no-unit").await;
    struct NoUnit;
    impl ployrix_gateway_installer::sys::Runner for NoUnit {
        fn run(&self, _: &str, args: &[&str]) -> ployrix_gateway_installer::sys::Output {
            ployrix_gateway_installer::sys::Output {
                ok: args != ["stop", "ployrix-gateway-admin.service"],
                stderr: "Unit ployrix-gateway-admin.service not loaded.".into(),
                ..Default::default()
            }
        }
    }
    let host = Host {
        root: root.clone(),
        runner: Box::new(NoUnit),
        live: true,
    };
    let e = apply::upgrade(&host, &b, &trust, &Services::default(), &mut |_| {})
        .await
        .expect_err("cannot be stopped");
    assert!(e.contains("not loaded"), "{e}");
    assert!(e.contains("sudo ployrix-gateway-installer repair"), "{e}");
    assert!(e.contains("Nothing was installed"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
}

// ------------------------------------------------------------------- repair

/// Another release's `repair` would bring the panel's database to its own
/// form, and the installed panel would refuse it: nothing is done, and the
/// installed command is named. `site-uploads` does the same work.
#[cfg(unix)]
#[tokio::test]
async fn repair_of_another_release_leaves_the_panel_alone() {
    let (root, b, _, data) = panel_with_log("other-repair").await;
    let files = |data: &Path| {
        ["admin.db", "admin.db-wal"].map(|n| std::fs::read(data.join(n)).expect("read"))
    };
    let before = files(&data);
    let server = Server::new(&root, &[], 0);
    let q = &mut |_: &str| {};
    for e in [
        apply::repair(&server.host(), &server, q).await.err(),
        apply::set_site_uploads(&server.host(), true, &server, q)
            .await
            .err(),
    ] {
        let e = e.expect("refused");
        assert!(e.contains("release 2.0.0 is installed"), "{e}");
        assert!(e.contains("sudo ployrix-gateway-installer repair"), "{e}");
        assert!(e.contains("Nothing was changed"), "{e}");
    }
    assert!(files(&data) == before);
    assert_eq!(server.ran(), [""; 0]);

    // The program that is installed is its own, whatever the record says:
    // an upgrade that was cut off may have replaced it before the record.
    let own = std::env::current_exe().expect("this program");
    std::fs::copy(own, host(&root).path(plan::BIN_INSTALLER)).expect("installed");
    give_panel(&root, &b);
    apply::repair(&host(&root), &Live, q)
        .await
        .expect("repairs");
    has_account_in("3.0.0", &data)
        .await
        .expect("its data is there");
}

/// Going back, cut off when the older panel's program was in its place and
/// the installer's was not yet: `repair` of the release the record names
/// would bring the database to a form which that panel does not open. It
/// leaves everything as it is and names the way out, and the panel starts.
#[cfg(unix)]
#[tokio::test]
async fn repair_leaves_the_database_of_an_older_panel_as_it_is() {
    let u = Upgraded::new("back-cut-repair").await;
    u.cut_at(
        &of_before(&u.bundle),
        &u.back(),
        "Rewriting the admin panel's service",
    );
    let own = std::env::current_exe().expect("this program");
    std::fs::copy(own, host(&u.root).path(plan::BIN_INSTALLER)).expect("not yet replaced");
    assert_eq!(record(&u.root).release_version.as_deref(), Some("3.0.0"));
    u.server.would_start().expect("the panel of 2.0.0 starts");
    let ran = u.server.ran();

    let q = &mut |_: &str| {};
    let h = u.server.host();
    for e in [
        apply::repair(&h, &u.server, q).await.err(),
        apply::set_site_uploads(&h, true, &u.server, q).await.err(),
    ] {
        let e = e.expect("refused");
        assert!(e.contains("does not open"), "{e}");
        for release in ["2.0.0", "3.0.0"] {
            let way = format!("upgrade --bundle <folder of release {release}> --allow-downgrade`");
            assert!(e.contains(&way), "{e}");
        }
        assert!(e.ends_with("Nothing was changed."), "{e}");
    }
    assert_eq!(u.server.ran(), ran, "nothing was stopped");
    u.server.would_start().expect("it still does");

    u.go_back(&u.server).await.expect("goes back");
    assert!(unchanged(&u.root, "2.0.0"));
    u.server.panel_answers().expect("the panel of 2.0.0 runs");
}

/// An undo that was cut off while the database changed places: `repair`
/// ends the move, and says so. While the newer panel is still in place, it
/// changes that database; the older one's stays then, to go back to.
#[cfg(unix)]
#[tokio::test]
async fn repair_ends_an_undo_that_was_cut_off() {
    for undone in [true, false] {
        let (root, b, trust, data) = panel_with_log("cut-repair").await;
        give_panel(&root, &b);
        if undone {
            // Nothing is newer than what the record names.
            record_panel(&root, env!("CARGO_PKG_VERSION"));
        } else {
            let own = std::env::current_exe().expect("this program");
            std::fs::copy(own, host(&root).path(plan::BIN_INSTALLER)).expect("installed");
        }
        let from = record(&root).release_version.expect("a version");
        for name in ["admin.db", "admin.db-wal"] {
            let copy = data.join(format!("{name}.before-upgrade-from-{from}"));
            std::fs::rename(data.join(name), copy).expect("half-way");
        }
        let said = apply::database_status(&host(&root), &record(&root));
        assert!(
            said.len() == 1 && said[0].contains("repair") && said[0].contains("no database"),
            "{said:?}"
        );
        let notes = apply::repair(&host(&root), &Live, &mut |_| {})
            .await
            .expect("repairs");
        assert!(notes.iter().any(|n| n.contains("cut off")), "{notes:?}");
        has_account_in("3.0.0", &data)
            .await
            .expect("its data is there");
        if undone {
            assert_eq!(copies(&data), [""; 0]);
            continue;
        }
        let way = "upgrade --bundle <folder of release 2.0.0> --allow-downgrade`";
        assert!(notes.iter().any(|n| n.contains(way)), "{notes:?}");
        let server = Server::new(&root, &[], 0);
        let back = Trust {
            allow_downgrade: true,
            ..trust
        };
        let folder = of_before(&b);
        apply::upgrade(&server.host(), &folder, &back, &server, &mut |_| {})
            .await
            .expect("goes back");
        assert!(unchanged(&root, "2.0.0"));
        has_account(&data).await.expect("with its data");
    }
}

// ------------------------------------------- what a killed run left unfinished

/// A run that is killed while it writes a file leaves it unfinished beside
/// the installed one: a program costs the room that the next upgrade needs.
/// Whatever the next run does, it goes. What is not the installer's stays.
#[cfg(unix)]
#[tokio::test]
async fn what_a_killed_run_left_unfinished_goes_with_the_next_run() {
    for run in ["upgrade", "repair", "uninstall"] {
        let (root, b, trust, _) = panel_with_data("unfinished").await;
        let h = host(&root);
        let own = std::env::current_exe().expect("this program");
        std::fs::copy(own, h.path(plan::BIN_INSTALLER)).expect("installed");
        let beside = |path: &str, end: &str| {
            let p = h.path(path);
            let name = p.file_name().expect("name").to_string_lossy().into_owned();
            p.with_file_name(format!(".{name}{end}"))
        };
        let left = [
            beside(plan::BIN_ADMIN, ".tmp-10132"),
            beside(plan::BIN_GATEWAY, ".tmp-7"),
            beside(plan::UNIT_ADMIN, ".tmp-10132"),
            beside(plan::UNIT_GATEWAY, ".bak.tmp-9"),
            beside(plan::MANIFEST, ".tmp-11"),
        ];
        let others = [
            beside("/usr/local/bin/backup", ".tmp-10132"),
            beside(plan::BIN_ADMIN, ".tmp-mine"),
            beside(plan::BIN_ADMIN, ".tmp-"),
        ];
        for f in left.iter().chain(&others) {
            std::fs::create_dir_all(f.parent().expect("dir")).expect("dir");
            std::fs::write(f, "half").expect("left");
        }
        let link = beside(plan::BIN_ADMIN, ".tmp-12");
        std::os::unix::fs::symlink(&others[0], &link).expect("link");
        match run {
            "upgrade" => {
                let server = Server::new(&root, &[], 0);
                apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
                    .await
                    .expect("upgrades");
            }
            "repair" => {
                give_panel(&root, &b);
                apply::repair(&h, &Live, &mut |_| {})
                    .await
                    .expect("repairs");
            }
            _ => {
                apply::uninstall(&h, true, &mut |_| {}).expect("uninstalls");
            }
        }
        for f in &left {
            assert!(!f.exists(), "{run} left {}", f.display());
        }
        for f in others.iter().chain([&link]) {
            assert!(f.exists(), "{run} took {}", f.display());
        }
    }
}

// ----------------------------------------- the panel's certificate of before

/// A part of a PEM file, made up of the byte `n`.
#[cfg(unix)]
fn pem(what: &str, n: u8) -> String {
    format!(
        "-----BEGIN {what}-----\n{}\n-----END {what}-----\n",
        B64.encode([n; 30])
    )
}

/// The certificate and key of the panel under `root`, in the record and as
/// readable as an installer leaves them; the certificate's file.
#[cfg(unix)]
fn give_certificate(root: &Path, cert: &str, key: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let h = host(root);
    let file = h.path(plan::PANEL_CERT);
    std::fs::create_dir_all(file.parent().expect("dir")).expect("dir");
    std::fs::write(&file, cert).expect("cert");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
    std::fs::write(h.path(plan::PANEL_KEY), key).expect("key");
    let mut m = record(root);
    m.files.push(plan::Owned {
        path: plan::PANEL_CERT.into(),
        sha256: ployrix_security::sha256_hex(cert.as_bytes()),
    });
    keep_record(root, &m);
    file
}

/// The first release copied the certificate's file as it was given: with the
/// key in it, for every account to read. An upgrade takes the key out, also
/// one that is undone, and so does `repair`; each says what to do. A file
/// without a key stays as it is.
#[cfg(unix)]
#[tokio::test]
async fn the_key_is_taken_out_of_the_certificate_everybody_can_read() {
    use std::os::unix::fs::MetadataExt;
    let (first, second) = (pem("CERTIFICATE", 1), pem("CERTIFICATE", 2));
    let key = pem("PRIVATE KEY", 9);
    let whole = format!("{first}{second}");
    for (run, given) in [
        ("upgrades", format!("{first}{key}{second}")),
        ("is undone", format!("{key}{first}{second}")),
        ("repairs", format!("{first}{second}{key}")),
        ("is not repaired", format!("{first}{second}{key}")),
        // Files joined without a line break have two marks in one line.
        ("upgrades", format!("{first}{}{key}", second.trim_end())),
        ("repairs", format!("{}{key}{second}", first.trim_end())),
        ("repairs", format!("{}{first}{second}", key.trim_end())),
        ("upgrades", whole.clone()),
    ] {
        let (root, b, trust, _) = panel_with_data("old-key").await;
        let cert = give_certificate(&root, &given, &key);
        let mute: &[_] = match run {
            "is undone" => &["admin 3.0.0"],
            "is not repaired" => &["gateway 2.0.0", "admin 3.0.0"],
            _ => &[],
        };
        if run.contains("repair") {
            give_panel(&root, &b);
        }
        let server = Server::new(&root, mute, 0);
        let mut said = Vec::new();
        let q = &mut |s: &str| said.push(s.to_owned());
        let own = std::env::current_exe().expect("this program");
        std::fs::copy(own, host(&root).path(plan::BIN_INSTALLER)).expect("installed");
        // An update that the first release carried out leaves it there.
        let named = apply::key_status(&host(&root));
        assert_eq!(named.is_some(), given != whole, "{run}: {named:?}");
        assert!(named.is_none_or(|n| n.contains("sudo ployrix-gateway-installer repair")));
        let r = match run {
            "repairs" => apply::repair(&host(&root), &Live, q).await,
            "is not repaired" => apply::repair(&server.host(), &server, q).await,
            _ => apply::upgrade_noting(&server.host(), &b, &trust, &server, q).await,
        };
        assert_eq!(r.is_err(), !mute.is_empty(), "{run}: {r:?}");
        let said = said.join("\n");
        assert_eq!(said.contains("issued anew"), given != whole, "{said}");
        assert_eq!(std::fs::read_to_string(&cert).expect("cert"), whole);
        assert_eq!(apply::key_status(&host(&root)), None);
        assert_eq!(
            std::fs::metadata(&cert).expect("cert").mode() & 0o7777,
            0o644
        );
        let kept_key = std::fs::read_to_string(host(&root).path(plan::PANEL_KEY));
        assert_eq!(kept_key.expect("key"), key);
        let files = record(&root).files;
        let named = files.iter().find(|f| f.path == plan::PANEL_CERT);
        assert_eq!(
            named.expect("in the record").sha256,
            ployrix_security::sha256_hex(whole.as_bytes()),
            "still the installer's own file"
        );
    }
}

/// A link in the certificate's place is not written through, and a key that
/// is nowhere else is not lost: that one is said, and the upgrade goes on.
/// Nothing says that a file is without the key while it holds it.
#[cfg(unix)]
#[tokio::test]
async fn a_key_that_cannot_be_taken_out_is_said_and_left() {
    let key = pem("PRIVATE KEY", 9);
    let both = pem("CERTIFICATE", 1) + &key;
    let inside = both.replace("-----END CERTIFICATE-----\n", "") + "-----END CERTIFICATE-----\n";
    for (given, own, why) in [
        (&both, "", "holds no key"),
        (&key, key.as_str(), "holds no certificate"),
        (&inside, key.as_str(), "inside a certificate"),
    ] {
        let (root, b, trust, _) = panel_with_data("only-key").await;
        let cert = give_certificate(&root, given, own);
        let server = Server::new(&root, &[], 0);
        let notes = apply::upgrade_noting(&server.host(), &b, &trust, &server, &mut |_| {})
            .await
            .expect("upgrades");
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("WARNING") && n.contains(why)),
            "{notes:?}"
        );
        assert_eq!(&std::fs::read_to_string(&cert).expect("cert"), given);
        // `repair` cannot do more, so nothing sends anybody there.
        let named = apply::key_status(&host(&root)).unwrap_or_default();
        assert_eq!(named.contains(why), !own.is_empty(), "{named}");
        assert!(!named.contains("repair"), "{named}");
    }

    let (root, b, trust, _) = panel_with_data("old-key-link").await;
    let cert = give_certificate(&root, &both, &both);
    let outside = tmp("old-key-outside").join("both.pem");
    std::fs::rename(&cert, &outside).expect("outside");
    std::os::unix::fs::symlink(&outside, &cert).expect("link");
    let server = Server::new(&root, &[], 0);
    apply::upgrade(&server.host(), &b, &trust, &server, &mut |_| {})
        .await
        .expect("upgrades");
    assert_eq!(std::fs::read_to_string(&outside).expect("outside"), both);
}
