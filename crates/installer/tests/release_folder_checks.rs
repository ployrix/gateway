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
use ployrix_gateway_installer::plan::{self, Answers, Manifest, Mode};
use ployrix_gateway_installer::requests::apply_request;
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
    let unit = h.path(plan::UNIT_GATEWAY);
    std::fs::create_dir_all(unit.parent().expect("dir")).expect("dir");
    std::fs::write(&unit, plan::gateway_unit(&a)).expect("unit");
    let m = Manifest {
        format: 1,
        installer_version: version.into(),
        installed_at: 0,
        answers: a,
        files: Vec::new(),
        units: vec!["ployrix-gateway.service".into()],
        users_created: Vec::new(),
        user_ids: Default::default(),
        release_version: Some(version.into()),
        extra_units: vec![plan::HOST_PATH_UNIT.into()],
        release_version_unknown: false,
        sites_dir_created: false,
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
