//! What `install` and `upgrade` accept from a release folder, on a
//! temporary root: the manifest's signature against the installer's release
//! key, every program against the signed manifest, an installer without a
//! key, downgrades, a damaged installer program, and how ownership of the
//! panel's data is changed. Nothing may be placed before the checks pass.
//!
//! Keys are made here and thrown away; no real signing key is involved.

use base64::Engine;
use ployrix_gateway_admin::host::{self, Envelope, Request, UpdateSource};
use ployrix_gateway_admin::release;
use ployrix_gateway_installer::apply::{self, Live, Secrets, Trust, Tx};
use ployrix_gateway_installer::plan::{self, Answers, Manifest, Mode};
use ployrix_gateway_installer::requests::apply_request;
use ployrix_gateway_installer::sys::{Host, Output, Runner, System};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const INSTALLER: &str = env!("CARGO_BIN_EXE_ployrix-gateway-installer");

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-release-{tag}-{}-{}",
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

/// An installed panel at release `version` whose record pins `public` as
/// its update key (empty: no update source).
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
        kept_database: None,
    };
    let rec = h.path(plan::MANIFEST);
    std::fs::create_dir_all(rec.parent().expect("dir")).expect("dir");
    std::fs::write(rec, serde_json::to_vec_pretty(&m).expect("json")).expect("record");
    std::fs::create_dir_all(h.path(plan::HOST_DIR)).expect("host dir");
}

/// What a release folder holds besides the three programs.
#[derive(Clone, Copy)]
enum Extras<'a> {
    /// Bare binaries: no manifest, no signature, no SHA256SUMS.
    Bare,
    /// `manifest.json` naming `version`, not signed; a matching SHA256SUMS.
    Unsigned,
    /// As `Unsigned`, with `manifest.json.sig` made by this key.
    Signed(&'a Ed25519KeyPair),
}

/// A release folder in the published layout (`<name>-linux-<arch>`), whose
/// programs carry `tag` in their bytes.
fn folder(dir: &Path, version: &str, tag: &str, extras: Extras<'_>) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("folder");
    let arch = release::arch();
    let mut assets = serde_json::Map::new();
    let mut sums = String::new();
    for part in release::PARTS {
        let file = format!("ployrix-{part}-linux-{arch}");
        let data = format!("\x7fELF {part} {tag}");
        let sha = ployrix_security::sha256_hex(data.as_bytes());
        assets.insert(
            format!("{part}-linux-{arch}"),
            serde_json::json!({
                "url": format!("https://releases.example.test/gateway/{file}"),
                "sha256": sha,
            }),
        );
        sums.push_str(&format!("{sha}  {file}\n"));
        std::fs::write(dir.join(&file), data).expect("file");
    }
    if matches!(extras, Extras::Bare) {
        return;
    }
    let m = serde_json::to_vec_pretty(&serde_json::json!({
        "product": "ployrix-gateway", "version": version, "assets": assets,
    }))
    .expect("json");
    sums.push_str(&format!(
        "{}  {}\n",
        ployrix_security::sha256_hex(&m),
        release::MANIFEST
    ));
    if let Extras::Signed(kp) = extras {
        std::fs::write(
            dir.join(release::SIGNATURE),
            B64.encode(kp.sign(&m).as_ref()),
        )
        .expect("sig");
    }
    std::fs::write(dir.join(release::MANIFEST), m).expect("manifest");
    std::fs::write(dir.join("SHA256SUMS"), sums).expect("sums");
}

fn record(root: &Path) -> Manifest {
    apply::read_manifest(&host(root))
        .expect("read")
        .expect("record")
}

fn bin(root: &Path, path: &str) -> String {
    String::from_utf8_lossy(&std::fs::read(host(root).path(path)).expect("bin")).into_owned()
}

/// The real installer program on a test root (`--root`: services and
/// accounts are not touched), as an operator runs `upgrade --bundle`.
fn run_upgrade(root: &Path, bundle: &Path, flags: &[&str]) -> (bool, String) {
    let o = std::process::Command::new(INSTALLER)
        .args(["upgrade", "--root"])
        .arg(root)
        .arg("--bundle")
        .arg(bundle)
        .args(flags)
        .output()
        .expect("installer runs");
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// The policy of an installer whose built-in release key is `public`.
fn trusting(public: &str) -> Trust {
    Trust {
        key: Some(release::parse_public(public).expect("key")),
        ..Trust::default()
    }
}

/// The policy of an installer without a key, started with
/// `--allow-unsigned`.
fn unverified() -> Trust {
    Trust {
        allow_unsigned: true,
        ..Trust::default()
    }
}

async fn upgrade(root: &Path, bundle: &Path, trust: &Trust) -> Result<(), String> {
    apply::upgrade(&host(root), bundle, trust, &Live, &mut |_| {}).await
}

/// A panel installation from `bundle` on an empty root.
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

/// Nothing of an installation is on `root`.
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

/// The installed panel still runs `version`'s programs and records it.
fn unchanged(root: &Path, version: &str) -> bool {
    [plan::BIN_GATEWAY, plan::BIN_ADMIN, plan::BIN_INSTALLER]
        .iter()
        .all(|p| bin(root, p).ends_with(version))
        && record(root).release_version.as_deref() == Some(version)
}

fn program(part: &str) -> String {
    format!("ployrix-{part}-linux-{}", release::arch())
}
// ------------------------------------------------- signature and hashes

#[tokio::test]
async fn upgrade_installs_a_release_signed_with_the_trusted_key() {
    let root = tmp("up-valid");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-valid-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));

    upgrade(&root, &b, &trusting(&public))
        .await
        .expect("a genuine newer release");
    assert!(
        unchanged(&root, "1.1.0"),
        "all three programs and the record"
    );
    assert!(!record(&root).release_version_unknown);
}

#[tokio::test]
async fn upgrade_refuses_a_folder_without_a_manifest() {
    let root = tmp("up-bare");
    let (_kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-bare-bundle");
    folder(&b, "", "9.9.9", Extras::Bare);

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("bare programs");
    assert!(
        e.contains("manifest.json") && e.contains("Nothing was installed"),
        "{e}"
    );
    assert!(unchanged(&root, "1.0.0"));
}

#[tokio::test]
async fn upgrade_refuses_a_manifest_without_a_signature() {
    let root = tmp("up-unsigned");
    let (_kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-unsigned-bundle");
    // A manifest and a matching SHA256SUMS, but no manifest.json.sig.
    folder(&b, "1.1.0", "1.1.0", Extras::Unsigned);

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("no signature");
    assert!(e.contains("manifest.json.sig"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

#[tokio::test]
async fn upgrade_refuses_a_folder_signed_by_another_key() {
    let root = tmp("up-wrongkey");
    let (_trusted, public) = keypair();
    let (other, _) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-wrongkey-bundle");
    // Consistent in itself: manifest, signature and SHA256SUMS all match.
    folder(&b, "9.9.9", "9.9.9", Extras::Signed(&other));

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("another signer");
    assert!(e.contains("not signed"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

#[tokio::test]
async fn upgrade_refuses_a_manifest_changed_after_signing() {
    let root = tmp("up-manifest");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-manifest-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));
    let m = std::fs::read_to_string(b.join(release::MANIFEST)).expect("manifest");
    assert!(m.contains("1.1.0"));
    std::fs::write(b.join(release::MANIFEST), m.replace("1.1.0", "1.1.1")).expect("edit");

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("edited manifest");
    assert!(e.contains("not signed"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

/// The checksum file is not signed, so rewriting it to match a swapped
/// program must not help: the signed manifest decides.
#[tokio::test]
async fn upgrade_refuses_a_program_changed_after_signing_even_with_matching_sha256sums() {
    let root = tmp("up-sums");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-sums-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));
    let file = program("gateway");
    let swapped = b"\x7fELF gateway SWAPPED".to_vec();
    std::fs::write(b.join(&file), &swapped).expect("swap");
    let sums: String = std::fs::read_to_string(b.join("SHA256SUMS"))
        .expect("sums")
        .lines()
        .map(|l| {
            if l.ends_with(&format!("  {file}")) {
                format!("{}  {file}\n", ployrix_security::sha256_hex(&swapped))
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    std::fs::write(b.join("SHA256SUMS"), sums).expect("sums");

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("swapped program");
    assert!(e.contains("signed manifest says"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

/// Each of the three programs is held to the manifest, not only the first.
#[tokio::test]
async fn upgrade_refuses_when_any_one_program_differs_from_the_signed_manifest() {
    for part in release::PARTS {
        let root = tmp("up-part");
        let (kp, public) = keypair();
        installed(&root, "1.0.0", &public);
        let b = tmp("up-part-bundle");
        folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));
        // No SHA256SUMS to catch it first: only the manifest can.
        std::fs::remove_file(b.join("SHA256SUMS")).expect("sums");
        std::fs::write(b.join(program(part)), format!("\x7fELF {part} SWAPPED")).expect("swap");

        let e = upgrade(&root, &b, &trusting(&public))
            .await
            .expect_err("swapped program");
        assert!(
            e.contains(&program(part)) && e.contains("signed manifest says"),
            "{part}: {e}"
        );
        assert!(unchanged(&root, "1.0.0"), "{part}");
    }
}

#[tokio::test]
async fn a_signed_release_without_its_installer_program_is_refused() {
    let root = tmp("up-noinstaller");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("up-noinstaller-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));
    std::fs::remove_file(b.join(program("gateway-installer"))).expect("remove");
    std::fs::remove_file(b.join("SHA256SUMS")).expect("sums");

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("incomplete release");
    assert!(e.contains("ployrix-gateway-installer"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

#[tokio::test]
async fn install_places_a_release_signed_with_the_trusted_key() {
    let root = tmp("in-valid");
    let (kp, public) = keypair();
    let b = tmp("in-valid-bundle");
    folder(&b, "1.2.3", "1.2.3", Extras::Signed(&kp));

    let m = install(&root, &b, &trusting(&public))
        .await
        .expect("a genuine release");
    // The signed manifest's version is recorded, not the installer's own.
    assert_eq!(m.release_version.as_deref(), Some("1.2.3"));
    assert!(unchanged(&root, "1.2.3"));
}

#[tokio::test]
async fn install_places_nothing_from_a_folder_that_does_not_verify() {
    let (kp, public) = keypair();
    let (other, _) = keypair();
    let b = tmp("in-bad-bundle");

    let root = tmp("in-bare");
    folder(&b, "", "1.0.0", Extras::Bare);
    let e = install(&root, &b, &trusting(&public))
        .await
        .expect_err("bare");
    assert!(e.contains("manifest.json"), "{e}");
    assert!(untouched(&root), "bare programs");

    let root = tmp("in-unsigned");
    folder(&b, "1.0.0", "1.0.0", Extras::Unsigned);
    let e = install(&root, &b, &trusting(&public))
        .await
        .expect_err("unsigned");
    assert!(e.contains("manifest.json.sig"), "{e}");
    assert!(untouched(&root), "no signature");

    let root = tmp("in-wrongkey");
    folder(&b, "1.0.0", "1.0.0", Extras::Signed(&other));
    let e = install(&root, &b, &trusting(&public))
        .await
        .expect_err("other key");
    assert!(e.contains("not signed"), "{e}");
    assert!(untouched(&root), "another signer");

    let root = tmp("in-swapped");
    folder(&b, "1.0.0", "1.0.0", Extras::Signed(&kp));
    std::fs::remove_file(b.join("SHA256SUMS")).expect("sums");
    std::fs::write(
        b.join(program("gateway-admin")),
        b"\x7fELF gateway-admin SWAPPED",
    )
    .expect("swap");
    let e = install(&root, &b, &trusting(&public))
        .await
        .expect_err("swapped");
    assert!(e.contains("signed manifest says"), "{e}");
    assert!(untouched(&root), "a swapped program");
}

// ------------------------------------------------ an installer with no key

#[tokio::test]
async fn without_a_release_key_nothing_is_installed_unless_the_operator_allows_unsigned() {
    let (kp, _) = keypair();
    let b = tmp("nokey-bundle");
    // Even a signed folder: there is no key to hold the signature to.
    folder(&b, "1.0.0", "1.0.0", Extras::Signed(&kp));

    let root = tmp("nokey-install");
    let e = install(&root, &b, &Trust::default())
        .await
        .expect_err("no key");
    assert!(
        e.contains("without a release public key") && e.contains("--allow-unsigned"),
        "the refusal names the cause and the flag: {e}"
    );
    assert!(untouched(&root));
    let mut said = Vec::new();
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
    apply::install(&host(&root), &a, &s, &b, &unverified(), &Live, &mut |l| {
        said.push(l.to_owned());
    })
    .await
    .expect("allowed explicitly");
    assert!(bin(&root, plan::BIN_GATEWAY).ends_with("1.0.0"));
    assert!(
        said.iter()
            .any(|l| l.contains("WARNING") && l.contains("WITHOUT verification")),
        "an unverified install says so: {said:?}"
    );

    let root = tmp("nokey-upgrade");
    installed(&root, "0.9.0", "");
    let e = upgrade(&root, &b, &Trust::default())
        .await
        .expect_err("no key");
    assert!(e.contains("--allow-unsigned"), "{e}");
    assert!(unchanged(&root, "0.9.0"));
    upgrade(&root, &b, &unverified())
        .await
        .expect("allowed explicitly");
    assert!(unchanged(&root, "1.0.0"));
}

/// The flag is for installers that cannot verify; one that can never
/// skips the check, whatever the folder holds.
#[tokio::test]
async fn an_installer_with_a_release_key_refuses_allow_unsigned() {
    let root = tmp("key-flag");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("key-flag-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));
    let trust = Trust {
        allow_unsigned: true,
        ..trusting(&public)
    };
    let e = upgrade(&root, &b, &trust).await.expect_err("no override");
    assert!(e.contains("--allow-unsigned is refused"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
    let fresh = tmp("key-flag-install");
    assert!(install(&fresh, &b, &trust).await.is_err());
    assert!(untouched(&fresh));
}

/// The installer program as built for these tests. A build with a key
/// compiled in (`PLOYRIX_GATEWAY_RELEASE_KEY` set for `cargo test`) trusts
/// only that key's releases, which a test cannot sign: then only the
/// refusal is checked.
#[test]
fn the_installer_program_refuses_what_it_cannot_verify_and_names_the_flag() {
    let root = tmp("cli");
    installed(&root, "1.0.0", "");
    let b = tmp("cli-bundle");
    let (kp, _) = keypair();
    folder(&b, "1.1.0", "1.1.0", Extras::Signed(&kp));

    let (ok, out) = run_upgrade(&root, &b, &[]);
    assert!(!ok && unchanged(&root, "1.0.0"), "{out}");
    let key = std::process::Command::new(INSTALLER)
        .arg("release-key")
        .output()
        .expect("installer runs");
    let key = String::from_utf8_lossy(&key.stdout).trim().to_owned();
    assert_eq!(key, plan::release_key().unwrap_or("none"));
    if plan::release_key().is_some() {
        assert!(out.contains("not signed"), "{out}");
        let (ok, out) = run_upgrade(&root, &b, &["--allow-unsigned"]);
        assert!(!ok && out.contains("--allow-unsigned is refused"), "{out}");
        assert!(unchanged(&root, "1.0.0"));
        return;
    }
    assert!(
        out.contains("built without a release public key") && out.contains("--allow-unsigned"),
        "{out}"
    );
    let (ok, out) = run_upgrade(&root, &b, &["--allow-unsigned"]);
    assert!(ok && out.contains("WARNING"), "{out}");
    assert!(unchanged(&root, "1.1.0"));
}

/// Release builds must carry the key: the build script stops, before it
/// builds anything, when it is given none or a malformed one.
#[cfg(unix)]
#[test]
fn the_release_build_script_refuses_to_build_without_the_release_key() {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/build-release-binaries.sh");
    let out = tmp("build-out").join("never");
    let run = |key: Option<&str>| {
        let mut c = std::process::Command::new("bash");
        c.arg(&script)
            .args(["--arch", "amd64", "--out"])
            .arg(&out)
            .env_remove("PLOYRIX_GATEWAY_RELEASE_KEY")
            .env_remove("PLOYRIX_GATEWAY_RELEASE_URL")
            .env_remove("PLOYRIX_GATEWAY_UNSIGNED_DEV_BUILD");
        if let Some(k) = key {
            c.env("PLOYRIX_GATEWAY_RELEASE_KEY", k);
        }
        let o = c.output().expect("bash runs");
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (ok, err) = run(None);
    assert!(
        !ok && err.contains("PLOYRIX_GATEWAY_RELEASE_KEY is not set"),
        "{err}"
    );
    assert!(
        err.contains("--unsigned-dev"),
        "the way to a development build is named: {err}"
    );
    let (ok, err) = run(Some("not-a-key"));
    assert!(!ok && err.contains("Ed25519 public key"), "{err}");
    // 44 characters of the right alphabet that are not the one spelling of
    // any 32 bytes (the last character has unused bits set): the installer's
    // decoder would refuse it, so the build does.
    let odd = format!("{}B=", "A".repeat(42));
    assert!(
        B64.decode(&odd).is_err(),
        "the fixture is canonical after all"
    );
    let (ok, err) = run(Some(&odd));
    assert!(!ok && err.contains("not canonical base64"), "{err}");
    assert!(!out.exists(), "nothing was built or written");
}

// -------------------------------------------------------------- downgrades

#[tokio::test]
async fn upgrade_refuses_an_older_signed_release_unless_downgrades_are_allowed() {
    let root = tmp("down-signed");
    let (kp, public) = keypair();
    installed(&root, "2.0.0", &public);
    let b = tmp("down-signed-bundle");
    folder(&b, "1.0.0", "1.0.0", Extras::Signed(&kp));

    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("older release");
    assert!(
        e.contains("older than the installed 2.0.0") && e.contains("--allow-downgrade"),
        "{e}"
    );
    assert!(unchanged(&root, "2.0.0"));

    // A pre-release of the installed version is older too.
    folder(&b, "2.0.0-rc.1", "2.0.0-rc.1", Extras::Signed(&kp));
    assert!(upgrade(&root, &b, &trusting(&public)).await.is_err());
    assert!(unchanged(&root, "2.0.0"));

    // The same release again is not a downgrade.
    folder(&b, "2.0.0", "2.0.0", Extras::Signed(&kp));
    upgrade(&root, &b, &trusting(&public))
        .await
        .expect("same release");

    // On purpose: still only a signed release.
    folder(&b, "1.0.0", "1.0.0", Extras::Signed(&kp));
    let allow = Trust {
        allow_downgrade: true,
        ..trusting(&public)
    };
    upgrade(&root, &b, &allow)
        .await
        .expect("allowed explicitly");
    assert!(unchanged(&root, "1.0.0"));
}

#[tokio::test]
async fn upgrade_refuses_an_older_unsigned_release_unless_downgrades_are_allowed() {
    let root = tmp("down-unsigned");
    installed(&root, "2.0.0", "");
    let b = tmp("down-unsigned-bundle");
    folder(&b, "1.0.0", "1.0.0", Extras::Unsigned);

    let e = upgrade(&root, &b, &unverified()).await.expect_err("older");
    assert!(e.contains("older than the installed 2.0.0"), "{e}");
    assert!(unchanged(&root, "2.0.0"));
}

/// A folder that names no version may be older: refused like a downgrade.
/// Allowed on purpose, the record says the version is unknown and stops
/// naming the release that was replaced.
#[tokio::test]
async fn upgrade_from_a_folder_that_names_no_version_needs_allow_downgrade() {
    let root = tmp("down-bare");
    installed(&root, "2.0.0", "");
    let b = tmp("down-bare-bundle");
    folder(&b, "", "3.0.0", Extras::Bare);

    let e = upgrade(&root, &b, &unverified())
        .await
        .expect_err("unknown version");
    assert!(
        e.contains("names no version") && e.contains("--allow-downgrade"),
        "{e}"
    );
    assert!(unchanged(&root, "2.0.0"));

    let allow = Trust {
        allow_downgrade: true,
        ..unverified()
    };
    upgrade(&root, &b, &allow)
        .await
        .expect("allowed explicitly");
    assert!(bin(&root, plan::BIN_GATEWAY).ends_with("3.0.0"));
    let r = record(&root);
    assert!(
        r.release_version_unknown && r.release_version.is_none(),
        "{r:?}"
    );

    // What runs now is unknown, so a release that names a version cannot be
    // shown to be newer either.
    folder(&b, "2.5.0", "2.5.0", Extras::Unsigned);
    let e = upgrade(&root, &b, &unverified())
        .await
        .expect_err("order unknown");
    assert!(e.contains("version is unknown"), "{e}");
    upgrade(&root, &b, &allow)
        .await
        .expect("allowed explicitly");
    let r = record(&root);
    assert!(!r.release_version_unknown);
    assert_eq!(r.release_version.as_deref(), Some("2.5.0"));
}

/// After the programs were replaced by hand from a folder that names no
/// version, the panel's account cannot have root install a signed release
/// that is older than what runs.
#[tokio::test]
async fn the_panel_cannot_install_an_older_release_after_an_upgrade_of_unknown_version() {
    let root = tmp("down-panel");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);

    // By hand, on purpose, to 3.0.0 from bare programs.
    let b = tmp("down-panel-bundle");
    folder(&b, "", "3.0.0", Extras::Bare);
    let allow = Trust {
        allow_downgrade: true,
        ..unverified()
    };
    upgrade(&root, &b, &allow)
        .await
        .expect("the manual upgrade");
    assert!(bin(&root, plan::BIN_GATEWAY).ends_with("3.0.0"));

    // The panel account stages the genuine, signed, older 2.0.0 and asks.
    let staging = host(&root).path(plan::HOST_DIR).join(host::STAGING_DIR);
    folder(&staging, "2.0.0", "2.0.0", Extras::Signed(&kp));
    let e = Envelope {
        id: "0123456789abcdef0123456789abcdef".into(),
        requested_by: "owner@example.test".into(),
        requested_at: 1,
        request: Request::Upgrade {
            version: "2.0.0".into(),
        },
    };
    std::fs::write(
        host(&root).path(plan::HOST_DIR).join(host::REQUEST_FILE),
        serde_json::to_vec(&e).expect("json"),
    )
    .expect("request");
    let r = apply_request(&host(&root), &Live).await;
    assert!(
        r.as_ref().is_err_and(|e| e.contains("version is unknown")),
        "{r:?}"
    );
    assert!(bin(&root, plan::BIN_GATEWAY).ends_with("3.0.0"));
}

// ------------------------------------------- a damaged installer program

/// The folder's installer program is there but fails its SHA256SUMS line:
/// `upgrade` fails and changes nothing, instead of going on without it.
#[tokio::test]
async fn upgrade_fails_when_the_bundled_installer_fails_its_checksum() {
    let root = tmp("helper-upgrade");
    installed(&root, "1.0.0", "");
    let b = tmp("helper-upgrade-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Unsigned);
    std::fs::write(
        b.join(program("gateway-installer")),
        b"\x7fELF installer ALTERED",
    )
    .expect("alter");

    let e = upgrade(&root, &b, &unverified())
        .await
        .expect_err("refused");
    assert!(e.contains("SHA256SUMS") && e.contains("installer"), "{e}");
    assert!(
        unchanged(&root, "1.0.0"),
        "no program moved on without the others"
    );
}

/// The same at install: it fails, instead of installing the running
/// executable in the damaged program's place.
#[tokio::test]
async fn install_fails_when_the_bundled_installer_fails_its_checksum() {
    let root = tmp("helper-install");
    let b = tmp("helper-install-bundle");
    folder(&b, "1.0.0", "1.0.0", Extras::Unsigned);
    std::fs::write(
        b.join(program("gateway-installer")),
        b"\x7fELF installer ALTERED",
    )
    .expect("alter");

    let e = install(&root, &b, &unverified())
        .await
        .expect_err("refused");
    assert!(e.contains("SHA256SUMS"), "{e}");
    assert!(untouched(&root));

    // Not a program at all: refused as well, not treated as absent.
    std::fs::remove_file(b.join("SHA256SUMS")).expect("sums");
    std::fs::write(b.join(program("gateway-installer")), b"#!/bin/sh\n").expect("alter");
    let e = install(&root, &b, &unverified())
        .await
        .expect_err("refused");
    assert!(e.contains("not a Linux executable"), "{e}");
    assert!(untouched(&root));
}

#[tokio::test]
async fn a_gateway_program_that_fails_its_checksum_is_refused() {
    let root = tmp("sums-gateway");
    installed(&root, "1.0.0", "");
    let b = tmp("sums-gateway-bundle");
    folder(&b, "1.1.0", "1.1.0", Extras::Unsigned);
    std::fs::write(b.join(program("gateway")), b"\x7fELF gateway ALTERED").expect("alter");
    let e = upgrade(&root, &b, &unverified())
        .await
        .expect_err("refused");
    assert!(e.contains("SHA256SUMS"), "{e}");
    assert!(unchanged(&root, "1.0.0"));
}

// ------------------------------------------------------ ownership changes

/// Programs root would run, with their arguments.
type Calls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

/// Records every program; answers `id -u|-g` with the given numbers.
struct Recorder(Calls, (u32, u32));
impl Runner for Recorder {
    fn run(&self, program: &str, args: &[&str]) -> Output {
        self.0.lock().expect("lock").push((
            program.to_owned(),
            args.iter().map(|a| (*a).to_owned()).collect(),
        ));
        let stdout = match (program, args.first().copied()) {
            ("id", Some("-u")) => format!("{}\n", self.1.0),
            ("id", Some("-g")) => format!("{}\n", self.1.1),
            _ => String::new(),
        };
        Output {
            ok: true,
            stdout,
            ..Output::default()
        }
    }
}

/// Root's ownership change over the panel's data directory is done by the
/// installer itself, entry by entry through descriptors: no `chown` program
/// (whose handling of links differs between systems) is run over a tree in
/// which the panel's account can plant links, and a link is not followed.
#[cfg(unix)]
#[test]
fn giving_a_tree_to_an_account_runs_no_chown_program_and_follows_no_link() {
    use std::os::unix::fs::MetadataExt;
    let calls: Calls = Arc::new(Mutex::new(Vec::new()));
    let root = tmp("own");
    let me = std::fs::metadata(&root).expect("meta");
    let h = Host {
        root: root.clone(),
        runner: Box::new(Recorder(calls.clone(), (me.uid(), me.gid()))),
        live: true,
    };
    let data = h.path(plan::ADMIN_DATA_DIR);
    std::fs::create_dir_all(data.join("sites")).expect("tree");
    std::fs::write(data.join("admin.db"), b"db").expect("file");
    let outside = root.join("outside");
    std::fs::create_dir(&outside).expect("outside");
    std::os::unix::fs::symlink(&outside, data.join("sites/planted")).expect("link");

    let mut tx = Tx::new(&h);
    let given = tx
        .chown(plan::ADMIN_DATA_DIR, plan::USER_ADMIN)
        .expect("walk");
    assert!(given.linked.is_empty(), "{given:?}");
    assert_eq!(
        given.skipped,
        vec![data.join("sites/planted").display().to_string()],
        "the link is passed over and named"
    );
    let calls = calls.lock().expect("lock").clone();
    let programs: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(programs, ["id", "id"], "only the account is looked up");
    assert!(
        calls
            .iter()
            .all(|(_, a)| a.last().map(String::as_str) == Some(plan::USER_ADMIN)),
        "{calls:?}"
    );

    // A link in the directory's own place is refused, not followed.
    std::fs::remove_dir_all(&data).expect("remove");
    std::os::unix::fs::symlink(&outside, &data).expect("link");
    let e = tx
        .chown(plan::ADMIN_DATA_DIR, plan::USER_ADMIN)
        .expect_err("a link");
    assert!(e.contains("symbolic link"), "{e}");
}

// ------------------------------------------------ the host-request helper

/// A folder without an installer program (accepted only unverified) must
/// not leave the installed helper as it was: an older one would serve the
/// panel's requests by older rules. The installer doing the upgrade takes
/// its place, and the record lists it.
#[tokio::test]
async fn an_upgrade_from_a_folder_without_an_installer_replaces_the_old_helper() {
    let root = tmp("helper");
    installed(&root, "1.0.0", "");
    let b = tmp("helper-bundle");
    folder(&b, "2.0.0", "2.0.0", Extras::Unsigned);
    std::fs::remove_file(b.join(program("gateway-installer"))).expect("no installer");
    // Its SHA256SUMS line goes with it.
    let sums = std::fs::read_to_string(b.join("SHA256SUMS")).expect("sums");
    let kept: String = sums
        .lines()
        .filter(|l| !l.ends_with(&program("gateway-installer")))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(b.join("SHA256SUMS"), kept).expect("sums");

    upgrade(&root, &b, &unverified()).await.expect("upgrade");
    assert!(bin(&root, plan::BIN_GATEWAY).ends_with("2.0.0"));
    let helper = std::fs::read(host(&root).path(plan::BIN_INSTALLER)).expect("helper");
    let running = std::fs::read(std::env::current_exe().expect("exe")).expect("read");
    assert!(helper == running, "the old helper was left in place");
    let r = record(&root);
    assert!(
        r.files
            .iter()
            .any(|f| f.path == plan::BIN_INSTALLER
                && f.sha256 == ployrix_security::sha256_hex(&running)),
        "the record does not list the new helper"
    );

    // Already this program: nothing to replace, and no error.
    folder(&b, "2.1.0", "2.1.0", Extras::Unsigned);
    std::fs::remove_file(b.join(program("gateway-installer"))).expect("no installer");
    std::fs::remove_file(b.join("SHA256SUMS")).expect("no sums");
    upgrade(&root, &b, &unverified()).await.expect("upgrade");
    assert!(std::fs::read(host(&root).path(plan::BIN_INSTALLER)).expect("helper") == running);
}

/// Signed or not, a manifest two readers could understand differently is
/// not installed from.
#[tokio::test]
async fn a_signed_manifest_that_names_an_asset_twice_is_refused() {
    let root = tmp("twice");
    let (kp, public) = keypair();
    installed(&root, "1.0.0", &public);
    let b = tmp("twice-bundle");
    folder(&b, "2.0.0", "2.0.0", Extras::Signed(&kp));
    // The same manifest, compact, with the gateway's asset a second time
    // under another hash; signed with the trusted key.
    let m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(b.join(release::MANIFEST)).expect("m"))
            .expect("json");
    let key = format!("gateway-linux-{}", release::arch());
    let first = serde_json::to_string(&m["assets"][&key]).expect("asset");
    let text = serde_json::to_string(&m).expect("json").replacen(
        &format!("\"{key}\":"),
        &format!(
            "\"{key}\":{},\"{key}\":",
            first.replace(
                m["assets"][&key]["sha256"].as_str().expect("sha"),
                &"0".repeat(64)
            )
        ),
        1,
    );
    assert_eq!(text.matches(&format!("\"{key}\":")).count(), 2, "{text}");
    std::fs::write(b.join(release::MANIFEST), &text).expect("manifest");
    std::fs::write(
        b.join(release::SIGNATURE),
        B64.encode(kp.sign(text.as_bytes()).as_ref()),
    )
    .expect("sig");
    std::fs::remove_file(b.join("SHA256SUMS")).expect("sums");
    let e = upgrade(&root, &b, &trusting(&public))
        .await
        .expect_err("refused");
    assert!(
        e.contains("twice") && e.contains("Nothing was installed"),
        "{e}"
    );
    assert!(unchanged(&root, "1.0.0"));
}
