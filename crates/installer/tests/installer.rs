//! The installer on a temporary root: the whole wizard, rollback on
//! failure, upgrade, repair and uninstall. Services and accounts are not
//! touched with a test root (`Host::live` is false); the Linux end-to-end
//! run is `scripts/installer-e2e.sh`.

#[path = "../../gateway/tests/common/ports.rs"]
mod ports;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ployrix_gateway_installer::apply::{self, Live, Secrets, Trust};
use ployrix_gateway_installer::plan::{self, Answers, Mode};
use ployrix_gateway_installer::sys::{Host, System};
use ployrix_gateway_installer::tui::{Action, App, Step};
use ports::free_port;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-installer-{tag}-{}-{}",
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

/// These tests are about the installer's steps, with stand-in programs
/// nothing signs: the policy of a developer build whose operator passed
/// `--allow-unsigned` (signed releases: `tests/release_verification.rs`).
fn unverified() -> Trust {
    Trust {
        allow_unsigned: true,
        ..Trust::default()
    }
}

/// As [`unverified`], for an upgrade from a folder that names no version
/// (`--allow-downgrade`).
fn replacing() -> Trust {
    Trust {
        allow_downgrade: true,
        ..unverified()
    }
}

/// A bundle with stand-in binaries (an ELF header and a tag).
fn bundle(tag: &str) -> PathBuf {
    let b = tmp("bundle");
    for name in ["ployrix-gateway", "ployrix-gateway-admin"] {
        std::fs::write(b.join(name), format!("\x7fELF {name} {tag}")).expect("bin");
    }
    b
}

fn key(app: &mut App, code: KeyCode) -> Action {
    app.key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        key(app, KeyCode::Char(c));
    }
}

fn enter(app: &mut App, expect: Step) {
    key(app, KeyCode::Enter);
    assert_eq!(app.step, expect, "error: {:?}", app.error);
}

/// [`enter`] after a port was let go. A program that another test starts has
/// a copy of the socket until it runs, so the port is free a moment later.
fn enter_once_free(app: &mut App, expect: Step) {
    for _ in 0..500 {
        key(app, KeyCode::Enter);
        let why = app.error.as_deref().unwrap_or_default();
        if !why.contains("in use by") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(app.step, expect, "error: {:?}", app.error);
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
}

const PW: &str = "a long and unusual passphrase";

fn screen(app: &App) -> String {
    let backend = ratatui::backend::TestBackend::new(140, 50);
    let mut t = ratatui::Terminal::new(backend).expect("terminal");
    t.draw(|f| app.draw(f)).expect("draw");
    t.backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wizard_installs_the_panel_with_an_enrolled_owner() {
    let root = tmp("root");
    let b = bundle("v1");
    let mut app = App::new(host(&root), b);
    app.trust = unverified();
    assert_eq!(app.step, Step::System);
    enter(&mut app, Step::Ports);
    enter(&mut app, Step::Mode);
    enter(&mut app, Step::Dirs);
    enter(&mut app, Step::Hostname);
    key(&mut app, KeyCode::Char('u'));
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    typed(&mut app, "gw1");
    enter(&mut app, Step::Panel);
    // No hostname: loopback only, so no TLS step.
    key(&mut app, KeyCode::Enter);
    enter(&mut app, Step::Email);
    typed(&mut app, "owner@example.com");
    enter(&mut app, Step::Password);
    typed(&mut app, "password1234");
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.step, Step::Password, "a weak password is refused");
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    app.paste(&format!("{PW}\n"));
    assert!(!screen(&app).contains(PW), "the password is masked");
    enter(&mut app, Step::Confirm);
    typed(&mut app, "something else entirely");
    key(&mut app, KeyCode::Enter);
    assert_eq!(
        app.step,
        Step::Confirm,
        "a different confirmation is refused"
    );
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    typed(&mut app, PW);
    enter(&mut app, Step::Totp);
    assert!(screen(&app).contains('▀'), "a QR code is drawn");
    typed(&mut app, "000000");
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.step, Step::Totp, "a wrong code is refused");
    let secret = app.secrets.totp_secret.clone().expect("secret");
    let code = format!(
        "{:06}",
        ployrix_security::totp::code_at(
            &secret,
            ployrix_security::totp::step_at(ployrix_gateway_admin::store::now())
        )
    );
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    typed(&mut app, &code);
    enter(&mut app, Step::Codes);
    let codes: Vec<String> = app
        .secrets
        .recovery_codes
        .iter()
        .map(|c| c.to_string())
        .collect();
    assert_eq!(codes.len(), 10);
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.step, Step::Codes, "codes must be confirmed as saved");
    key(&mut app, KeyCode::Char('s'));
    enter(&mut app, Step::Smtp);
    enter(&mut app, Step::Sites);
    assert!(
        screen(&app).contains("● Off"),
        "site uploads are off unless asked for"
    );
    key(&mut app, KeyCode::Right);
    enter(&mut app, Step::Firewall);
    assert!(app.answers.site_uploads);
    enter(&mut app, Step::Install);
    assert!(
        !root.join("etc").exists(),
        "nothing is written before the installation step"
    );
    assert_eq!(key(&mut app, KeyCode::Char('i')), Action::Install);
    tokio::task::block_in_place(|| app.install(|_| {}));
    assert_eq!(app.step, Step::Health, "install failed: {:?}", app.error);
    enter(&mut app, Step::Summary);
    assert!(screen(&app).contains("Ployrix Gateway is installed."));
    assert_eq!(key(&mut app, KeyCode::Enter), Action::Quit);

    // What landed on the system.
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    assert_eq!(mode(&p(plan::BIN_GATEWAY)), 0o755);
    assert_eq!(mode(&p(plan::GATEWAY_TOKEN)), 0o640);
    assert!(
        std::fs::read_to_string(p(plan::GATEWAY_TOKEN))
            .expect("token")
            .len()
            >= 32
    );
    assert!(
        std::fs::read_to_string(p(plan::UNIT_ADMIN))
            .expect("unit")
            .contains("--public-url http://127.0.0.1:9443")
    );
    let manifest = apply::read_manifest(&host(&root))
        .expect("read")
        .expect("manifest");
    assert_eq!(manifest.answers.mode, Mode::Panel);
    let record = std::fs::read_to_string(p(plan::MANIFEST)).expect("manifest");
    assert!(
        !record.contains(PW) && !codes.iter().any(|c| record.contains(c.as_str())),
        "no secret in the record"
    );

    // Uploaded static sites: the panel writes, the gateway's group reads.
    assert!(
        std::fs::read_to_string(p(plan::UNIT_ADMIN))
            .expect("unit")
            .contains("--sites-dir /srv/ployrix-sites")
    );
    assert_eq!(mode(&p(plan::SITES_DIR)), 0o750);
    assert!(manifest.answers.site_uploads && manifest.sites_dir_created);

    // Where the panel keeps country databases for the gateway to read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(p(plan::GEOIP_DIR))
            .expect("geoip directory")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o750);
    }

    // The owner: password, enrolled TOTP, the ten codes shown.
    let store = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    let u = store
        .check_password("owner@example.com", PW)
        .await
        .expect("q")
        .expect("owner");
    assert!(u.mfa_enabled);
    assert_eq!(u.role, ployrix_gateway_admin::rbac::Role::Owner);
    assert_eq!(store.recovery_left(u.id).await.expect("n"), 10);
    assert!(store.recovery_use(u.id, &codes[3]).await.expect("use"));
    assert!(
        !store.totp_check(u.id, &code).await.expect("check"),
        "the code used in the installer is spent"
    );

    // A second install is refused without touching anything.
    let again = apply::install(
        &host(&root),
        &manifest.answers,
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await;
    assert!(again.expect_err("refused").contains("installed already"));
}

fn headless() -> Answers {
    Answers {
        mode: Mode::Headless,
        hostname: "gw1".into(),
        ..Answers::default()
    }
}

#[tokio::test]
async fn a_failed_install_undoes_everything() {
    let root = tmp("rollback");
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    // An unrelated older binary, and a folder where the gateway's unit
    // goes: writing the unit fails after the binaries, the token and the
    // panel's data are in place.
    std::fs::create_dir_all(p("/usr/local/bin")).expect("dir");
    std::fs::write(p(plan::BIN_GATEWAY), b"old gateway").expect("old");
    std::fs::create_dir_all(p(plan::UNIT_GATEWAY)).expect("in the way");
    let a = Answers {
        mode: Mode::Panel,
        hostname: "gw1".into(),
        admin_email: "o@example.com".into(),
        ..Answers::default()
    };
    let s = Secrets {
        admin_password: Zeroizing::new(PW.into()),
        ..Secrets::default()
    };
    let err = apply::install(
        &host(&root),
        &a,
        &s,
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect_err("fails");
    assert!(
        err.contains(plan::UNIT_GATEWAY) && err.contains("undone"),
        "{err}"
    );
    assert_eq!(
        std::fs::read(p(plan::BIN_GATEWAY)).expect("restored"),
        b"old gateway"
    );
    assert!(!p(plan::BIN_ADMIN).exists());
    assert!(!p(plan::GATEWAY_TOKEN).exists() && !p(plan::CONFIG_DIR).exists());
    assert!(!p(plan::MANIFEST).exists());
    assert!(
        !p(plan::ADMIN_DATA_DIR).exists(),
        "the panel's new data is removed again"
    );
    assert!(p(plan::UNIT_GATEWAY).is_dir(), "what was in the way stays");
    let _ = std::fs::remove_dir_all(&root);
}

fn panel() -> Answers {
    Answers {
        mode: Mode::Panel,
        hostname: "gw1".into(),
        admin_email: "o@example.com".into(),
        ..Answers::default()
    }
}

fn with_password(pw: &str) -> Secrets {
    Secrets {
        admin_password: Zeroizing::new(pw.into()),
        ..Secrets::default()
    }
}

async fn install_kept(
    h: &Host,
    a: &Answers,
    s: &Secrets,
    kept: impl Into<apply::Reinstall>,
) -> (Result<plan::Manifest, String>, Vec<String>) {
    let mut said = Vec::new();
    let r = apply::install_with(
        h,
        a,
        s,
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |m: &str| said.push(m.to_owned()),
        kept.into(),
    )
    .await;
    (r, said)
}

/// `--keep-accounts`.
fn keeping() -> apply::Reinstall {
    apply::Reinstall {
        keep_accounts: true,
        ..apply::Reinstall::default()
    }
}

/// Records `n` configuration versions in the panel's data as a panel does
/// when a push fails (no gateway answers on the test root): the version is
/// kept, not applied. Answers the newest version's id.
async fn record_versions(root: &Path, a: &Answers, n: usize) -> i64 {
    use ployrix_gateway_admin::gateway::{Endpoint, GatewayApi};
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let s = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    let api = GatewayApi::new(
        Endpoint::Unix(root.join("no-gateway.sock")),
        p(plan::GATEWAY_TOKEN),
    )
    .expect("api");
    let doc = serde_json::to_string(&plan::gateway_document(a)).expect("doc");
    for _ in 0..n {
        ployrix_gateway_admin::versions::apply(&s, &api, &doc, None, "test", "seed")
            .await
            .expect_err("no gateway answers");
    }
    let newest = s.versions(1).await.expect("versions")[0].id;
    s.pool.close().await;
    newest
}

/// The gateway's state as a gateway that last ran configuration `seq` of
/// the panel leaves it.
fn gateway_state(root: &Path, seq: u64) {
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    std::fs::create_dir_all(p(plan::STATE_DIR)).expect("state");
    std::fs::write(
        p(plan::GATEWAY_PUSHED),
        format!(r#"{{"sequence": {seq}, "digest": "sha256:00"}}"#),
    )
    .expect("pushed");
}

/// A plain uninstall keeps the panel's data and the gateway's state; a
/// reinstall reuses both: the same owner with the same password, and the
/// configuration history continues from the kept version instead of
/// starting again at 1, which the kept gateway would refuse. A password
/// given for a new owner is refused unless the operator keeps the accounts
/// on purpose (`--keep-accounts`): it would not be used.
#[tokio::test(flavor = "multi_thread")]
async fn a_reinstall_after_a_plain_uninstall_reuses_the_kept_data_and_sequence() {
    let root = tmp("reuse");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let a = panel();
    install_kept(&h, &a, &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect("install");
    assert_eq!(record_versions(&root, &a, 11).await, 11);
    gateway_state(&root, 11);
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    let left = apply::read_leftovers(&h).expect("r").expect("record");
    assert_eq!(left.mode, Some(Mode::Panel), "{left:?}");
    assert!(
        left.dirs.iter().any(|d| d == plan::ADMIN_DATA_DIR)
            && left.dirs.iter().any(|d| d == plan::STATE_DIR),
        "{left:?}"
    );
    assert!(apply::reuses_kept_admin_data(&h).expect("record"));

    let other = with_password("another long and unusual passphrase");
    let err = install_kept(&h, &a, &other, apply::Kept::Reuse)
        .await
        .0
        .expect_err("an owner's password for kept accounts is refused");
    assert!(
        err.contains("--keep-accounts")
            && err.contains("--keep-sessions")
            && err.contains(apply::FRESH_FROM_RELEASE)
            && err.contains("owners o@example.com")
            && err.contains("would not be used")
            && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(apply::read_manifest(&h).expect("r").is_none());
    assert!(!p(plan::BIN_GATEWAY).exists(), "nothing was installed");
    let (r, said) = install_kept(&h, &a, &other, keeping()).await;
    r.expect("the reinstall reuses the kept data");
    assert!(
        said.iter()
            .any(|m| m.contains("password given was not used")),
        "{said:?}"
    );
    assert!(
        said.iter().any(|m| m
            == "Kept existing accounts: owners o@example.com; 0 other account(s); 0 live API token(s) and 0 session(s)"),
        "{said:?}"
    );
    assert!(apply::read_manifest(&h).expect("r").is_some());
    assert!(
        apply::read_leftovers(&h).expect("r").is_none(),
        "the new record speaks for the data now"
    );
    assert!(
        p(plan::GATEWAY_PUSHED).exists(),
        "the gateway's state stays"
    );
    let s = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    assert_eq!(s.users().await.expect("users").len(), 1, "no second owner");
    assert!(
        s.check_password(&a.admin_email, PW)
            .await
            .expect("check")
            .is_some(),
        "the kept password still signs in"
    );
    assert_eq!(
        s.versions(1).await.expect("versions")[0].id,
        11,
        "the history is the kept one"
    );
    s.pool.close().await;
    // The next version follows the kept ones (12, newer than the 11 the
    // gateway ran), not 1.
    assert_eq!(record_versions(&root, &a, 1).await, 12);

    // Once more, with no password at all.
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    install_kept(&h, &a, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect("no password is needed to reuse the kept accounts");
    let _ = std::fs::remove_dir_all(&root);
}

/// Kept data the installer cannot reuse safely is refused before anything
/// changes, with a command that works from the release folder after an
/// uninstall; `install --fresh` (that command) moves the data aside and
/// deletes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn kept_data_that_cannot_be_reused_is_refused_with_a_command_that_works() {
    const FRESH: &str = "sudo ./ployrix-gateway-installer-linux-$(uname -m) install --fresh";
    assert_eq!(apply::FRESH_FROM_RELEASE, FRESH);
    let a = panel();

    // Panel data no uninstall record names.
    let root = tmp("unrecorded");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    std::fs::create_dir_all(p(plan::ADMIN_DATA_DIR)).expect("data");
    let err = install_kept(&h, &a, &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect_err("refused");
    assert!(
        err.contains(plan::ADMIN_DATA_DIR)
            && err.contains(FRESH)
            && err.contains("| sudo sh -s -- install --fresh")
            && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(!err.contains("ployrix-gateway-installer repair"), "{err}");
    assert!(!p(plan::BIN_GATEWAY).exists() && !p(plan::MANIFEST).exists());
    let _ = std::fs::remove_dir_all(&root);

    // The panel's data was moved away by hand, the gateway's state kept:
    // a new panel would start at version 1 below the 11 the gateway ran.
    let root = tmp("state-only");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    install_kept(&h, &a, &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect("install");
    gateway_state(&root, 11);
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    std::fs::remove_dir_all(p(plan::ADMIN_DATA_DIR)).expect("moved away");
    let err = install_kept(&h, &a, &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect_err("refused");
    assert!(
        err.contains(plan::STATE_DIR) && err.contains("version 11") && err.contains(FRESH),
        "{err}"
    );
    assert!(apply::read_manifest(&h).expect("r").is_none());
    let (r, said) = install_kept(&h, &a, &with_password(PW), apply::Kept::Fresh).await;
    r.expect("--fresh starts anew");
    let aside: Vec<_> = std::fs::read_dir(p("/var/lib"))
        .expect("ls")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ployrix-gateway.old-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert!(
        p(&format!("/var/lib/{}/pushed.json", aside[0])).exists(),
        "moved, not deleted"
    );
    assert!(!p(plan::GATEWAY_PUSHED).exists());
    assert!(said.iter().any(|m| m.contains("aside")), "{said:?}");
    let _ = std::fs::remove_dir_all(&root);

    // Data of a terminal installation is not taken for the panel.
    let root = tmp("other-mode");
    let h = host(&root);
    let terminal = Answers {
        mode: Mode::Terminal,
        hostname: "gw1".into(),
        ..Answers::default()
    };
    install_kept(&h, &terminal, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect("terminal install");
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    let err = install_kept(&h, &a, &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect_err("refused");
    assert!(
        err.contains("terminal-mode") && err.contains(FRESH),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&root);

    // The command is one the installer runs: `--fresh` is an option of
    // `install` (here it stops at the missing answers, not at the option).
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["install", "--fresh"])
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(
        err.contains("--answers") && !err.contains("unknown option"),
        "{err}"
    );
}

/// `ployrix-gateway update` runs the installed installer. No release lies
/// beside that one, so it names what brings one to a server.
#[tokio::test]
async fn an_upgrade_with_no_release_beside_it_names_the_way() {
    let root = tmp("upgrade-installed");
    apply::install(
        &host(&root),
        &headless(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    let bin = root.join(plan::BIN_INSTALLER.trim_start_matches('/'));
    std::fs::copy(env!("CARGO_BIN_EXE_ployrix-gateway-installer"), &bin).expect("copy");
    let said = |more: &[&str]| {
        let o = std::process::Command::new(&bin)
            .args(["upgrade", "--root"])
            .arg(&root)
            .args(more)
            .output()
            .expect("runs");
        assert!(!o.status.success());
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let err = said(&[]);
    for part in [apply::ONE_LINE, "--bundle <folder>", "Nothing was changed"] {
        assert!(err.contains(part), "{part}: {err}");
    }
    // A folder that is given is looked at.
    let err = said(&["--bundle", "/nowhere"]);
    assert!(!err.contains("--bundle <folder>"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The terminal and a log are no place for a password given by mistake.
#[test]
fn a_password_on_the_command_line_is_refused_and_not_repeated() {
    for (given, says) in [
        ("--admin-password=s3cret", "--admin-password-file"),
        ("--smtp-password=s3cret", "--smtp-password-file"),
        ("--no-such=s3cret", "unknown option --no-such=…"),
        ("--public-key=s3cret", "as in `--public-key <value>`"),
        ("--on=s3cret", "--on takes no value"),
        (
            "https://me:s3cret@panel.example",
            "unexpected argument https://***@panel.example",
        ),
    ] {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
            .args(["install", given])
            .output()
            .expect("run");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && err.contains(says), "{given}: {err}");
        assert!(!err.contains("s3cret"), "{given}: {err}");
    }
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .arg("https://me:s3cret@panel.example")
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && !err.contains("s3cret"), "{err}");
}

#[tokio::test]
async fn headless_upgrade_repair_and_uninstall() {
    let root = tmp("ops");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    apply::install(
        &h,
        &headless(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    let cfg = std::fs::read(p(plan::GATEWAY_CONFIG)).expect("config");
    ployrix_gateway_config::GatewayConfig::from_json(&cfg).expect("a valid configuration");
    assert!(!p(plan::BIN_ADMIN).exists(), "headless: no panel");

    apply::upgrade(&h, &bundle("v2"), &replacing(), &Live, &mut |_| {})
        .await
        .expect("upgrade");
    assert!(
        std::fs::read_to_string(p(plan::BIN_GATEWAY))
            .expect("bin")
            .ends_with("v2")
    );
    let m = apply::read_manifest(&h).expect("r").expect("m");
    let rec = m
        .files
        .iter()
        .find(|f| f.path == plan::BIN_GATEWAY)
        .expect("bin");
    assert_eq!(
        rec.sha256,
        ployrix_gateway_installer::sys::sha256_hex(
            &std::fs::read(p(plan::BIN_GATEWAY)).expect("b")
        )
    );

    // Repair brings back a deleted unit and token.
    std::fs::remove_file(p(plan::UNIT_GATEWAY)).expect("rm");
    std::fs::remove_file(p(plan::GATEWAY_TOKEN)).expect("rm");
    std::fs::write(p(plan::BIN_GATEWAY), b"\x7fELF tampered").expect("tamper");
    let notes = apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert!(p(plan::UNIT_GATEWAY).exists() && p(plan::GATEWAY_TOKEN).exists());
    assert!(
        notes.iter().any(|n| n.contains(plan::BIN_GATEWAY)),
        "a changed binary is reported: {notes:?}"
    );

    // Uninstall keeps files changed since (the edited configuration).
    std::fs::write(p(plan::GATEWAY_CONFIG), br#"{"version": 1}"#).expect("edit");
    std::fs::create_dir_all(p(plan::STATE_DIR)).expect("state");
    let notes = apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    assert!(p(plan::GATEWAY_CONFIG).exists(), "{notes:?}");
    assert!(!p(plan::UNIT_GATEWAY).exists() && !p(plan::MANIFEST).exists());
    assert!(p(plan::STATE_DIR).exists(), "data stays without --purge");
}

#[tokio::test]
async fn purge_removes_data() {
    let root = tmp("purge");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    apply::install(
        &h,
        &headless(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    std::fs::create_dir_all(p(plan::STATE_DIR)).expect("state");
    apply::uninstall(&h, true, &mut |_| {}).expect("purge");
    assert!(
        !p(plan::STATE_DIR).exists()
            && !p(plan::CONFIG_DIR).exists()
            && !p(plan::BIN_GATEWAY).exists()
    );
}

#[tokio::test]
async fn purge_after_a_plain_uninstall_removes_what_it_kept() {
    let root = tmp("purge-later");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    apply::install(
        &h,
        &headless(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    std::fs::create_dir_all(p(plan::STATE_DIR)).expect("state");
    std::fs::write(p(plan::GATEWAY_CONFIG), br#"{"version": 1}"#).expect("edit");
    // Something of the operator's next to the data: never touched.
    std::fs::create_dir_all(p("/var/lib/other")).expect("other");
    let notes = apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    assert!(
        notes
            .iter()
            .any(|n| n
                .contains("sudo ./ployrix-gateway-installer-linux-$(uname -m) uninstall --purge")),
        "the note points to purge from the release folder (the installed copy is gone): {notes:?}"
    );
    // Whoever installed with the one line has no release folder: the same
    // line purges, and installs again with what was kept.
    for command in [
        "curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge`",
        "curl -fsSL https://get.ployrix.com/gateway | sudo sh`",
        "curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --fresh",
    ] {
        assert!(
            notes.iter().any(|n| n.contains(command)),
            "{command}: {notes:?}"
        );
    }
    let status = apply::status_not_installed(&h);
    assert!(
        status.contains(
            "curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --fresh --answers"
        ),
        "{status}"
    );
    assert!(!p(plan::BIN_INSTALLER).exists(), "{notes:?}");
    assert!(p(plan::STATE_DIR).exists() && p(plan::GATEWAY_CONFIG).exists());
    assert!(apply::read_manifest(&h).expect("read").is_none());

    let notes = apply::uninstall(&h, true, &mut |_| {}).expect("purge after uninstall");
    assert!(!p(plan::STATE_DIR).exists(), "the kept data is gone");
    // The edited configuration is the operator's: purge keeps it too.
    assert!(p(plan::GATEWAY_CONFIG).exists(), "{notes:?}");
    assert!(p("/var/lib/other").exists());
    std::fs::remove_file(p(plan::GATEWAY_CONFIG)).expect("rm");
    // Nothing left: a second purge says so.
    let err = apply::uninstall(&h, true, &mut |_| {}).expect_err("nothing left");
    assert!(err.contains("nothing to purge"), "{err}");
}

/// The requests' log is data like the rest: an uninstall keeps it and says
/// where it is, a purge removes it, at once or later.
#[tokio::test]
async fn the_requests_log_is_kept_by_an_uninstall_and_goes_with_a_purge() {
    for later in [false, true] {
        let root = tmp("log-kept");
        let h = host(&root);
        let p = |s: &str| root.join(s.trim_start_matches('/'));
        apply::install(
            &h,
            &headless(),
            &Secrets::default(),
            &bundle("v1"),
            &unverified(),
            &Live,
            &mut |_| {},
        )
        .await
        .expect("install");
        let unit = std::fs::read_to_string(p(plan::UNIT_GATEWAY)).expect("unit");
        assert!(unit.contains(plan::ACCESS_LOG), "{unit}");
        // systemd makes the folder, the gateway the files.
        std::fs::create_dir_all(p(plan::LOG_DIR)).expect("folder");
        for file in ["access.log", "access.log.1"] {
            std::fs::write(p(plan::LOG_DIR).join(file), "{}\n").expect("log");
        }
        if later {
            let notes = apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
            assert!(p(plan::ACCESS_LOG).exists());
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("kept") && n.contains(plan::LOG_DIR)),
                "{notes:?}"
            );
            // An older installer refuses a record with a folder it does not
            // know among the data, so the log is not named there.
            let left = std::fs::read(p(plan::LEFTOVERS)).expect("record");
            let left: serde_json::Value = serde_json::from_slice(&left).expect("json");
            assert!(!left["dirs"].to_string().contains(plan::LOG_DIR), "{left}");
        }
        let mut said = Vec::new();
        apply::uninstall(&h, true, &mut |s| said.push(s.to_owned())).expect("purge");
        assert!(!p(plan::LOG_DIR).exists(), "purge after uninstall: {later}");
        assert!(
            said.iter().any(|s| s.contains(plan::LOG_DIR)),
            "it says so: {said:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// systemd as it starts the gateway: it makes the service's folders. The
/// gateway writes a line and ends.
struct EndsAtOnce(PathBuf);

impl ployrix_gateway_installer::sys::Runner for EndsAtOnce {
    fn run(&self, _: &str, args: &[&str]) -> ployrix_gateway_installer::sys::Output {
        let starts = args == ["enable", "--now", "ployrix-gateway.service"];
        if starts {
            for dir in [plan::STATE_DIR, plan::LOG_DIR] {
                let dir = self.0.join(dir.trim_start_matches('/'));
                std::fs::create_dir_all(&dir).expect("folder");
                std::fs::write(dir.join("of-this-start"), "").expect("file");
            }
        }
        ployrix_gateway_installer::sys::Output {
            ok: !starts,
            stdout: "991\n".into(),
            ..Default::default()
        }
    }
}

/// A failed installation leaves no folder that systemd made for it, and
/// keeps a log that was there before.
#[tokio::test]
async fn a_failed_start_leaves_no_folder_of_the_service_behind() {
    for earlier in [false, true] {
        let root = tmp("log-undone");
        let p = |s: &str| root.join(s.trim_start_matches('/'));
        if earlier {
            std::fs::create_dir_all(p(plan::LOG_DIR)).expect("folder");
            std::fs::write(p(plan::ACCESS_LOG), "{}\n").expect("log");
        }
        let h = Host {
            root: root.clone(),
            runner: Box::new(EndsAtOnce(root.clone())),
            live: true,
        };
        let err = apply::install(
            &h,
            &headless(),
            &Secrets::default(),
            &bundle("v1"),
            &unverified(),
            &Live,
            &mut |_| {},
        )
        .await
        .expect_err("it does not start");
        assert!(err.contains("ployrix-gateway.service"), "{err}");
        assert!(!p(plan::STATE_DIR).exists(), "{err}");
        assert_eq!(p(plan::ACCESS_LOG).exists(), earlier, "{err}");
        assert_eq!(p(plan::LOG_DIR).exists(), earlier, "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A unit the operator edited is not overwritten without a word: repair
/// and a reinstall after a plain uninstall keep the edited file as
/// `<unit>.bak` and say so; a unit as the installer wrote it is replaced
/// silently, with no copy.
#[tokio::test]
async fn an_edited_unit_is_kept_as_a_copy_when_repair_or_a_reinstall_rewrites_it() {
    let root = tmp("unit-bak");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let bak = format!("{}.bak", plan::UNIT_GATEWAY);
    let install = || async {
        let mut said = Vec::new();
        apply::install(
            &h,
            &headless(),
            &Secrets::default(),
            &bundle("v1"),
            &unverified(),
            &Live,
            &mut |m: &str| said.push(m.to_owned()),
        )
        .await
        .expect("install");
        said
    };
    install().await;
    let written = std::fs::read(p(plan::UNIT_GATEWAY)).expect("unit");

    apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert!(!p(&bak).exists(), "the installer's own unit needs no copy");

    let edited = b"[Service]\n# the operator's edit\n";
    std::fs::write(p(plan::UNIT_GATEWAY), edited).expect("edit");
    let notes = apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert_eq!(std::fs::read(p(plan::UNIT_GATEWAY)).expect("unit"), written);
    assert_eq!(std::fs::read(p(&bak)).expect("copy"), edited);
    assert!(
        notes.iter().any(|n| n.contains(&bak)),
        "repair says where the edit went: {notes:?}"
    );
    std::fs::remove_file(p(&bak)).expect("rm");

    // Kept by a plain uninstall as changed, then a reinstall.
    std::fs::write(p(plan::UNIT_GATEWAY), edited).expect("edit");
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    assert_eq!(std::fs::read(p(plan::UNIT_GATEWAY)).expect("kept"), edited);
    let said = install().await;
    assert_eq!(std::fs::read(p(plan::UNIT_GATEWAY)).expect("unit"), written);
    assert_eq!(std::fs::read(p(&bak)).expect("copy"), edited);
    assert!(
        said.iter().any(|n| n.contains(&bak)),
        "the reinstall says where the edit went: {said:?}"
    );
    apply::uninstall(&h, true, &mut |_| {}).expect("purge");
    assert!(
        p(&bak).exists(),
        "the copy is the operator's: purge keeps it"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_changed_file_is_kept_whichever_order_uninstall_and_purge_run_in() {
    for later in [false, true] {
        let root = tmp("changed-kept");
        let h = host(&root);
        let p = |s: &str| root.join(s.trim_start_matches('/'));
        apply::install(
            &h,
            &headless(),
            &Secrets::default(),
            &bundle("v1"),
            &unverified(),
            &Live,
            &mut |_| {},
        )
        .await
        .expect("install");
        let edited = br#"{"version": 1, "edited": true}"#;
        std::fs::write(p(plan::GATEWAY_CONFIG), edited).expect("edit");
        std::fs::create_dir_all(p(plan::STATE_DIR)).expect("state");
        let notes = if later {
            apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
            let left = apply::read_leftovers(&h).expect("read").expect("record");
            assert!(
                left.files.is_empty() && left.changed == [plan::GATEWAY_CONFIG],
                "a changed file is not listed for removal: {left:?}"
            );
            apply::uninstall(&h, true, &mut |_| {}).expect("purge")
        } else {
            apply::uninstall(&h, true, &mut |_| {}).expect("purge")
        };
        assert_eq!(
            std::fs::read(p(plan::GATEWAY_CONFIG)).expect("kept"),
            edited,
            "purge after uninstall: {later}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains(plan::GATEWAY_CONFIG) && n.contains("kept")),
            "the note says so: {notes:?}"
        );
        assert!(!p(plan::BIN_GATEWAY).exists() && !p(plan::STATE_DIR).exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn purge_after_uninstall_removes_a_kept_file_only_while_it_is_what_the_installer_wrote() {
    let root = tmp("purge-hash");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    std::fs::create_dir_all(p(plan::CONFIG_DIR)).expect("dir");
    let written = b"what the installer wrote";
    let sha = ployrix_gateway_installer::sys::sha256_hex(written);
    let unit = plan::UNIT_GATEWAY;
    std::fs::create_dir_all(p("/etc/systemd/system")).expect("units");
    // Still the installer's bytes: removed.
    std::fs::create_dir_all(p("/usr/local/bin")).expect("bin");
    std::fs::write(p(plan::BIN_GATEWAY), written).expect("bin");
    // Put there after the uninstall (other bytes): kept.
    std::fs::write(p(unit), b"a unit the operator wrote since").expect("unit");
    // An older record names a path without a hash: kept.
    std::fs::write(p(plan::GATEWAY_CONFIG), b"the operator's").expect("config");
    let record = format!(
        r#"{{"dirs":[],"users":[],"files":[{{"path":"{}","sha256":"{sha}"}},{{"path":"{unit}","sha256":"{sha}"}},"{}"]}}"#,
        plan::BIN_GATEWAY,
        plan::GATEWAY_CONFIG
    );
    std::fs::write(p(plan::LEFTOVERS), record).expect("record");
    let notes = apply::uninstall(&h, true, &mut |_| {}).expect("purge");
    assert!(!p(plan::BIN_GATEWAY).exists(), "{notes:?}");
    assert!(
        p(unit).exists() && p(plan::GATEWAY_CONFIG).exists(),
        "{notes:?}"
    );
    for kept in [unit, plan::GATEWAY_CONFIG] {
        assert!(
            notes.iter().any(|n| n.contains(kept) && n.contains("kept")),
            "{kept}: {notes:?}"
        );
    }
    assert!(!p(plan::LEFTOVERS).exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn purge_refuses_a_record_naming_what_the_installer_does_not_create() {
    let root = tmp("purge-foreign");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    std::fs::create_dir_all(p(plan::CONFIG_DIR)).expect("dir");
    std::fs::create_dir_all(p("/home/someone")).expect("home");
    for record in [
        r#"{"dirs":["/home/someone"],"users":[],"files":[]}"#,
        r#"{"dirs":[],"users":["root"],"files":[]}"#,
        r#"{"dirs":[],"users":[],"files":["/etc/passwd"]}"#,
        r#"{"dirs":[],"users":[],"files":["/etc/ployrix-gateway/../shadow"]}"#,
        r#"{"dirs":[],"users":[],"files":[{"path":"/etc/passwd","sha256":"00"}]}"#,
        r#"{"dirs":[],"users":[],"files":[],"user_ids":{"root":0}}"#,
        r#"{"dirs":[],"users":[],"files":[],"changed":["/etc/shadow"]}"#,
    ] {
        std::fs::write(p(plan::LEFTOVERS), record).expect("record");
        let err = apply::uninstall(&h, true, &mut |_| {}).expect_err("refused");
        assert!(err.contains("nothing was removed"), "{record}: {err}");
        assert!(p("/home/someone").exists() && p(plan::LEFTOVERS).exists());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn site_uploads_turn_on_and_off_and_upgrade_keeps_them() {
    let root = tmp("sites");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let a = Answers {
        mode: Mode::Terminal,
        hostname: "gw1".into(),
        ..Answers::default()
    };
    apply::install(
        &h,
        &a,
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    let unit = || std::fs::read_to_string(p(plan::UNIT_ADMIN)).expect("unit");
    assert!(!unit().contains("--sites-dir") && !p(plan::SITES_DIR).exists());

    apply::set_site_uploads(&h, true, &Live, &mut |_| {})
        .await
        .expect("on");
    assert!(unit().contains("--sites-dir /srv/ployrix-sites"));
    assert_eq!(mode(&p(plan::SITES_DIR)), 0o750);
    let m = apply::read_manifest(&h).expect("r").expect("m");
    assert!(m.answers.site_uploads && m.sites_dir_created);

    apply::upgrade(&h, &bundle("v2"), &replacing(), &Live, &mut |_| {})
        .await
        .expect("upgrade");
    apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert!(unit().contains("--sites-dir /srv/ployrix-sites"), "kept");
    assert!(
        apply::read_manifest(&h)
            .expect("r")
            .expect("m")
            .answers
            .site_uploads
    );

    std::fs::write(p("/srv/ployrix-sites/kept"), b"x").expect("a site file");
    let notes = apply::set_site_uploads(&h, false, &Live, &mut |_| {})
        .await
        .expect("off");
    assert!(!unit().contains("--sites-dir"));
    assert!(p("/srv/ployrix-sites/kept").exists(), "{notes:?}");

    // Purge removes the folder the installer made.
    apply::uninstall(&h, true, &mut |_| {}).expect("purge");
    assert!(!p(plan::SITES_DIR).exists());

    // Headless has no panel to upload to.
    apply::install(
        &h,
        &headless(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install headless");
    let err = apply::set_site_uploads(&h, true, &Live, &mut |_| {})
        .await
        .expect_err("refused");
    assert!(err.contains("management API"), "{err}");
}

fn terminal_with_sites() -> Answers {
    Answers {
        mode: Mode::Terminal,
        hostname: "gw1".into(),
        site_uploads: true,
        ..Answers::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sites_folder_with_someone_elses_files_is_refused_and_an_empty_one_taken_over() {
    let root = tmp("sites-existing");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let a = Answers {
        site_uploads: false,
        ..terminal_with_sites()
    };
    apply::install(
        &h,
        &a,
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    std::fs::create_dir_all(p(plan::SITES_DIR)).expect("dir");
    std::fs::write(p("/srv/ployrix-sites/report.pdf"), b"theirs").expect("file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p(plan::SITES_DIR), std::fs::Permissions::from_mode(0o755))
            .expect("mode");
    }
    let err = apply::set_site_uploads(&h, true, &Live, &mut |_| {})
        .await
        .expect_err("refused");
    assert!(
        err.contains("not empty") && err.contains("Move the folder away"),
        "{err}"
    );
    assert_eq!(mode(&p(plan::SITES_DIR)), 0o755, "the folder is untouched");
    assert!(p("/srv/ployrix-sites/report.pdf").exists());
    let m = apply::read_manifest(&h).expect("r").expect("m");
    assert!(!m.answers.site_uploads && !m.sites_dir_created);

    // Emptied, it is taken over with a note, and not counted as made.
    std::fs::remove_file(p("/srv/ployrix-sites/report.pdf")).expect("rm");
    let notes = apply::set_site_uploads(&h, true, &Live, &mut |_| {})
        .await
        .expect("an empty folder is taken");
    assert!(
        notes.iter().any(|n| n.contains("already there")),
        "{notes:?}"
    );
    let m = apply::read_manifest(&h).expect("r").expect("m");
    assert!(m.answers.site_uploads && !m.sites_dir_created);
    apply::uninstall(&h, true, &mut |_| {}).expect("purge");
    assert!(
        p(plan::SITES_DIR).exists(),
        "purge leaves a folder it did not make"
    );
    let _ = std::fs::remove_dir_all(&root);
}

async fn install_with_sites(h: &Host) -> Result<plan::Manifest, String> {
    apply::install(
        h,
        &terminal_with_sites(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reinstall_after_a_plain_uninstall_keeps_the_sites_folder_the_installer_made() {
    let root = tmp("sites-reinstall");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    install_with_sites(&h).await.expect("install");
    assert!(
        apply::read_manifest(&h)
            .expect("r")
            .expect("m")
            .sites_dir_created
    );
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    let left = apply::read_leftovers(&h).expect("r").expect("record");
    assert!(left.dirs.iter().any(|d| d == plan::SITES_DIR), "{left:?}");
    // The panel's data stays with a plain uninstall; moved away, the
    // reinstall starts with new data (the gateway ran no panel version).
    std::fs::remove_dir_all(p(plan::ADMIN_DATA_DIR)).expect("rm");

    install_with_sites(&h).await.expect("reinstall");
    assert!(
        apply::read_manifest(&h)
            .expect("r")
            .expect("m")
            .sites_dir_created,
        "still the installer's folder"
    );
    apply::uninstall(&h, true, &mut |_| {}).expect("purge");
    assert!(!p(plan::SITES_DIR).exists(), "purge removes it");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn secrets_are_never_arguments() {
    let bin = env!("CARGO_BIN_EXE_ployrix-gateway-installer");
    let o = std::process::Command::new(bin)
        .args(["install", "--admin-password", "x"])
        .output()
        .expect("run");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("never given as arguments"));

    // A password file others can read is refused.
    let root = tmp("cli");
    let answers = root.join("answers.json");
    std::fs::write(
        &answers,
        serde_json::to_vec(&Answers {
            mode: Mode::Panel,
            hostname: "gw1".into(),
            admin_email: "o@example.com".into(),
            ..Answers::default()
        })
        .expect("json"),
    )
    .expect("answers");
    let pw = root.join("pw");
    std::fs::write(&pw, PW).expect("pw");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    let o = std::process::Command::new(bin)
        .args(["install", "--root"])
        .arg(&root)
        .arg("--answers")
        .arg(&answers)
        .arg("--admin-password-file")
        .arg(&pw)
        .output()
        .expect("run");
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("chmod 600"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // A password file over 4 KiB is refused, not cut to its first 4 KiB.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let big = root.join("big");
        std::fs::write(&big, vec![b'p'; 4097]).expect("big");
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let o = std::process::Command::new(bin)
            .args(["install", "--root"])
            .arg(&root)
            .arg("--answers")
            .arg(&answers)
            .arg("--admin-password-file")
            .arg(&big)
            .output()
            .expect("run");
        assert!(!o.status.success());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("larger than 4096"), "{err}");
        assert!(!err.contains("pppp"), "{err}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn terminal_mode_stores_no_credential_and_listens_on_roots_socket_only() {
    let root = tmp("terminal");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let a = Answers {
        mode: Mode::Terminal,
        hostname: "gw1".into(),
        ..Answers::default()
    };
    // No port of its own: root's socket only.
    assert!(!a.ports().iter().any(|(port, _)| *port == a.panel_port));
    apply::install(
        &h,
        &a,
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");

    // The units: the API on root's socket, no TCP listener, no web panel;
    // the configuration is the admin process's, not a file.
    let admin = std::fs::read_to_string(p(plan::UNIT_ADMIN)).expect("admin unit");
    assert!(admin.contains("--no-web"), "{admin}");
    assert!(admin.contains("--listen off"), "{admin}");
    assert!(
        admin.contains(&format!("--root-socket {}", plan::ROOT_SOCKET)),
        "{admin}"
    );
    assert!(!admin.contains("127.0.0.1:9443"), "{admin}");
    let gateway = std::fs::read_to_string(p(plan::UNIT_GATEWAY)).expect("gateway unit");
    assert!(!gateway.contains("--config"));
    assert!(!p(plan::GATEWAY_CONFIG).exists());

    // No credential anywhere: no access file, and the terminal account
    // exists with no API token.
    assert!(!p(plan::LEGACY_TERMINAL_ACCESS).exists());
    let store = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    let u = store
        .user_by_email(apply::TERMINAL_ACCOUNT)
        .await
        .expect("q")
        .expect("terminal account");
    assert_eq!(u.role, ployrix_gateway_admin::rbac::Role::Owner);
    assert!(store.api_tokens_of(Some(u.id)).await.expect("q").is_empty());

    // An earlier installation's token file and token, or a token someone
    // added to the account: repair removes the file and revokes them all.
    let (old, _) = store
        .api_token_create(
            &u,
            "terminal management (installer)",
            &ployrix_gateway_admin::rbac::ALL,
            None,
        )
        .await
        .expect("token");
    store.pool.close().await;
    std::fs::write(
        p(plan::LEGACY_TERMINAL_ACCESS),
        format!("{{\"url\": \"http://127.0.0.1:9443\", \"token\": \"{old}\"}}"),
    )
    .expect("legacy file");
    let notes = apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert!(!p(plan::LEGACY_TERMINAL_ACCESS).exists());
    assert!(notes.iter().any(|n| n.contains("revoked 1")), "{notes:?}");
    let store = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    assert!(store.api_token(&old).await.expect("q").is_none(), "revoked");
    store.pool.close().await;
    // Nothing left to clean: repair says nothing about it.
    let notes = apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert!(
        !notes
            .iter()
            .any(|n| n.contains("revoked") || n.contains("removed")),
        "{notes:?}"
    );

    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    assert!(!p(plan::UNIT_ADMIN).exists());
}

/// Panel mode opens root's socket too, so `sudo ployrix-gateway manage`
/// works on the server without a token; an earlier panel installation's
/// unit without it gains it on upgrade and on repair, and repair revokes
/// any API token of the terminal account there as well.
#[tokio::test(flavor = "multi_thread")]
async fn panel_mode_opens_roots_socket_and_upgrade_and_repair_add_it() {
    let root = tmp("panel-socket");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let a = panel();
    apply::install(
        &h,
        &a,
        &with_password(PW),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect("install");
    let socket = format!(" \\\n    --root-socket {}", plan::ROOT_SOCKET);
    let unit = || std::fs::read_to_string(p(plan::UNIT_ADMIN)).expect("unit");
    let u = unit();
    assert!(u.contains(&socket), "{u}");
    assert!(
        !u.contains("--no-web") && u.contains("--listen 127.0.0.1:"),
        "{u}"
    );

    // An earlier release's unit: the same without root's socket.
    let earlier = u.replace(&socket, "");
    let as_earlier = || {
        std::fs::write(p(plan::UNIT_ADMIN), &earlier).expect("earlier unit");
        let mut m = apply::read_manifest(&h).expect("r").expect("m");
        for f in m.files.iter_mut().filter(|f| f.path == plan::UNIT_ADMIN) {
            f.sha256 = ployrix_gateway_installer::sys::sha256_hex(earlier.as_bytes());
        }
        std::fs::write(
            p(plan::MANIFEST),
            serde_json::to_vec_pretty(&m).expect("json"),
        )
        .expect("manifest");
    };
    as_earlier();
    let mut said = Vec::new();
    apply::upgrade(&h, &bundle("v2"), &replacing(), &Live, &mut |s| {
        said.push(s.to_owned())
    })
    .await
    .expect("upgrade");
    assert_eq!(unit(), u, "upgrade rewrites the admin unit");
    assert!(
        !said.iter().any(|s| s.contains(".bak")),
        "the installer's own earlier unit is replaced without a copy: {said:?}"
    );
    as_earlier();
    apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert_eq!(unit(), u, "repair rewrites the admin unit");

    // A unit the operator edited (an option of theirs): upgrade rewrites it
    // too, and says so at the end, naming the copy and the option.
    let edited = u.replace(
        " \\\n    --root-socket",
        " \\\n    --allow 10.0.0.0/8 \\\n    --root-socket",
    );
    assert_ne!(edited, u);
    std::fs::write(p(plan::UNIT_ADMIN), &edited).expect("edit");
    let notes = apply::upgrade_noting(&h, &bundle("v3"), &replacing(), &Live, &mut |_| {})
        .await
        .expect("upgrade");
    assert_eq!(unit(), u);
    let bak = format!("{}.bak", plan::UNIT_ADMIN);
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&bak) && n.contains("--allow 10.0.0.0/8") && n.contains(".d/")),
        "{notes:?}"
    );
    assert_eq!(std::fs::read_to_string(p(&bak)).expect("copy"), edited);

    // A token of the terminal account: repair revokes it in panel mode too.
    let store = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    let t = store.ensure_terminal_account().await.expect("account");
    let (tok, _) = store
        .api_token_create(&t, "stray", &ployrix_gateway_admin::rbac::ALL, None)
        .await
        .expect("token");
    store.pool.close().await;
    let notes = apply::repair(&h, &Live, &mut |_| {}).await.expect("repair");
    assert!(notes.iter().any(|n| n.contains("revoked 1")), "{notes:?}");
    let store = ployrix_gateway_admin::store::Store::open(&p(plan::ADMIN_DATA_DIR))
        .await
        .expect("store");
    assert!(store.api_token(&tok).await.expect("q").is_none(), "revoked");
    // The owner is untouched.
    assert!(
        store
            .user_by_email(&a.admin_email)
            .await
            .expect("q")
            .is_some()
    );
    store.pool.close().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn terminal_mode_has_no_panel_host_or_email() {
    let mut a = Answers {
        mode: Mode::Terminal,
        hostname: "gw1".into(),
        ..Answers::default()
    };
    assert!(a.problems().is_empty(), "{:?}", a.problems());
    a.panel_host = Some("admin.example.com".into());
    assert!(a.problems().iter().any(|p| p.contains("no web panel")));
}

/// A panel installed and plainly uninstalled on a new test root: its data
/// and the gateway's state are kept for a reinstall.
async fn kept_root(tag: &str) -> (PathBuf, Host) {
    let root = tmp(tag);
    let h = host(&root);
    install_kept(&h, &panel(), &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect("install");
    gateway_state(&root, 0);
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    (root, h)
}

/// Kept folders are walked, without following anything, before root opens
/// a file in them: a link (also in the database's place), a file with a
/// second name, a special file, or an entry other accounts can write is
/// refused, with why and the command that starts anew, and nothing is
/// opened, changed or installed.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn kept_folders_that_are_not_as_the_installer_leaves_them_are_refused_unopened() {
    use std::os::unix::fs::PermissionsExt;
    let data = |root: &Path| root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
    let state = |root: &Path| root.join(plan::STATE_DIR.trim_start_matches('/'));
    type Tamper = fn(&Path, &Path, &Path);
    let cases: [(&str, Tamper, &str); 7] = [
        (
            "db-link",
            |d, _, out| {
                std::fs::remove_file(d.join("admin.db")).expect("rm");
                std::os::unix::fs::symlink(out, d.join("admin.db")).expect("link");
            },
            "is a symbolic link",
        ),
        (
            "dir-link",
            |d, _, out| {
                std::os::unix::fs::symlink(out.parent().expect("parent"), d.join("elsewhere"))
                    .expect("link");
            },
            "is a symbolic link",
        ),
        (
            "hard-link",
            |d, _, out| std::fs::hard_link(out, d.join("planted")).expect("hard link"),
            "more than one name",
        ),
        (
            "world-writable",
            |d, _, _| {
                std::fs::set_permissions(
                    d.join("admin.db"),
                    std::fs::Permissions::from_mode(0o666),
                )
                .expect("chmod");
            },
            "group- or world-writable",
        ),
        (
            "fifo",
            |_, s, _| {
                let ok = std::process::Command::new("mkfifo")
                    .arg(s.join("fifo"))
                    .status()
                    .expect("mkfifo runs")
                    .success();
                assert!(ok, "mkfifo");
            },
            "special file",
        ),
        (
            "pushed-link",
            |_, s, out| {
                std::os::unix::fs::symlink(out, s.join("pushed.json")).expect("link");
            },
            "is a symbolic link",
        ),
        (
            "state-group-writable",
            |_, s, _| {
                std::fs::set_permissions(s, std::fs::Permissions::from_mode(0o770)).expect("chmod");
            },
            "group- or world-writable",
        ),
    ];
    for (tag, tamper, why) in cases {
        let (root, h) = kept_root(tag).await;
        let outside = root.join("outside");
        std::fs::write(&outside, b"not the installer's").expect("outside");
        if tag == "pushed-link" {
            std::fs::remove_file(state(&root).join("pushed.json")).expect("rm");
        }
        tamper(&data(&root), &state(&root), &outside);
        let err = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
            .await
            .0
            .expect_err(tag);
        assert!(
            err.contains(why)
                && err.contains(apply::FRESH_FROM_RELEASE)
                && err.contains("Nothing was changed"),
            "{tag}: {err}"
        );
        assert!(
            !err.contains("never makes it so") && !err.contains("never sets one"),
            "{tag}: said once: {err}"
        );
        assert_eq!(
            std::fs::read(&outside).expect("outside"),
            b"not the installer's",
            "{tag}: what a link names is not opened"
        );
        assert!(apply::read_manifest(&h).expect("r").is_none(), "{tag}");
        assert!(
            !root
                .join(plan::BIN_GATEWAY.trim_start_matches('/'))
                .exists(),
            "{tag}: nothing installed"
        );
        // The same refusal before the CLI asks for anything else.
        let e = apply::kept_accounts(&h, &panel()).await.expect_err(tag);
        assert!(e.contains(why), "{tag}: {e}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// What the kept panel data holds is shown before it is reused (owners,
/// other accounts, live tokens and sessions). By default a reuse ends the
/// sessions, revokes the tokens and withdraws the unused password-reset
/// links and node enrollment invites with the store's own revocations; a
/// reuse with `revoke_sessions` off (`--keep-sessions`) keeps them working.
#[tokio::test(flavor = "multi_thread")]
async fn kept_sessions_and_tokens_are_counted_and_revoked_unless_kept() {
    use ployrix_gateway_admin::rbac::Permission;
    let (root, h) = kept_root("revoke").await;
    let dir = root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
    let seed = |dir: PathBuf| async move {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        let owner = s
            .user_by_email("o@example.com")
            .await
            .expect("q")
            .expect("owner");
        s.session_create(owner.id, true, "198.51.100.7", "test")
            .await
            .expect("session");
        s.api_token_create(&owner, "ci", &[Permission::Read], None)
            .await
            .expect("token");
        s.reset_create(owner.id).await.expect("reset link");
        s.invite_node("edge-1", "203.0.113.9:9443", "o@example.com")
            .await
            .expect("invite");
        // A remote node enrolled as `ployrix-gateway-admin node enroll`
        // does it: its certificate outlives a reuse.
        use ployrix_gateway_admin::{nodes::request_parts, pki};
        let (code, _) = s
            .invite_node("edge-2", "203.0.113.10:9443", "o@example.com")
            .await
            .expect("invite");
        let (name, secret) = pki::parse_invite(&code).expect("code");
        let (_, csr) = pki::node_request(&name).expect("request");
        let nonce = "an-enrollment-nonce-0123456789ab";
        let proof = hex::encode(pki::mac(
            &secret,
            &request_parts("enroll", &name, nonce, &csr),
        ));
        s.enroll_node(&name, nonce, &csr, &proof)
            .await
            .expect("enrolled");
        s.pool.close().await;
    };
    seed(dir.clone()).await;
    let k = apply::kept_accounts(&h, &panel())
        .await
        .expect("checked")
        .expect("reused");
    assert_eq!(
        (k.owners.clone(), k.others),
        (vec!["o@example.com".into()], 0)
    );
    assert_eq!((k.tokens, k.sessions), (1, 1), "{k:?}");
    assert_eq!(k.nodes, 1, "the enrolled node is counted: {k:?}");

    // The default: revoked.
    assert!(apply::Reinstall::default().revoke_sessions);
    let (r, said) = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse).await;
    r.expect("reinstall");
    assert!(
        said.iter().any(|m| m
            == "Ended 1 session(s), revoked 1 API token(s), withdrew 1 password-reset link(s) and 1 node enrollment invite(s) of the kept data"),
        "{said:?}"
    );
    let s = ployrix_gateway_admin::store::Store::open(&dir)
        .await
        .expect("store");
    let owner = s
        .user_by_email("o@example.com")
        .await
        .expect("q")
        .expect("owner");
    assert!(s.sessions_of(owner.id).await.expect("q").is_empty());
    assert!(
        s.api_tokens_of(None)
            .await
            .expect("q")
            .iter()
            .all(|t| !t["revoked_at"].is_null())
    );
    assert!(s.invites().await.expect("q").is_empty(), "invite withdrawn");
    assert_eq!(
        s.reset_withdraw_all().await.expect("q"),
        0,
        "no reset link was left"
    );
    assert!(
        s.check_password("o@example.com", PW)
            .await
            .expect("q")
            .is_some(),
        "the account and its password stay"
    );
    s.pool.close().await;

    // With revoking off (--keep-sessions) they still work.
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    seed(dir.clone()).await;
    install_kept(
        &h,
        &panel(),
        &Secrets::default(),
        apply::Reinstall {
            revoke_sessions: false,
            ..apply::Reinstall::default()
        },
    )
    .await
    .0
    .expect("reinstall");
    let s = ployrix_gateway_admin::store::Store::open(&dir)
        .await
        .expect("store");
    assert_eq!(s.sessions_of(owner.id).await.expect("q").len(), 1);
    assert_eq!(s.invites().await.expect("q").len(), 1);
    s.pool.close().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// The wizard looks for kept data before it asks for an owner: it shows
/// what would be kept and offers to keep the accounts (no owner steps; the
/// summary names the kept accounts; sessions and tokens revoked by default)
/// or to start fresh (the owner steps, as `install --fresh`).
#[test]
fn the_wizard_offers_to_keep_the_kept_accounts_or_start_fresh() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (root, h) = rt.block_on(kept_root("wizard"));
    let dir = root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
    rt.block_on(async {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        let owner = s
            .user_by_email("o@example.com")
            .await
            .expect("q")
            .expect("owner");
        s.session_create(owner.id, true, "198.51.100.7", "test")
            .await
            .expect("session");
        s.pool.close().await;
    });
    drop(h);

    let walk_to_kept = || {
        let mut app = App::new(host(&root), bundle("v1"));
        app.trust = unverified();
        enter(&mut app, Step::Ports);
        enter(&mut app, Step::Mode);
        enter(&mut app, Step::Kept);
        app
    };
    // Start fresh: the owner is asked for again.
    let mut app = walk_to_kept();
    key(&mut app, KeyCode::Right);
    enter(&mut app, Step::Dirs);
    enter(&mut app, Step::Hostname);
    typed(&mut app, "gw1");
    enter(&mut app, Step::Panel);
    key(&mut app, KeyCode::Enter);
    enter(&mut app, Step::Email);
    assert!(app.fresh);

    // Keep: what is kept is shown, then no owner steps.
    let mut app = walk_to_kept();
    let shown = screen(&app);
    assert!(
        shown.contains("o@example.com") && shown.contains("1 live") && shown.contains("[x]"),
        "{shown}"
    );
    assert!(app.revoke, "revoking is on by default");
    assert!(
        shown.contains("Panel            http://127.0.0.1:9443: loopback only"),
        "the kept exposure is shown: {shown}"
    );
    enter(&mut app, Step::Dirs);
    enter(&mut app, Step::Hostname);
    typed(&mut app, "gw1");
    // The panel's hostname, port and certificate are the kept ones: those
    // steps are not shown.
    enter(&mut app, Step::Sites);
    enter(&mut app, Step::Firewall);
    enter(&mut app, Step::Install);
    let shown = screen(&app);
    assert!(
        shown.contains("kept existing accounts: owners o@example.com")
            && shown.contains("ended; API tokens, reset links and node invites revoked"),
        "{shown}"
    );
    assert_eq!(key(&mut app, KeyCode::Char('i')), Action::Install);
    app.install(|_| {});
    assert_eq!(app.step, Step::Health, "install failed: {:?}", app.error);
    enter(&mut app, Step::Summary);
    let shown = screen(&app);
    assert!(
        shown.contains("Kept existing accounts: owners o@example.com")
            && shown.contains("sign in with a kept owner"),
        "{shown}"
    );
    rt.block_on(async {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        assert_eq!(s.users().await.expect("q").len(), 1, "no new owner");
        let owner = s
            .user_by_email("o@example.com")
            .await
            .expect("q")
            .expect("owner");
        assert!(
            s.sessions_of(owner.id).await.expect("q").is_empty(),
            "the kept session was ended"
        );
        s.pool.close().await;
    });
    let _ = std::fs::remove_dir_all(&root);
}

/// A kept panel is served on the ports it had. A program that has one of
/// them since is named before the installation begins, and a fresh start has
/// the ports that were chosen.
#[test]
fn a_kept_panel_needs_the_ports_it_had() {
    let had = Answers {
        http_port: free_port().port(),
        https_port: free_port().port(),
        panel_port: free_port().port(),
        ..panel()
    };
    let Ok(held) = std::net::TcpListener::bind(("0.0.0.0", had.http_port)) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    let root = tmp("kept-ports");
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(install_kept(
            &host(&root),
            &had,
            &with_password(PW),
            apply::Kept::Reuse,
        ))
        .0
        .expect("install");
    gateway_state(&root, 0);
    apply::uninstall(&host(&root), false, &mut |_| {}).expect("uninstall");

    let mut app = App::new(host(&root), bundle("v1"));
    app.trust = unverified();
    app.answers.http_port = 8181;
    enter(&mut app, Step::Ports);
    enter(&mut app, Step::Mode);
    enter(&mut app, Step::Kept);
    app.host.live = true;
    key(&mut app, KeyCode::Enter);
    let why = app.error.clone().unwrap_or_default();
    for said in [&had.http_port.to_string(), "in use by", "Start fresh"] {
        assert!(why.contains(said), "{said}: {why:?}");
    }
    assert_eq!((app.step, app.answers.http_port), (Step::Kept, 8181));
    // Free again, it is as it was.
    drop(held);
    enter_once_free(&mut app, Step::Dirs);
    assert_eq!(app.answers.http_port, had.http_port);
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Right);
    enter(&mut app, Step::Dirs);
    assert_eq!(app.answers.http_port, 8181);
    let _ = std::fs::remove_dir_all(&root);
}

/// Runs nothing, and says that the services' accounts are the one this test
/// runs as.
#[cfg(unix)]
struct OwnAccount;

#[cfg(unix)]
impl ployrix_gateway_installer::sys::Runner for OwnAccount {
    fn run(&self, program: &str, args: &[&str]) -> ployrix_gateway_installer::sys::Output {
        let stdout = match (program, args.first()) {
            ("id", Some(&"-u")) => rustix::process::geteuid().as_raw().to_string(),
            ("id", Some(&"-g")) => rustix::process::getegid().as_raw().to_string(),
            ("id", Some(&"-gn")) => "own".to_owned(),
            _ => String::new(),
        };
        ployrix_gateway_installer::sys::Output {
            // Nobody else has an account's number.
            ok: program != "getent",
            stdout,
            ..Default::default()
        }
    }
}

/// An installation in `mode` whose port for HTTP was changed afterwards, and
/// an uninstall that kept its data: the ports of the first day and those of
/// the kept configuration.
fn kept_on_another_port(root: &Path, mode: Mode) -> (Answers, Answers) {
    let first = Answers {
        mode,
        http_port: free_port().port(),
        https_port: free_port().port(),
        panel_port: free_port().port(),
        ..panel()
    };
    let now = Answers {
        http_port: free_port().port(),
        ..first.clone()
    };
    let secrets = if mode == Mode::Panel {
        with_password(PW)
    } else {
        Secrets::default()
    };
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(install_kept(
            &host(root),
            &first,
            &secrets,
            apply::Kept::Reuse,
        ))
        .0
        .expect("install");
    gateway_state_serving(root, &now);
    #[cfg(unix)]
    let known = Host {
        runner: Box::new(OwnAccount),
        live: true,
        ..host(root)
    };
    #[cfg(not(unix))]
    let known = host(root);
    apply::uninstall(&known, false, &mut |_| {}).expect("uninstall");
    (first, now)
}

/// The kept configuration listens where it was moved to, whatever the record
/// says of the first day. The wizard asks for that port in every mode that
/// keeps one, and shows no other.
#[test]
fn a_kept_configuration_needs_the_ports_it_was_moved_to() {
    let hold = |port| std::net::TcpListener::bind(("0.0.0.0", port));
    for mode in [Mode::Panel, Mode::Terminal] {
        let root = tmp("moved-ports");
        let (first, now) = kept_on_another_port(&root, mode);
        let (Ok(_other), Ok(held)) = (hold(first.http_port), hold(now.http_port)) else {
            eprintln!("cannot bind a test port; skipped");
            return;
        };
        let mut app = App::new(host(&root), bundle("v1"));
        app.trust = unverified();
        enter(&mut app, Step::Ports);
        enter(&mut app, Step::Mode);
        if mode == Mode::Terminal {
            key(&mut app, KeyCode::Down);
        }
        enter(&mut app, Step::Kept);
        let shows_now = |app: &App| {
            let shown = screen(app);
            assert!(shown.contains(&now.http_port.to_string()), "{shown}");
            assert!(!shown.contains(&first.http_port.to_string()), "{shown}");
        };
        shows_now(&app);
        app.host.live = true;
        key(&mut app, KeyCode::Enter);
        let why = app.error.clone().unwrap_or_default();
        for said in [&now.http_port.to_string(), "in use by", "Start fresh"] {
            assert!(why.contains(said), "{mode:?}, {said}: {why:?}");
        }
        // Where it was on the first day is in nobody's way.
        drop(held);
        enter_once_free(&mut app, Step::Dirs);
        app.host.live = false;
        enter(&mut app, Step::Hostname);
        typed(&mut app, "gw1");
        if mode == Mode::Panel {
            enter(&mut app, Step::Sites);
        }
        enter(&mut app, Step::Firewall);
        shows_now(&app);
        enter(&mut app, Step::Install);
        shows_now(&app);
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// The gateway starts with the kept configuration, so nothing is installed
/// while another program has a port of it. An installation that asks nothing
/// names the ports it will have.
#[cfg(unix)]
#[test]
fn a_taken_port_of_the_kept_configuration_stops_the_installation_first() {
    let root = tmp("moved-taken");
    let (first, now) = kept_on_another_port(&root, Mode::Panel);
    let Ok(held) = std::net::TcpListener::bind(("0.0.0.0", now.http_port)) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    if rustix::process::geteuid().is_root() {
        eprintln!("the services' accounts are never root; skipped");
        return;
    }
    let live = Host {
        runner: Box::new(OwnAccount),
        live: true,
        ..host(&root)
    };
    let e = tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(install_kept(
            &live,
            &first,
            &Secrets::default(),
            apply::Kept::Reuse,
        ))
        .0
        .expect_err("the port is taken");
    for said in [
        &now.http_port.to_string(),
        "in use by",
        "--fresh",
        "Nothing was changed",
    ] {
        assert!(e.contains(said), "{said}: {e}");
    }
    let program = root.join(plan::BIN_GATEWAY.trim_start_matches('/'));
    assert!(!program.exists(), "{e}");
    drop(held);

    let answers = root.join("answers.json");
    std::fs::write(
        &answers,
        br#"{"mode": "panel", "hostname": "gw1", "admin_email": "o@example.com"}"#,
    )
    .expect("answers");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["install", "--allow-unsigned", "--root"])
        .arg(&root)
        .arg("--bundle")
        .arg(bundle("v1"))
        .arg("--answers")
        .arg(&answers)
        .output()
        .expect("runs");
    let said = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{said}{:?}", o.stderr);
    assert!(
        said.contains(&format!("{} (HTTP)", now.http_port)),
        "{said}"
    );
    assert!(!said.contains(&first.http_port.to_string()), "{said}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Panel answers with a public host name and the certificate as files.
fn panel_with_files(dir: &Path) -> Answers {
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, b"-----BEGIN CERTIFICATE-----\nkept\n").expect("cert");
    std::fs::write(&key, b"-----BEGIN PRIVATE KEY-----\nkept\n").expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    Answers {
        panel_host: Some("admin.example.com".into()),
        tls: Some(plan::Tls::Files {
            cert: cert.display().to_string(),
            key: key.display().to_string(),
        }),
        ..panel()
    }
}

/// The kept gateway state as a gateway that last served `a`'s configuration
/// leaves it (its last known good document names the panel's certificate).
fn gateway_state_serving(root: &Path, a: &Answers) {
    gateway_state(root, 0);
    std::fs::write(
        root.join(plan::GATEWAY_LAST_KNOWN_GOOD.trim_start_matches('/')),
        serde_json::to_vec(&plan::gateway_document(a)).expect("doc"),
    )
    .expect("last known good");
}

/// Answers for a reuse that leave the panel's exposure out (no
/// `panel_host`, ports or `tls`): they take the values the uninstall
/// recorded ([`apply::answers_for`]).
fn exposure_left_out(h: &Host) -> Answers {
    apply::answers_for(
        h,
        br#"{"mode": "panel", "hostname": "gw1", "admin_email": "o@example.com"}"#,
        apply::Kept::Reuse,
    )
    .expect("answers")
}

/// The units as they are on the test root.
fn units(root: &Path) -> (Vec<u8>, Vec<u8>) {
    let r = |u: &str| std::fs::read(root.join(u.trim_start_matches('/'))).expect("unit");
    (r(plan::UNIT_GATEWAY), r(plan::UNIT_ADMIN))
}

/// A plain uninstall keeps the panel's certificate files with the gateway's
/// state, because the kept configuration names them, and records how the
/// panel was reached. A reuse serves the panel exactly so: answers that ask
/// for another exposure (the panel on loopback without TLS) are refused
/// before anything changes, with the kept values and both ways on; answers
/// that leave it out take it, adopt the kept files and write the same units
/// as before the uninstall. Kept files that are gone, not as the installer
/// leaves them or not what the uninstall recorded are refused; answers that
/// give files replace them; `--fresh` adopts none.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_kept_panel_is_served_as_it_was_reached() {
    use std::os::unix::fs::PermissionsExt;
    let root = tmp("panel-tls");
    let h = host(&root);
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let files = tmp("panel-tls-files");
    let tls = panel_with_files(&files);
    install_kept(&h, &tls, &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect("install");
    let before = units(&root);
    assert!(
        String::from_utf8_lossy(&before.1)
            .contains(&format!("--proxy-socket {}", plan::PANEL_SOCKET))
    );
    gateway_state_serving(&root, &tls);
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    assert!(
        p(plan::PANEL_CERT).exists() && p(plan::PANEL_KEY).exists(),
        "a plain uninstall keeps the panel's certificate"
    );
    let left = apply::read_leftovers(&h).expect("r").expect("record");
    assert!(
        left.files.iter().any(|f| f.path() == plan::PANEL_KEY),
        "{left:?}"
    );
    assert_eq!(
        left.exposure,
        Some(plan::Exposure::of(&tls)),
        "the exposure is recorded"
    );

    // Loopback answers without TLS ask for another exposure: refused,
    // naming the kept values and what works.
    let err = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("another exposure");
    assert!(
        err.contains("reached at https://admin.example.com: panel hostname admin.example.com")
            && err.contains("ask for http://127.0.0.1:9443")
            && err.contains(r#""panel_host":"admin.example.com""#)
            && err.contains("leave them out")
            && err.contains(apply::FRESH_FROM_RELEASE)
            && err.contains("Nothing was changed.\nNo sessions or tokens were revoked."),
        "{err}"
    );
    assert!(!p(plan::BIN_GATEWAY).exists(), "nothing installed");
    // The same, unattended.
    let answers = files.join("a-lo.json");
    std::fs::write(&answers, serde_json::to_vec(&panel()).expect("json")).expect("answers");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["install", "--allow-unsigned", "--keep-accounts", "--root"])
        .arg(&root)
        .arg("--bundle")
        .arg(bundle("v1"))
        .arg("--answers")
        .arg(&answers)
        .output()
        .expect("runs");
    let cli = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && cli.contains("https://admin.example.com") && cli.contains("--fresh"),
        "{cli}"
    );
    assert!(!p(plan::BIN_GATEWAY).exists(), "nothing installed");
    // `"tls": null` with the hostname kept: the exposure comparison comes
    // first, so the refusal names the kept values and `--fresh`, not the
    // general answers check ("needs a certificate").
    let no_tls = files.join("a-no-tls.json");
    std::fs::write(
        &no_tls,
        br#"{"mode": "panel", "hostname": "gw1", "admin_email": "o@example.com", "tls": null}"#,
    )
    .expect("answers");
    let a = apply::answers_for(
        &h,
        &std::fs::read(&no_tls).expect("answers"),
        apply::Kept::Reuse,
    )
    .expect("answers");
    assert_eq!(a.panel_host.as_deref(), Some("admin.example.com"));
    let err = install_kept(&h, &a, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("no certificate for the kept hostname");
    assert!(
        err.contains("reached at https://admin.example.com")
            && err.contains(r#""tls":{"#)
            && err.contains(apply::FRESH_FROM_RELEASE)
            && !err.contains("needs a certificate"),
        "{err}"
    );
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["install", "--allow-unsigned", "--keep-accounts", "--root"])
        .arg(&root)
        .arg("--bundle")
        .arg(bundle("v1"))
        .arg("--answers")
        .arg(&no_tls)
        .output()
        .expect("runs");
    let cli = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success()
            && cli.contains("https://admin.example.com")
            && cli.contains("--fresh")
            && !cli.contains("needs a certificate"),
        "{cli}"
    );
    assert!(!p(plan::BIN_GATEWAY).exists(), "nothing installed");

    // Answers that leave the exposure out take the kept one: the kept files
    // are adopted and the units are as before the uninstall.
    let a = exposure_left_out(&h);
    assert_eq!(plan::Exposure::of(&a), plan::Exposure::of(&tls));
    let (r, said) = install_kept(&h, &a, &Secrets::default(), apply::Kept::Reuse).await;
    let m = r.expect("the reuse takes the kept exposure");
    assert!(
        said.iter()
            .any(|m| m.contains("Reusing the panel's certificate")),
        "{said:?}"
    );
    assert!(
        m.files.iter().any(|f| f.path == plan::PANEL_KEY)
            && m.files.iter().any(|f| f.path == plan::PANEL_CERT),
        "the new record owns them"
    );
    assert_eq!(
        std::fs::read(p(plan::PANEL_CERT)).expect("cert"),
        b"-----BEGIN CERTIFICATE-----\nkept\n"
    );
    assert_eq!(
        units(&root),
        before,
        "the units are as before the uninstall"
    );

    // Gone: refused, with what works, before anything changes.
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    std::fs::remove_file(p(plan::PANEL_KEY)).expect("rm");
    let err = install_kept(&h, &a, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("the gateway would not start");
    assert!(
        err.contains(plan::PANEL_KEY)
            && err.contains("\"tls\"")
            && err.contains(apply::FRESH_FROM_RELEASE)
            && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(!p(plan::BIN_GATEWAY).exists(), "nothing installed");

    // Not as the installer leaves it: refused too.
    std::fs::write(p(plan::PANEL_KEY), b"-----BEGIN PRIVATE KEY-----\nkept\n").expect("key");
    std::fs::set_permissions(p(plan::PANEL_KEY), std::fs::Permissions::from_mode(0o644))
        .expect("chmod");
    let err = install_kept(&h, &a, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("a key others can read");
    assert!(
        err.contains("0600") && err.contains("Nothing was changed"),
        "{err}"
    );
    std::fs::set_permissions(p(plan::PANEL_KEY), std::fs::Permissions::from_mode(0o600))
        .expect("chmod");

    // Not what the uninstall recorded (as it should be otherwise): refused.
    std::fs::write(
        p(plan::PANEL_CERT),
        b"-----BEGIN CERTIFICATE-----\nplanted\n",
    )
    .expect("cert");
    let err = install_kept(&h, &a, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("another certificate");
    assert!(
        err.contains(plan::PANEL_CERT)
            && err.contains("SHA-256")
            && err.contains("Nothing was changed"),
        "{err}"
    );

    // Answers with files replace them, unchecked (the kept certificate is
    // still the planted one), and the install says so.
    let (r, said) = install_kept(&h, &tls, &Secrets::default(), apply::Kept::Reuse).await;
    r.expect("the answers' files are installed");
    assert!(
        said.iter().any(|m| m.contains(plan::PANEL_CERT)
            && m.contains("not checked or reused")
            && m.contains("the answers' certificate files replace them")),
        "{said:?}"
    );
    assert_eq!(mode(&p(plan::PANEL_KEY)), 0o600);
    assert_eq!(units(&root), before, "matching answers: the same units");

    // `--fresh` does not adopt the kept files, and says so.
    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    let (r, said) = install_kept(&h, &panel(), &with_password(PW), apply::Kept::Fresh).await;
    let m = r.expect("--fresh");
    assert!(
        !said
            .iter()
            .any(|m| m.contains("Reusing the panel's certificate"))
            && said
                .iter()
                .any(|m| m.contains("--fresh does not reuse the panel's certificate files")),
        "{said:?}"
    );
    assert!(
        !m.files.iter().any(|f| f.path == plan::PANEL_CERT),
        "no record owns them"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&files);
}

/// Sessions are revoked last before the panel starts: a reuse that fails
/// before that leaves them as they were, and says what it did not undo.
/// One that fails after it says that those revocations stay.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reuse_says_what_it_did_not_undo() {
    let (root, h) = kept_root("failed-reuse").await;
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let dir = p(plan::ADMIN_DATA_DIR);
    let sessions = |dir: PathBuf| async move {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        let owner = s
            .user_by_email("o@example.com")
            .await
            .expect("q")
            .expect("owner");
        let n = s.sessions_of(owner.id).await.expect("q").len();
        s.pool.close().await;
        (n, owner.id)
    };
    let (_, owner) = sessions(dir.clone()).await;
    {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        s.session_create(owner, true, "198.51.100.7", "test")
            .await
            .expect("session");
        s.pool.close().await;
    }
    // Writing the gateway's unit fails, after the panel's data is opened.
    std::fs::create_dir_all(p(plan::UNIT_GATEWAY)).expect("in the way");
    let err = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("fails");
    assert_eq!(
        sessions(dir.clone()).await.0,
        1,
        "not revoked before the failure"
    );
    assert!(
        err.contains("Everything else the installer changed was undone")
            && err.contains("Not undone: the kept panel data")
            && !err.contains("stay revoked")
            && err.ends_with("\nNo sessions or tokens were revoked."),
        "{err}"
    );
    // Refused before anything changes: said too.
    let err = install_kept(&h, &panel(), &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect_err("a password for kept accounts");
    assert!(
        err.contains("Nothing was changed.\nNo sessions or tokens were revoked."),
        "{err}"
    );
    std::fs::remove_dir(p(plan::UNIT_GATEWAY)).expect("rm");

    // Writing the installation record fails, after the revocation.
    let blocker = p(plan::CONFIG_DIR).join(format!(".install.json.tmp-{}", std::process::id()));
    std::fs::create_dir_all(blocker.join("x")).expect("in the way");
    let err = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("fails");
    assert_eq!(
        sessions(dir.clone()).await.0,
        0,
        "revoked before the panel starts"
    );
    assert!(
        err.contains(
            "Not undone: sessions and tokens revoked during this attempt stay revoked (1 session(s)"
        ) && !err.contains("Everything the installer changed was undone")
            && !err.contains("No sessions or tokens were revoked"),
        "{err}"
    );
    std::fs::remove_dir_all(&blocker).expect("rm");
    let _ = std::fs::remove_dir_all(&root);
}

/// The summary of kept data (CLI pre-check, the wizard's "Earlier
/// installation") only reads: no key or database is made, nothing is
/// written beside the database, and the schema is not migrated.
#[tokio::test(flavor = "multi_thread")]
async fn the_summary_of_kept_data_writes_nothing() {
    let (root, h) = kept_root("dry").await;
    let dir = root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
    let listing = |d: &Path| {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d)
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap_or_default(),
                )
            })
            .collect();
        v.sort();
        v
    };
    std::fs::remove_file(dir.join(ployrix_gateway_admin::store::KEY_FILE)).expect("no key");
    let before = listing(&dir);
    let k = apply::kept_accounts(&h, &panel())
        .await
        .expect("checked")
        .expect("reused");
    assert_eq!(k.owners, vec!["o@example.com".to_owned()]);
    assert_eq!(listing(&dir), before, "nothing was written");

    // No database: none is made, and the panel would have no owner.
    std::fs::remove_file(dir.join(ployrix_gateway_admin::store::DB_FILE)).expect("no db");
    let before = listing(&dir);
    let err = apply::kept_accounts(&h, &panel())
        .await
        .expect_err("no owner");
    assert!(err.contains("no enabled owner"), "{err}");
    assert_eq!(listing(&dir), before, "no database was made");
    let _ = std::fs::remove_dir_all(&root);
}

/// Kept country databases are judged like the other kept folders before
/// they are given back to the panel's account; a gateway state or country
/// folder the uninstall's record does not name is refused like unrecorded
/// panel data.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn kept_country_databases_and_unrecorded_state_are_judged() {
    use std::os::unix::fs::PermissionsExt;
    let (root, h) = kept_root("geoip").await;
    let geoip = root.join(plan::GEOIP_DIR.trim_start_matches('/'));
    assert!(
        apply::read_leftovers(&h)
            .expect("r")
            .expect("record")
            .dirs
            .iter()
            .any(|d| d == plan::GEOIP_DIR)
    );
    std::fs::write(geoip.join("dbip-country.mmdb"), b"mmdb").expect("db");
    std::fs::set_permissions(
        geoip.join("dbip-country.mmdb"),
        std::fs::Permissions::from_mode(0o666),
    )
    .expect("chmod");
    let err = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("refused");
    assert!(
        err.contains(plan::GEOIP_DIR)
            && err.contains("group- or world-writable")
            && err.contains("Nothing was changed"),
        "{err}"
    );
    std::fs::set_permissions(
        geoip.join("dbip-country.mmdb"),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("chmod");
    install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect("as the panel leaves it");
    let _ = std::fs::remove_dir_all(&root);

    // A gateway state no record names.
    for d in [plan::STATE_DIR, plan::GEOIP_DIR] {
        let root = tmp("unrecorded-state");
        let h = host(&root);
        std::fs::create_dir_all(root.join(d.trim_start_matches('/'))).expect("dir");
        let err = install_kept(&h, &panel(), &with_password(PW), apply::Kept::Reuse)
            .await
            .0
            .expect_err("refused");
        assert!(
            err.contains(&format!("{d} exists and is not reused"))
                && err.contains("no record of a plain uninstall")
                && err.contains("--fresh"),
            "{d}: {err}"
        );
        install_kept(&h, &panel(), &with_password(PW), apply::Kept::Fresh)
            .await
            .0
            .expect("--fresh moves it aside");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// The record of a plain uninstall is believed only as root left it: not
/// through a link, not when others can change it or its folder, and not
/// when it is larger than any the installer writes.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_uninstall_record_is_read_only_as_root_left_it() {
    use std::os::unix::fs::PermissionsExt;
    let (root, h) = kept_root("record").await;
    let rec = root.join(plan::LEFTOVERS.trim_start_matches('/'));
    let etc = root.join(plan::CONFIG_DIR.trim_start_matches('/'));
    let good = std::fs::read(&rec).expect("record");
    assert!(
        apply::read_leftovers(&h)
            .expect("as root left it")
            .is_some()
    );

    std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    let e = apply::read_leftovers(&h).expect_err("world-writable");
    assert!(e.contains("group- or world-writable"), "{e}");
    std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o775)).expect("chmod");
    let e = apply::read_leftovers(&h).expect_err("folder group-writable");
    assert!(e.contains(plan::CONFIG_DIR), "{e}");
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let elsewhere = root.join("elsewhere.json");
    std::fs::write(&elsewhere, &good).expect("copy");
    std::fs::remove_file(&rec).expect("rm");
    std::os::unix::fs::symlink(&elsewhere, &rec).expect("link");
    apply::read_leftovers(&h).expect_err("a link is not followed");
    std::fs::remove_file(&rec).expect("rm");

    let mut big = good.clone();
    big.resize(2 * 1024 * 1024, b' ');
    std::fs::write(&rec, &big).expect("big");
    apply::read_leftovers(&h).expect_err("too large");
    std::fs::write(&rec, &good).expect("back");
    assert!(apply::read_leftovers(&h).expect("again").is_some());
    let _ = std::fs::remove_dir_all(&root);
}

/// Unattended: a reuse revokes the kept sessions and tokens unless
/// `--keep-sessions` is given, and warns loudly when the answers name an
/// administrator who is not a kept owner. The system check says the kept
/// data is there instead of "none".
#[tokio::test(flavor = "multi_thread")]
async fn an_unattended_reuse_revokes_by_default_and_warns_about_a_new_email() {
    let (root, h) = kept_root("cli-reuse").await;
    let dir = root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
    let earlier = ployrix_gateway_installer::checks::system(&h)
        .into_iter()
        .find(|c| c.name == "Earlier installation")
        .expect("check");
    assert!(
        earlier.detail.contains(plan::LEFTOVERS) && earlier.detail != "none",
        "{earlier:?}"
    );
    let seed = |dir: PathBuf| async move {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        let owner = s
            .user_by_email("o@example.com")
            .await
            .expect("q")
            .expect("owner");
        s.session_create(owner.id, true, "198.51.100.7", "test")
            .await
            .expect("session");
        s.pool.close().await;
        owner.id
    };
    let count = |dir: PathBuf, id: i64| async move {
        let s = ployrix_gateway_admin::store::Store::open(&dir)
            .await
            .expect("store");
        let n = s.sessions_of(id).await.expect("q").len();
        s.pool.close().await;
        n
    };
    let owner = seed(dir.clone()).await;
    let answers = tmp("cli-answers").join("answers.json");
    let a = Answers {
        admin_email: "someone-else@example.com".into(),
        ..panel()
    };
    std::fs::write(&answers, serde_json::to_vec(&a).expect("json")).expect("answers");
    let b = bundle("v1");
    let run = |extra: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
            .arg("install")
            .arg("--root")
            .arg(&root)
            .arg("--bundle")
            .arg(&b)
            .arg("--allow-unsigned")
            .arg("--answers")
            .arg(&answers)
            .args(extra)
            .output()
            .expect("runs");
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    // Each run's private folder under /run (where kept data is copied to be
    // read) is gone when it ends, whether it succeeded or refused.
    let run_dir = root.join(plan::INSTALLER_RUN_DIR.trim_start_matches('/'));
    let runs_left = || -> Vec<String> {
        std::fs::read_dir(&run_dir)
            .map(|d| {
                d.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let (ok, out, err) = run(&[]);
    assert!(ok, "{out}\n{err}");
    assert!(run_dir.exists(), "the kept data was read through it");
    assert_eq!(runs_left(), Vec::<String>::new(), "after a success");
    assert!(
        err.contains("WARNING")
            && err.contains("someone-else@example.com")
            && err.contains("NOT an owner"),
        "{err}"
    );
    assert!(out.contains("those sessions were ended"), "{out}");
    assert_eq!(count(dir.clone(), owner).await, 0, "revoked by default");

    apply::uninstall(&h, false, &mut |_| {}).expect("uninstall");
    // Refused after the kept data was read: a password for kept accounts.
    let pw = tmp("cli-pw").join("pw");
    std::fs::write(&pw, PW).expect("pw");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let (ok, _, err) = run(&["--admin-password-file", pw.to_str().expect("utf8")]);
    assert!(!ok && err.contains("--keep-accounts"), "{err}");
    assert_eq!(runs_left(), Vec::<String>::new(), "after a refusal");
    seed(dir.clone()).await;
    let (ok, _, err) = run(&["--keep-sessions", "--revoke-sessions"]);
    assert!(!ok && err.contains("not both"), "{err}");
    let (ok, out, err) = run(&["--keep-sessions"]);
    assert!(ok, "{out}\n{err}");
    assert_eq!(
        count(dir.clone(), owner).await,
        1,
        "--keep-sessions keeps them"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The kept accounts are described as what they are: owners, the terminal
/// account, or no owner at all, never "none" while accounts are kept.
#[test]
fn kept_accounts_are_described_without_a_bare_none() {
    let terminal = apply::KeptAccounts {
        terminal: true,
        ..apply::KeptAccounts::default()
    };
    assert!(
        terminal.describe().starts_with("the terminal account;"),
        "{}",
        terminal.describe()
    );
    let nobody = apply::KeptAccounts {
        others: 2,
        ..apply::KeptAccounts::default()
    };
    assert!(
        nobody
            .describe()
            .starts_with("no enabled owner account; 2 other"),
        "{}",
        nobody.describe()
    );
    let kept = apply::KeptAccounts {
        owners: vec!["o@example.com".into()],
        ..apply::KeptAccounts::default()
    };
    assert_eq!(apply::not_a_kept_owner(&kept, "O@example.com"), None);
    assert!(
        apply::not_a_kept_owner(&kept, "new@example.com")
            .is_some_and(|w| w.starts_with("WARNING") && w.contains("o@example.com"))
    );
}

/// Each kept folder is given to root alone (0700) before it is judged, and
/// gets its owner and mode back when the reuse is refused, whether by the
/// walk or later; a reuse that goes on hands each back with its mode right
/// before its unit starts.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn kept_folders_get_their_owner_and_mode_back_whatever_the_outcome() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (root, h) = kept_root("lock").await;
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let dirs = [plan::STATE_DIR, plan::GEOIP_DIR, plan::ADMIN_DATA_DIR];
    for d in [plan::STATE_DIR, plan::GEOIP_DIR] {
        std::fs::set_permissions(p(d), std::fs::Permissions::from_mode(0o750)).expect("chmod");
    }
    let seen = || -> Vec<(u32, u32, u32)> {
        dirs.iter()
            .map(|d| {
                let m = std::fs::metadata(p(d)).expect("meta");
                (m.uid(), m.gid(), m.mode() & 0o7777)
            })
            .collect()
    };
    let before = seen();
    assert_eq!(before[0].2, 0o750);

    // Refused after every folder was judged: another exposure.
    let other = Answers {
        panel_port: 9444,
        ..panel()
    };
    let err = install_kept(&h, &other, &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("another exposure");
    assert!(err.contains("Nothing was changed"), "{err}");
    assert_eq!(seen(), before, "owner and mode put back");

    // Refused by the walk of the last folder.
    let planted = p(plan::ADMIN_DATA_DIR).join("planted");
    std::fs::write(&planted, b"x").expect("file");
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("world-writable");
    assert_eq!(seen(), before, "owner and mode put back");
    std::fs::remove_file(&planted).expect("rm");

    // A folder that was group-writable before it was given to root alone
    // is refused as it was.
    std::fs::set_permissions(p(plan::STATE_DIR), std::fs::Permissions::from_mode(0o770))
        .expect("chmod");
    let err = install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect_err("group-writable");
    assert!(err.contains("group- or world-writable"), "{err}");
    assert_eq!(mode(&p(plan::STATE_DIR)), 0o770, "left as it was");
    std::fs::set_permissions(p(plan::STATE_DIR), std::fs::Permissions::from_mode(0o750))
        .expect("chmod");

    // Reused: root's alone while the install works on them (also after
    // the host parts, which set up a fresh country folder), then each
    // handed back as a fresh install leaves it, whatever mode it had.
    std::fs::set_permissions(p(plan::GEOIP_DIR), std::fs::Permissions::from_mode(0o755))
        .expect("chmod");
    std::fs::set_permissions(
        p(plan::ADMIN_DATA_DIR),
        std::fs::Permissions::from_mode(0o750),
    )
    .expect("chmod");
    let mut during = Vec::new();
    let mut after_host_parts = Vec::new();
    apply::install_with(
        &h,
        &panel(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |m: &str| {
            if m == "Installing binaries" {
                during = dirs.iter().map(|d| mode(&p(d))).collect();
            }
            if m == "Writing systemd units" {
                after_host_parts = dirs.iter().map(|d| mode(&p(d))).collect();
            }
        },
        apply::Reinstall::default(),
    )
    .await
    .expect("reused");
    assert_eq!(during, [0o700; 3], "given to root alone first");
    assert_eq!(after_host_parts, [0o700; 3], "still root's alone");
    let reused = seen();

    // A fresh install of the same answers on another root: the kept
    // folders end exactly as it leaves them (the gateway's state folder is
    // made by systemd, StateDirectoryMode=0700, so a test root has none).
    let fresh_root = tmp("lock-fresh");
    let fh = host(&fresh_root);
    install_kept(&fh, &panel(), &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect("fresh");
    let fp = |s: &str| fresh_root.join(s.trim_start_matches('/'));
    let fresh_of = |d: &str| {
        let m = std::fs::metadata(fp(d)).expect("meta");
        (m.uid(), m.gid(), m.mode() & 0o7777)
    };
    assert!(!fp(plan::STATE_DIR).exists());
    assert_eq!(
        reused,
        [
            (reused[0].0, reused[0].1, 0o700),
            fresh_of(plan::GEOIP_DIR),
            fresh_of(plan::ADMIN_DATA_DIR)
        ],
        "handed back as a fresh install leaves them"
    );
    // Their files too: the same owners, and the database files the same
    // modes as a fresh install's.
    for f in [
        ployrix_gateway_admin::store::DB_FILE,
        ployrix_gateway_admin::store::KEY_FILE,
    ] {
        let (a, b) = (
            std::fs::metadata(p(plan::ADMIN_DATA_DIR).join(f)).expect("meta"),
            std::fs::metadata(fp(plan::ADMIN_DATA_DIR).join(f)).expect("meta"),
        );
        assert_eq!(
            (a.uid(), a.gid(), a.mode() & 0o7777),
            (b.uid(), b.gid(), b.mode() & 0o7777),
            "{f}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh_root);
}

/// The order of a reuse, as its steps say it: each kept folder is given to
/// root alone, then checked, before anything in it is read; the panel's
/// database is read only after its folder is root's; and each folder is
/// handed back before the first unit that reads it starts: the gateway's
/// state and the country databases (the gateway reads them) before the
/// gateway, the panel's data before the panel. At "Starting the gateway"
/// the country folder is already the panel's again (a gateway started on a
/// root:root 0700 folder cannot open its database).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_reuse_locks_checks_reads_and_hands_back_each_folder_before_its_unit_starts() {
    let (root, h) = kept_root("order").await;
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    let mut said: Vec<String> = Vec::new();
    let mut at_gateway_start = Vec::new();
    apply::install_with(
        &h,
        &panel(),
        &Secrets::default(),
        &bundle("v1"),
        &unverified(),
        &Live,
        &mut |m: &str| {
            if m == "Starting the gateway" {
                at_gateway_start = [plan::STATE_DIR, plan::GEOIP_DIR, plan::ADMIN_DATA_DIR]
                    .iter()
                    .map(|d| mode(&p(d)))
                    .collect();
            }
            said.push(m.to_owned());
        },
        apply::Reinstall::default(),
    )
    .await
    .expect("reused");
    let at = |want: &str| {
        said.iter()
            .position(|m| m == want)
            .unwrap_or_else(|| panic!("no step {want:?} in {said:#?}"))
    };
    let lock = |d: &str| {
        at(&format!(
            "Giving {d} to root alone (root:root 0700) before checking it"
        ))
    };
    let check = |d: &str| at(&format!("Checked {d}: as the installer leaves it"));
    let back = |d: &str, to: &str| at(&format!("Giving {d} back to {to}"));
    let read = at(&format!(
        "Reading the kept panel database ({}) from a private copy, without writing to it",
        plan::ADMIN_DATA_DIR
    ));
    let order = [
        lock(plan::STATE_DIR),
        check(plan::STATE_DIR),
        lock(plan::GEOIP_DIR),
        check(plan::GEOIP_DIR),
        lock(plan::ADMIN_DATA_DIR),
        check(plan::ADMIN_DATA_DIR),
        read,
        at(
            "Reusing the panel's data kept by the uninstall (accounts, settings, configuration history)",
        ),
        back(plan::STATE_DIR, plan::USER_GATEWAY),
        back(plan::GEOIP_DIR, plan::USER_ADMIN),
        at("Starting the gateway"),
        back(plan::ADMIN_DATA_DIR, plan::USER_ADMIN),
        at("Starting the admin panel"),
    ];
    assert!(order.is_sorted(), "{order:?} in {said:#?}");
    // The gateway's state folder is made by systemd (0700) and stays so.
    assert_eq!(at_gateway_start, [0o700, 0o750, 0o700], "{said:#?}");
    let _ = std::fs::remove_dir_all(&root);
}

/// An install that reused kept data and was killed (`kill -9`, a power
/// cut) leaves the kept folders root's alone (root:root 0700) and no
/// installation record: `repair` and the other commands say so and that
/// the same `install` recovers; it does.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_reuse_is_named_and_the_same_install_recovers() {
    use std::os::unix::fs::PermissionsExt;
    let (root, h) = kept_root("interrupted").await;
    let p = |s: &str| root.join(s.trim_start_matches('/'));
    for d in [plan::STATE_DIR, plan::GEOIP_DIR] {
        std::fs::set_permissions(p(d), std::fs::Permissions::from_mode(0o750)).expect("chmod");
    }
    std::fs::set_permissions(
        p(plan::ADMIN_DATA_DIR),
        std::fs::Permissions::from_mode(0o750),
    )
    .expect("chmod");
    assert!(apply::interrupted_reuse(&h).is_empty(), "a plain uninstall");
    let said = apply::status_not_installed(&h);
    assert!(
        said.contains("Data kept from an earlier installation")
            && said.contains("run `install` again")
            && !said.contains("interrupted"),
        "{said}"
    );
    assert_eq!(
        apply::status_not_installed(&host(&tmp("nothing-kept"))),
        "Not installed."
    );
    let err = apply::repair(&h, &Live, &mut |_| {})
        .await
        .expect_err("not installed");
    assert!(!err.contains("interrupted"), "{err}");
    // As the killed install left them.
    for d in [plan::STATE_DIR, plan::GEOIP_DIR, plan::ADMIN_DATA_DIR] {
        std::fs::set_permissions(p(d), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    assert_eq!(apply::interrupted_reuse(&h).len(), 3);
    let err = apply::repair(&h, &Live, &mut |_| {})
        .await
        .expect_err("not installed");
    assert!(
        err.contains("not installed")
            && err.contains("an install was interrupted; run the same `install` again")
            && err.contains(plan::ADMIN_DATA_DIR),
        "{err}"
    );
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["repair", "--root"])
        .arg(&root)
        .output()
        .expect("runs");
    assert!(
        !o.status.success()
            && String::from_utf8_lossy(&o.stderr).contains("an install was interrupted"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // `status` says the kept data is there and how to go on, not only
    // "Not installed.".
    let status = || {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
            .args(["status", "--root"])
            .arg(&root)
            .output()
            .expect("runs");
        assert!(o.status.success());
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let out = status();
    assert!(
        out.starts_with("Not installed.")
            && out.contains("An install was interrupted")
            && out.contains("Data kept from an earlier installation")
            && out.contains(plan::ADMIN_DATA_DIR)
            && out.contains("run `install` again"),
        "{out}"
    );
    install_kept(&h, &panel(), &Secrets::default(), apply::Kept::Reuse)
        .await
        .0
        .expect("the same install recovers");
    assert_eq!(
        mode(&p(plan::GEOIP_DIR)),
        0o750,
        "as a fresh install leaves it"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The panel's database with a write-ahead log (a panel that stopped
/// without a checkpoint): a refused reuse that read it leaves every file of
/// the folder as it was, `admin.db-shm` included.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reuse_writes_nothing_beside_a_database_with_a_log() {
    use std::os::unix::fs::MetadataExt;
    let (root, h) = kept_root("wal").await;
    let dir = root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
    let db = dir.join(ployrix_gateway_admin::store::DB_FILE);
    let wal = dir.join(format!("{}-wal", ployrix_gateway_admin::store::DB_FILE));
    let shm = dir.join(format!("{}-shm", ployrix_gateway_admin::store::DB_FILE));
    let s = ployrix_gateway_admin::store::Store::open(&dir)
        .await
        .expect("store");
    s.create_user(
        "second@example.com",
        "another long and unusual passphrase",
        ployrix_gateway_admin::rbac::Role::Owner,
    )
    .await
    .expect("user");
    let (d, w, m) = (
        std::fs::read(&db).expect("db"),
        std::fs::read(&wal).expect("wal"),
        std::fs::read(&shm).expect("shm"),
    );
    s.pool.close().await;
    std::fs::write(&db, &d).expect("db");
    std::fs::write(&wal, &w).expect("wal");
    std::fs::write(&shm, &m).expect("shm");
    assert!(!w.is_empty());
    let listing = || -> Vec<(String, i64, i64, u64)> {
        let mut v: Vec<_> = std::fs::read_dir(&dir)
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| {
                let m = e.metadata().expect("meta");
                (
                    e.file_name().to_string_lossy().into_owned(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.len(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let before = listing();
    // What the log holds is read: both owners are shown.
    let k = apply::kept_accounts(&h, &panel())
        .await
        .expect("checked")
        .expect("reused");
    assert_eq!(k.owners.len(), 2, "{k:?}");
    let err = install_kept(&h, &panel(), &with_password(PW), apply::Kept::Reuse)
        .await
        .0
        .expect_err("a password for kept accounts");
    assert!(err.contains("--keep-accounts"), "{err}");
    assert_eq!(listing(), before, "nothing in the folder was written");
    let _ = std::fs::remove_dir_all(&root);
}

/// A record that cannot be believed is named before anything else is asked
/// for: not "panel mode needs --admin-password-file".
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_record_is_named_before_the_password_is_asked_for() {
    use std::os::unix::fs::PermissionsExt;
    let (root, _h) = kept_root("tampered").await;
    let rec = root.join(plan::LEFTOVERS.trim_start_matches('/'));
    std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    let answers = tmp("tampered-answers").join("answers.json");
    std::fs::write(&answers, serde_json::to_vec(&panel()).expect("json")).expect("answers");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
        .args(["install", "--allow-unsigned", "--root"])
        .arg(&root)
        .arg("--bundle")
        .arg(bundle("v1"))
        .arg("--answers")
        .arg(&answers)
        .output()
        .expect("runs");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success()
            && err.contains(plan::LEFTOVERS)
            && err.contains("group- or world-writable")
            && !err.contains("needs --admin-password-file"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
