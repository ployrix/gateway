//! The interactive wizard step by step on a temporary root with a fake
//! command runner: transitions per mode, validation of every input,
//! the installation preview, masking and lifetime of secrets, cancelling
//! at each step and recovering from a failed installation. Nothing here
//! touches the real system: files go under a temporary root and every
//! command goes to a recorder (`Fake`). The whole wizard as one run is
//! `tests/installer.rs`; a real systemd is `scripts/installer-e2e.sh`.

#[path = "../../gateway/tests/common/ports.rs"]
mod ports;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ployrix_gateway_installer::apply::{self, Live, Secrets};
use ployrix_gateway_installer::plan::{self, Answers, Mode, Tls};
use ployrix_gateway_installer::sys::{Host, Output, Runner};
use ployrix_gateway_installer::tui::{Action, App, LOCATIONS, Step};
use ports::free_port;
use ratatui::style::Modifier;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const PW: &str = "a long and unusual passphrase";
const SMTP_PW: &str = "relay secret for smtp 42";

// ---- A fake system ----

/// Records every command; those starting with one of `ok` succeed with its
/// output, everything else fails.
#[derive(Clone, Default)]
struct Fake {
    calls: Arc<Mutex<Vec<String>>>,
    ok: Vec<(&'static str, &'static str)>,
}

impl Runner for Fake {
    fn run(&self, program: &str, args: &[&str]) -> Output {
        let line = std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        self.calls.lock().expect("calls").push(line.clone());
        match self.ok.iter().find(|(p, _)| line.starts_with(p)) {
            Some((_, out)) => Output {
                ok: true,
                stdout: (*out).into(),
                stderr: String::new(),
            },
            None => Output {
                ok: false,
                stdout: String::new(),
                stderr: format!("{program}: not available in the test"),
            },
        }
    }
}

impl Fake {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("calls").clone()
    }

    /// Only the read-only checks ran (service states, firewall status).
    fn only_reads(&self) {
        const READS: [&str; 6] = [
            "systemctl is-active ",
            "ss -Hltnp ",
            "ufw status",
            "firewall-cmd --state",
            "nft list tables",
            "id -u ",
        ];
        for c in self.calls() {
            assert!(
                READS.iter().any(|r| c.starts_with(r)),
                "a changing command ran: {c}"
            );
        }
    }
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-wizard-{tag}-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

/// A temporary root, a bundle with stand-in binaries and the wizard on
/// them; both folders are removed afterwards.
struct Wizard {
    app: App,
    root: PathBuf,
    bundle: PathBuf,
    fake: Fake,
}

impl Drop for Wizard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.bundle);
    }
}

/// The stand-in programs are not a signed release: the wizard runs with
/// the policy of a developer build started with `--allow-unsigned`
/// (signed releases: `tests/release_verification.rs`).
fn unverified() -> apply::Trust {
    apply::Trust {
        allow_unsigned: true,
        ..apply::Trust::default()
    }
}

fn bundle() -> PathBuf {
    let b = tmp("bundle");
    for name in [
        "ployrix-gateway",
        "ployrix-gateway-admin",
        "ployrix-gateway-installer",
    ] {
        std::fs::write(b.join(name), format!("\x7fELF {name}")).expect("bin");
    }
    b
}

fn wizard_on(tag: &str, live: bool, prepare: impl FnOnce(&Path)) -> Wizard {
    let root = tmp(tag);
    std::fs::create_dir_all(root.join("etc")).expect("etc");
    std::fs::write(root.join("etc/hostname"), "node-from-etc\n").expect("hostname");
    prepare(&root);
    let fake = Fake::default();
    let host = Host {
        root: root.clone(),
        runner: Box::new(fake.clone()),
        live,
    };
    let bundle = bundle();
    let mut app = App::new(host, bundle.clone());
    app.trust = unverified();
    // The wizard has no step for it; no test asks a breach service.
    app.answers.breached_passwords = "off".into();
    Wizard {
        app,
        root,
        bundle,
        fake,
    }
}

fn wizard(tag: &str) -> Wizard {
    wizard_on(tag, false, |_| {})
}

/// Every path under `root` with the contents of files.
fn snapshot(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in std::fs::read_dir(dir).expect("list") {
            let p = e.expect("entry").path();
            let rel = format!(
                "/{}",
                p.strip_prefix(root).expect("under root").to_string_lossy()
            );
            if p.is_dir() {
                out.insert(rel, None);
                walk(root, &p, out);
            } else {
                out.insert(rel, Some(std::fs::read(&p).expect("read")));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

// ---- Keys ----

fn press(app: &mut App, code: KeyCode) -> Action {
    app.key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn ctrl(app: &mut App, c: char) -> Action {
    app.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        press(app, KeyCode::Char(c));
    }
}

/// Focuses field `i` (as the choice maps it), clears it and types `text`.
fn set(app: &mut App, i: usize, text: &str) {
    app.focus = i;
    ctrl(app, 'u');
    typed(app, text);
}

/// Enter moves to `expect`.
fn next(app: &mut App, expect: Step) {
    let from = app.step;
    press(app, KeyCode::Enter);
    assert_eq!(app.step, expect, "from {from:?}: {:?}", app.error);
}

/// Enter is refused with an error containing `why`.
fn refused(app: &mut App, why: &str) {
    let at = app.step;
    press(app, KeyCode::Enter);
    assert_eq!(app.step, at, "should stay");
    let e = app.error.clone().unwrap_or_default();
    assert!(e.contains(why), "error {e:?} lacks {why:?}");
}

fn screen(app: &App) -> String {
    let backend = ratatui::backend::TestBackend::new(160, 60);
    let mut t = ratatui::Terminal::new(backend).expect("terminal");
    t.draw(|f| app.draw(f)).expect("draw");
    let buf = t.backend().buffer();
    let w = buf.area.width as usize;
    buf.content()
        .chunks(w)
        .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn totp_now(app: &App) -> String {
    let secret = app.secrets.totp_secret.clone().expect("secret");
    format!(
        "{:06}",
        ployrix_security::totp::code_at(
            &secret,
            ployrix_security::totp::step_at(ployrix_gateway_admin::store::now())
        )
    )
}

/// What the scripted operator answers.
#[derive(Clone, Copy)]
struct Script {
    mode: Mode,
    panel_host: Option<&'static str>,
    /// With a panel host: Let's Encrypt (`true`) or files (`false`,
    /// `cert_dir` holds `cert.pem` and `key.pem`).
    acme: bool,
    smtp: bool,
}

const PANEL_HOST_ACME: Script = Script {
    mode: Mode::Panel,
    panel_host: Some("admin.example.com"),
    acme: true,
    smtp: false,
};

/// Answers the current step as `s` says and presses Enter; the step must
/// change.
fn advance(app: &mut App, s: Script, cert_dir: Option<&Path>) {
    let before = app.step;
    match app.step {
        Step::Mode => {
            let want = match s.mode {
                Mode::Panel => 0,
                Mode::Terminal => 1,
                Mode::Headless => 2,
                Mode::Platform => 3,
            };
            while app.choice != want {
                press(app, KeyCode::Right);
            }
        }
        Step::Hostname => set(app, 0, "gw1"),
        Step::Panel => {
            set(app, 0, s.panel_host.unwrap_or(""));
            app.focus = 1;
        }
        Step::Tls => {
            if s.acme {
                set(app, 0, "ops@example.com");
                ctrl(app, 't');
            } else {
                press(app, KeyCode::Right);
                let d = cert_dir.expect("certificate folder");
                set(app, 0, &d.join("cert.pem").to_string_lossy());
                set(app, 1, &d.join("key.pem").to_string_lossy());
            }
        }
        Step::Email => set(app, 0, "owner@example.com"),
        Step::Password | Step::Confirm => {
            ctrl(app, 'u');
            app.paste(PW);
        }
        Step::Totp => {
            let code = totp_now(app);
            set(app, 0, &code);
        }
        Step::Codes => {
            press(app, KeyCode::Char('s'));
        }
        Step::Smtp if s.smtp => {
            if app.choice == 0 {
                press(app, KeyCode::Right);
            }
            set(app, 0, "smtp.example.com");
            set(app, 1, "587");
            set(app, 2, "starttls");
            set(app, 3, "mailer");
            set(app, 4, SMTP_PW);
            set(app, 5, "gateway@example.com");
        }
        _ => {}
    }
    press(app, KeyCode::Enter);
    assert_ne!(app.step, before, "stuck on {before:?}: {:?}", app.error);
}

fn drive_to(app: &mut App, s: Script, target: Step) {
    for _ in 0..20 {
        if app.step == target {
            return;
        }
        advance(app, s, None);
    }
    panic!("never reached {target:?}");
}

// ---- Transitions ----

#[test]
fn headless_mode_skips_every_panel_step_both_ways() {
    let mut w = wizard("headless");
    let app = &mut w.app;
    next(app, Step::Ports);
    next(app, Step::Mode);
    press(app, KeyCode::Right);
    press(app, KeyCode::Right);
    next(app, Step::Dirs);
    assert_eq!(app.answers.mode, Mode::Headless);
    next(app, Step::Hostname);
    next(app, Step::Firewall);
    next(app, Step::Install);
    for back in [
        Step::Firewall,
        Step::Hostname,
        Step::Dirs,
        Step::Mode,
        Step::Ports,
        Step::System,
    ] {
        assert_eq!(press(app, KeyCode::Esc), Action::None);
        assert_eq!(app.step, back);
    }
    assert_eq!(press(app, KeyCode::Esc), Action::Quit);
}

#[test]
fn terminal_mode_asks_for_no_account_and_says_how_to_manage() {
    let mut w = wizard("terminal");
    let app = &mut w.app;
    next(app, Step::Ports);
    next(app, Step::Mode);
    press(app, KeyCode::Right);
    assert!(screen(app).contains("● Gateway + terminal management"));
    next(app, Step::Dirs);
    assert_eq!(app.answers.mode, Mode::Terminal);
    // No panel host, certificate, owner, password, second factor or SMTP.
    next(app, Step::Hostname);
    next(app, Step::Firewall);
    next(app, Step::Install);
    let s = screen(app);
    assert!(
        s.contains("Management     root's socket /run/ployrix-gateway-admin/root.sock (no web panel, no port, no token)"),
        "{s}"
    );
    // No port of its own: only the gateway's HTTP and HTTPS.
    assert!(!s.contains("9443"), "{s}");
    assert!(!s.contains("Owner"), "{s}");
}

#[test]
fn the_certificate_step_is_asked_only_for_a_panel_hostname() {
    let mut w = wizard("tls-skip");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Panel);
    // No hostname: loopback only, no certificate.
    app.focus = 1;
    next(app, Step::Email);
    next_back(app, Step::Panel);
    set(app, 0, "admin.example.com");
    app.focus = 1;
    next(app, Step::Tls);
    set(app, 0, "ops@example.com");
    ctrl(app, 't');
    next(app, Step::Email);
    assert!(matches!(app.answers.tls, Some(Tls::Acme { .. })));
    next_back(app, Step::Tls);
    next_back(app, Step::Panel);
    assert_eq!(app.fields[0].value.as_str(), "admin.example.com");
    // Clearing the hostname drops the certificate choice and its step.
    set(app, 0, "");
    app.focus = 1;
    next(app, Step::Email);
    assert_eq!(app.answers.panel_host, None);
    assert_eq!(app.answers.tls, None);
    next_back(app, Step::Panel);
}

fn next_back(app: &mut App, expect: Step) {
    assert_eq!(press(app, KeyCode::Esc), Action::None);
    assert_eq!(app.step, expect);
}

#[test]
fn going_back_shows_the_earlier_answers_again() {
    let mut w = wizard("keep");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Hostname);
    assert_eq!(
        app.fields[0].value.as_str(),
        "node-from-etc",
        "the server name starts as /etc/hostname"
    );
    drive_to(app, PANEL_HOST_ACME, Step::Email);
    next_back(app, Step::Tls);
    assert_eq!(app.fields[0].value.as_str(), "ops@example.com");
    assert!(!app.ticked, "the terms are accepted again on each visit");
    next_back(app, Step::Panel);
    assert_eq!(app.fields[1].value.as_str(), "9443");
    next_back(app, Step::Hostname);
    assert!(screen(app).contains("gw1"));
    next_back(app, Step::Dirs);
    next_back(app, Step::Mode);
    assert_eq!(app.choice, 0, "panel mode is shown as chosen");
}

#[test]
fn enter_and_tab_move_between_fields_before_leaving_a_step() {
    let mut w = wizard("focus");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Panel);
    assert_eq!(app.focus, 0);
    press(app, KeyCode::Enter);
    assert_eq!((app.step, app.focus), (Step::Panel, 1));
    press(app, KeyCode::Tab);
    assert_eq!(app.focus, 0, "Tab wraps around");
    press(app, KeyCode::BackTab);
    assert_eq!(app.focus, 1);
    press(app, KeyCode::Down);
    assert_eq!(app.focus, 0);
    press(app, KeyCode::Up);
    assert_eq!(app.focus, 1);
    // A field entered from the keyboard has its value selected: Backspace
    // clears it, as in any text field; End then Backspace edits it.
    press(app, KeyCode::Backspace);
    assert_eq!(app.fields[1].value.as_str(), "");
    typed(app, "9443");
    press(app, KeyCode::Backspace);
    assert_eq!(app.fields[1].value.as_str(), "944");
    press(app, KeyCode::Tab);
    press(app, KeyCode::BackTab);
    press(app, KeyCode::End);
    typed(app, "3");
    assert_eq!(app.fields[1].value.as_str(), "9443");
    assert_eq!(
        app.fields[0].value.as_str(),
        "",
        "only the focused field changed"
    );
}

#[test]
fn key_releases_and_repeats_of_nothing_change_nothing() {
    let mut w = wizard("release");
    let app = &mut w.app;
    let release =
        KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Release);
    assert_eq!(app.key(release), Action::None);
    assert_eq!(app.step, Step::System);
    // Keys without a meaning on a step are ignored.
    next(app, Step::Ports);
    for c in ['x', 'i', 's', 'q'] {
        assert_eq!(press(app, KeyCode::Char(c)), Action::None);
    }
    press(app, KeyCode::Left);
    assert_eq!(app.step, Step::Ports);
}

#[test]
fn the_installation_step_is_left_forward_only_by_installing() {
    let mut w = wizard("install-gate");
    let headless = Script {
        mode: Mode::Headless,
        ..PANEL_HOST_ACME
    };
    drive_to(&mut w.app, headless, Step::Install);
    let before = snapshot(&w.root);
    refused(&mut w.app, "press i to install");
    // `i` asks the event loop to install; the key itself changes nothing.
    assert_eq!(press(&mut w.app, KeyCode::Char('i')), Action::Install);
    assert_eq!(snapshot(&w.root), before);
    w.app.install(|_| {});
    assert_eq!(w.app.step, Step::Health, "{:?}", w.app.error);
    assert!(w.app.done);
    // No way back past the installation.
    next_back_blocked(&mut w.app);
    assert_eq!(
        press(&mut w.app, KeyCode::Char('i')),
        Action::None,
        "no second install"
    );
    next(&mut w.app, Step::Summary);
    next_back_blocked_summary(&mut w.app);
}

fn next_back_blocked(app: &mut App) {
    let at = app.step;
    assert_eq!(press(app, KeyCode::Esc), Action::None);
    assert_eq!(app.step, at);
}

fn next_back_blocked_summary(app: &mut App) {
    assert_eq!(press(app, KeyCode::Esc), Action::Quit);
    assert_eq!(press(app, KeyCode::Char('q')), Action::Quit);
    assert_eq!(press(app, KeyCode::Enter), Action::Quit);
}

#[test]
fn the_sidebar_marks_done_current_and_skipped_steps() {
    let mut w = wizard("sidebar");
    let headless = Script {
        mode: Mode::Headless,
        ..PANEL_HOST_ACME
    };
    drive_to(&mut w.app, headless, Step::Hostname);
    let backend = ratatui::backend::TestBackend::new(160, 60);
    let mut t = ratatui::Terminal::new(backend).expect("terminal");
    t.draw(|f| w.app.draw(f)).expect("draw");
    let buf = t.backend().buffer();
    let row = |needle: &str| -> u16 {
        (0..buf.area.height)
            .find(|y| {
                (0..32)
                    .map(|x| buf[(x, *y)].symbol())
                    .collect::<String>()
                    .contains(needle)
            })
            .unwrap_or_else(|| panic!("{needle} not in the sidebar"))
    };
    let line = |y: u16| (0..32).map(|x| buf[(x, y)].symbol()).collect::<String>();
    assert!(line(row("Installation mode")).contains('✓'));
    // The current step: brand orange across the sidebar's whole row.
    let y = row("Gateway hostname");
    for x in 1..31 {
        assert_eq!(
            buf[(x, y)].bg,
            ployrix_gateway_installer::brand::NAV_ON,
            "cell {x}"
        );
    }
    for skipped in [
        "Admin panel address",
        "TLS certificate",
        "Administrator email",
        "Administrator password",
        "Two-factor",
        "Email (SMTP)",
    ] {
        let y = row(skipped);
        assert!(
            buf[(8, y)].modifier.contains(Modifier::CROSSED_OUT),
            "{skipped} is not crossed out"
        );
    }
    assert!(
        !buf[(8, row("Firewall"))]
            .modifier
            .contains(Modifier::CROSSED_OUT)
    );
    // Headless takes nine steps; the hostname is the fifth.
    let s = screen(&w.app);
    assert!(
        s.contains("Gateway hostname") && s.contains("Step 5 of 9"),
        "{s}"
    );
}

/// Where `needle` is on the screen (column, row).
fn find(app: &App, needle: &str) -> (u16, u16) {
    let s = screen(app);
    for (y, row) in s.lines().enumerate() {
        if let Some(b) = row.find(needle) {
            let x = row[..b].chars().count();
            return (
                u16::try_from(x).expect("column"),
                u16::try_from(y).expect("row"),
            );
        }
    }
    panic!("{needle} not on screen:\n{s}");
}

fn click(app: &mut App, (x, y): (u16, u16)) {
    app.mouse(crossterm::event::MouseEvent {
        kind: crossterm::event::MouseEventKind::Down(crossterm::event::MouseButton::Left),
        column: x,
        row: y,
        modifiers: KeyModifiers::NONE,
    });
}

#[test]
fn a_click_picks_an_option_a_field_the_checkbox_or_an_earlier_step() {
    let mut w = wizard("mouse");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Mode);
    let at = find(app, "Gateway only (headless)");
    click(app, at);
    assert_eq!(app.choice, 2);
    // The wheel moves between options and stops at the ends.
    for _ in 0..5 {
        app.mouse(crossterm::event::MouseEvent {
            kind: crossterm::event::MouseEventKind::ScrollDown,
            column: 0,
            row: 0,
            modifiers: KeyModifiers::NONE,
        });
    }
    assert_eq!(app.choice, 3);
    press(app, KeyCode::Left);
    press(app, KeyCode::Left);
    press(app, KeyCode::Left);
    assert_eq!(app.choice, 0);
    drive_to(app, PANEL_HOST_ACME, Step::Tls);
    // Files: a click on the key field focuses it.
    press(app, KeyCode::Right);
    let at = find(app, "Private key");
    click(app, at);
    assert_eq!(app.focus, 1);
    press(app, KeyCode::Left);
    let at = find(app, "I accept the Let's Encrypt");
    click(app, at);
    assert!(app.ticked);
    // A finished step in the sidebar: back to it, answers kept.
    let at = find(app, "Gateway hostname");
    click(app, at);
    assert_eq!(app.step, Step::Hostname);
    assert_eq!(app.fields[0].value.as_str(), "gw1");
    // A step not reached yet is not a shortcut forward.
    let at = find(app, "Firewall and network");
    click(app, at);
    assert_eq!(app.step, Step::Hostname);
}

#[test]
fn the_mouse_is_off_while_a_step_shows_something_to_copy() {
    let mut w = wizard("mouse-copy");
    let app = &mut w.app;
    assert!(app.wants_mouse());
    drive_to(app, PANEL_HOST_ACME, Step::Totp);
    assert!(!app.wants_mouse());
    drive_to(app, PANEL_HOST_ACME, Step::Codes);
    assert!(!app.wants_mouse());
    drive_to(app, PANEL_HOST_ACME, Step::Smtp);
    assert!(app.wants_mouse());
}

#[test]
fn the_help_line_names_the_keys_each_step_takes() {
    let mut w = wizard("help");
    let s = Script {
        smtp: true,
        ..PANEL_HOST_ACME
    };
    let app = &mut w.app;
    assert!(screen(app).contains("q/Esc quit"));
    drive_to(app, s, Step::Mode);
    assert!(screen(app).contains("←/→ or ↑/↓ choose"));
    drive_to(app, s, Step::Tls);
    assert!(screen(app).contains("Ctrl+T accept terms"));
    press(app, KeyCode::Right);
    // With fields, ↑/↓ move between them (they do not change the choice).
    assert!(screen(app).contains("←/→ choose · Tab/↑/↓ field"));
    press(app, KeyCode::Down);
    assert_eq!(app.choice, 1);
    press(app, KeyCode::Left);
    drive_to(app, s, Step::Codes);
    assert!(screen(app).contains("s codes saved"));
    drive_to(app, s, Step::Install);
    assert!(screen(app).contains("i install · Esc back"));
}

// ---- Installation mode ----

#[test]
fn every_mode_can_be_chosen_with_the_arrows_and_wraps_around() {
    let mut w = wizard("modes");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Mode);
    assert_eq!(app.choice, 0);
    assert!(screen(app).contains("● Gateway + Admin Panel"));
    for (key, want) in [
        (KeyCode::Right, 1),
        (KeyCode::Right, 2),
        (KeyCode::Right, 3),
        (KeyCode::Right, 0),
        (KeyCode::Left, 3),
        (KeyCode::Down, 0),
        (KeyCode::Up, 3),
        (KeyCode::Up, 2),
    ] {
        press(app, key);
        assert_eq!(app.choice, want, "{key:?}");
    }
    assert!(screen(app).contains("● Gateway only (headless)"));
}

#[test]
fn platform_mode_explains_the_agent_and_installs_nothing() {
    let mut w = wizard("platform");
    let before = snapshot(&w.root);
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Mode);
    press(app, KeyCode::Left);
    assert_eq!(app.choice, 3);
    refused(app, "Servers → Add server");
    assert!(screen(app).contains("installed by the Ployrix agent"));
    refused(app, "does not change anything");
    // Another mode moves on.
    press(app, KeyCode::Left);
    next(app, Step::Dirs);
    assert_eq!(app.answers.mode, Mode::Headless);
    assert_eq!(snapshot(&w.root), before);
    w.fake.only_reads();

    // The transaction refuses the mode too, whoever calls it.
    let a = Answers {
        mode: Mode::Platform,
        hostname: "gw1".into(),
        ..Answers::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("rt");
    let host = Host {
        root: w.root.clone(),
        runner: Box::new(w.fake.clone()),
        live: false,
    };
    let err = rt
        .block_on(apply::install(
            &host,
            &a,
            &Secrets::default(),
            &w.bundle,
            &unverified(),
            &Live,
            &mut |_| {},
        ))
        .expect_err("refused");
    assert!(err.contains("Ployrix agent"), "{err}");
    assert_eq!(snapshot(&w.root), before);
}

// ---- Directories ----

#[test]
fn the_directory_step_lists_the_fixed_locations_and_takes_no_input() {
    let mut w = wizard("dirs");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Dirs);
    let s = screen(app);
    for (p, _) in LOCATIONS {
        assert!(s.contains(p), "{p} is not listed");
    }
    assert!(app.fields.is_empty());
    let answers = serde_json::to_string(&app.answers).expect("json");
    typed(app, "/opt/elsewhere");
    assert_eq!(serde_json::to_string(&app.answers).expect("json"), answers);
    next(app, Step::Hostname);
}

fn listed(path: &str) -> bool {
    LOCATIONS.iter().any(|(l, _)| match l.strip_suffix('*') {
        Some(prefix) => path.starts_with(prefix),
        None => path == *l || path.starts_with(&format!("{l}/")),
    })
}

/// Files the installation added under the root.
fn added(before: &BTreeMap<String, Option<Vec<u8>>>, root: &Path) -> Vec<String> {
    snapshot(root)
        .into_iter()
        .filter(|(p, data)| data.is_some() && !before.contains_key(p))
        .map(|(p, _)| p)
        .collect()
}

#[test]
fn files_land_only_in_the_listed_locations() {
    for s in [
        Script {
            mode: Mode::Headless,
            ..PANEL_HOST_ACME
        },
        Script {
            smtp: true,
            ..PANEL_HOST_ACME
        },
    ] {
        let mut w = wizard("locations");
        drive_to(&mut w.app, s, Step::Install);
        let before = snapshot(&w.root);
        w.app.install(|_| {});
        assert_eq!(w.app.step, Step::Health, "{:?}", w.app.error);
        let files = added(&before, &w.root);
        assert!(files.iter().any(|f| f == plan::MANIFEST));
        for f in &files {
            assert!(listed(f), "{f} is not among the listed locations");
        }
        w.fake.only_reads();
    }
}

// ---- Validation ----

#[test]
fn server_names_are_checked_as_the_installation_checks_them() {
    let mut w = wizard("hostname");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Hostname);
    let long = "a".repeat(254);
    // `%` and `$` would reach the unit's ExecStart (systemd specifiers).
    for bad in [
        "",
        "   ",
        "two words",
        &long,
        "gw$HOME",
        "gw%n",
        "gw;x",
        "gw/1",
    ] {
        set(app, 0, bad);
        refused(app, "give this server a name");
        assert_eq!(app.answers.hostname, "node-from-etc", "{bad:?} was taken");
    }
    set(app, 0, " gw-1.example_x ");
    next(app, Step::Panel);
    assert_eq!(app.answers.hostname, "gw-1.example_x");
}

#[test]
fn the_panel_address_and_port_are_checked() {
    let mut w = wizard("panel");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Panel);
    for bad in [
        "not a host",
        "single",
        "-bad.example.com",
        "a_b.example.com",
        "x..example.com",
        "admin.example.com/x",
    ] {
        set(app, 0, bad);
        app.focus = 1;
        refused(app, "is not a host name");
    }
    set(app, 0, "");
    for bad in ["80", "1023", "0", "abc", "70000", ""] {
        set(app, 1, bad);
        refused(app, "1024–65535");
    }
    set(app, 1, "1024");
    next(app, Step::Email);
    assert_eq!(app.answers.panel_port, 1024);
    assert_eq!(app.answers.panel_host, None);
    next_back(app, Step::Panel);
    set(app, 0, "Admin.Example.COM");
    set(app, 1, "65535");
    next(app, Step::Tls);
    assert_eq!(app.answers.panel_host.as_deref(), Some("admin.example.com"));
    assert_eq!(app.answers.panel_port, 65535);
}

/// The wizard at its second step, on a server where nginx has the port that
/// the gateway wants for HTTP (`held`).
fn beside_nginx(tag: &str, held: &std::net::TcpListener) -> Wizard {
    let mut w = wizard(tag);
    let nginx = "LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=812,fd=6))\n";
    w.app.host.runner = Box::new(Fake {
        ok: vec![("ss ", nginx)],
        ..w.fake.clone()
    });
    w.app.host.live = true;
    w.app.answers.http_port = held.local_addr().expect("addr").port();
    w.app.answers.https_port = free_port().port();
    w.app.answers.panel_port = free_port().port();
    // (What this computer lacks for an installation is not the matter here.)
    w.app.checks.clear();
    next(&mut w.app, Step::Ports);
    w
}

/// Whoever moves from another web server on the same machine keeps it
/// running while the gateway is tried beside it.
#[test]
fn a_port_another_program_has_is_answered_with_another_one() {
    let Ok(held) = std::net::TcpListener::bind(("0.0.0.0", free_port().port())) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    let mut w = beside_nginx("beside", &held);
    let app = &mut w.app;
    let taken = app.answers.http_port;
    let https = app.answers.https_port;
    let s = screen(app);
    assert!(s.contains("in use by nginx (process 812)"), "{s}");
    assert_eq!(app.fields.len(), 1, "only for the port that is taken: {s}");
    let offered: u16 = app.fields[0].value.parse().expect("a port");
    assert!(offered >= 8080 && offered != taken, "{offered}");
    // What is typed has to be free too, and one port serves one thing.
    set(app, 0, &taken.to_string());
    refused(app, "in use by nginx (process 812)");
    set(app, 0, &https.to_string());
    refused(app, "twice");
    for bad in ["", "0", "web", "70000"] {
        set(app, 0, bad);
        refused(app, "1–65535");
    }
    let other = free_port().port();
    set(app, 0, &other.to_string());
    next(app, Step::Mode);
    assert_eq!(app.answers.http_port, other);
    assert_eq!(app.answers.https_port, https, "that one is free");
    // The choice is there for whoever comes back.
    next_back(app, Step::Ports);
    assert_eq!(app.fields[0].value.as_str(), other.to_string());
    // The other program stopped: nothing is asked, and the usual port is
    // taken after all.
    next_back(app, Step::System);
    drop(held);
    app.checks.clear();
    next(app, Step::Ports);
    assert!(app.fields.is_empty(), "{}", screen(app));
    next(app, Step::Mode);
    assert_eq!(app.answers.http_port, taken);
    w.fake.only_reads();
}

/// The step of the ports asks for those that are taken. The panel's own is
/// typed at a later step, and whoever goes back finds it kept.
#[test]
fn going_back_to_the_ports_keeps_the_one_typed_for_the_panel() {
    let Ok(held) = std::net::TcpListener::bind(("0.0.0.0", free_port().port())) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    let mut w = beside_nginx("typed", &held);
    let app = &mut w.app;
    let http = free_port().port();
    set(app, 0, &http.to_string());
    next(app, Step::Mode);
    drive_to(app, PANEL_HOST_ACME, Step::Panel);
    // One that is refused is not taken along.
    let first = app.answers.panel_port;
    let https = app.answers.https_port;
    set(app, 1, &https.to_string());
    refused(app, "is the gateway's");
    assert_eq!(app.answers.panel_port, first);
    let chosen = free_port().port();
    set(app, 1, &chosen.to_string());
    next(app, Step::Email);
    while app.step != Step::Ports {
        press(app, KeyCode::Esc);
    }
    let s = screen(app);
    assert!(s.contains(&chosen.to_string()), "{s}");
    assert_eq!(app.fields.len(), 1, "it is free, so nothing is asked: {s}");
    next(app, Step::Mode);
    assert_eq!(app.answers.panel_port, chosen);
    assert_eq!(app.answers.http_port, http);
}

/// The last page says how the gateway comes to the usual ports.
#[test]
fn the_summary_says_how_to_move_to_the_usual_ports() {
    let by_hand = r#"change "0.0.0.0:8080" to "0.0.0.0:80" in /etc/ployrix-gateway/gateway.json"#;
    let by_line = r#"sudo sed -i 's/"0\.0\.0\.0:8080"/"0.0.0.0:80"/' gateway.json"#;
    for (mode, how) in [
        (Mode::Headless, by_hand),
        (Mode::Terminal, by_line),
        (Mode::Panel, by_line),
    ] {
        let mut w = wizard("move");
        let app = &mut w.app;
        app.answers.http_port = 8080;
        app.answers.https_port = 8443;
        let s = Script {
            mode,
            ..PANEL_HOST_ACME
        };
        if mode == Mode::Panel {
            // The panel's own address and certificate depend on them too.
            drive_to(app, s, Step::Panel);
            assert!(screen(app).contains("HTTPS (port 8443)"));
            advance(app, s, None);
            let p = screen(app);
            assert!(p.contains("Let's Encrypt asks port 80"), "{p}");
        }
        drive_to(app, s, Step::Install);
        assert!(screen(app).contains("8080 (HTTP), 8443 (HTTPS)"));
        app.install(|_| {});
        next(app, Step::Summary);
        let p = screen(app);
        for said in ["The gateway is on port 8080", how] {
            assert!(p.contains(said), "{mode:?} lacks {said:?}:\n{p}");
        }
        assert_eq!(
            p.contains("The panel stays at https://admin.example.com:8443"),
            mode == Mode::Panel,
            "{p}"
        );
    }
    // Nothing of it where the gateway has the usual ports.
    let mut w = wizard("no-move");
    drive_to(&mut w.app, PANEL_HOST_ACME, Step::Install);
    w.app.install(|_| {});
    next(&mut w.app, Step::Summary);
    assert!(!screen(&w.app).contains("0.0.0.0"));
}

#[test]
fn lets_encrypt_needs_a_contact_email_and_accepted_terms() {
    let mut w = wizard("acme");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Tls);
    assert_eq!(app.choice, 0);
    set(app, 0, "");
    refused(app, "contact email");
    set(app, 0, "ops.example.com");
    refused(app, "contact email");
    set(app, 0, "ops@example.com");
    refused(app, "Ctrl+T");
    assert!(screen(app).contains("[ ] I accept the Let's Encrypt"));
    ctrl(app, 't');
    assert!(screen(app).contains("[x] I accept the Let's Encrypt"));
    ctrl(app, 't');
    refused(app, "Ctrl+T");
    ctrl(app, 't');
    next(app, Step::Email);
    assert_eq!(
        app.answers.tls,
        Some(Tls::Acme {
            email: "ops@example.com".into(),
            staging: false,
            agreed_to_terms: true
        })
    );
}

#[test]
fn certificate_files_must_be_existing_absolute_paths() {
    let mut w = wizard("files");
    let certs = w.root.join("certs");
    std::fs::create_dir_all(&certs).expect("certs");
    std::fs::write(certs.join("cert.pem"), "CERT").expect("cert");
    std::fs::write(certs.join("key.pem"), "KEY").expect("key");
    let cert = certs.join("cert.pem").to_string_lossy().into_owned();
    let key = certs.join("key.pem").to_string_lossy().into_owned();
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Tls);
    press(app, KeyCode::Right);
    assert_eq!(app.choice, 1);
    let s = screen(app);
    assert!(s.contains("Certificate file (PEM, full chain)") && !s.contains("contact email"));
    // Ctrl+T does nothing for files.
    ctrl(app, 't');
    assert!(!app.ticked);
    for (c, k) in [
        ("cert.pem", key.as_str()),
        (cert.as_str(), "key.pem"),
        (cert.as_str(), "/nonexistent/key.pem"),
        (certs.to_str().expect("utf-8"), key.as_str()),
    ] {
        set(app, 0, c);
        set(app, 1, k);
        refused(app, "absolute path of an existing file");
    }
    set(app, 0, &cert);
    set(app, 1, &key);
    next(app, Step::Email);
    assert_eq!(
        app.answers.tls,
        Some(Tls::Files {
            cert: cert.clone(),
            key: key.clone()
        })
    );
}

#[test]
fn the_administrator_email_is_checked() {
    let mut w = wizard("email");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Email);
    for bad in ["", "owner.example.com", "own er@example.com"] {
        set(app, 0, bad);
        refused(app, "give an email address");
    }
    set(app, 0, "owner@example.com");
    next(app, Step::Password);
    assert_eq!(app.answers.admin_email, "owner@example.com");
}

#[test]
fn weak_passwords_and_a_different_confirmation_are_refused() {
    let mut w = wizard("password");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Password);
    // Cut to what is allowed, it would be a password nobody knows.
    let long = PW.repeat(40);
    for (bad, why) in [
        (long.as_str(), "at most 1024 bytes"),
        ("", "at least 12"),
        ("short pass", "at least 12"),
        ("aaaaaaaaaaaaaaaa", "too few different"),
        ("owner likes long walks", "email address"),
        ("tab\tin the middle here", "control characters"),
    ] {
        ctrl(app, 'u');
        app.paste(bad);
        refused(app, why);
    }
    assert!(
        app.secrets.admin_password.is_empty(),
        "nothing refused is kept"
    );
    ctrl(app, 'u');
    app.paste(&format!("{PW}\r\n"));
    next(app, Step::Confirm);
    assert_eq!(
        app.secrets.admin_password.as_str(),
        PW,
        "a pasted newline is dropped"
    );
    for bad in [
        "",
        "a long and unusual passphrasE",
        "a long and unusual passphrase ",
    ] {
        ctrl(app, 'u');
        app.paste(bad);
        refused(app, "the passwords differ");
    }
    // Typed key by key works as well as pasted.
    ctrl(app, 'u');
    typed(app, PW);
    next(app, Step::Totp);
}

#[test]
fn a_usual_terminal_shows_the_qr_code_in_its_whole_window() {
    let long = "the.administrator.of.it@example.com";
    for email in ["owner@example.com", long] {
        let mut w = wizard("qr");
        let app = &mut w.app;
        drive_to(app, PANEL_HOST_ACME, Step::Email);
        set(app, 0, email);
        for step in [Step::Password, Step::Confirm] {
            next(app, step);
            ctrl(app, 'u');
            app.paste(PW);
        }
        next(app, Step::Totp);
        let (code, _) = screen_at(app, 80, 24);
        assert!(code.contains("then press Enter"), "{email}:\n{code}");
        assert!(code.contains('▀') && !code.contains("Key: "), "{code}");
        // Any key leaves it, and the step stays.
        for key in [KeyCode::Enter, KeyCode::Esc, KeyCode::Tab] {
            press(app, key);
            assert_eq!(app.step, Step::Totp);
            let (text, _) = screen_at(app, 80, 24);
            for part in ["Key: ", "Code from your", "Tab shows the QR code"] {
                assert!(text.contains(part), "{part}:\n{text}");
            }
            assert!(!text.contains('▀'), "{text}");
            press(app, KeyCode::Tab);
            assert!(screen_at(app, 80, 24).0.contains("then press Enter"));
        }
        // A code typed or pasted at once is not lost.
        press(app, KeyCode::Char('4'));
        assert_eq!(app.fields[0].value.as_str(), "4");
        press(app, KeyCode::Tab);
        assert!(screen_at(app, 80, 24).0.contains("then press Enter"));
        ctrl(app, 'u');
        app.paste("123456");
        assert!(app.fields[0].value.ends_with("123456"));
        assert!(screen_at(app, 80, 24).0.contains("Key: "));
        // With room for everything the keys do what they always do.
        let (all, _) = screen_at(app, 120, 40);
        assert!(all.contains('▀') && all.contains("Key: "), "{all}");
        press(app, KeyCode::Esc);
        assert_eq!(app.step, Step::Confirm);
    }
}

#[test]
fn a_wrong_authenticator_code_and_unsaved_recovery_codes_are_refused() {
    let mut w = wizard("totp");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Totp);
    let secret = app.secrets.totp_secret.clone().expect("secret");
    assert!(screen(app).contains("Key: "));
    for bad in ["", "000000x", "12345"] {
        set(app, 0, bad);
        refused(app, "does not match");
    }
    let code = totp_now(app);
    set(app, 0, &code);
    next(app, Step::Codes);
    assert_eq!(app.secrets.recovery_codes.len(), 10);
    refused(app, "press s once you have saved");
    // Back and forth keeps the same secret and codes (an app may have
    // scanned the first already).
    let codes: Vec<String> = app
        .secrets
        .recovery_codes
        .iter()
        .map(|c| c.to_string())
        .collect();
    next_back(app, Step::Totp);
    assert_eq!(app.secrets.totp_secret.as_deref(), Some(&*secret));
    let code = totp_now(app);
    set(app, 0, &code);
    next(app, Step::Codes);
    let again: Vec<String> = app
        .secrets
        .recovery_codes
        .iter()
        .map(|c| c.to_string())
        .collect();
    assert_eq!(codes, again);
    press(app, KeyCode::Char('s'));
    assert!(screen(app).contains("[x] I saved them"));
    next(app, Step::Smtp);
}

#[test]
fn smtp_settings_are_checked_and_off_forgets_them() {
    let mut w = wizard("smtp");
    let s = Script {
        smtp: true,
        ..PANEL_HOST_ACME
    };
    let app = &mut w.app;
    drive_to(app, s, Step::Smtp);
    assert_eq!(app.choice, 0);
    // Off: typing goes nowhere.
    typed(app, "abc");
    assert!(
        app.fields
            .iter()
            .all(|f| f.value.is_empty() || f.label == "Port" || f.label.starts_with("Security"))
    );
    press(app, KeyCode::Right);
    let good = [
        "smtp.example.com",
        "587",
        "starttls",
        "mailer",
        SMTP_PW,
        "gateway@example.com",
    ];
    for (i, bad, why) in [
        (0, "", "SMTP host is not valid"),
        (0, "smtp example.com", "SMTP host is not valid"),
        (1, "abc", "the SMTP port is a number"),
        (1, "0", "SMTP port is not valid"),
        (1, "70000", "the SMTP port is a number"),
        (2, "ssl", "security must be"),
        (5, "nobody", "sender address"),
    ] {
        for (j, v) in good.iter().enumerate() {
            set(app, j, if j == i { bad } else { v });
        }
        refused(app, why);
        assert!(app.answers.smtp.is_none());
    }
    for (j, v) in good.iter().enumerate() {
        set(app, j, v);
    }
    next(app, Step::Sites);
    let smtp = app.answers.smtp.clone().expect("smtp");
    assert_eq!(smtp.host, "smtp.example.com");
    assert_eq!(smtp.port, 587);
    assert_eq!(smtp.password, None, "the password is not an answer");
    assert_eq!(
        app.secrets.smtp_password.as_deref().map(|p| p.as_str()),
        Some(SMTP_PW)
    );

    // Coming back keeps the password (masked) instead of dropping it.
    next_back(app, Step::Smtp);
    assert_eq!(app.choice, 1);
    assert!(!screen(app).contains(SMTP_PW));
    // Enter walks the six fields first.
    for _ in 0..5 {
        press(app, KeyCode::Enter);
        assert_eq!(app.step, Step::Smtp);
    }
    next(app, Step::Sites);
    assert_eq!(
        app.secrets.smtp_password.as_deref().map(|p| p.as_str()),
        Some(SMTP_PW)
    );
    // Cleared on purpose: no password.
    next_back(app, Step::Smtp);
    set(app, 4, "");
    app.focus = 5;
    next(app, Step::Sites);
    assert!(app.secrets.smtp_password.is_none());
    // Off forgets the settings and the password.
    next_back(app, Step::Smtp);
    set(app, 4, SMTP_PW);
    // In the field being edited ← moves the cursor; Tab selects the next
    // field's value, and there ← changes the choice.
    press(app, KeyCode::Left);
    assert_eq!(app.choice, 1, "← moved the cursor");
    press(app, KeyCode::Tab);
    press(app, KeyCode::Left);
    next(app, Step::Sites);
    assert!(app.answers.smtp.is_none() && app.secrets.smtp_password.is_none());
}

// ---- Secrets ----

#[test]
fn secrets_are_masked_in_every_frame_and_absent_from_debug_output() {
    let mut w = wizard("mask");
    let s = Script {
        smtp: true,
        ..PANEL_HOST_ACME
    };
    let mut codes: Vec<String> = Vec::new();
    loop {
        let app = &mut w.app;
        // Whatever is in the fields, on screen, before Enter.
        let frame = screen(app);
        let debug = format!("{app:?} {:?} {:?}", app.fields, app.secrets);
        for secret in [PW, SMTP_PW] {
            assert!(!frame.contains(secret), "{:?} shows a secret", app.step);
            assert!(
                !debug.contains(secret),
                "{:?}: Debug shows a secret",
                app.step
            );
        }
        if app.step != Step::Codes {
            for c in &codes {
                assert!(
                    !frame.contains(c.as_str()),
                    "{:?} shows a recovery code",
                    app.step
                );
            }
        }
        if app.step == Step::Install {
            break;
        }
        // Fill the step, look again, then go on.
        let step = app.step;
        if matches!(step, Step::Password | Step::Confirm) {
            app.paste(PW);
            let frame = screen(app);
            assert!(!frame.contains(PW));
            assert!(frame.contains(&"•".repeat(PW.chars().count())));
            ctrl(app, 'u');
        }
        if step == Step::Codes {
            codes = app
                .secrets
                .recovery_codes
                .iter()
                .map(|c| c.to_string())
                .collect();
            let frame = screen(app);
            assert!(
                codes.iter().all(|c| frame.contains(c.as_str())),
                "codes are shown once"
            );
        }
        if step == Step::Smtp {
            press(app, KeyCode::Right);
            set(app, 4, SMTP_PW);
            let frame = screen(app);
            assert!(!frame.contains(SMTP_PW));
            assert!(frame.contains(&"•".repeat(SMTP_PW.chars().count())));
        }
        advance(app, s, None);
    }
    assert_eq!(codes.len(), 10);

    // The installation: progress, the record and every file written.
    let app = &mut w.app;
    app.install(|_| {});
    assert_eq!(app.step, Step::Health, "{:?}", app.error);
    let log = app.log.join("\n");
    for secret in [PW, SMTP_PW] {
        assert!(!log.contains(secret));
        assert!(!screen(app).contains(secret));
    }
    for (path, data) in snapshot(&w.root) {
        let Some(data) = data else { continue };
        for secret in [PW, SMTP_PW] {
            assert!(
                !data.windows(secret.len()).any(|x| x == secret.as_bytes()),
                "{path} holds a secret in plain text"
            );
        }
    }
}

#[test]
fn secrets_leave_the_wizard_once_installed() {
    let mut w = wizard("drop");
    drive_to(&mut w.app, PANEL_HOST_ACME, Step::Install);
    assert!(!w.app.secrets.admin_password.is_empty());
    w.app.install(|_| {});
    assert_eq!(w.app.step, Step::Health, "{:?}", w.app.error);
    let s = &w.app.secrets;
    assert!(s.admin_password.is_empty());
    assert!(s.totp_secret.is_none());
    assert!(s.recovery_codes.is_empty());
    assert!(s.smtp_password.is_none());
    assert_eq!(format!("{s:?}"), "Secrets(..)");
}

// ---- Preview ----

#[test]
fn the_preview_matches_the_answers_and_the_installation_record() {
    let mut w = wizard("preview");
    let s = Script {
        smtp: true,
        ..PANEL_HOST_ACME
    };
    drive_to(&mut w.app, s, Step::Install);
    let before = snapshot(&w.root);
    let p = screen(&w.app);
    for line in [
        "Ready to install:",
        "Mode           Panel",
        "Server name    gw1",
        "Panel          https://admin.example.com",
        "Owner          owner@example.com (two-factor on)",
        "Email          smtp.example.com",
        "Ports          80 (HTTP), 443 (HTTPS), 9443 (admin panel, loopback)",
        "Management     the panel, and root's socket /run/ployrix-gateway-admin/root.sock (no token)",
        "If any step fails, every change is undone.",
    ] {
        assert!(p.contains(line), "the preview lacks {line:?}:\n{p}");
    }
    assert_eq!(snapshot(&w.root), before, "nothing before the confirmation");
    assert_eq!(press(&mut w.app, KeyCode::Char('i')), Action::Install);
    w.app.install(|_| {});
    assert_eq!(w.app.step, Step::Health, "{:?}", w.app.error);
    let m = apply::read_manifest(&w.app.host)
        .expect("read")
        .expect("record");
    let a = &m.answers;
    assert_eq!(a.mode, Mode::Panel);
    assert_eq!(a.hostname, "gw1");
    assert_eq!(a.public_url(), "https://admin.example.com");
    assert_eq!(a.admin_email, "owner@example.com");
    assert_eq!(
        a.smtp.as_ref().map(|s| s.host.as_str()),
        Some("smtp.example.com")
    );
    assert_eq!(a.ports(), w.app.answers.ports());
    // The steps shown after installing are the ones that ran.
    let h = screen(&w.app);
    assert!(h.contains("✓ Installing binaries") && h.contains("✓ Recording the installation"));
    next(&mut w.app, Step::Summary);
    let s = screen(&w.app);
    assert!(s.contains("Open https://admin.example.com and sign in as owner@example.com."));
    // Root's socket is on in panel mode too: the terminal UI needs no panel.
    assert!(
        s.contains("Or on this server, without the panel: sudo ployrix-gateway manage (no token)"),
        "{s}"
    );
}

#[test]
fn the_headless_preview_shows_no_panel_and_the_summary_points_to_the_file() {
    let mut w = wizard("preview-headless");
    let s = Script {
        mode: Mode::Headless,
        ..PANEL_HOST_ACME
    };
    drive_to(&mut w.app, s, Step::Install);
    let p = screen(&w.app);
    assert!(
        p.contains("Mode           Headless")
            && p.contains("Ports          80 (HTTP), 443 (HTTPS)")
    );
    assert!(!p.contains("Owner") && !p.contains("9443"), "{p}");
    w.app.install(|_| {});
    next(&mut w.app, Step::Summary);
    assert!(screen(&w.app).contains(&format!("Edit {}", plan::GATEWAY_CONFIG)));
}

#[test]
fn a_loopback_panel_preview_and_summary_give_the_ssh_tunnel() {
    let mut w = wizard("preview-loopback");
    let s = Script {
        panel_host: None,
        ..PANEL_HOST_ACME
    };
    drive_to(&mut w.app, s, Step::Install);
    assert!(screen(&w.app).contains("Panel          http://127.0.0.1:9443"));
    w.app.install(|_| {});
    next(&mut w.app, Step::Summary);
    assert!(screen(&w.app).contains("ssh -L 9443:127.0.0.1:9443 <this server>"));
    // Whoever is connected by SSH gets the command whole, before the address
    // that only works through it.
    w.app.login = Some("-p 2222 ops@203.0.113.7".into());
    let s = screen(&w.app);
    let at = |what: &str| s.find(what).unwrap_or_else(|| panic!("{what}: {s}"));
    assert!(
        at("ssh -L 9443:127.0.0.1:9443 -p 2222 ops@203.0.113.7") < at("open http://127.0.0.1:9443"),
        "{s}"
    );
}

// ---- Cancelling ----

const PANEL_FLOW: [Step; 16] = [
    Step::System,
    Step::Ports,
    Step::Mode,
    Step::Dirs,
    Step::Hostname,
    Step::Panel,
    Step::Tls,
    Step::Email,
    Step::Password,
    Step::Confirm,
    Step::Totp,
    Step::Codes,
    Step::Smtp,
    Step::Sites,
    Step::Firewall,
    Step::Install,
];

#[test]
fn ctrl_c_at_any_step_quits_with_nothing_applied() {
    for target in PANEL_FLOW {
        let mut w = wizard("cancel");
        let before = snapshot(&w.root);
        drive_to(&mut w.app, PANEL_HOST_ACME, target);
        // Half-typed input does not matter.
        typed(&mut w.app, "x");
        assert_eq!(ctrl(&mut w.app, 'c'), Action::Quit, "{target:?}");
        assert_eq!(snapshot(&w.root), before, "{target:?} changed files");
        w.fake.only_reads();
    }
}

#[test]
fn esc_walks_back_through_the_same_steps_and_quits_at_the_first() {
    let mut w = wizard("back");
    let before = snapshot(&w.root);
    let mut forward = vec![w.app.step];
    while w.app.step != Step::Install {
        advance(&mut w.app, PANEL_HOST_ACME, None);
        forward.push(w.app.step);
    }
    assert_eq!(forward, PANEL_FLOW);
    let mut back = vec![w.app.step];
    for _ in 0..20 {
        match press(&mut w.app, KeyCode::Esc) {
            Action::Quit => break,
            _ => back.push(w.app.step),
        }
    }
    back.reverse();
    assert_eq!(back, forward);
    assert_eq!(snapshot(&w.root), before);
    w.fake.only_reads();
}

#[test]
fn failed_system_checks_block_a_live_install() {
    // `live` with a temporary root: the systemd check fails (no
    // /run/systemd/system there), so Enter is refused. Commands still go
    // to the recorder.
    let mut w = wizard_on("live-checks", true, |_| {});
    assert_eq!(w.app.step, Step::System);
    assert!(screen(&w.app).contains("FAIL"));
    refused(&mut w.app, "fix the failed checks first");
    assert_eq!(press(&mut w.app, KeyCode::Char('q')), Action::Quit);
    w.fake.only_reads();
}

#[test]
fn an_existing_installation_is_pointed_out_on_the_first_step() {
    let mut w = wizard_on("existing", false, |root| {
        std::fs::create_dir_all(root.join("etc/ployrix-gateway")).expect("dir");
        std::fs::write(root.join("etc/ployrix-gateway/install.json"), "{}").expect("record");
    });
    let s = screen(&w.app);
    assert!(s.contains("An installation exists"));
    assert!(s.contains("upgrade | repair | uninstall"));
    // Headless mode keeps no installer to run these with.
    assert!(s.contains("sudo sh -s -- repair"), "{s}");
    // Nobody answers all the questions to be told so at the end. (The ports
    // would be no reason to stop: the gateway itself has them.)
    refused(&mut w.app, "is installed already");
    assert_eq!(press(&mut w.app, KeyCode::Char('q')), Action::Quit);
}

// ---- Failure and recovery ----

#[test]
fn a_failed_install_changes_nothing_and_can_be_retried() {
    let mut w = wizard_on("retry", false, |root| {
        // Data of an earlier panel no uninstall record names: the
        // installation refuses to mix with it, before changing anything.
        let d = root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'));
        std::fs::create_dir_all(&d).expect("data");
        std::fs::write(d.join("keep.txt"), "earlier").expect("file");
    });
    drive_to(&mut w.app, PANEL_HOST_ACME, Step::Install);
    let before = snapshot(&w.root);
    w.app.install(|_| {});
    let err = w.app.error.clone().expect("an error");
    assert_eq!(w.app.step, Step::Install);
    assert!(!w.app.done);
    assert!(
        err.contains("exists")
            && err.contains("install --fresh")
            && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(!err.contains(PW));
    assert!(screen(&w.app).contains("exists"), "the error is shown");
    assert_eq!(snapshot(&w.root), before, "everything was undone");
    assert_eq!(
        w.app.secrets.admin_password.as_str(),
        PW,
        "kept for a retry"
    );
    assert_eq!(w.app.secrets.recovery_codes.len(), 10);

    // Back is still open; the operator moves the old data away and retries.
    next_back(&mut w.app, Step::Firewall);
    next(&mut w.app, Step::Install);
    std::fs::remove_dir_all(w.root.join(plan::ADMIN_DATA_DIR.trim_start_matches('/'))).expect("rm");
    assert_eq!(press(&mut w.app, KeyCode::Char('i')), Action::Install);
    w.app.install(|_| {});
    assert_eq!(w.app.step, Step::Health, "{:?}", w.app.error);
    w.fake.only_reads();
}

#[test]
fn something_in_the_way_of_a_file_is_left_alone_and_the_rest_undone() {
    // A directory where the gateway's unit goes: it cannot be kept for
    // undoing, so it is neither replaced nor removed.
    let mut w = wizard_on("in-the-way", false, |root| {
        std::fs::create_dir_all(root.join(plan::UNIT_GATEWAY.trim_start_matches('/')))
            .expect("dir");
    });
    let s = Script {
        mode: Mode::Headless,
        ..PANEL_HOST_ACME
    };
    drive_to(&mut w.app, s, Step::Install);
    let before = snapshot(&w.root);
    w.app.install(|_| {});
    let err = w.app.error.clone().expect("an error");
    assert!(err.contains(plan::UNIT_GATEWAY), "{err}");
    assert!(
        err.contains("Everything the installer changed was undone"),
        "{err}"
    );
    assert_eq!(snapshot(&w.root), before);
}

#[tokio::test]
async fn a_service_that_does_not_start_is_undone_with_its_account() {
    // `live` on a temporary root with recorded commands: accounts and
    // services are "created" through the recorder only.
    let root = tmp("live-rollback");
    let fake = Fake {
        ok: vec![
            ("useradd ", ""),
            // The new account's user id, read after creating it.
            ("id -u -- ", "991\n"),
            ("chown ", ""),
            ("systemctl daemon-reload", ""),
            ("systemctl disable --now ", ""),
            ("userdel ", ""),
        ],
        ..Fake::default()
    };
    let host = Host {
        root: root.clone(),
        runner: Box::new(fake.clone()),
        live: true,
    };
    let b = bundle();
    let a = Answers {
        mode: Mode::Headless,
        hostname: "gw1".into(),
        ..Answers::default()
    };
    let err = apply::install(
        &host,
        &a,
        &Secrets::default(),
        &b,
        &unverified(),
        &Live,
        &mut |_| {},
    )
    .await
    .expect_err("the service does not start");
    assert!(
        err.contains("systemctl enable --now ployrix-gateway.service"),
        "{err}"
    );
    assert!(
        err.contains("Everything the installer changed was undone"),
        "{err}"
    );
    assert!(snapshot(&root).is_empty(), "{:?}", snapshot(&root).keys());
    let calls = fake.calls();
    let at = |c: &str| {
        calls
            .iter()
            .position(|x| x.starts_with(c))
            .unwrap_or_else(|| panic!("{c} did not run: {calls:#?}"))
    };
    let created = at("useradd ");
    assert!(calls[created].ends_with(plan::USER_GATEWAY));
    let start = at("systemctl enable --now ployrix-gateway.service");
    let disable = at("systemctl disable --now ployrix-gateway.service");
    let removed = at("userdel ployrix-gateway");
    assert!(
        created < start && start < disable && disable < removed,
        "{calls:#?}"
    );
    assert!(
        calls.iter().all(|c| !c.contains("ployrix-gw-admin")),
        "headless: no panel account"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&b);
}

// ---- Editing, scrolling, buttons and the live installation ----

fn screen_at(app: &App, w: u16, h: u16) -> (String, ratatui::buffer::Buffer) {
    let backend = ratatui::backend::TestBackend::new(w, h);
    let mut t = ratatui::Terminal::new(backend).expect("terminal");
    t.draw(|f| app.draw(f)).expect("draw");
    let buf = t.backend().buffer().clone();
    let text = buf
        .content()
        .chunks(usize::from(w))
        .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    (text, buf)
}

/// Where `needle` starts on screen (column, row).
fn find_text(text: &str, needle: &str) -> Option<(u16, u16)> {
    text.lines().enumerate().find_map(|(y, l)| {
        l.find(needle).map(|b| {
            (
                u16::try_from(l[..b].chars().count()).expect("x"),
                u16::try_from(y).expect("y"),
            )
        })
    })
}

fn press_at(app: &mut App, x: u16, y: u16) -> Action {
    app.mouse(crossterm::event::MouseEvent {
        kind: crossterm::event::MouseEventKind::Down(crossterm::event::MouseButton::Left),
        column: x,
        row: y,
        modifiers: KeyModifiers::NONE,
    })
}

fn with(app: &mut App, code: KeyCode, m: KeyModifiers) {
    app.key(KeyEvent::new(code, m));
}

#[test]
fn a_field_edits_at_its_cursor_by_grapheme_and_word() {
    let mut w = wizard("cursor");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Hostname);
    assert_eq!(app.fields[0].value.as_str(), "node-from-etc");
    assert!(
        app.fields[0].all_selected(),
        "entered with its value selected"
    );
    // Typing replaces the selected value.
    typed(app, "gw-ğ1");
    assert_eq!(app.fields[0].value.as_str(), "gw-ğ1");
    // ← moves over the whole ğ; text goes in at the cursor.
    press(app, KeyCode::Left);
    press(app, KeyCode::Left);
    typed(app, "x");
    assert_eq!(app.fields[0].value.as_str(), "gw-xğ1");
    press(app, KeyCode::Delete);
    assert_eq!(app.fields[0].value.as_str(), "gw-x1");
    press(app, KeyCode::Home);
    typed(app, "a");
    assert_eq!(app.fields[0].value.as_str(), "agw-x1");
    with(app, KeyCode::Char('e'), KeyModifiers::CONTROL);
    with(app, KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert_eq!(
        app.fields[0].value.as_str(),
        "agw-",
        "Ctrl+W deletes the word before"
    );
    with(app, KeyCode::Char('a'), KeyModifiers::CONTROL);
    with(app, KeyCode::Char('k'), KeyModifiers::CONTROL);
    assert_eq!(app.fields[0].value.as_str(), "");
    // A paste goes in at the cursor too.
    typed(app, "gw1");
    press(app, KeyCode::Left);
    app.paste("-a");
    assert_eq!(app.fields[0].value.as_str(), "gw-a1");
    // The cursor shows on screen as a reversed cell at its place.
    let (text, buf) = screen_at(app, 120, 40);
    let (x, y) = find_text(&text, "gw-a1").expect("value on screen");
    let cell = &buf[(x + 4, y)];
    assert_eq!(cell.symbol(), "1");
    assert!(
        cell.modifier.contains(Modifier::REVERSED),
        "the cursor is on the 1"
    );
    // A click on the value puts the cursor where it lands.
    assert_eq!(press_at(app, x + 1, y), Action::None);
    typed(app, "z");
    assert_eq!(app.fields[0].value.as_str(), "gzw-a1");
}

#[test]
fn a_secret_field_moves_its_cursor_without_showing_the_text() {
    let mut w = wizard("secret-cursor");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Password);
    app.paste("correct horse battery");
    press(app, KeyCode::Home);
    typed(app, "x");
    assert_eq!(app.secrets.admin_password.as_str(), "");
    assert_eq!(app.fields[0].value.as_str(), "xcorrect horse battery");
    let (text, _) = screen_at(app, 120, 40);
    assert!(!text.contains("correct"), "masked");
    assert!(text.contains(&"•".repeat(22)), "one dot per character");
}

#[test]
fn a_short_terminal_scrolls_to_the_focused_field_and_says_there_is_more() {
    let mut w = wizard("scroll");
    let s = Script {
        smtp: true,
        ..PANEL_HOST_ACME
    };
    let app = &mut w.app;
    // Two-factor where the QR code does not fit at all: the key and the
    // code's field.
    drive_to(app, s, Step::Totp);
    let (text, _) = screen_at(app, 80, 20);
    assert!(text.contains("Code from your authenticator app"), "{text}");
    assert!(text.contains("Key: "), "{text}");
    assert!(text.contains("and this one is 80×20"), "{text}");
    // Tall enough for all of it.
    let (tall, _) = screen_at(app, 120, 34);
    for part in ["▀", "Key: ", "Code from your authenticator app"] {
        assert!(tall.contains(part), "{part}:\n{tall}");
    }
    assert!(!tall.contains("type the key below") && !tall.contains("Tab shows"));
    // Email settings at 80×20: six fields do not fit; Tab to the last one
    // scrolls it into view and the bottom row says there is more above.
    drive_to(app, s, Step::Smtp);
    press(app, KeyCode::Right);
    let (top, _) = screen_at(app, 80, 20);
    assert!(top.contains("▼ more below"), "{top}");
    for _ in 0..5 {
        press(app, KeyCode::Tab);
        screen_at(app, 80, 20);
    }
    let (end, _) = screen_at(app, 80, 20);
    assert!(
        end.contains(app.fields[5].label),
        "last field in view:\n{end}"
    );
    assert!(end.contains("▲ more above"), "{end}");
    // PgUp goes back up.
    press(app, KeyCode::PageUp);
    press(app, KeyCode::PageUp);
    let (again, _) = screen_at(app, 80, 20);
    assert!(again.contains("▼ more below"), "{again}");
}

#[test]
fn a_terminal_too_small_says_so_instead_of_drawing_a_broken_step() {
    let w = wizard("small");
    let (text, _) = screen_at(&w.app, 40, 10);
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("needs at least 50×16"), "{text}");
    assert!(flat.contains("nothing has changed"), "{text}");
}

#[test]
fn the_footer_buttons_press_their_keys() {
    let mut w = wizard("buttons");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Mode);
    let (text, _) = screen_at(app, 120, 40);
    let (x, y) = find_text(&text, " Next ").expect("Next button");
    assert_eq!(press_at(app, x + 1, y), Action::None);
    assert_eq!(app.step, Step::Dirs, "Next went on");
    let (text, _) = screen_at(app, 120, 40);
    let (x, y) = find_text(&text, " Back ").expect("Back button");
    press_at(app, x + 1, y);
    assert_eq!(app.step, Step::Mode, "Back went back");
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    let (text, _) = screen_at(app, 120, 40);
    let (x, y) = find_text(&text, " Install ").expect("Install button");
    assert_eq!(press_at(app, x + 1, y), Action::Install);
    // Steps without fields name no field keys.
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    for step in [Step::Firewall, Step::Dirs] {
        let mut w = wizard("hints");
        drive_to(&mut w.app, PANEL_HOST_ACME, step);
        let (text, _) = screen_at(&w.app, 120, 40);
        assert!(!text.contains("field"), "{step:?} names fields:\n{text}");
        assert!(text.contains("Enter next"), "{step:?}");
    }
}

#[test]
fn the_install_step_says_what_runs_as_root_before_anything_changes() {
    let mut w = wizard("as-root");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    let (text, _) = screen_at(app, 160, 60);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for want in [
        "Run as root, the installer will:",
        "create the system accounts ployrix-gateway and ployrix-gw-admin",
        "the services run as them,",
        "/usr/local/bin/ployrix-gateway",
        "ployrix-gateway.service and ployrix-gateway-admin.service",
        "leave the firewall, DNS and every other service as they are",
        "Nothing has changed yet.",
    ] {
        assert!(text.contains(want), "lacks {want:?}:\n{text}");
    }
    // A long summary value wraps under itself, not under the labels.
    let (narrow, _) = screen_at(app, 80, 60);
    let at = narrow
        .lines()
        .position(|l| l.contains("Management"))
        .expect("management row");
    let next = narrow.lines().nth(at + 1).expect("its continuation");
    assert!(
        next.starts_with(&" ".repeat(2 + 2 + 15)),
        "continuation indented under the value: {next:?}"
    );
}

#[test]
fn while_installing_keys_only_get_a_note_and_a_failure_keeps_the_secrets() {
    let mut w = wizard("live");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    let password = app.secrets.admin_password.as_str().to_owned();
    let job = app.begin_install();
    assert!(app.installing);
    assert!(
        app.secrets.admin_password.is_empty(),
        "the secrets went with the job"
    );
    assert_eq!(
        ctrl(app, 'c'),
        Action::None,
        "Ctrl+C does not stop it halfway"
    );
    assert_eq!(press(app, KeyCode::Esc), Action::None);
    assert_eq!(app.step, Step::Install);
    assert!(
        app.note
            .as_deref()
            .unwrap_or("")
            .contains("cannot be stopped halfway")
    );
    app.log.push("WARNING: unverified".into());
    app.log.push("Checking the release".into());
    let (text, _) = screen_at(app, 120, 40);
    assert!(text.contains("Installing ("), "{text}");
    assert!(text.contains("› Checking the release"), "{text}");
    assert!(!text.contains(" Back "), "no buttons while it runs");
    // A failure: the message's lines on their own rows, the secrets back
    // for another try.
    app.end_install(
        Err("the bundle is missing\nNothing was changed.".into()),
        job,
    );
    assert!(!app.installing);
    assert_eq!(app.secrets.admin_password.as_str(), password);
    let (text, _) = screen_at(app, 120, 40);
    assert!(
        text.lines()
            .any(|l| l.trim_end().ends_with("✗ the bundle is missing")),
        "{text}"
    );
    assert!(
        text.lines().any(|l| l.trim() == "Nothing was changed."),
        "{text}"
    );
    assert!(text.contains("press i to try again"), "{text}");
    assert!(
        text.contains("✗ Checking the release"),
        "the step it stopped at:\n{text}"
    );
    assert!(text.contains("! WARNING: unverified"), "{text}");
}

/// A failure that could not be undone altogether, as [`apply::install`]
/// words it.
const LEFT_CHANGED: &str = "the admin panel answers on 127.0.0.1:9443, but the gateway does not route to it: after 30 s, it does not route to any target of the panel yet (its health check has not passed the panel); https://admin.example.com answers 503 until it does (journalctl -u ployrix-gateway -u ployrix-gateway-admin says why)\nUndoing failed for: /etc/ployrix-gateway/gateway.json: Permission denied (os error 13)";

#[test]
fn a_failure_that_left_changes_is_not_called_undone() {
    let mut w = wizard("not-undone");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    let job = app.begin_install();
    app.log.push("Starting the gateway".into());
    app.end_install(Err(LEFT_CHANGED.into()), job);
    let (text, _) = screen_at(app, 120, 40);
    assert!(text.contains("Undoing failed for"), "{text}");
    assert!(!text.contains("Every change was undone"), "{text}");
    assert!(text.contains("press i to try again"), "{text}");
}

#[test]
fn a_long_installation_error_is_shown_to_its_end() {
    let mut w = wizard("long-error");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    let job = app.begin_install();
    app.log.push("Starting the gateway".into());
    app.end_install(Err(LEFT_CHANGED.into()), job);
    for (width, height) in [(80, 24), (80, 40), (100, 40), (120, 40)] {
        let (text, _) = screen_at(app, width, height);
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains("says why)"), "{width}x{height}:\n{text}");
        assert!(words.contains("(os error 13)"), "{width}x{height}:\n{text}");
        // What to do next is in view beside it.
        assert!(
            words.contains("press i to try again"),
            "{width}x{height}:\n{text}"
        );
    }
    // Where there is no room for all of it, each line of the message still
    // begins, and a sign says that it goes on.
    let (text, _) = screen_at(app, 50, 16);
    assert!(text.contains("Undoing failed for"), "{text}");
    assert!(text.contains('…'), "{text}");
}

#[test]
fn the_step_that_runs_is_in_view_on_a_usual_terminal() {
    let mut w = wizard("progress");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Install);
    let job = app.begin_install();
    for i in 0..12 {
        app.log.push(format!("Doing the step number {i}"));
    }
    for (width, height) in [(80, 24), (60, 20)] {
        let (text, _) = screen_at(app, width, height);
        assert!(text.contains("Doing the step number 11"), "{text}");
    }
    app.end_install(Err("it stopped".into()), job);
    let (text, _) = screen_at(app, 80, 24);
    assert!(text.contains("✗ Doing the step number 11"), "{text}");
    assert!(text.contains("press i to try again"), "{text}");
    // The rest is above.
    assert!(text.contains("▲ more above"), "{text}");
    for _ in 0..3 {
        press(app, KeyCode::PageUp);
        screen_at(app, 80, 24);
    }
    assert!(screen_at(app, 80, 24).0.contains("Ready to install:"));
}

#[test]
fn a_wrong_code_shows_its_error_and_not_the_qr_code_alone() {
    let mut w = wizard("qr-error");
    let app = &mut w.app;
    drive_to(app, PANEL_HOST_ACME, Step::Totp);
    for h in [33, 34, 35] {
        app.error = None;
        let (before, _) = screen_at(app, 120, h);
        assert!(
            before.contains('▀') && before.contains("Key: "),
            "{h}:\n{before}"
        );
        set(app, 0, "12345");
        refused(app, "does not match");
        let (after, _) = screen_at(app, 120, h);
        assert!(after.contains("does not match"), "{h}:\n{after}");
        assert!(after.contains("Code from your"), "{h}:\n{after}");
        // The code still stands beside it, or the key that brings it back
        // is named.
        assert!(
            after.contains('▀') || after.contains("Tab shows the QR code"),
            "{h}:\n{after}"
        );
        press(app, KeyCode::Tab);
        let (again, _) = screen_at(app, 120, h);
        assert!(again.contains('▀'), "{h}:\n{again}");
    }
}
