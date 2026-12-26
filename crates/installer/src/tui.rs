//! The interactive installer: nineteen steps in a terminal UI. Passwords
//! are masked and pasted text (password managers) is accepted; nothing
//! typed is logged. Nothing changes on the system before the
//! "Service installation" step, which runs the same transaction as the
//! unattended install.

use crate::apply::{self, Live, Secrets};
use crate::brand::{self, BAD, OK, WARN};
use crate::checks::{self, Check, Level, Place};
use crate::plan::{self, Answers, Mode, Tls};
use crate::ports;
use crate::sys::Host;
use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ployrix_gateway_admin::web::mail;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use zeroize::Zeroizing;

use crate::manage::{input, wrap};
use crate::terminal_input;

pub const STEPS: [&str; 19] = [
    "System requirements",
    "Port conflicts",
    "Installation mode",
    "Earlier installation",
    "Installation directories",
    "Gateway hostname",
    "Admin panel address",
    "TLS certificate",
    "Administrator email",
    "Administrator password",
    "Confirm password",
    "Two-factor authentication",
    "Recovery codes",
    "Email (SMTP)",
    "Static site uploads",
    "Firewall and network",
    "Service installation",
    "Health checks",
    "Summary",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    System = 0,
    Ports,
    Mode,
    /// Data a plain uninstall kept: keep its accounts, or start fresh.
    Kept,
    Dirs,
    Hostname,
    Panel,
    Tls,
    Email,
    Password,
    Confirm,
    Totp,
    Codes,
    Smtp,
    Sites,
    Firewall,
    Install,
    Health,
    Summary,
}

const ORDER: [Step; 19] = [
    Step::System,
    Step::Ports,
    Step::Mode,
    Step::Kept,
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
    Step::Health,
    Step::Summary,
];

/// Where an installation puts files, as the "Installation directories"
/// step lists them (a trailing `*` matches any name with that prefix).
pub const LOCATIONS: [(&str, &str); 11] = [
    (plan::BIN_GATEWAY, "gateway binary"),
    (plan::BIN_ADMIN, "admin panel binary (panel mode)"),
    (
        plan::BIN_INSTALLER,
        "this installer, for panel updates (panel mode)",
    ),
    (
        plan::CONFIG_DIR,
        "configuration, admin token (root only), install record",
    ),
    (
        plan::STATE_DIR,
        "certificates, last known good configuration",
    ),
    (plan::LOG_DIR, "the log of requests"),
    (
        plan::ADMIN_DATA_DIR,
        "accounts, sessions, history, audit log (panel mode)",
    ),
    (
        plan::GEOIP_DIR,
        "country databases the panel downloads (panel mode)",
    ),
    (
        plan::HOST_STATE_DIR,
        "root's status of panel requests (panel mode)",
    ),
    (
        plan::SITES_DIR,
        "static sites uploaded in the panel (only if turned on)",
    ),
    ("/etc/systemd/system/ployrix-gateway*", "services"),
];

/// One text field.
#[derive(Default)]
pub struct Field {
    pub label: &'static str,
    pub value: Zeroizing<String>,
    pub masked: bool,
    /// The cursor, a byte offset on a grapheme boundary. `None`: the field
    /// was just entered and its whole value is selected, so typing
    /// replaces it, as in any text field.
    pub cursor: Option<usize>,
}

/// The most characters a field takes. More than any check allows: what is
/// too long is refused there, where a password that was cut to fit would be
/// taken and known to nobody.
const FIELD_MAX: usize = 4096;

impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Field({})", self.label)
    }
}

impl Field {
    fn new(label: &'static str, value: &str) -> Self {
        Self {
            label,
            value: Zeroizing::new(value.to_owned()),
            masked: false,
            cursor: None,
        }
    }
    fn secret(label: &'static str) -> Self {
        Self {
            label,
            value: Zeroizing::new(String::new()),
            masked: true,
            cursor: None,
        }
    }

    /// Room for `extra` more bytes. The buffer never grows in place: a
    /// larger one is allocated and the old one dropped, which wipes it
    /// (`String` would otherwise move the text and free the old copy
    /// unwiped).
    fn reserve(&mut self, extra: usize) {
        let need = self.value.len() + extra;
        if need > self.value.capacity() {
            let mut grown = Zeroizing::new(String::with_capacity(need.max(64).next_power_of_two()));
            grown.push_str(&self.value);
            self.value = grown;
        }
    }

    /// Appends text at the end, whatever the cursor.
    #[cfg(test)]
    fn push_str(&mut self, text: &str) {
        self.reserve(text.len());
        self.value.push_str(text);
    }

    /// Where the cursor is (the end while the value is selected).
    pub fn at(&self) -> usize {
        self.cursor
            .map_or(self.value.len(), |c| c.min(self.value.len()))
    }

    /// Whether the whole value is selected (just entered, not empty).
    pub fn all_selected(&self) -> bool {
        self.cursor.is_none() && !self.value.is_empty()
    }

    /// Typed or pasted text at the cursor; it replaces a selected value.
    /// Control characters are kept, so the step's check refuses them
    /// instead of a pasted password silently changing. Characters go in one at a time into a
    /// buffer with room for them, so no copy of a secret is left in a
    /// temporary string or a freed allocation.
    pub fn type_text(&mut self, text: &str) {
        if self.all_selected() {
            self.value.clear();
        }
        let mut at = input::clamp(&self.value, self.at());
        let room = FIELD_MAX.saturating_sub(self.value.chars().count());
        for c in text.chars().take(room) {
            self.reserve(c.len_utf8());
            self.value.insert(at, c);
            at += c.len_utf8();
        }
        // A combining mark joins the character before it.
        self.cursor = Some(input::clamp(&self.value, at));
    }

    /// A cursor movement or deletion. On a selected value a deletion
    /// removes all of it and a movement keeps it, leaving the cursor at
    /// its start or end.
    pub fn edit(&mut self, e: input::Edit) {
        use input::Edit as E;
        if self.all_selected() {
            self.cursor = Some(match e {
                E::Backspace | E::Delete | E::CutToStart | E::CutWord => {
                    self.value.clear();
                    0
                }
                E::Left | E::WordLeft | E::Home => 0,
                E::Right | E::WordRight | E::End | E::CutToEnd => self.value.len(),
            });
            return;
        }
        let mut at = self.at();
        input::apply(&mut self.value, &mut at, e);
        self.cursor = Some(at);
    }

    #[cfg(test)]
    fn shown(&self) -> String {
        if self.masked {
            "•".repeat(self.value.chars().count())
        } else {
            self.value.to_string()
        }
    }
}

/// What the event loop should do after a key.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Install,
}

/// The whole wizard's state (secrets wiped on drop).
pub struct App {
    pub host: Host,
    pub bundle: PathBuf,
    /// How the bundle is verified before it is installed; the default
    /// trusts nothing (no key, no flag: the install is refused).
    pub trust: apply::Trust,
    pub step: Step,
    pub answers: Answers,
    pub secrets: Secrets,
    pub fields: Vec<Field>,
    pub focus: usize,
    /// Choice in list steps (mode, TLS kind, SMTP on/off, security).
    pub choice: usize,
    pub checks: Vec<Check>,
    /// The ports another program has, and those chosen instead.
    ports: ports::Choice,
    pub error: Option<String>,
    pub log: Vec<String>,
    pub done: bool,
    /// Confirmations the operator gave by a key (terms, codes saved).
    pub ticked: bool,
    totp: Option<(String, String)>,
    /// A plain uninstall kept the panel's data ([`apply::reuses_kept_admin_data`]).
    kept_found: bool,
    /// What the kept data holds, or why it cannot be reused (read when the
    /// "Earlier installation" step is entered).
    kept: Option<Result<apply::KeptAccounts, String>>,
    /// Start fresh instead of keeping the kept accounts (`install --fresh`).
    pub fresh: bool,
    /// End the kept sessions and revoke the kept API tokens (on unless the
    /// operator unticks it).
    pub revoke: bool,
    /// What `ssh` takes to come here again ([`crate::reach::login`]).
    pub login: Option<String>,
    /// Where the last frame drew what a click can pick.
    hits: RefCell<Hits>,
    /// The first row of the step's text shown (long steps scroll).
    scroll: Cell<usize>,
    /// Bring the focused field into view at the next frame.
    follow: Cell<bool>,
    /// The size the step's text is drawn in (columns, rows).
    room: Cell<(u16, u16)>,
    /// The size of the whole window.
    window: Cell<(u16, u16)>,
    /// The QR code may take the whole window, where there is no room for it
    /// beside the step's text: from entering the step until a key.
    qr_whole: bool,
    /// The last frame was that QR code.
    qr_shown: Cell<bool>,
    /// The installation is running (its progress is in `log`).
    pub installing: bool,
    /// When it started, for the elapsed time.
    started: Option<std::time::Instant>,
    /// A note for the operator that is not an error (a key that does
    /// nothing during the installation).
    pub note: Option<String>,
}

/// What a click on the step's body picks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hit {
    Choice(usize),
    Field(usize),
    /// A field's value line: a click there also places the cursor.
    Value(usize),
    /// The step's checkbox (terms, codes saved).
    Tick,
}

#[derive(Default)]
struct Hits {
    steps: Vec<(Rect, Step)>,
    body: Vec<(Rect, Hit)>,
    /// The footer's buttons and the key each presses.
    buttons: Vec<(Rect, KeyCode)>,
    /// Where field values start and how many cells they show.
    value_x: u16,
    value_cols: usize,
    /// Rows of the step's text and how many fit, at the size last drawn.
    body_rows: usize,
    body_height: usize,
}

fn inside(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

/// A step's text, with the lines a click can pick tagged.
#[derive(Default)]
struct Body {
    lines: Vec<(Line<'static>, Option<Hit>)>,
}

impl Body {
    fn push(&mut self, l: Line<'static>) {
        self.lines.push((l, None));
    }

    fn extend(&mut self, ls: impl IntoIterator<Item = Line<'static>>) {
        self.lines.extend(ls.into_iter().map(|l| (l, None)));
    }

    fn tagged(&mut self, ls: impl IntoIterator<Item = (Line<'static>, Option<Hit>)>) {
        self.lines.extend(ls);
    }

    /// The lines as rows of at most `width` cells: long lines break at a
    /// space, so every row (and what a click on it picks) is known before
    /// drawing.
    fn rows(&self, width: usize) -> Vec<(Line<'static>, Option<Hit>)> {
        let broken = self.lines.iter().flat_map(|(line, hit)| {
            // Continuation rows go on under the line's last part: an
            // option's text, a check's detail, a checkbox's words; a line
            // of one part under its own indent.
            let hang = match line.spans.split_last() {
                Some((only, [])) => only.content.len() - only.content.trim_start_matches(' ').len(),
                Some((_, rest)) => rest.iter().map(Span::width).sum(),
                None => 0,
            };
            let rows = wrap::rows(line, width, hang);
            rows.into_iter().map(|row| (row, *hit))
        });
        broken.collect()
    }
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "App({:?})", self.step)
    }
}

fn hostname(host: &Host) -> String {
    std::fs::read_to_string(host.path("/etc/hostname"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

impl App {
    pub fn new(host: Host, bundle: PathBuf) -> Self {
        let mut app = Self {
            bundle,
            trust: apply::Trust::default(),
            step: Step::System,
            answers: Answers {
                hostname: hostname(&host),
                ..Answers::default()
            },
            host,
            secrets: Secrets::default(),
            fields: Vec::new(),
            focus: 0,
            choice: 0,
            checks: Vec::new(),
            ports: ports::Choice::default(),
            error: None,
            log: Vec::new(),
            done: false,
            ticked: false,
            totp: None,
            kept_found: false,
            kept: None,
            fresh: false,
            revoke: true,
            login: None,
            hits: RefCell::default(),
            scroll: Cell::new(0),
            follow: Cell::new(true),
            room: Cell::new((80, 20)),
            window: Cell::new((80, 24)),
            qr_whole: false,
            qr_shown: Cell::new(false),
            installing: false,
            started: None,
            note: None,
        };
        // A record that cannot be believed shows on the kept-data step,
        // where only "Start fresh" goes on.
        app.kept_found = apply::reuses_kept_admin_data(&app.host).unwrap_or(true);
        app.enter();
        app
    }

    /// The web panel and its owner account (panel mode).
    fn panel(&self) -> bool {
        self.answers.mode == Mode::Panel
    }

    /// The order of the installation modes on the mode step.
    const MODES: [Mode; 4] = [Mode::Panel, Mode::Terminal, Mode::Headless, Mode::Platform];

    /// The kept accounts are reused: no owner is asked for.
    pub fn keeping(&self) -> bool {
        self.applies(Step::Kept) && !self.fresh
    }

    /// Where the kept configuration listens, when it is reused.
    fn kept_places(&self) -> &[Place] {
        match &self.kept {
            Some(Ok(k)) if self.keeping() => &k.listens,
            _ => &[],
        }
    }

    /// The ports that clients come to after this installation.
    fn public_ports(&self) -> Vec<u16> {
        ports::public(&self.answers, self.kept_places())
    }

    /// Those of them for UDP.
    fn public_udp(&self) -> Vec<u16> {
        ports::public_udp(self.kept_places())
    }

    /// Steps this installation goes through.
    fn applies(&self, s: Step) -> bool {
        match s {
            Step::Kept => self.answers.mode.has_api() && self.kept_found,
            Step::Email
            | Step::Password
            | Step::Confirm
            | Step::Totp
            | Step::Codes
            | Step::Smtp => self.panel() && !self.keeping(),
            // Kept panel data is served as it was reached: its exposure
            // is taken from the uninstall's record, not asked again.
            Step::Panel => self.panel() && !self.keeping(),
            Step::Sites => self.panel(),
            Step::Tls => self.panel() && !self.keeping() && self.answers.panel_host.is_some(),
            _ => true,
        }
    }

    fn index(&self) -> usize {
        ORDER.iter().position(|s| *s == self.step).unwrap_or(0)
    }

    /// Prepares the current step's fields and checks.
    fn enter(&mut self) {
        self.error = None;
        self.note = None;
        self.scroll.set(0);
        self.follow.set(true);
        self.focus = 0;
        self.ticked = false;
        self.qr_whole = true;
        self.fields.clear();
        let a = &self.answers;
        match self.step {
            Step::System => self.checks = checks::system(&self.host),
            Step::Ports => {
                let (list, asked) = self.ports.look(&self.host, a);
                self.checks = list;
                let field = |(label, port): (_, u16)| Field::new(label, &port.to_string());
                self.fields = asked.into_iter().map(field).collect();
            }
            Step::Mode => self.choice = Self::MODES.iter().position(|m| *m == a.mode).unwrap_or(0),
            Step::Kept => {
                self.choice = usize::from(self.fresh);
                self.kept = Some(self.kept_summary());
            }
            Step::Hostname => self.fields = vec![Field::new("Server name", &a.hostname)],
            Step::Panel => {
                self.fields = vec![
                    Field::new(
                        "Panel hostname (empty: loopback only, reach it over SSH)",
                        a.panel_host.as_deref().unwrap_or(""),
                    ),
                    Field::new("Local port of the panel process", &a.panel_port.to_string()),
                ]
            }
            Step::Tls => {
                let (email, cert, key) = match &a.tls {
                    Some(Tls::Acme { email, .. }) => (email.clone(), String::new(), String::new()),
                    Some(Tls::Files { cert, key }) => (String::new(), cert.clone(), key.clone()),
                    None => (a.admin_email.clone(), String::new(), String::new()),
                };
                self.choice = usize::from(matches!(a.tls, Some(Tls::Files { .. })));
                self.fields = vec![
                    Field::new("Let's Encrypt contact email", &email),
                    Field::new("Certificate file (PEM, full chain)", &cert),
                    Field::new("Private key file (PEM)", &key),
                ];
            }
            Step::Email => self.fields = vec![Field::new("Administrator email", &a.admin_email)],
            Step::Password => {
                self.fields = vec![Field::secret(
                    "Password (12+ characters; a passphrase is best)",
                )]
            }
            Step::Confirm => self.fields = vec![Field::secret("Password again")],
            Step::Totp => {
                // One secret for the whole run (an app may have scanned it
                // already); the link is drawn again for the current email,
                // which the operator may have changed by going back.
                if self.secrets.totp_secret.is_none() {
                    match ployrix_security::totp::new_secret() {
                        Ok(s) => self.secrets.totp_secret = Some(Zeroizing::new(s.to_vec())),
                        Err(e) => self.error = Some(e.to_string()),
                    }
                }
                self.totp = self.secrets.totp_secret.as_ref().map(|s| {
                    (
                        ployrix_security::totp::otpauth_uri_short(
                            "Ployrix Gateway",
                            &a.admin_email,
                            s,
                        ),
                        ployrix_security::totp::base32(s),
                    )
                });
                self.fields = vec![Field::new("Code from your authenticator app", "")];
            }
            Step::Codes => {
                if self.secrets.recovery_codes.is_empty() {
                    for _ in 0..ployrix_gateway_admin::accounts::RECOVERY_CODES {
                        match ployrix_security::totp::recovery_code() {
                            Ok(c) => self.secrets.recovery_codes.push(Zeroizing::new(c)),
                            Err(e) => self.error = Some(e.to_string()),
                        }
                    }
                }
            }
            Step::Smtp => {
                let s = a.smtp.clone();
                self.choice = usize::from(s.is_some());
                let s = s.unwrap_or(mail::Settings {
                    host: String::new(),
                    port: 587,
                    security: "starttls".into(),
                    username: String::new(),
                    password: None,
                    from: String::new(),
                });
                self.fields = vec![
                    Field::new("SMTP host", &s.host),
                    Field::new("Port", &s.port.to_string()),
                    Field::new("Security (tls, starttls, none)", &s.security),
                    Field::new("User name", &s.username),
                    // Kept (masked) when the operator comes back to this
                    // step, so passing it again does not drop the password.
                    Field {
                        value: self.secrets.smtp_password.clone().unwrap_or_default(),
                        ..Field::secret("Password (empty: none)")
                    },
                    Field::new("Sender address", &s.from),
                ];
            }
            Step::Sites => self.choice = usize::from(a.site_uploads),
            Step::Firewall => {
                self.checks =
                    checks::firewall(&self.host, &self.public_ports(), &self.public_udp());
                self.checks
                    .extend(checks::ca_store(&self.host, self.answers.uses_acme()));
            }
            Step::Dirs | Step::Install | Step::Health | Step::Summary => {}
        }
    }

    fn go(&mut self, forward: bool) {
        let mut i = self.index();
        loop {
            if forward {
                if i + 1 >= ORDER.len() {
                    return;
                }
                i += 1;
            } else {
                if i == 0 {
                    return;
                }
                i -= 1;
            }
            if self.applies(ORDER[i]) {
                break;
            }
        }
        // Never go back past the installation.
        if !forward && self.done {
            return;
        }
        self.step = ORDER[i];
        self.enter();
    }

    fn value(&self, i: usize) -> String {
        self.fields
            .get(i)
            .map(|f| f.value.trim().to_owned())
            .unwrap_or_default()
    }

    /// Takes the step's input into the answers; an error keeps the step.
    fn commit(&mut self) -> Result<(), String> {
        match self.step {
            Step::System => {
                if self.host.exists(plan::MANIFEST) {
                    return Err(ports::INSTALLED_ALREADY.into());
                }
                if self.host.live && checks::blocking(&self.checks) {
                    return Err(
                        "fix the failed checks first (or quit with Esc on the first step)".into(),
                    );
                }
            }
            Step::Ports => {
                let typed: Vec<String> = (0..self.fields.len()).map(|i| self.value(i)).collect();
                self.ports.take(&self.host, &typed, &mut self.answers)?;
            }
            Step::Mode => {
                self.answers.mode = Self::MODES[self.choice.min(Self::MODES.len() - 1)];
                if self.answers.mode == Mode::Platform {
                    return Err("A gateway managed by Ployrix is installed by the Ployrix agent: in the Ployrix dashboard open Servers → Add server and run the command it shows on this machine. This installer does not change anything for that mode.".into());
                }
            }
            Step::Kept => {
                if self.choice == 0 {
                    match &self.kept {
                        Some(Err(e)) => {
                            return Err(format!(
                                "{e}. Choose \"Start fresh\", or quit and look at the data first"
                            ));
                        }
                        Some(Ok(k)) => {
                            // The answers name an owner (the default
                            // contact for Let's Encrypt); no account is
                            // made for it.
                            if self.answers.admin_email.is_empty()
                                && let Some(o) = k.owners.first()
                            {
                                self.answers.admin_email = o.clone();
                            }
                            // The panel is served as it was reached, and
                            // the gateway where its configuration is now.
                            let mut as_it_was = self.answers.clone();
                            if let Some(e) = &k.exposure {
                                e.apply_to(&mut as_it_was);
                            }
                            ports::free_for_the_kept(
                                &self.host,
                                &ports::in_use(&as_it_was, &k.listens),
                                "choose \"Start fresh\"",
                            )?;
                            self.answers = as_it_was;
                        }
                        None => {}
                    }
                    self.fresh = false;
                } else {
                    self.fresh = true;
                    self.ports.put_back(&mut self.answers);
                }
            }
            Step::Hostname => {
                let v = self.value(0);
                // The same rule the installation checks again: a name it
                // would refuse at the last step is refused here.
                if !plan::valid_node_name(&v) {
                    return Err("give this server a name (letters, digits, dots, dashes)".into());
                }
                self.answers.hostname = v;
            }
            Step::Panel => {
                let h = self.value(0).to_ascii_lowercase();
                if !h.is_empty() && !plan::valid_host(&h) {
                    return Err(format!("{h} is not a host name"));
                }
                self.answers.panel_host = (!h.is_empty()).then_some(h);
                let port = self
                    .value(1)
                    .parse()
                    .ok()
                    .filter(|p| *p > 1023)
                    .ok_or("the local port must be 1024–65535")?;
                if self.answers.public_ports().contains(&port) {
                    return Err(format!(
                        "port {port} is the gateway's: the panel's process needs another"
                    ));
                }
                if port != self.answers.panel_port {
                    self.ports.panel_at(port);
                }
                self.answers.panel_port = port;
                if self.answers.panel_host.is_none() {
                    self.answers.tls = None;
                }
            }
            Step::Tls => {
                self.answers.tls = Some(if self.choice == 0 {
                    let email = self.value(0);
                    if !email.contains('@') {
                        return Err("Let's Encrypt needs a contact email".into());
                    }
                    if !self.ticked {
                        return Err("press Ctrl+T to accept Let's Encrypt's terms of service (https://letsencrypt.org/repository/)".into());
                    }
                    Tls::Acme {
                        email,
                        staging: false,
                        agreed_to_terms: true,
                    }
                } else {
                    let (cert, key) = (self.value(1), self.value(2));
                    for p in [&cert, &key] {
                        if !p.starts_with('/') || !std::path::Path::new(p).is_file() {
                            return Err(format!(
                                "{p:?}: give the absolute path of an existing file"
                            ));
                        }
                    }
                    Tls::Files { cert, key }
                });
            }
            Step::Email => {
                let v = self.value(0);
                if !v.contains('@') || v.contains(char::is_whitespace) {
                    return Err("give an email address".into());
                }
                self.answers.admin_email = v;
            }
            Step::Password => {
                let pw = self
                    .fields
                    .first()
                    .map(|f| f.value.clone())
                    .unwrap_or_default();
                if let Some(p) = ployrix_gateway_admin::accounts::password_problem(
                    &pw,
                    &self.answers.admin_email,
                ) {
                    return Err(p.into());
                }
                self.secrets.admin_password = pw;
            }
            Step::Confirm => {
                let same = self.fields.first().is_some_and(|f| {
                    ployrix_security::constant_time_eq(
                        f.value.as_bytes(),
                        self.secrets.admin_password.as_bytes(),
                    )
                });
                if !same {
                    return Err("the passwords differ".into());
                }
            }
            Step::Totp => {
                let code = self.value(0);
                let ok = self
                    .secrets
                    .totp_secret
                    .as_ref()
                    .and_then(|s| {
                        ployrix_security::totp::verify(
                            s,
                            &code,
                            ployrix_gateway_admin::store::now(),
                        )
                    })
                    .is_some();
                if !ok {
                    return Err("that code does not match; check the time on your phone and try the next code".into());
                }
            }
            Step::Codes => {
                if !self.ticked {
                    return Err("press s once you have saved the codes somewhere safe".into());
                }
            }
            Step::Smtp => {
                if self.choice == 0 {
                    self.answers.smtp = None;
                    self.secrets.smtp_password = None;
                } else {
                    let s = mail::Settings {
                        host: self.value(0),
                        port: self
                            .value(1)
                            .parse()
                            .map_err(|_| "the SMTP port is a number")?,
                        security: self.value(2),
                        username: self.value(3),
                        password: None,
                        from: self.value(5),
                    };
                    s.check()?;
                    let pw = self
                        .fields
                        .get(4)
                        .map(|f| f.value.clone())
                        .unwrap_or_default();
                    self.secrets.smtp_password = (!pw.is_empty()).then_some(pw);
                    self.answers.smtp = Some(s);
                }
            }
            Step::Sites => self.answers.site_uploads = self.choice == 1,
            Step::Install => {
                if !self.done {
                    return Err("press i to install".into());
                }
            }
            Step::Dirs | Step::Firewall | Step::Health | Step::Summary => {}
        }
        Ok(())
    }

    fn choices(&self) -> usize {
        match self.step {
            Step::Mode => Self::MODES.len(),
            Step::Kept | Step::Tls | Step::Smtp | Step::Sites => 2,
            _ => 0,
        }
    }

    pub fn key(&mut self, k: KeyEvent) -> Action {
        if k.kind != KeyEventKind::Press {
            return Action::None;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if self.installing {
            // Stopping halfway would leave a half-installed server; a
            // failure undoes its changes on its own.
            self.note = Some(self.running());
            return Action::None;
        }
        if ctrl && k.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        self.note = None;
        let alt = k.modifiers.contains(KeyModifiers::ALT);
        // Any key leaves the QR code; the first digit of the code is typed.
        if self.leave_qr() && !matches!(k.code, KeyCode::Char('0'..='9')) {
            return Action::None;
        }
        let editing = self.field_mut().is_some_and(|f| f.cursor.is_some());
        match k.code {
            // The code may need the rows an earlier refusal takes.
            KeyCode::Tab if self.step == Step::Totp => {
                self.qr_whole = true;
                self.error = None;
            }
            KeyCode::Esc => {
                if self.step == Step::System || self.step == Step::Summary {
                    return Action::Quit;
                }
                if !self.done {
                    self.go(false);
                }
            }
            KeyCode::Enter => {
                if self.step == Step::Summary {
                    return Action::Quit;
                }
                if self.focus + 1 < self.active_fields() {
                    self.move_focus(self.focus + 1);
                    return Action::None;
                }
                match self.commit() {
                    Ok(()) => self.go(true),
                    Err(e) => self.error = Some(e),
                }
            }
            KeyCode::PageDown => self.scroll_by(true, self.page()),
            KeyCode::PageUp => self.scroll_by(false, self.page()),
            KeyCode::Tab | KeyCode::Down if !self.fields.is_empty() && self.active_fields() > 0 => {
                self.move_focus((self.focus + 1) % self.active_fields().max(1));
            }
            KeyCode::BackTab | KeyCode::Up
                if !self.fields.is_empty() && self.active_fields() > 0 =>
            {
                let n = self.active_fields().max(1);
                self.move_focus((self.focus + n - 1) % n);
            }
            // In a field being edited the arrows move the cursor; on a
            // field just entered (its value selected) or empty, and on
            // steps without fields, they change the choice.
            KeyCode::Left | KeyCode::Right if self.choices() > 0 && !editing => {
                let n = self.choices();
                self.choice = if k.code == KeyCode::Right {
                    (self.choice + 1) % n
                } else {
                    (self.choice + n - 1) % n
                };
                self.focus = 0;
                self.error = None;
            }
            KeyCode::Up | KeyCode::Down if self.choices() > 0 => {
                let n = self.choices();
                self.choice = if k.code == KeyCode::Down {
                    (self.choice + 1) % n
                } else {
                    (self.choice + n - 1) % n
                };
            }
            KeyCode::Down | KeyCode::Char('j') if self.field_mut().is_none() => {
                self.scroll_by(true, 1);
            }
            KeyCode::Up | KeyCode::Char('k') if self.field_mut().is_none() => {
                self.scroll_by(false, 1);
            }
            code if self.field_mut().is_some() && Self::field_edit(code, ctrl, alt).is_some() => {
                if let (Some(e), Some(f)) = (Self::field_edit(code, ctrl, alt), self.field_mut()) {
                    f.edit(e);
                }
            }
            KeyCode::Char(c) if ctrl => {
                if c == 't' && self.step == Step::Tls && self.choice == 0 {
                    self.ticked = !self.ticked;
                }
            }
            KeyCode::Char(c) if !alt => {
                if let Some(f) = self.field_mut() {
                    f.type_text(c.encode_utf8(&mut [0; 4]));
                } else {
                    match (self.step, c) {
                        (Step::Install, 'i') if !self.done => return Action::Install,
                        (Step::Codes, 's') => self.ticked = true,
                        (Step::Kept, 'r') if self.choice == 0 => self.revoke = !self.revoke,
                        (Step::System | Step::Summary, 'q') => return Action::Quit,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        Action::None
    }

    /// Whether the window showed only the QR code; it does not any more.
    fn leave_qr(&mut self) -> bool {
        let shown = self.qr_shown.replace(false);
        if shown {
            self.qr_whole = false;
        }
        shown
    }

    /// The editing a key does in a field: the same keys as in
    /// `ployrix-gateway manage` and a shell's line editor.
    fn field_edit(code: KeyCode, ctrl: bool, alt: bool) -> Option<input::Edit> {
        use input::Edit as E;
        Some(match code {
            KeyCode::Left if ctrl || alt => E::WordLeft,
            KeyCode::Right if ctrl || alt => E::WordRight,
            KeyCode::Left => E::Left,
            KeyCode::Right => E::Right,
            KeyCode::Home => E::Home,
            KeyCode::End => E::End,
            KeyCode::Backspace if ctrl || alt => E::CutWord,
            KeyCode::Backspace => E::Backspace,
            KeyCode::Delete => E::Delete,
            KeyCode::Char('a') if ctrl => E::Home,
            KeyCode::Char('e') if ctrl => E::End,
            KeyCode::Char('u') if ctrl => E::CutToStart,
            KeyCode::Char('k') if ctrl => E::CutToEnd,
            KeyCode::Char('w') if ctrl => E::CutWord,
            KeyCode::Char('b') if alt => E::WordLeft,
            KeyCode::Char('f') if alt => E::WordRight,
            _ => return None,
        })
    }

    /// Focuses field `i` (of the ones in use), its value selected.
    fn move_focus(&mut self, i: usize) {
        self.focus = i;
        if let Some(f) = self.field_mut() {
            f.cursor = None;
        }
        self.follow.set(true);
    }

    /// Rows a page moves: the step's text height less one.
    fn page(&self) -> usize {
        self.hits.borrow().body_height.saturating_sub(1).max(1)
    }

    /// Scrolls the step's text; the next frame keeps it in range.
    fn scroll_by(&mut self, down: bool, n: usize) {
        let max = {
            let h = self.hits.borrow();
            h.body_rows.saturating_sub(h.body_height)
        };
        let at = self.scroll.get();
        self.scroll.set(if down {
            at.saturating_add(n).min(max)
        } else {
            at.saturating_sub(n)
        });
        self.follow.set(false);
    }

    /// Mouse reporting stops text selection, so it is off while the step
    /// shows something to copy (the two-factor key, recovery codes, the
    /// commands of the summary).
    pub fn wants_mouse(&self) -> bool {
        !matches!(self.step, Step::Totp | Step::Codes | Step::Summary)
    }

    /// A click on a finished step goes back to it; on an option, a field or
    /// the step's checkbox, picks it; on a footer button, presses its key.
    /// The wheel moves between options, or scrolls a long step.
    pub fn mouse(&mut self, m: MouseEvent) -> Action {
        if self.installing {
            return Action::None;
        }
        let overflows = {
            let h = self.hits.borrow();
            h.body_rows > h.body_height
        };
        match m.kind {
            MouseEventKind::ScrollDown | MouseEventKind::ScrollUp
                if self.choices() > 0 && !overflows =>
            {
                let n = self.choices();
                self.choice = if m.kind == MouseEventKind::ScrollDown {
                    (self.choice + 1).min(n - 1)
                } else {
                    self.choice.saturating_sub(1)
                };
                self.focus = 0;
                self.error = None;
            }
            MouseEventKind::ScrollDown => self.scroll_by(true, 3),
            MouseEventKind::ScrollUp => self.scroll_by(false, 3),
            MouseEventKind::Down(MouseButton::Left) => {
                let (step, hit, button, (vx, cols)) = {
                    let h = self.hits.borrow();
                    (
                        h.steps
                            .iter()
                            .find(|(r, _)| inside(*r, m.column, m.row))
                            .map(|(_, s)| *s),
                        h.body
                            .iter()
                            .find(|(r, _)| inside(*r, m.column, m.row))
                            .map(|(_, h)| *h),
                        h.buttons
                            .iter()
                            .find(|(r, _)| inside(*r, m.column, m.row))
                            .map(|(_, k)| *k),
                        (h.value_x, h.value_cols),
                    )
                };
                if let Some(code) = button {
                    return self.key(KeyEvent::new(code, KeyModifiers::NONE));
                }
                if let Some(target) = step {
                    self.back_to(target);
                }
                match hit {
                    Some(Hit::Choice(i)) if i < self.choices() => {
                        if self.choice != i {
                            self.choice = i;
                            self.focus = 0;
                            self.error = None;
                        }
                    }
                    Some(Hit::Field(i) | Hit::Value(i)) => {
                        // The field's place among the ones this choice uses.
                        let first = match (self.step, self.choice) {
                            (Step::Tls, 1) => 1,
                            _ => 0,
                        };
                        if i >= first && i - first < self.active_fields() {
                            let again = self.focus == i - first;
                            if !again {
                                self.move_focus(i - first);
                            }
                            // On the value: the cursor goes where it lands.
                            if matches!(hit, Some(Hit::Value(_)))
                                && let Some(f) = self.field_mut()
                            {
                                let col = usize::from(m.column.saturating_sub(vx));
                                let at = input::at_column(&f.value, f.at(), cols, col);
                                f.cursor = Some(at);
                            }
                        }
                    }
                    Some(Hit::Tick) => match self.step {
                        Step::Tls if self.choice == 0 => self.ticked = !self.ticked,
                        Step::Codes => self.ticked = true,
                        Step::Kept if self.choice == 0 => self.revoke = !self.revoke,
                        _ => {}
                    },
                    _ => {}
                }
            }
            _ => {}
        }
        Action::None
    }

    /// Goes back to an earlier step this installation takes, as `Esc` would
    /// one by one; never past the installation.
    fn back_to(&mut self, target: Step) {
        let Some(t) = ORDER.iter().position(|s| *s == target) else {
            return;
        };
        if self.done || t >= self.index() || !self.applies(target) {
            return;
        }
        while self.index() > t {
            let before = self.step;
            self.go(false);
            if self.step == before {
                return;
            }
        }
    }

    /// Pasted text (password managers) goes into the focused field, at
    /// the cursor (in place of a selected value); line breaks left out.
    pub fn paste(&mut self, text: &str) {
        if self.installing {
            return;
        }
        self.leave_qr();
        if let Some(f) = self.field_mut() {
            f.type_text(text.trim_end_matches(['\r', '\n']));
        }
    }

    /// Fields the current choice uses (TLS: email, or the two paths; SMTP:
    /// none when off).
    fn active_fields(&self) -> usize {
        match (self.step, self.choice) {
            (Step::Tls, 0) => 1,
            (Step::Tls, _) => 2,
            (Step::Smtp, 0) => 0,
            _ => self.fields.len(),
        }
    }

    fn field_index(&self) -> Option<usize> {
        if self.focus >= self.active_fields() {
            return None;
        }
        Some(match (self.step, self.choice) {
            (Step::Tls, 1) => self.focus + 1,
            _ => self.focus,
        })
    }

    fn field_mut(&mut self) -> Option<&mut Field> {
        let i = self.field_index()?;
        self.fields.get_mut(i)
    }

    /// Runs the installation (the "Service installation" step) here, then
    /// calls `redraw` once. The terminal runs it on a thread of its own
    /// instead and draws the progress as it comes ([`run`]).
    pub fn install(&mut self, mut redraw: impl FnMut(&App) + Send) {
        let job = self.begin_install();
        let mut lines: Vec<String> = Vec::new();
        let result = {
            let mut progress = |s: &str| lines.push(s.to_owned());
            run_job(&self.host, &self.trust, &job, &mut progress)
        };
        self.log = lines;
        self.end_install(result, job);
        redraw(self);
    }

    /// Takes what the installation needs, its secrets included.
    pub fn begin_install(&mut self) -> Job {
        self.installing = true;
        self.started = Some(std::time::Instant::now());
        self.error = None;
        self.log.clear();
        Job {
            answers: self.answers.clone(),
            secrets: std::mem::take(&mut self.secrets),
            bundle: self.bundle.clone(),
            reinstall: apply::Reinstall {
                kept: if self.applies(Step::Kept) && self.fresh {
                    apply::Kept::Fresh
                } else {
                    apply::Kept::Reuse
                },
                keep_accounts: self.keeping(),
                revoke_sessions: self.keeping() && self.revoke,
            },
        }
    }

    /// The installation's outcome: on success the next step; on failure
    /// the error, with the secrets back for another try.
    pub fn end_install(&mut self, result: Result<plan::Manifest, String>, job: Job) {
        self.installing = false;
        self.note = None;
        match result {
            Ok(_) => {
                self.done = true;
                // Recovery codes were shown; the rest is no longer needed.
                drop(job);
                self.go(true);
            }
            Err(e) => {
                self.secrets = job.secrets;
                self.error = Some(e);
                // The step it stopped at and what to do now stand last.
                self.scroll.set(usize::MAX);
            }
        }
    }

    /// What a failure takes back, said before the installation starts and
    /// while it runs. The kept panel data is opened by the new release and
    /// its sessions are ended for good, so that is not promised.
    fn undone(&self) -> &'static str {
        if self.keeping() {
            "every change is undone, but not what was done to the kept panel data"
        } else {
            "every change is undone"
        }
    }

    /// What a key gets while the installation runs.
    fn running(&self) -> String {
        format!(
            "the installation is running and cannot be stopped halfway; if a step fails, {}",
            self.undone()
        )
    }

    /// [`apply::kept_accounts`] for the answers so far, on a thread of its
    /// own (the wizard has no runtime, and a caller may have one).
    fn kept_summary(&self) -> Result<apply::KeptAccounts, String> {
        let (host, a) = (&self.host, self.answers.clone());
        std::thread::scope(|sc| {
            sc.spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?
                    .block_on(apply::kept_accounts(host, &a))
            })
            .join()
        })
        .map_err(|_| "the kept data could not be checked".to_owned())?
        .and_then(|k| k.ok_or_else(|| "no panel data of an earlier installation is reused".into()))
    }

    // ---- Drawing ----

    /// This installation's steps up to and including the current one,
    /// and all of them.
    fn progress(&self) -> (usize, usize) {
        let taken: Vec<Step> = ORDER.iter().copied().filter(|s| self.applies(*s)).collect();
        let at = taken
            .iter()
            .position(|s| *s == self.step)
            .map_or(1, |i| i + 1);
        (at, taken.len())
    }

    pub fn draw(&self, f: &mut Frame) {
        brand::paint(f, f.area());
        *self.hits.borrow_mut() = Hits::default();
        let area = f.area();
        if area.width < MIN_W || area.height < MIN_H {
            let text = vec![
                Line::styled(
                    "Ployrix Gateway installer",
                    Style::new().add_modifier(Modifier::BOLD),
                ),
                Line::raw(""),
                Line::raw(format!(
                    "This terminal is {}×{}; the installer needs at least {MIN_W}×{MIN_H}.",
                    area.width, area.height
                )),
                Line::raw("Make the window larger; nothing has changed."),
                Line::raw(if self.installing {
                    "The installation goes on meanwhile."
                } else {
                    "Ctrl+C quits."
                }),
            ];
            f.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
            brand::finish(f);
            return;
        }
        let [content, foot] =
            Layout::vertical([Constraint::Min(5), Constraint::Length(1)]).areas(f.area());
        // The steps get a sidebar when the terminal leaves room for the
        // step's text beside it; the title still says how far along.
        let side_w = if content.width >= 100 { 32 } else { 0 };
        let [side, main] =
            Layout::horizontal([Constraint::Length(side_w), Constraint::Min(40)]).areas(content);
        if side_w > 0 {
            self.draw_steps(f, side);
        }
        let main = main.inner(Margin::new(2, 1));
        // The error or note gets the rows it needs, a blank one above it;
        // the step's text keeps three.
        let room = usize::from(main.height).saturating_sub(3 + 3 + 1).max(1);
        let said = self.said(usize::from(main.width), room);
        let said_h = u16::try_from(said.len()).unwrap_or(u16::MAX);
        let [title, bar, _, body, _, under] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(said_h.min(1)),
            Constraint::Length(said_h),
        ])
        .areas(main);
        let (at, total) = self.progress();
        let name = STEPS[self.index()];
        let count = format!("Step {at} of {total}");
        let gap =
            usize::from(title.width).saturating_sub(name.chars().count() + count.chars().count());
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    name,
                    Style::new().fg(brand::FG).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" ".repeat(gap)),
                Span::styled(count, Style::new().fg(brand::MUTED)),
            ])),
            title,
        );
        // How far along: brand orange over the bar's grey.
        let w = usize::from(bar.width);
        let filled = (w * at).checked_div(total).unwrap_or(0);
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("━".repeat(filled), Style::new().fg(brand::BRAND)),
                Span::styled("━".repeat(w - filled), Style::new().fg(brand::BAR)),
            ])),
            bar,
        );
        self.room.set((body.width, body.height));
        self.window.set((area.width, area.height));
        self.qr_shown.set(false);
        // (Alone in the window it would hide why the code was refused.)
        if self.qr_whole
            && said.is_empty()
            && let Some((qr, QrPlace::Whole)) = self.qr()
        {
            self.qr_shown.set(true);
            *self.hits.borrow_mut() = Hits::default();
            self.draw_qr(f, area, qr);
            return;
        }
        let rows = self.body().rows(usize::from(body.width));
        // A long step scrolls: the last row says where it is.
        let over = rows.len() > usize::from(body.height);
        let (body, more) = if over {
            let [b, m] = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(body);
            (b, m)
        } else {
            (body, Rect::default())
        };
        let height = usize::from(body.height);
        let max = rows.len().saturating_sub(height);
        let mut top = self.scroll.get().min(max);
        if self.follow.get()
            && let Some(i) = self.field_index()
            && let Some(at) = rows.iter().position(|(_, h)| *h == Some(Hit::Value(i)))
        {
            // The focused field's label and value both in view.
            let first = at.saturating_sub(1);
            if first < top {
                top = first;
            } else if at + 1 >= top + height {
                // And the blank row under it, so the last field leaves
                // nothing below.
                top = (at + 2).saturating_sub(height).min(max);
            }
        }
        // No key scrolls meanwhile: the step that runs stays in view.
        if self.installing {
            top = max;
        }
        self.scroll.set(top);
        self.follow.set(false);
        {
            let mut hits = self.hits.borrow_mut();
            hits.body_rows = rows.len();
            hits.body_height = height;
            hits.value_x = body.x.saturating_add(3);
            hits.value_cols = self.value_cols();
            for (n, (_, hit)) in rows.iter().skip(top).take(height).enumerate() {
                let y = body.y.saturating_add(u16::try_from(n).unwrap_or(u16::MAX));
                if let Some(h) = hit {
                    hits.body.push((Rect::new(body.x, y, body.width, 1), *h));
                }
            }
        }
        let shown: Vec<Line> = rows
            .into_iter()
            .skip(top)
            .take(height)
            .map(|(l, _)| l)
            .collect();
        f.render_widget(Paragraph::new(shown), body);
        if over {
            let last = (top + height).min(max + height);
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(
                        if top < max {
                            "▼ more below"
                        } else {
                            "▲ more above"
                        },
                        Style::new().fg(brand::BRAND_INK),
                    ),
                    Span::styled(
                        format!(
                            "  rows {}–{last} of {}{}",
                            top + 1,
                            max + height,
                            if self.installing {
                                ""
                            } else {
                                " · PgUp PgDn or the wheel scroll"
                            }
                        ),
                        Style::new().fg(brand::MUTED),
                    ),
                ])),
                more,
            );
        }
        f.render_widget(Paragraph::new(said), under);
        self.draw_footer(f, foot);
        brand::finish(f);
    }

    /// The error, or else the note, as at most `room` rows of `width`
    /// cells. Where that is not enough, each line of the message keeps its
    /// first row: the last ones say what a failure left changed.
    fn said(&self, width: usize, room: usize) -> Vec<Line<'static>> {
        let (text, mark, colour) = match (&self.error, &self.note) {
            (Some(e), _) => (e, "✗ ", BAD),
            (None, Some(n)) => (n, "", WARN),
            (None, None) => return Vec::new(),
        };
        let hang = mark.chars().count();
        let lines = text.lines().enumerate().map(|(i, part)| {
            let mark = if i == 0 { mark } else { &"  "[..hang] };
            let line = Line::from(vec![
                Span::styled(mark, Style::new().fg(colour).add_modifier(Modifier::BOLD)),
                Span::styled(part.to_owned(), Style::new().fg(colour)),
            ]);
            wrap::rows(&line, width, hang)
        });
        wrap::upto(wrap::share(lines.collect(), room, width), room, width)
    }

    /// The QR code of the two-factor step and where there is room for it.
    fn qr(&self) -> Option<(Vec<Line<'static>>, QrPlace)> {
        let (uri, _) = self.totp.as_ref().filter(|_| self.step == Step::Totp)?;
        let qr = qr_lines(uri);
        let (w, h) = self.window.get();
        // Beside it the step has what to do, the key and the code's field,
        // which must stay on screen.
        let place = if usize::from(self.room.get().1) >= qr.len() + 6 {
            QrPlace::Beside
        } else if usize::from(h) > qr.len() && qr.iter().all(|l| l.width() <= usize::from(w)) {
            QrPlace::Whole
        } else {
            QrPlace::None
        };
        Some((qr, place))
    }

    /// The QR code in the whole window, what to do under it.
    fn draw_qr(&self, f: &mut Frame, area: Rect, qr: Vec<Line<'static>>) {
        let used = u16::try_from(qr.len()).unwrap_or(u16::MAX);
        let [_, code, text, _] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(used),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        f.render_widget(Clear, area);
        brand::paint(f, area);
        f.render_widget(Paragraph::new(qr).centered(), code);
        f.render_widget(
            Paragraph::new("Scan this with your authenticator app, then press Enter").centered(),
            text,
        );
        brand::finish(f);
    }

    /// What the installation does with root's rights, said before it runs.
    fn as_root(&self) -> Vec<Line<'static>> {
        let a = &self.answers;
        let api = a.mode.has_api();
        let mut accounts = vec![plan::USER_GATEWAY];
        let mut bins = vec![plan::BIN_GATEWAY];
        let mut units = vec!["ployrix-gateway.service"];
        let mut dirs = vec![plan::CONFIG_DIR, plan::STATE_DIR, plan::LOG_DIR];
        if api {
            accounts.push(plan::USER_ADMIN);
            bins.push(plan::BIN_ADMIN);
            units.push("ployrix-gateway-admin.service");
            dirs.push(plan::ADMIN_DATA_DIR);
            dirs.push(plan::GEOIP_DIR);
        }
        if a.site_uploads {
            dirs.push(plan::SITES_DIR);
        }
        let mut l = vec![Line::styled(
            "Run as root, the installer will:",
            Style::new().add_modifier(Modifier::BOLD),
        )];
        let item = |t: String| {
            Line::from(vec![
                Span::styled("  • ", Style::new().fg(brand::MUTED)),
                Span::raw(t),
            ])
        };
        l.push(item(format!(
            "create the system accounts {} (no login shell, no home); the services run as them, not as root",
            accounts.join(" and ")
        )));
        l.push(item(format!(
            "copy the verified programs to {}",
            bins.join(" and ")
        )));
        l.push(item(format!("create {}", dirs.join(", "))));
        l.push(item(format!(
            "install and start the systemd units {}, which start again at boot",
            units.join(" and ")
        )));
        l.push(item(
            "leave the firewall, DNS and every other service as they are".to_owned(),
        ));
        l
    }

    /// The keys this step takes, and buttons for Back and the step's next
    /// move that a click presses.
    fn draw_footer(&self, f: &mut Frame, foot: Rect) {
        let has_fields = self.active_fields() > 0;
        let keys: &str = if self.installing && self.keeping() {
            "installing · it cannot be stopped halfway"
        } else if self.installing {
            "installing · it cannot be stopped; a failure undoes every change"
        } else {
            match self.step {
                Step::System => "Enter next · q/Esc quit",
                Step::Summary => "Enter/q exit",
                Step::Install if !self.done => "i install · Esc back · PgUp/PgDn scroll",
                Step::Codes => "s codes saved · Enter next · Esc back",
                Step::Kept if self.choice == 0 => {
                    "←/→ choose · r end sessions and revoke tokens · Enter next · Esc back"
                }
                Step::Tls if self.choice == 0 => {
                    "←/→ kind · Tab field · Ctrl+T accept terms · Enter next · Esc back"
                }
                _ if self.choices() > 0 && has_fields => {
                    "←/→ choose · Tab/↑/↓ field · Enter next · Esc back · once you edit, ←/→ move the cursor"
                }
                _ if self.choices() > 0 => "←/→ or ↑/↓ choose · Enter next · Esc back",
                Step::Totp => "Enter next · Esc back",
                _ if has_fields => {
                    "Enter next · Esc back · Tab/↑/↓ field · ←/→ Home End move · Ctrl+W/U/K delete"
                }
                _ => "Enter next · PgUp/PgDn scroll · Esc back",
            }
        };
        let buttons: Vec<(&str, KeyCode)> = if self.installing {
            Vec::new()
        } else {
            match self.step {
                Step::System => vec![("Quit", KeyCode::Esc), ("Next", KeyCode::Enter)],
                Step::Summary => vec![("Exit", KeyCode::Enter)],
                Step::Install if !self.done => {
                    vec![("Back", KeyCode::Esc), ("Install", KeyCode::Char('i'))]
                }
                _ if self.done => vec![("Next", KeyCode::Enter)],
                _ => vec![("Back", KeyCode::Esc), ("Next", KeyCode::Enter)],
            }
        };
        let labels: Vec<String> = buttons.iter().map(|(l, _)| format!(" {l} ")).collect();
        let used: usize = labels.iter().map(|l| l.chars().count() + 1).sum();
        let name = if foot.width >= 110 {
            " Ployrix Gateway installer "
        } else {
            " Installer "
        };
        let room = usize::from(foot.width).saturating_sub(name.chars().count() + used + 1);
        let keys: String = if keys.chars().count() > room {
            let mut k: String = keys.chars().take(room.saturating_sub(1)).collect();
            k.push('…');
            k
        } else {
            keys.to_owned()
        };
        let gap = room.saturating_sub(keys.chars().count());
        let mut spans = vec![
            Span::styled(name, Style::new().fg(brand::FG).bg(brand::BAR)),
            Span::styled(format!(" {keys}"), Style::new().fg(brand::MUTED)),
            Span::raw(" ".repeat(gap)),
        ];
        let mut x = foot.x.saturating_add(
            u16::try_from(name.chars().count() + 1 + keys.chars().count() + gap)
                .unwrap_or(u16::MAX),
        );
        let mut hits = self.hits.borrow_mut();
        for (i, ((_, code), label)) in buttons.iter().zip(&labels).enumerate() {
            let w = u16::try_from(label.chars().count()).unwrap_or(0);
            let primary = i + 1 == buttons.len();
            spans.push(Span::raw(" "));
            x = x.saturating_add(1);
            spans.push(Span::styled(
                label.clone(),
                if primary {
                    Style::new()
                        .fg(brand::BG)
                        .bg(brand::BRAND)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::new().fg(brand::FG).bg(brand::BAR)
                },
            ));
            hits.buttons.push((Rect::new(x, foot.y, w, 1), *code));
            x = x.saturating_add(w);
        }
        drop(hits);
        f.render_widget(Paragraph::new(Line::from(spans)), foot);
    }

    /// The steps on the sidebar's own ground: finished ones ticked (a click
    /// goes back to them), the current one in brand orange across the
    /// whole row, the ones this installation skips crossed out.
    fn draw_steps(&self, f: &mut Frame, area: Rect) {
        f.render_widget(
            ratatui::widgets::Block::new().style(Style::new().bg(brand::SIDEBAR)),
            area,
        );
        let inner = area.inner(Margin::new(1, 1));
        let mut head: Vec<Line> = if inner.height >= brand::MARK_SIZE.1 + 1 + ORDER.len() as u16 {
            brand::logo("Gateway", Some("installer"))
        } else {
            vec![Line::from(vec![
                Span::styled("● ", Style::new().fg(brand::BRAND)),
                Span::styled("Ployrix", Style::new().add_modifier(Modifier::BOLD)),
                Span::styled(" Gateway installer", Style::new().fg(brand::MUTED)),
            ])]
        };
        head.push(Line::raw(""));
        let [top, list] =
            Layout::vertical([Constraint::Length(head.len() as u16), Constraint::Min(1)])
                .areas(inner);
        f.render_widget(Paragraph::new(head), top);
        let width = usize::from(list.width);
        let mut n = 0;
        let mut lines = Vec::new();
        let mut hits = self.hits.borrow_mut();
        for (i, s) in ORDER.iter().enumerate() {
            let taken = self.applies(*s);
            if taken {
                n += 1;
            }
            let y = list.y.saturating_add(u16::try_from(i).unwrap_or(u16::MAX));
            let line = if *s == self.step {
                let label = format!(" {n:>2}  {}", STEPS[i]);
                Line::from(Span::styled(
                    format!("{label:<width$}"),
                    brand::nav_selected(),
                ))
            } else if !taken {
                Line::from(vec![
                    Span::raw("     "),
                    Span::styled(
                        STEPS[i],
                        Style::new()
                            .fg(brand::FAINT)
                            .add_modifier(Modifier::CROSSED_OUT),
                    ),
                ])
            } else if i < self.index() {
                if !self.done && y < list.y.saturating_add(list.height) {
                    hits.steps.push((Rect::new(area.x, y, area.width, 1), *s));
                }
                Line::from(vec![
                    Span::styled("  ✓  ", Style::new().fg(OK)),
                    Span::styled(STEPS[i], Style::new().fg(brand::MUTED)),
                ])
            } else {
                Line::from(vec![
                    Span::styled(format!(" {n:>2}  "), Style::new().fg(brand::FAINT)),
                    Span::styled(STEPS[i], Style::new().fg(brand::FG)),
                ])
            };
            lines.push(line);
        }
        drop(hits);
        f.render_widget(Paragraph::new(lines), list);
    }

    fn checks_text(&self) -> Vec<Line<'static>> {
        // As wide as the longest name, so details line up.
        let w = self
            .checks
            .iter()
            .map(|c| c.name.chars().count())
            .max()
            .unwrap_or(0)
            .clamp(16, 36);
        self.checks
            .iter()
            .map(|c| {
                let (mark, color) = match c.level {
                    Level::Ok => ("ok  ", OK),
                    Level::Warn => ("warn", WARN),
                    Level::Fail => ("FAIL", BAD),
                };
                Line::from(vec![
                    Span::styled(format!("[{mark}] "), Style::new().fg(color)),
                    Span::styled(
                        format!("{:<w$} ", c.name),
                        Style::new().add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(c.detail.clone()),
                ])
            })
            .collect()
    }

    /// Each field as its label over its value; the focused one's label in
    /// brand orange and its value on the selection grey with a cursor.
    fn fields_text(&self, from: usize, to: usize) -> Vec<(Line<'static>, Option<Hit>)> {
        let cols = self.value_cols();
        let mut out = Vec::new();
        for (i, fld) in self.fields.iter().enumerate().take(to).skip(from) {
            let focused = self.field_index() == Some(i);
            out.push((
                Line::from(vec![
                    Span::styled(
                        if focused { "› " } else { "  " },
                        Style::new().fg(brand::BRAND_INK),
                    ),
                    Span::styled(
                        fld.label.to_string(),
                        if focused {
                            Style::new()
                                .fg(brand::BRAND_INK)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::new().fg(brand::MUTED)
                        },
                    ),
                ]),
                Some(Hit::Field(i)),
            ));
            let at = if focused { fld.at() } else { fld.value.len() };
            let v = input::view(&fld.value, at, cols, fld.masked);
            let ground = if focused {
                brand::SELECTED
            } else {
                brand::STRIPE
            };
            let base = Style::new().fg(brand::FG).bg(ground);
            let mark = |on: bool, c: &'static str| {
                Span::styled(
                    if on { c } else { " " },
                    Style::new().fg(brand::MUTED).bg(ground),
                )
            };
            let mut spans = vec![Span::raw("  "), mark(v.left, "‹")];
            if focused {
                // The cursor is the reversed cell; a selected value is
                // reversed and underlined as a whole.
                let text_style = if fld.all_selected() {
                    base.add_modifier(Modifier::REVERSED | Modifier::UNDERLINED)
                } else {
                    base
                };
                let (before, here, after) = split_at_column(&v.text, v.cursor);
                spans.push(Span::styled(before, text_style));
                let cursor = if here.is_empty() {
                    " ".to_owned()
                } else {
                    here
                };
                spans.push(Span::styled(
                    cursor,
                    base.fg(brand::BRAND).add_modifier(Modifier::REVERSED),
                ));
                spans.push(Span::styled(after, text_style));
            } else {
                spans.push(Span::styled(v.text.clone(), base));
            }
            let used =
                input::width(&v.text) + usize::from(focused && v.cursor >= input::width(&v.text));
            spans.push(Span::styled(" ".repeat(cols.saturating_sub(used)), base));
            spans.push(mark(v.right, "›"));
            out.push((Line::from(spans), Some(Hit::Value(i))));
            out.push((Line::raw(""), None));
        }
        out
    }

    /// How many cells a field's value shows.
    fn value_cols(&self) -> usize {
        usize::from(self.room.get().0)
            .saturating_sub(6)
            .clamp(10, 64)
    }

    /// A checkbox the step asks to tick (terms, codes saved).
    fn tick(on: bool, text: &str) -> (Line<'static>, Option<Hit>) {
        (
            Line::from(vec![
                if on {
                    Span::styled("[x]", Style::new().fg(OK).add_modifier(Modifier::BOLD))
                } else {
                    Span::styled("[ ]", Style::new().fg(brand::FG))
                },
                Span::raw(" "),
                Span::raw(text.to_owned()),
            ]),
            Some(Hit::Tick),
        )
    }

    /// The options, the chosen one with the brand dot; a blank line
    /// between them keeps long ones apart.
    fn radio(&self, options: &[&str]) -> Vec<(Line<'static>, Option<Hit>)> {
        let mut out = Vec::new();
        for (i, o) in options.iter().enumerate() {
            let on = i == self.choice;
            if i > 0 {
                out.push((Line::raw(""), None));
            }
            out.push((
                Line::from(if on {
                    vec![
                        Span::styled("● ", Style::new().fg(brand::BRAND)),
                        Span::styled(
                            (*o).to_owned(),
                            Style::new().fg(brand::FG).add_modifier(Modifier::BOLD),
                        ),
                    ]
                } else {
                    vec![
                        Span::styled("○ ", Style::new().fg(brand::FAINT)),
                        Span::styled((*o).to_owned(), Style::new().fg(brand::MUTED)),
                    ]
                }),
                Some(Hit::Choice(i)),
            ));
        }
        out
    }

    fn body(&self) -> Body {
        let mut l = Body::default();
        match self.step {
            Step::System => {
                l.push(Line::raw(
                    "The installer checks this server before changing anything.",
                ));
                l.push(Line::raw(""));
                l.extend(self.checks_text());
                if self.host.exists(plan::MANIFEST) {
                    l.push(Line::raw(""));
                    l.push(Line::raw("An installation exists. Quit and run one of:"));
                    l.push(Line::raw(
                        "  ployrix-gateway-installer upgrade | repair | uninstall",
                    ));
                    l.push(Line::raw(
                        "Headless mode does not keep that program. There the one line does it:",
                    ));
                    l.push(Line::raw(format!("  {} -s -- repair", apply::ONE_LINE)));
                }
            }
            Step::Ports => {
                l.push(Line::raw(
                    "Ports the gateway and the panel use, and other web servers found:",
                ));
                l.push(Line::raw(""));
                l.extend(self.checks_text());
                if self.ports.any_taken() {
                    l.push(Line::raw(""));
                    l.push(Line::raw("The gateway can run beside that program on another port, and move once the program is gone: the last page says how. Or stop the program now and enter this step again (Esc, Enter)."));
                    l.push(Line::raw(""));
                    l.tagged(self.fields_text(0, self.fields.len()));
                }
            }
            Step::Mode => {
                l.tagged(self.radio(&[
                    "Gateway + Admin Panel — accounts with two-factor sign-in, configuration history",
                    "Gateway + terminal management — no web panel; `sudo ployrix-gateway manage` on this server, with history and audit",
                    "Gateway only (headless) — configured by /etc/ployrix-gateway/gateway.json",
                    "Connect to Ployrix Platform — managed by a Ployrix control plane",
                ]));
            }
            Step::Kept => {
                l.push(Line::raw(format!(
                    "A plain uninstall kept the data of an earlier installation in {}:",
                    plan::ADMIN_DATA_DIR
                )));
                l.push(Line::raw(""));
                match &self.kept {
                    Some(Ok(k)) => {
                        let owners = match (k.owners.is_empty(), k.terminal) {
                            (false, _) => k.owners.join(", "),
                            (true, true) => "none (the terminal account)".to_owned(),
                            (true, false) => "no enabled owner".to_owned(),
                        };
                        l.push(Line::raw(format!("  Owners           {owners}")));
                        l.push(Line::raw(format!("  Other accounts   {}", k.others)));
                        l.push(Line::raw(format!("  API tokens       {} live", k.tokens)));
                        l.push(Line::raw(format!("  Sessions         {} live", k.sessions)));
                        if k.nodes > 0 {
                            l.push(Line::styled(
                                format!(
                                    "  Nodes            {} enrolled; their certificates stay valid (remove a node in the panel to revoke them)",
                                    k.nodes
                                ),
                                Style::new().fg(WARN),
                            ));
                        }
                        let mut as_it_was = self.answers.clone();
                        if let Some(e) = &k.exposure {
                            e.apply_to(&mut as_it_was);
                            l.push(Line::raw(format!(
                                "  Panel            {} (kept: not asked again when you keep the accounts)",
                                e.reached()
                            )));
                        }
                        let places = ports::in_use(&as_it_was, &k.listens);
                        l.push(Line::raw(format!(
                            "  Ports            {}",
                            ports::list(&places)
                        )));
                        for w in &k.warnings {
                            l.push(Line::styled(format!("  {w}"), Style::new().fg(WARN)));
                        }
                    }
                    Some(Err(e)) => {
                        l.push(Line::styled(
                            format!("  It cannot be kept: {e}"),
                            Style::new().fg(BAD),
                        ));
                    }
                    None => {}
                }
                l.push(Line::raw(""));
                l.tagged(self.radio(&[
                    "Keep the existing accounts — no new owner is asked for; sign in with a kept owner",
                    "Start fresh — move the kept data aside to <folder>.old-<time> (nothing is deleted) and create a new owner (install --fresh)",
                ]));
                if self.choice == 0 {
                    l.push(Line::raw(""));
                    l.tagged([Self::tick(
                        self.revoke,
                        "End the kept sessions and revoke the kept API tokens, reset links and node invites (accounts and passwords stay)",
                    )]);
                }
            }
            Step::Dirs => {
                l.push(Line::raw(
                    "Files go to fixed system locations (the services' sandboxing relies on them):",
                ));
                l.push(Line::raw(""));
                for (p, what) in LOCATIONS {
                    l.push(Line::from(vec![
                        Span::styled(
                            format!("  {p:<48}"),
                            Style::new().add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(what),
                    ]));
                }
                l.push(Line::raw(""));
                l.push(Line::raw(
                    "Existing files are kept as they were if the installation fails.",
                ));
            }
            Step::Hostname => {
                l.push(Line::raw(
                    "The name this gateway reports in logs and metrics (node id).",
                ));
                l.push(Line::raw(""));
                l.tagged(self.fields_text(0, 1));
            }
            Step::Panel => {
                l.push(Line::raw(format!("With a hostname, the gateway serves the panel on HTTPS (port {}) for it; point its DNS record at this server. Without one, the panel listens on 127.0.0.1 only.", self.answers.https_port)));
                l.push(Line::raw(""));
                l.tagged(self.fields_text(0, 2));
            }
            Step::Tls => {
                l.tagged(self.radio(&[
                    "Let's Encrypt (automatic, needs port 80 reachable)",
                    "Certificate files I already have",
                ]));
                l.push(Line::raw(""));
                if self.choice == 0 {
                    l.tagged(self.fields_text(0, 1));
                    l.tagged([Self::tick(
                        self.ticked,
                        "I accept the Let's Encrypt Subscriber Agreement (https://letsencrypt.org/repository/)",
                    )]);
                    if self.answers.http_port != 80 {
                        l.push(Line::raw(""));
                        l.push(Line::styled(
                            ports::NO_CERTIFICATE_YET,
                            Style::new().fg(WARN),
                        ));
                    }
                } else {
                    l.tagged(self.fields_text(1, 3));
                }
            }
            Step::Email => {
                l.push(Line::raw("The first owner of the panel. Password resets are sent here if email is set up."));
                l.push(Line::raw(""));
                l.tagged(self.fields_text(0, 1));
            }
            Step::Password | Step::Confirm => {
                l.push(Line::raw("Long passphrases and pasting from a password manager both work. Nothing typed is shown or logged."));
                l.push(Line::raw(""));
                l.tagged(self.fields_text(0, 1));
            }
            Step::Totp => {
                l.push(Line::raw("Scan this with an authenticator app (or type the key), then enter the code it shows."));
                l.push(Line::raw(""));
                if let (Some((qr, place)), Some((_, key))) = (self.qr(), &self.totp) {
                    let hint = |text: String, color| Line::styled(text, Style::new().fg(color));
                    match place {
                        QrPlace::Beside => l.extend(qr),
                        QrPlace::Whole => {
                            l.push(hint(
                                "Tab shows the QR code again.".into(),
                                brand::BRAND_INK,
                            ));
                            l.push(Line::raw(""));
                        }
                        QrPlace::None => {
                            let (w, h) = self.window.get();
                            let wide = qr.iter().map(Line::width).max().unwrap_or(0);
                            l.push(hint(
                                format!(
                                    "The QR code needs a window of {wide}×{} and this one is {w}×{h}: make it larger to scan it, or type the key below into the app.",
                                    qr.len() + 1
                                ),
                                WARN,
                            ));
                            l.push(Line::raw(""));
                        }
                    }
                    l.push(Line::from(vec![
                        Span::raw("Key: "),
                        Span::styled(key.clone(), Style::new().add_modifier(Modifier::BOLD)),
                    ]));
                }
                l.push(Line::raw(""));
                l.tagged(self.fields_text(0, 1));
            }
            Step::Codes => {
                l.push(Line::raw("Recovery codes: each signs in once without your phone. They are shown only now."));
                l.push(Line::raw(""));
                for pair in self.secrets.recovery_codes.chunks(2) {
                    l.push(Line::styled(
                        format!(
                            "    {}    {}",
                            pair[0].as_str(),
                            pair.get(1).map_or("", |c| c.as_str())
                        ),
                        Style::new().add_modifier(Modifier::BOLD),
                    ));
                }
                l.push(Line::raw(""));
                l.tagged([Self::tick(self.ticked, "I saved them")]);
            }
            Step::Smtp => {
                l.tagged(self.radio(&[
                    "No email (reset passwords with the local command)",
                    "Send email through an SMTP server",
                ]));
                l.push(Line::raw(""));
                if self.choice == 1 {
                    l.tagged(self.fields_text(0, 6));
                }
            }
            Step::Sites => {
                l.tagged(self.radio(&[
                    "Off — the panel writes no files the gateway serves",
                    "On — upload static sites in the panel (kept in /srv/ployrix-sites)",
                ]));
                l.push(Line::raw(""));
                l.push(Line::raw(
                    "Uploads let the panel's accounts publish files the gateway serves. Turn them on later with",
                ));
                l.push(Line::raw(
                    "  sudo ployrix-gateway-installer site-uploads --on",
                ));
            }
            Step::Firewall => {
                let ports: Vec<String> = self.public_ports().iter().map(u16::to_string).collect();
                l.push(Line::raw(match ports.split_last() {
                    Some((last, others)) => {
                        let and = if others.is_empty() { "" } else { " and " };
                        format!(
                            "TCP {}{and}{last} must be reachable from clients. The installer never changes the firewall.",
                            others.join(", ")
                        )
                    }
                    None => "The kept configuration listens on this server only: no port has to be reachable from other computers.".to_owned(),
                }));
                let udp: Vec<String> = self.public_udp().iter().map(u16::to_string).collect();
                if !udp.is_empty() {
                    l.push(Line::raw(format!("So must UDP {}.", udp.join(", "))));
                }
                l.push(Line::raw(""));
                l.extend(self.checks_text());
            }
            Step::Install => {
                let a = &self.answers;
                l.push(Line::styled(
                    "Ready to install:",
                    Style::new().add_modifier(Modifier::BOLD),
                ));
                l.push(Line::raw(""));
                l.push(kv("Mode", format!("{:?}", a.mode)));
                l.push(kv("Server name", a.hostname.clone()));
                if self.panel() {
                    l.push(kv("Panel", a.public_url()));
                    if let Some(Some(Ok(k))) = self.keeping().then_some(self.kept.as_ref()) {
                        l.push(kv(
                            "Owner",
                            format!("kept existing accounts: {}", k.describe()),
                        ));
                        l.push(kv(
                            "Sessions",
                            if self.revoke {
                                "ended; API tokens, reset links and node invites revoked"
                            } else {
                                "kept (they still work)"
                            }
                            .to_owned(),
                        ));
                        l.push(kv("Email", "the kept settings".to_owned()));
                    } else {
                        if self.fresh && self.applies(Step::Kept) {
                            l.push(kv(
                                "Kept data",
                                "moved aside to <folder>.old-<time> (start fresh)".to_owned(),
                            ));
                        }
                        l.push(kv("Owner", format!("{} (two-factor on)", a.admin_email)));
                        l.push(kv(
                            "Email",
                            a.smtp.as_ref().map_or("off".to_owned(), |s| s.host.clone()),
                        ));
                    }
                    l.push(kv(
                        "Site uploads",
                        if a.site_uploads {
                            plan::SITES_DIR
                        } else {
                            "off"
                        }
                        .to_owned(),
                    ));
                }
                match a.mode {
                    Mode::Terminal => l.push(kv(
                        "Management",
                        format!(
                            "root's socket {} (no web panel, no port, no token)",
                            plan::ROOT_SOCKET
                        ),
                    )),
                    Mode::Panel => l.push(kv(
                        "Management",
                        format!(
                            "the panel, and root's socket {} (no token)",
                            plan::ROOT_SOCKET
                        ),
                    )),
                    Mode::Headless | Mode::Platform => {}
                }
                l.push(kv(
                    "Ports",
                    ports::list(&ports::in_use(a, self.kept_places())),
                ));
                l.push(Line::raw(""));
                if self.installing || !self.log.is_empty() {
                    let secs = self.started.map_or(0, |t| t.elapsed().as_secs());
                    let spin = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                    let tick =
                        usize::try_from(self.started.map_or(0, |t| t.elapsed().as_millis() / 100))
                            .unwrap_or(0);
                    l.push(Line::from(if self.installing {
                        vec![
                            Span::styled(
                                format!("{} ", spin[tick % spin.len()]),
                                Style::new().fg(brand::BRAND),
                            ),
                            // Why keys do nothing is on the footer.
                            Span::styled(
                                format!("Installing ({secs} s)"),
                                Style::new().add_modifier(Modifier::BOLD),
                            ),
                        ]
                    } else {
                        vec![Span::styled(
                            "The installation stopped:",
                            Style::new().fg(BAD).add_modifier(Modifier::BOLD),
                        )]
                    }));
                    let n = self.log.len();
                    for (i, s) in self.log.iter().enumerate() {
                        let last = i + 1 == n;
                        let mark = if s.starts_with("WARNING") {
                            Span::styled("  ! ", Style::new().fg(WARN))
                        } else if last && self.installing {
                            Span::styled("  › ", Style::new().fg(brand::BRAND))
                        } else if last {
                            // The step it stopped at.
                            Span::styled("  ✗ ", Style::new().fg(BAD))
                        } else {
                            Span::styled("  ✓ ", Style::new().fg(OK))
                        };
                        l.push(Line::from(vec![mark, Span::raw(s.clone())]));
                    }
                    if !self.installing {
                        l.push(Line::raw(""));
                        // (What was undone and what was not is in it.)
                        l.push(Line::raw(
                            "Fix what the message says, then press i to try again.",
                        ));
                    }
                } else {
                    l.extend(self.as_root());
                    l.push(Line::raw(""));
                    l.push(Line::from(vec![
                        Span::styled(
                            "› ",
                            Style::new()
                                .fg(brand::BRAND_INK)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(format!(
                            "Press i to install. Nothing has changed yet. If any step fails, {}.",
                            self.undone()
                        )),
                    ]));
                }
            }
            Step::Health => {
                l.push(Line::raw(
                    "The installation ran these steps; the services answered their health checks:",
                ));
                l.push(Line::raw(""));
                for s in &self.log {
                    l.push(if s.starts_with("WARNING") {
                        Line::from(vec![
                            Span::styled("  ! ", Style::new().fg(WARN)),
                            Span::styled(s.clone(), Style::new().fg(WARN)),
                        ])
                    } else {
                        Line::from(vec![
                            Span::styled("  ✓ ", Style::new().fg(OK)),
                            Span::styled(s.clone(), Style::new().fg(OK)),
                        ])
                    });
                }
            }
            Step::Summary => {
                let a = &self.answers;
                l.push(Line::styled(
                    "Ployrix Gateway is installed.",
                    Style::new().add_modifier(Modifier::BOLD),
                ));
                l.push(Line::raw(""));
                if self.panel() {
                    let kept = self.kept.as_ref().filter(|_| self.keeping());
                    let kept = kept.and_then(|k| k.as_ref().ok());
                    let who = if kept.is_some() {
                        "with a kept owner (passwords and second factors are unchanged)".into()
                    } else {
                        format!("as {}", a.admin_email)
                    };
                    let url = a.public_url();
                    let tunnel = crate::reach::tunnel(a.panel_port, self.login.as_deref());
                    match (&a.panel_host, &self.login) {
                        (Some(_), _) => {
                            l.push(Line::raw(format!("  Open {url} and sign in {who}.")));
                        }
                        // On this server's loopback, and the reader is elsewhere.
                        (None, Some(_)) => {
                            l.push(Line::raw(
                                "  1. On your own computer, run this and leave it open:",
                            ));
                            l.push(Line::styled(
                                format!("     {tunnel}"),
                                Style::new().add_modifier(Modifier::BOLD),
                            ));
                            l.push(Line::raw(format!(
                                "  2. There, open {url} and sign in {who}."
                            )));
                            l.push(Line::raw(""));
                        }
                        (None, None) => {
                            l.push(Line::raw(format!("  Open {url} and sign in {who}.")));
                            l.push(Line::raw(format!(
                                "  From another computer, first run there: {tunnel}"
                            )));
                        }
                    }
                    if let Some(k) = kept {
                        l.push(Line::raw(format!(
                            "  Kept existing accounts: {}{}",
                            k.describe(),
                            if self.revoke {
                                " (sessions ended, tokens revoked)"
                            } else {
                                ""
                            }
                        )));
                    }
                    l.push(Line::raw(
                        "  Or on this server, without the panel: sudo ployrix-gateway manage (no token)",
                    ));
                } else if a.mode == Mode::Terminal {
                    l.push(Line::raw(
                        "  Manage it on this server: sudo ployrix-gateway manage",
                    ));
                    l.push(Line::raw(format!(
                        "  Commands: sudo ployrix-gateway status | config history | route list …  (socket: {})",
                        plan::ROOT_SOCKET
                    )));
                } else {
                    l.push(Line::raw(format!(
                        "  Edit {} and run `systemctl reload ployrix-gateway`.",
                        plan::GATEWAY_CONFIG
                    )));
                }
                l.push(Line::raw(format!("  Status: {}", status_hint(a.mode))));
                if self.panel() {
                    l.push(Line::raw("  Locked out? On this server: ployrix-gateway-admin user reset-password <email>"));
                }
                // (A kept configuration has listeners of its own.)
                let later = ports::afterwards(a);
                if !self.keeping() && !later.is_empty() {
                    l.push(Line::raw(""));
                    l.extend(later.iter().map(|s| Line::raw(format!("  {s}"))));
                }
                l.push(Line::raw(""));
                l.extend(self.checks_text());
            }
        }
        l
    }
}

/// A QR code with half blocks (two modules per character), dark on light.
/// A summary row: the label in its column, the value after it (a long
/// value wraps under itself).
fn kv(label: &str, value: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {label:<15}"), Style::new().fg(brand::MUTED)),
        Span::raw(value),
    ])
}

/// `text` split at display column `col`: what comes before, the
/// character drawn there (empty at the end) and what comes after.
fn split_at_column(text: &str, col: usize) -> (String, String, String) {
    use unicode_segmentation::UnicodeSegmentation;
    let (mut before, mut here, mut after) = (String::new(), String::new(), String::new());
    let mut w = 0;
    for g in text.graphemes(true) {
        if w < col {
            before.push_str(g);
        } else if here.is_empty() && w == col {
            here.push_str(g);
        } else {
            after.push_str(g);
        }
        w += input::width(g);
    }
    (before, here, after)
}

/// Where the two-factor step has room for its QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QrPlace {
    Beside,
    Whole,
    None,
}

fn qr_lines(text: &str) -> Vec<Line<'static>> {
    // (A screen has no dirt that would call for more error correction.)
    let Ok(qr) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Low) else {
        return vec![Line::raw(
            "(the link is too long for a QR code; type the key)",
        )];
    };
    let border = 2;
    let n = qr.size();
    let dark = |x: i32, y: i32| x >= 0 && y >= 0 && x < n && y < n && qr.get_module(x, y);
    let mut out = Vec::new();
    let mut y = -border;
    while y < n + border {
        let mut s = String::new();
        for x in -border..n + border {
            s.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            });
        }
        out.push(Line::styled(s, brand::QR));
        y += 2;
    }
    out
}

/// Runs the wizard in the terminal.
/// What an installation takes from the wizard; its secrets go with it to
/// the thread that installs and come back if it fails.
pub struct Job {
    answers: Answers,
    secrets: Secrets,
    bundle: PathBuf,
    reinstall: apply::Reinstall,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Job(..)")
    }
}

/// The smallest terminal the wizard draws in.
const MIN_W: u16 = 50;
const MIN_H: u16 = 16;

/// The same transaction as the unattended install, on a runtime of its
/// own; `progress` gets each step as it starts.
fn run_job(
    host: &Host,
    trust: &apply::Trust,
    job: &Job,
    progress: apply::Progress<'_>,
) -> Result<plan::Manifest, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(apply::install_with(
            host,
            &job.answers,
            &job.secrets,
            &job.bundle,
            trust,
            &Live,
            progress,
            job.reinstall,
        ))
}

/// Runs the installation on a thread while the terminal draws its
/// progress; keys meanwhile only get a note.
fn install_live(app: &mut App, terminal: &mut ratatui::DefaultTerminal) -> Result<(), String> {
    let job = app.begin_install();
    terminal.draw(|f| app.draw(f)).map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let (result, job) = std::thread::scope(|sc| -> Result<_, String> {
        let (host, trust) = (&app.host, &app.trust);
        let worker = sc.spawn(move || {
            let mut progress = |s: &str| {
                let _ = tx.send(s.to_owned());
            };
            let r = run_job(host, trust, &job, &mut progress);
            (r, job)
        });
        loop {
            while let Ok(line) = rx.try_recv() {
                app.log.push(line);
            }
            // Without its terminal the installation still runs to its end
            // (`join` below); there is only nobody to show it to.
            if terminal.draw(|f| app.draw(f)).is_err() || worker.is_finished() {
                break;
            }
            match terminal_input::poll(std::time::Duration::from_millis(100)) {
                Ok(false) => {}
                Ok(true) => {
                    // `app` is shared with the worker: a key only gets the
                    // note.
                    if let Ok(Event::Key(k)) = terminal_input::read()
                        && k.kind == KeyEventKind::Press
                    {
                        app.note = Some(app.running());
                    }
                }
                Err(_) => break,
            }
        }
        worker
            .join()
            .map_err(|_| "the installation stopped unexpectedly, and what it had changed was not undone; run the installer again".to_owned())
    })?;
    while let Ok(line) = rx.try_recv() {
        app.log.push(line);
    }
    app.end_install(result, job);
    Ok(())
}

pub fn run(host: Host, bundle: PathBuf, trust: apply::Trust) -> Result<(), String> {
    // Before the first question, not after the last one.
    trust.usable()?;
    let mut app = App::new(host, bundle);
    app.login = crate::reach::login();
    app.trust = trust;
    brand::detect_depth();
    let mut terminal = ratatui::init();
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste);
    let mut mouse = false;
    let result = (|| -> Result<(), String> {
        loop {
            if app.wants_mouse() != mouse {
                mouse = app.wants_mouse();
                crate::manage::mouse_capture(mouse);
            }
            terminal.draw(|f| app.draw(f)).map_err(|e| e.to_string())?;
            let action = match terminal_input::read().map_err(|e| e.to_string())? {
                Event::Mouse(m) if m.kind != MouseEventKind::Moved => app.mouse(m),
                Event::Key(k) => app.key(k),
                Event::Paste(t) => {
                    app.paste(&t);
                    Action::None
                }
                _ => Action::None,
            };
            match action {
                Action::Quit => return Ok(()),
                Action::Install => install_live(&mut app, &mut terminal)?,
                Action::None => {}
            }
        }
    })();
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableBracketedPaste);
    crate::manage::restore_terminal();
    result?;
    if app.done {
        println!(
            "Ployrix Gateway is installed. Status: {}",
            status_hint(app.answers.mode)
        );
    }
    Ok(())
}

/// How to see what is installed. Panel and terminal mode keep the installer
/// program in `/usr/local/bin`; the other modes do not, so the service is
/// asked directly, or the installer is fetched again by the one line (or run
/// from the release folder, where there is one).
fn status_hint(mode: Mode) -> String {
    if mode.has_api() {
        "ployrix-gateway-installer status".into()
    } else {
        format!(
            "systemctl status ployrix-gateway, or {} -s -- status (this mode does not keep the \
             installer in PATH; in a release folder: sudo \
             ./ployrix-gateway-installer-linux-$(uname -m) status)",
            crate::apply::ONE_LINE
        )
    }
}

/// The README's pictures of these screens (`scripts/render-readme-images.sh`).
#[cfg(test)]
mod screenshots;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::System;

    #[test]
    fn the_status_hint_matches_where_the_installer_is_kept() {
        assert_eq!(status_hint(Mode::Panel), "ployrix-gateway-installer status");
        assert_eq!(
            status_hint(Mode::Terminal),
            "ployrix-gateway-installer status"
        );
        for m in [Mode::Headless, Mode::Platform] {
            let h = status_hint(m);
            assert!(h.contains("systemctl status ployrix-gateway"), "{h}");
            // The name the program has in a release folder, and the one line
            // for a server that was installed without such a folder.
            assert!(
                h.contains("sudo ./ployrix-gateway-installer-linux-$(uname -m) status"),
                "{h}"
            );
            assert!(h.contains("| sudo sh -s -- status"), "{h}");
            assert!(h.contains("not keep the installer in PATH"), "{h}");
        }
    }

    fn app() -> App {
        let root = std::env::temp_dir().join(format!(
            "pgw-tui-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        // Nothing is written: the wizard only reads under its root.
        App::new(
            Host {
                root,
                runner: Box::new(System),
                live: false,
            },
            PathBuf::from("/nonexistent-bundle"),
        )
    }

    #[test]
    fn long_lines_wrap_at_spaces_under_their_last_part() {
        let mut b = Body::default();
        b.tagged([(
            Line::from(vec![
                Span::raw("[ok  ] "),
                Span::raw("name  "),
                Span::raw("one two three four"),
            ]),
            Some(Hit::Tick),
        )]);
        b.push(Line::raw("  plain words that run on and on"));
        let rows: Vec<(String, Option<Hit>)> = b
            .rows(30)
            .into_iter()
            .map(|(l, h)| (l.spans.iter().map(|s| s.content.as_ref()).collect(), h))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("[ok  ] name  one two three".to_owned(), Some(Hit::Tick)),
                ("             four".to_owned(), Some(Hit::Tick)),
                ("  plain words that run on and".to_owned(), None),
                ("  on".to_owned(), None),
            ]
        );
        // Nothing is lost, whatever the width.
        for w in 1..40 {
            let text: String = b
                .rows(w)
                .iter()
                .flat_map(|(l, _)| l.spans.iter().map(|s| s.content.replace(' ', "")))
                .collect();
            assert_eq!(
                text, "[ok]nameonetwothreefourplainwordsthatrunonandon",
                "width {w}"
            );
        }
    }

    #[test]
    fn every_cell_is_painted_so_the_terminal_theme_cannot_hide_text() {
        let a = app();
        for (w, h) in [(120, 40), (100, 26)] {
            let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
            t.draw(|f| a.draw(f)).unwrap();
            for c in t.backend().buffer().content() {
                assert_ne!(
                    c.bg,
                    ratatui::style::Color::Reset,
                    "{w}x{h}: unpainted cell {c:?}"
                );
                assert_ne!(
                    c.fg,
                    ratatui::style::Color::Reset,
                    "{w}x{h}: unpainted cell {c:?}"
                );
            }
        }
    }

    #[test]
    fn each_mode_goes_through_its_own_steps() {
        let mut a = app();
        let all: Vec<Step> = ORDER.to_vec();
        let only =
            |a: &App| -> Vec<Step> { all.iter().copied().filter(|s| a.applies(*s)).collect() };
        // Panel on loopback: everything but the certificate.
        assert_eq!(
            only(&a),
            all.iter()
                .copied()
                .filter(|s| *s != Step::Tls && *s != Step::Kept)
                .collect::<Vec<_>>()
        );
        a.answers.panel_host = Some("admin.example.com".into());
        assert_eq!(
            only(&a),
            all.iter()
                .copied()
                .filter(|s| *s != Step::Kept)
                .collect::<Vec<_>>()
        );
        for mode in [Mode::Terminal, Mode::Headless, Mode::Platform] {
            a.answers.mode = mode;
            assert_eq!(
                only(&a),
                vec![
                    Step::System,
                    Step::Ports,
                    Step::Mode,
                    Step::Dirs,
                    Step::Hostname,
                    Step::Firewall,
                    Step::Install,
                    Step::Health,
                    Step::Summary
                ],
                "{mode:?}"
            );
        }
        assert_eq!(STEPS.len(), ORDER.len());
        for (i, s) in ORDER.iter().enumerate() {
            assert_eq!(*s as usize, i, "ORDER follows the enum");
        }
    }

    #[test]
    fn the_authenticator_link_follows_a_changed_email_and_keeps_the_secret() {
        let mut a = app();
        a.answers.admin_email = "first@example.com".into();
        a.step = Step::Totp;
        a.enter();
        let secret = a.secrets.totp_secret.clone().expect("secret");
        let (uri, key) = a.totp.clone().expect("link");
        assert_eq!(
            uri,
            ployrix_security::totp::otpauth_uri_short(
                "Ployrix Gateway",
                "first@example.com",
                &secret
            )
        );
        // The operator went back and changed the email.
        a.answers.admin_email = "second@example.com".into();
        a.enter();
        let (uri2, key2) = a.totp.clone().expect("link");
        assert_eq!(a.secrets.totp_secret.as_deref(), Some(&*secret));
        assert_eq!(key2, key);
        assert_eq!(
            uri2,
            ployrix_security::totp::otpauth_uri_short(
                "Ployrix Gateway",
                "second@example.com",
                &secret
            )
        );
    }

    #[test]
    fn with_kept_accounts_the_promise_names_what_is_not_undone() {
        let screen = |a: &App| -> String {
            let mut t =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(220, 50)).unwrap();
            t.draw(|f| a.draw(f)).unwrap();
            let cells = t.backend().buffer().content();
            cells.iter().map(|c| c.symbol()).collect()
        };
        let every = "every change is undone";
        let but = "every change is undone, but not what was done to the kept panel data";
        let mut a = app();
        a.step = Step::Install;
        a.enter();
        let text = screen(&a);
        assert!(text.contains(every) && !text.contains(but), "{text}");
        // The kept accounts are used again: their database is brought up to
        // this release and their sessions are ended, for good.
        a.kept_found = true;
        assert!(a.keeping());
        assert!(screen(&a).contains(but), "{}", screen(&a));
        let job = a.begin_install();
        a.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(
            a.note.as_deref().unwrap_or("").contains(but),
            "{:?}",
            a.note
        );
        assert!(
            !screen(&a).contains("undoes every change"),
            "{}",
            screen(&a)
        );
        drop(job);
        // Started anew, it is moved aside and moved back.
        a.installing = false;
        a.note = None;
        a.fresh = true;
        let text = screen(&a);
        assert!(text.contains(every) && !text.contains(but), "{text}");
    }

    #[test]
    fn secret_fields_grow_into_fresh_buffers_and_never_print_their_value() {
        let mut f = Field::secret("Password");
        f.push_str("p");
        assert!(
            f.value.capacity() >= 64,
            "room for a passphrase from the start"
        );
        let first = f.value.as_ptr();
        f.push_str(&"x".repeat(40));
        assert_eq!(f.value.as_ptr(), first, "no move while it fits");
        f.push_str(&"y".repeat(100));
        assert_eq!(f.value.len(), 141);
        assert!(f.value.starts_with("px") && f.value.ends_with('y'));
        assert_eq!(f.shown(), "•".repeat(141));
        assert_eq!(format!("{f:?}"), "Field(Password)");
        f.push_str("ğ");
        assert_eq!(f.value.chars().count(), 142);
        assert_eq!(f.shown().chars().count(), 142, "one dot per character");
        let plain = Field::new("Server name", "gw1");
        assert_eq!(plain.shown(), "gw1");
    }
}
