//! `ployrix-gateway-installer`: interactive (terminal UI) or unattended
//! installation of a standalone Ployrix Gateway, and upgrade, repair,
//! uninstall and status of one.

use ployrix_gateway_config::without_credentials;
use ployrix_gateway_installer::apply::{self, Live, Secrets};
use ployrix_gateway_installer::plan::{self, Answers, Mode};
use ployrix_gateway_installer::ports;
use ployrix_gateway_installer::sys::Host;
use ployrix_gateway_installer::{checks, reach, tui};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const USAGE: &str = "\
ployrix-gateway-installer — install Ployrix Gateway on this server

USAGE:
  ployrix-gateway-installer                     interactive installer (terminal UI)
  ployrix-gateway-installer install --answers <file.json> [--admin-password-file <file|->]
                                    [--smtp-password-file <file|->] [--fresh]
                                    [--keep-accounts] [--keep-sessions]
                                                unattended install; after a plain uninstall it
                                                reuses the kept data (accounts, configuration)
                                                once it has checked who owns it, and ends the
                                                kept sessions, API tokens, reset links and node
                                                invites; --keep-sessions keeps them working;
                                                --fresh moves that data aside to
                                                <folder>.old-<time> and starts anew;
                                                --keep-accounts keeps the kept accounts even
                                                though --admin-password-file is given (else
                                                refused)
  ployrix-gateway-installer upgrade             replace the binaries with the ones next to the installer
  ployrix-gateway-installer release-key         the release public key built into this installer
  ployrix-gateway-installer repair              rewrite units, restore the token, restart, check
  ployrix-gateway-installer uninstall [--purge] stop and remove (--purge: also accounts and data)
  ployrix-gateway-installer status              what is installed and running
  ployrix-gateway-installer update-source [--url <url> --public-key <base64> | --off]
                                                show or set where signed updates come from
  ployrix-gateway-installer site-uploads [--on | --off]
                                                show, or turn on or off, static site uploads in
                                                the panel (folder /srv/ployrix-sites; off by default)
  ployrix-gateway-installer sources --json <sources>
                                                set route sources (kind none, docker, consul or
                                                nomad; docs/admin/INSTALLER.md); only root turns
                                                on Docker labels (the gateway joins the docker group)
  ployrix-gateway-installer apply-request       carry out the admin panel's pending host request
                                                (run by ployrix-gateway-host.service)
  ployrix-gateway-installer check [--answers <file.json>]
                                                system checks only; with an answers file for
                                                the ports it names

OPTIONS:
  --bundle <dir>    where the release binaries are [the installer's directory]
  --allow-unsigned  install and upgrade: put programs in place WITHOUT verifying them. Only
                    for an installer built without a release key (a developer build); an
                    official installer always verifies and refuses this option
  --allow-downgrade upgrade: accept a release older than the installed one, or one
                    whose version is unknown. Going back to the release before also
                    puts the admin panel's database back as that release left it:
                    what was changed in the panel since then is not in it
  --accept-left-out upgrade: keep a release that lacks a module the stored configuration
                    uses (the AI gateway preview), or that refuses parts of it for safety
                    (trusted_proxies that trust nearly every peer). Those parts stop being
                    served (such routes answer 503, such a listener trusts no proxy);
                    without this option such an upgrade is rolled back.
                    `ployrix-gateway config remove-unavailable` removes them instead

Before anything is placed, install and upgrade verify the release folder: the
signature of manifest.json (manifest.json.sig) with the release key built into
this installer, then every program's SHA-256 against that manifest.

Secrets are read from files or standard input, never from arguments. The
unattended install creates the owner without a second factor: the panel
asks for it at the first sign-in. See docs/admin/INSTALLER.md.";

struct Args {
    cmd: String,
    answers: Option<PathBuf>,
    admin_password: Option<String>,
    smtp_password: Option<String>,
    bundle: Option<PathBuf>,
    root: Option<PathBuf>,
    purge: bool,
    fresh: bool,
    keep_accounts: bool,
    revoke_sessions: bool,
    keep_sessions: bool,
    allow_unsigned: bool,
    accept_left_out: bool,
    allow_downgrade: bool,
    url: Option<String>,
    public_key: Option<String>,
    off: bool,
    on: bool,
    json: Option<String>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        cmd: String::new(),
        answers: None,
        admin_password: None,
        smtp_password: None,
        bundle: None,
        root: None,
        purge: false,
        fresh: false,
        keep_accounts: false,
        revoke_sessions: false,
        keep_sessions: false,
        allow_unsigned: false,
        accept_left_out: false,
        allow_downgrade: false,
        url: None,
        public_key: None,
        off: false,
        on: false,
        json: None,
    };
    let mut it = args.iter().cloned();
    while let Some(x) = it.next() {
        let mut val = |n: &str| it.next().ok_or_else(|| format!("{n} needs a value"));
        match x.as_str() {
            "--answers" => a.answers = Some(PathBuf::from(val(&x)?)),
            "--admin-password-file" => a.admin_password = Some(val(&x)?),
            "--smtp-password-file" => a.smtp_password = Some(val(&x)?),
            "--bundle" => a.bundle = Some(PathBuf::from(val(&x)?)),
            // For packaging tests: work on another root; services and
            // accounts are then not touched.
            "--root" => a.root = Some(PathBuf::from(val(&x)?)),
            "--purge" => a.purge = true,
            "--fresh" => a.fresh = true,
            "--keep-accounts" => a.keep_accounts = true,
            // The default; still accepted for scripts that name it.
            "--revoke-sessions" => a.revoke_sessions = true,
            "--keep-sessions" => a.keep_sessions = true,
            "--allow-unsigned" => a.allow_unsigned = true,
            "--allow-downgrade" => a.allow_downgrade = true,
            "--accept-left-out" => a.accept_left_out = true,
            "--url" => a.url = Some(val(&x)?),
            "--public-key" => a.public_key = Some(val(&x)?),
            "--off" => a.off = true,
            "--on" => a.on = true,
            "--json" => a.json = Some(val(&x)?),
            s if matches!(
                s.split('=').next(),
                Some("--password" | "--admin-password" | "--smtp-password")
            ) =>
            {
                return Err("secrets are never given as arguments: use --admin-password-file / --smtp-password-file (or - for standard input)".into());
            }
            "-h" | "--help" => a.cmd = "help".into(),
            "-V" | "--version" => a.cmd = "version".into(),
            s if s.starts_with('-') => {
                return Err(ployrix_gateway_admin::client::unknown_word(s, |option| {
                    parse(&[option.to_owned()])
                }));
            }
            s if a.cmd.is_empty() => a.cmd = s.to_owned(),
            s => return Err(format!("unexpected argument {}", without_credentials(s))),
        }
    }
    Ok(a)
}

/// A password from a file (`--…-password-file <file>`) or standard input
/// (`-`). Files go through the same checks as API token files: opened
/// without following a symlink (except links inside the file's own
/// directory, as Kubernetes Secret volumes use), regular, at most 4 KiB
/// (larger is refused, never truncated), owned by the effective user (root
/// may read another user's file), mode 600 or 400, no special bits, all
/// checked on the opened descriptor. Standard input is read up to the same
/// limit. Works with systemd credentials
/// (`--admin-password-file "$CREDENTIALS_DIRECTORY/admin"`) and secret
/// files mounted by Docker or Kubernetes with mode 0400 or 0600.
fn secret(source: &str) -> Result<Zeroizing<String>, String> {
    const MAX: u64 = 4096;
    let s = if source == "-" {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .take(MAX + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("standard input: {e}"))?;
        if buf.len() as u64 > MAX {
            return Err(format!("standard input: a password is at most {MAX} bytes"));
        }
        Zeroizing::new(
            std::str::from_utf8(&buf)
                .map_err(|_| "standard input: not UTF-8 text".to_owned())?
                .to_owned(),
        )
    } else {
        ployrix_gateway_admin::client::read_secret_file(
            std::path::Path::new(source),
            "password file",
        )?
    };
    let trimmed = Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned());
    if trimmed.is_empty() {
        return Err(format!("{source}: the password is empty"));
    }
    Ok(trimmed)
}

/// The answers in the file at `path`, as an installation takes them.
fn answers(host: &Host, path: &Path, kept: apply::Kept) -> Result<Answers, String> {
    let named = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let json = std::fs::read(path).map_err(|e| named(&e))?;
    let a = apply::answers_for(host, &json, kept).map_err(|e| named(&e))?;
    for key in a.unknown_keys(&serde_json::from_slice(&json).unwrap_or_default()) {
        eprintln!(
            "… {}: there is no key {key:?}, and it is ignored",
            path.display()
        );
    }
    Ok(a)
}

fn host(args: &Args) -> Host {
    match &args.root {
        Some(r) => Host {
            root: r.clone(),
            runner: Box::new(ployrix_gateway_installer::sys::System),
            live: false,
        },
        None => Host::real(),
    }
}

fn bundle(args: &Args) -> PathBuf {
    args.bundle.clone().unwrap_or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."))
    })
}

/// The folder of the release to upgrade to. No release lies beside the
/// installed program (`ployrix-gateway update` runs that one), so it says
/// what brings one.
fn release_folder(args: &Args, host: &Host) -> Result<PathBuf, String> {
    let dir = bundle(args);
    let real = |p: &Path| std::fs::canonicalize(p).ok();
    let installed = host.path(plan::BIN_INSTALLER);
    let is_installed = real(&dir).is_some() && real(&dir) == installed.parent().and_then(real);
    let manifest = dir.join(ployrix_gateway_admin::release::MANIFEST);
    if args.bundle.is_none() && is_installed && !manifest.exists() {
        return Err(format!(
            "there is no release beside the installed programs. `{}` downloads the latest one, checks its signature and updates this server; with a release folder: --bundle <folder>. Nothing was changed.",
            apply::ONE_LINE
        ));
    }
    Ok(dir)
}

fn print_checks(list: &[checks::Check]) {
    for c in list {
        let mark = match c.level {
            checks::Level::Ok => "ok  ",
            checks::Level::Warn => "warn",
            checks::Level::Fail => "FAIL",
        };
        println!("[{mark}] {:<28} {}", c.name, c.detail);
    }
}

/// Removes this run's private folder ([`apply::remove_scratch`]) when the
/// command is done, however it ends.
struct RemoveScratch(PathBuf);

impl Drop for RemoveScratch {
    fn drop(&mut self) {
        apply::remove_run_dir(&self.0);
    }
}

/// Whether the command changes an installation (`install` apart). Without
/// a value, some only show what is set.
fn changes(a: &Args) -> bool {
    match a.cmd.as_str() {
        "upgrade" | "repair" | "uninstall" | "sources" | "apply-request" => true,
        "update-source" | "site-uploads" => a.on || a.off || a.url.is_some(),
        _ => false,
    }
}

fn run(args: Args) -> Result<(), String> {
    let host = host(&args);
    let _scratch = RemoveScratch(apply::this_run_dir(&host));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let mut log = |s: &str| {
        use std::io::Write as _;
        // A run that goes on when its terminal is closed has nobody to tell.
        let _ = writeln!(std::io::stdout(), "… {s}");
    };
    let trust = || apply::Trust::of_this_build(args.allow_unsigned, args.allow_downgrade);
    // Said before anything is begun: half of an upgrade, or of an
    // uninstall, would otherwise be done before the first refusal.
    // (`install` and the screen check it with the rest of the system.)
    if host.live && changes(&args) && checks::effective_uid().is_some_and(|u| u != 0) {
        return Err(format!(
            "`{}` changes this server's services and files: run it with sudo. Nothing was changed.",
            args.cmd
        ));
    }
    match args.cmd.as_str() {
        "" => tui::run(host, bundle(&args), trust()?),
        "release-key" => {
            // One line, for scripts: the key, or `none`. A key this
            // installer could not verify with (badly encoded, or a point
            // of small order) is an error: a build that carries one fails
            // its own check (scripts/build-release-binaries.sh).
            let key = ployrix_gateway_installer::plan::release_key();
            apply::Trust::of_this_build(false, false)?;
            println!("{}", key.unwrap_or("none"));
            Ok(())
        }
        "version" => {
            println!("ployrix-gateway-installer {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" => {
            println!("{USAGE}");
            Ok(())
        }
        "check" => {
            // The ports of the installation that is meant: with its answers
            // those they name, or those of the data it would keep, as
            // `install` looks at them; else the usual ones.
            let mut list = checks::system(&host);
            let mut kept = None;
            // Not where kept data could not be read: it says itself which
            // ports it needs, and the answers may name others.
            let mut ports_known = true;
            let a = match &args.answers {
                Some(path) => {
                    let reusing = !args.fresh && apply::reuses_kept_admin_data(&host)?;
                    let how = match args.fresh {
                        true => apply::Kept::Fresh,
                        false => apply::Kept::Reuse,
                    };
                    let a = answers(&host, path, how)?;
                    let say = |name: &str, level, detail: String| checks::Check {
                        name: name.into(),
                        level,
                        detail,
                    };
                    let root = !host.live || checks::effective_uid().is_none_or(|u| u == 0);
                    let mut wrong = Vec::new();
                    if reusing && !root {
                        ports_known = false;
                        list.push(say(
                            "Kept data",
                            checks::Level::Warn,
                            "the panel's data of an earlier installation is here, and only root can read it: run the check with sudo to look at it and at its ports".into(),
                        ));
                    } else if reusing {
                        match rt.block_on(apply::kept_accounts(&host, &a)) {
                            Ok(k) => {
                                wrong.extend(k.as_ref().and_then(|k| k.refuses(&a)));
                                kept = k;
                            }
                            Err(why) => {
                                ports_known = false;
                                wrong.push(why);
                            }
                        }
                    }
                    // As the installation judges them: whether they fit the
                    // kept data comes first.
                    if wrong.is_empty() {
                        wrong = a.problems();
                    }
                    let fails = wrong.into_iter();
                    list.extend(fails.map(|why| say("Answers", checks::Level::Fail, why)));
                    a
                }
                None => Answers::default(),
            };
            let mut taken = false;
            if ports_known {
                let listens = kept.as_ref().map_or(&[][..], |k| &k.listens);
                let on_ports = checks::places(&host, &ports::in_use(&a, listens));
                taken = checks::blocking(&on_ports);
                list.extend(on_ports);
                let (tcp, udp) = (ports::public(&a, listens), ports::public_udp(listens));
                list.extend(checks::firewall(&host, &tcp, &udp));
            }
            print_checks(&list);
            if checks::blocking(&list) {
                Err(ports::not_ready(&host, taken, kept.is_some()))
            } else {
                Ok(())
            }
        }
        "install" => {
            let path = args
                .answers
                .as_ref()
                .ok_or("unattended install needs --answers <file.json>")?;
            if args.fresh && (args.keep_accounts || args.revoke_sessions || args.keep_sessions) {
                return Err("--fresh starts anew: --keep-accounts, --keep-sessions and --revoke-sessions are for reusing kept data".into());
            }
            if args.revoke_sessions && args.keep_sessions {
                return Err("give --keep-sessions or --revoke-sessions, not both".into());
            }
            let reinstall = if args.fresh {
                apply::Kept::Fresh
            } else {
                apply::Kept::Reuse
            };
            // The uninstall's record first: what is asked for next (a
            // password or not, the panel's exposure) depends on it, and a
            // record that cannot be believed is named as such.
            let reusing = !args.fresh
                && apply::reuses_kept_admin_data(&host)
                    .map_err(|e| format!("{e}\nNothing was changed."))?;
            let a = answers(&host, path, reinstall)?;
            let trust = trust()?;
            let mut s = Secrets::default();
            // Kept panel data keeps its accounts: no password is needed.
            // Checked here as the install checks it (who owns the data, what
            // it holds), so a refusal comes before any other work.
            let revoke = !args.keep_sessions;
            let kept = if reusing {
                rt.block_on(apply::kept_accounts(&host, &a))
                    .map_err(|e| format!("{e}\nNothing was changed.{}", apply::NOTHING_REVOKED))?
            } else {
                None
            };
            if let Some(e) = kept
                .as_ref()
                .filter(|_| a.mode == Mode::Panel)
                .and_then(|k| k.exposure.as_ref())
                // Other answers are refused by the install, with the values.
                .filter(|e| e.matches(&a))
            {
                println!("… The kept panel is served as it was: {}", e.reached());
            }
            // Where a kept configuration listens now, not where the gateway
            // was put on its first day.
            let listens = kept.as_ref().map_or(&[][..], |k| &k.listens);
            let in_use = ports::in_use(&a, listens);
            let public = (ports::public(&a, listens), ports::public_udp(listens));
            if kept.is_some() {
                println!("… Ports, as they were kept: {}", ports::list(&in_use));
            }
            if let Some(k) = kept.as_ref().filter(|k| k.nodes > 0) {
                println!(
                    "… note: {} remote gateway node(s) enrolled in the kept panel keep valid management certificates; to revoke a node's, remove it in the panel (Nodes) or with `sudo ployrix-gateway-admin node remove <name>` on this server",
                    k.nodes
                );
            }
            if a.mode == Mode::Panel {
                match args.admin_password.as_deref() {
                    Some(src) => s.admin_password = secret(src)?,
                    None if kept.is_some() => {}
                    None => return Err("panel mode needs --admin-password-file <file|->".into()),
                }
            }
            // Loud: the address the answers name gets no account.
            if let Some(w) = kept
                .as_ref()
                .filter(|_| a.mode == Mode::Panel)
                .and_then(|k| apply::not_a_kept_owner(k, &a.admin_email))
            {
                eprintln!("{w}");
            }
            if let Some(src) = &args.smtp_password {
                s.smtp_password = Some(secret(src)?);
            }
            // Refused here already, before the checks and any question to
            // a breach service, when no folder could be accepted.
            trust.usable()?;
            let mut list = checks::system(&host);
            let mut taken = false;
            if host.live {
                let on_ports = checks::places(&host, &in_use);
                taken = checks::blocking(&on_ports);
                list.extend(on_ports);
            }
            list.extend(checks::ca_store(&host, a.uses_acme()));
            print_checks(&list);
            if host.live && checks::blocking(&list) {
                return Err(ports::not_ready(&host, taken, kept.is_some()));
            }
            let m = rt.block_on(apply::install_with(
                &host,
                &a,
                &s,
                &bundle(&args),
                &trust,
                &Live,
                &mut log,
                apply::Reinstall {
                    kept: reinstall,
                    keep_accounts: args.keep_accounts,
                    revoke_sessions: revoke,
                },
            ))?;
            println!("Installed ({} files).", m.files.len());
            if let Some(k) = kept.as_ref().filter(|_| a.mode == Mode::Panel) {
                println!(
                    "Panel: {} — kept existing accounts: {}{}. Sign in with a kept owner (passwords and second factors are unchanged).",
                    a.public_url(),
                    k.describe(),
                    if revoke {
                        "; those sessions were ended and those tokens, reset links and node invites revoked"
                    } else {
                        "; those sessions and tokens still work (--keep-sessions; without it they are ended)"
                    }
                );
            } else if a.mode == Mode::Panel {
                println!(
                    "Panel: {} — sign in as {}; set up two-factor authentication at the first sign-in.",
                    a.public_url(),
                    a.admin_email
                );
            }
            if a.mode == Mode::Panel && a.panel_host.is_none() {
                println!(
                    "From your own computer, open a tunnel first and leave it open: {}",
                    reach::tunnel(a.panel_port, reach::login().as_deref())
                );
            }
            if a.mode.has_api() {
                println!(
                    "Manage it on this server with `sudo ployrix-gateway manage` (or the `ployrix-gateway` commands), through root's socket {}; no token is stored.",
                    plan::ROOT_SOCKET
                );
            }
            if kept.is_none() {
                for line in ports::afterwards(&a) {
                    println!("{line}");
                }
            }
            print_checks(&checks::firewall(&host, &public.0, &public.1));
            Ok(())
        }
        "upgrade" => {
            let notes = rt.block_on(apply::upgrade_noting(
                &host,
                &release_folder(&args, &host)?,
                &apply::Trust {
                    accept_left_out: args.accept_left_out,
                    ..trust()?
                },
                &Live,
                &mut log,
            ))?;
            println!("Upgraded.");
            for n in notes {
                println!("note: {n}");
            }
            Ok(())
        }
        "update-source" => {
            let _one = changes(&args)
                .then(|| apply::lock_installed(&host, "update-source"))
                .transpose()?;
            let mut m = apply::read_manifest(&host)?.ok_or_else(|| apply::not_installed(&host))?;
            if !m.answers.mode.has_api() {
                return Err(
                    "update sources are for installations with the management API (panel or terminal mode)".into(),
                );
            }
            m.answers.update = match (args.off, args.url, args.public_key) {
                (true, None, None) => None,
                (false, Some(url), Some(public_key)) => {
                    let u = ployrix_gateway_admin::host::UpdateSource { url, public_key };
                    u.check()?;
                    Some(u)
                }
                (false, None, None) => {
                    match &m.answers.update {
                        Some(u) => println!("Updates from {} (key {}).", u.url, u.public_key),
                        None => println!("No update source: updates are installed by hand."),
                    }
                    return Ok(());
                }
                _ => return Err("give --url and --public-key together, or --off".into()),
            };
            let text = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
            ployrix_gateway_installer::sys::write_file(
                &host.path(ployrix_gateway_installer::plan::MANIFEST),
                &text,
                0o644,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                if m.answers.update.is_some() {
                    "Update source set; the panel checks it from now on."
                } else {
                    "Update source removed."
                }
            );
            Ok(())
        }
        "site-uploads" => {
            let m = apply::read_manifest(&host)?.ok_or_else(|| apply::not_installed(&host))?;
            let on = match (args.on, args.off) {
                (true, true) => return Err("give --on or --off, not both".into()),
                (true, false) => true,
                (false, true) => false,
                (false, false) => {
                    println!(
                        "{}",
                        if m.answers.site_uploads {
                            format!("Static site uploads are on ({}).", plan::SITES_DIR)
                        } else {
                            "Static site uploads are off.".to_owned()
                        }
                    );
                    return Ok(());
                }
            };
            for n in rt.block_on(apply::set_site_uploads(&host, on, &Live, &mut log))? {
                println!("note: {n}");
            }
            println!(
                "{}",
                if on {
                    format!(
                        "Static site uploads are on: the panel keeps sites in {}.",
                        plan::SITES_DIR
                    )
                } else {
                    "Static site uploads are off.".to_owned()
                }
            );
            Ok(())
        }
        "sources" => {
            let raw = args.json.ok_or(
                "give the sources as --json '{\"kind\":\"none\"}' (none, docker, consul or nomad)",
            )?;
            let sources: ployrix_gateway_admin::host::Sources =
                serde_json::from_str(&raw).map_err(|e| format!("--json: {e}"))?;
            let done = rt.block_on(ployrix_gateway_installer::requests::set_sources(
                &host, &sources, false, &Live, &mut log,
            ))?;
            println!("{done}");
            Ok(())
        }
        "apply-request" => {
            match rt.block_on(ployrix_gateway_installer::requests::apply_request(
                &host, &Live,
            ))? {
                Some(done) => println!("{done}"),
                None => println!("No request is pending."),
            }
            Ok(())
        }
        "repair" => {
            for n in rt.block_on(apply::repair(&host, &Live, &mut log))? {
                println!("note: {n}");
            }
            println!("Repaired.");
            Ok(())
        }
        "uninstall" => {
            for n in apply::uninstall(&host, args.purge, &mut log)? {
                println!("note: {n}");
            }
            println!("Uninstalled.");
            Ok(())
        }
        "status" => {
            let Some(m) = apply::read_manifest(&host)? else {
                println!("{}", apply::status_not_installed(&host));
                return Ok(());
            };
            println!(
                "Release {} installed by installer {} ({:?} mode).",
                m.release_version.as_deref().unwrap_or("unknown"),
                m.installer_version,
                m.answers.mode
            );
            for u in &m.units {
                let o = host.run("systemctl", &["is-active", u]);
                println!("{u}: {}", o.stdout.trim());
            }
            if m.answers.mode == Mode::Panel {
                println!("Panel: {}", m.answers.public_url());
            }
            match m.answers.mode {
                Mode::Terminal => println!(
                    "Management API: root's socket {} (no web panel, no port; `sudo ployrix-gateway manage`)",
                    plan::ROOT_SOCKET
                ),
                Mode::Panel => println!(
                    "Management API: root's socket {} too (`sudo ployrix-gateway manage` on this server, no token)",
                    plan::ROOT_SOCKET
                ),
                Mode::Headless | Mode::Platform => {}
            }
            let kept = apply::database_status(&host, &m);
            for line in apply::key_status(&host).iter().chain(&kept) {
                println!("{line}");
            }
            Ok(())
        }
        other => Err(format!(
            "unknown command {}\n\n{USAGE}",
            without_credentials(other)
        )),
    }
}

fn main() -> ExitCode {
    ployrix_gateway_config::cut_off::end_quietly();
    // The management center has its own options (and no password ones).
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some("manage") {
        return ExitCode::from(ployrix_gateway_installer::manage::main(&raw[1..]));
    }
    let args = match parse(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
