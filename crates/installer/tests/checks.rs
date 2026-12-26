//! The read-only checks the wizard shows before anything changes, with a
//! recorded command runner and a temporary root: ports and web servers,
//! the firewall, the system and an earlier installation.

use ployrix_gateway_installer::checks::{self, Check, Level};
use ployrix_gateway_installer::plan;
use ployrix_gateway_installer::sys::{Host, Output, Runner};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Commands starting with one of `ok` succeed with its output; all are
/// recorded.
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
            None => Output::default(),
        }
    }
}

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn root(tag: &str) -> Root {
    let d = std::env::temp_dir().join(format!(
        "pgw-checks-{tag}-{}-{}",
        std::process::id(),
        &ployrix_security::random_token().expect("rng")[..8]
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    Root(d)
}

fn host(root: &Root, fake: &Fake, live: bool) -> Host {
    Host {
        root: root.0.clone(),
        runner: Box::new(fake.clone()),
        live,
    }
}

fn find<'a>(list: &'a [Check], name: &str) -> &'a Check {
    list.iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no {name} check in {list:?}"))
}

#[test]
fn ports_are_not_bound_on_a_test_root_and_running_web_servers_are_named() {
    let r = root("ports");
    let fake = Fake {
        ok: vec![
            ("systemctl is-active --quiet nginx.service", ""),
            ("systemctl is-active --quiet caddy.service", ""),
        ],
        ..Fake::default()
    };
    let list = checks::ports(&host(&r, &fake, false), &plan::Answers::default().ports());
    for name in [
        "Port 80 (HTTP)",
        "Port 443 (HTTPS)",
        "Port 9443 (admin panel, loopback)",
    ] {
        let c = find(&list, name);
        assert_eq!(c.level, Level::Ok);
        assert_eq!(c.detail, "not checked (test root)");
    }
    assert_eq!(find(&list, "nginx is running").level, Level::Warn);
    assert_eq!(find(&list, "caddy is running").level, Level::Warn);
    assert!(!list.iter().any(|c| c.name == "apache2 is running"));
    assert!(!checks::blocking(&list), "warnings do not block");
    // One query per known web server, nothing else.
    let calls = fake.calls.lock().expect("calls").clone();
    assert_eq!(calls.len(), checks::WEB_SERVERS.len());
    assert!(
        calls
            .iter()
            .all(|c| c.starts_with("systemctl is-active --quiet "))
    );
}

#[test]
fn a_port_in_use_fails_a_live_check() {
    let r = root("busy");
    let fake = Fake::default();
    // Held on all addresses, as the gateway would need it.
    let Ok(held) = std::net::TcpListener::bind(("0.0.0.0", 0)) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    let port = held.local_addr().expect("addr").port();
    let list = checks::ports(&host(&r, &fake, true), &[(port, "HTTP")]);
    let c = find(&list, &format!("Port {port} (HTTP)"));
    assert_eq!(c.level, Level::Fail, "{c:?}");
    assert!(checks::blocking(&list));
}

/// Who has the port is what the operator has to know first.
#[test]
fn the_program_that_has_a_port_is_named() {
    let r = root("holder");
    let Ok(held) = std::net::TcpListener::bind(("0.0.0.0", 0)) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    let port = held.local_addr().expect("addr").port();
    let detail = |said: &'static str| {
        let fake = Fake {
            ok: vec![("ss ", said)],
            ..Fake::default()
        };
        let list = checks::ports(&host(&r, &fake, true), &[(port, "HTTP")]);
        let asked = format!("ss -Hltnp sport = :{port}");
        assert!(fake.calls.lock().expect("calls").contains(&asked));
        find(&list, &format!("Port {port} (HTTP)")).detail.clone()
    };
    assert_eq!(
        detail(
            "LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=812,fd=6),(\"nginx\",pid=811,fd=6))\n"
        ),
        "in use by nginx (process 812)"
    );
    // A program chooses its own name: none reaches the terminal as it is.
    assert_eq!(
        detail("LISTEN 0 1 *:80 *:* users:((\"a\u{1b}[31mb\",pid=7,fd=3))\n"),
        "in use by a[31mb (process 7)"
    );
    // Without root the names are left out, and older systems lack `ss`.
    for said in ["LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n", ""] {
        assert_eq!(detail(said), "in use by another program");
    }
}

/// A kept configuration may listen on UDP too, and that is another port.
#[test]
fn a_port_for_datagrams_is_looked_at_as_one() {
    let r = root("udp");
    let Ok(held) = std::net::UdpSocket::bind(("0.0.0.0", 0)) else {
        eprintln!("cannot bind a test port; skipped");
        return;
    };
    let at = held.local_addr().expect("addr");
    let dns = checks::Place {
        at,
        udp: true,
        what: "UDP",
    };
    let fake = Fake::default();
    let name = format!("Port {} (UDP)", at.port());
    let list = checks::places(&host(&r, &fake, true), &[dns]);
    assert_eq!(find(&list, &name).level, Level::Fail, "{list:?}");
    let asked = format!("ss -Hlunp sport = :{}", at.port());
    assert!(fake.calls.lock().expect("calls").contains(&asked));
    drop(held);
    // A program that another test starts has a copy of the socket until it
    // runs, so the port is free a moment later.
    let mut list = Vec::new();
    for _ in 0..500 {
        list = checks::places(&host(&r, &fake, true), &[dns]);
        if find(&list, &name).level == Level::Ok {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(find(&list, &name).level, Level::Ok, "{list:?}");
}

#[test]
fn the_firewall_is_described_never_changed() {
    let r = root("fw");
    let ports = [80, 443];
    // Nothing active.
    let fake = Fake::default();
    let list = checks::firewall(&host(&r, &fake, false), &ports, &[]);
    assert_eq!(list.len(), 1);
    assert_eq!(find(&list, "Firewall").level, Level::Ok);
    // No port to open, nothing to say.
    assert!(checks::firewall(&host(&r, &fake, false), &[], &[]).is_empty());

    // ufw and firewalld: the commands to run are shown.
    let fake = Fake {
        ok: vec![
            ("ufw status", "Status: active\n"),
            ("firewall-cmd --state", "running\n"),
            ("nft list tables", "table inet filter\n"),
        ],
        ..Fake::default()
    };
    let list = checks::firewall(&host(&r, &fake, false), &ports, &[]);
    let ufw = find(&list, "ufw");
    assert_eq!(ufw.level, Level::Warn);
    assert!(
        ufw.detail.contains("ufw allow 80,443/tcp"),
        "{}",
        ufw.detail
    );
    let fwd = find(&list, "firewalld");
    assert!(
        fwd.detail
            .contains("firewall-cmd --permanent --add-port=443/tcp")
    );
    assert!(
        !list.iter().any(|c| c.name == "nftables"),
        "nftables is named only when nothing else is"
    );
    // A kept configuration can have HTTP/3 too.
    let list = checks::firewall(&host(&r, &fake, false), &ports, &[443]);
    let ufw = find(&list, "ufw");
    assert!(
        ufw.detail.contains("TCP 80,443 and UDP 443")
            && ufw
                .detail
                .contains("ufw allow 80,443/tcp; ufw allow 443/udp"),
        "{}",
        ufw.detail
    );
    let fwd = find(&list, "firewalld");
    assert!(fwd.detail.contains("--add-port=443/udp"), "{}", fwd.detail);

    // An inactive ufw and loaded nftables rules.
    let fake = Fake {
        ok: vec![
            ("ufw status", "Status: inactive\n"),
            ("nft list tables", "table inet filter\n"),
        ],
        ..Fake::default()
    };
    let list = checks::firewall(&host(&r, &fake, false), &ports, &[]);
    assert_eq!(list.len(), 1);
    assert_eq!(find(&list, "nftables").level, Level::Warn);
    assert!(!checks::blocking(&list));
    // Only status queries ran.
    for c in fake.calls.lock().expect("calls").iter() {
        assert!(
            ["ufw status", "firewall-cmd --state", "nft list tables"].contains(&c.as_str()),
            "{c}"
        );
    }
}

#[test]
fn the_system_check_sees_systemd_and_an_earlier_installation_under_the_root() {
    let r = root("system");
    let fake = Fake::default();
    let list = checks::system(&host(&r, &fake, false));
    assert_eq!(find(&list, "Service manager").level, Level::Fail);
    assert_eq!(find(&list, "Earlier installation").level, Level::Ok);
    assert!(checks::blocking(&list));

    std::fs::create_dir_all(r.0.join("run/systemd/system")).expect("systemd");
    std::fs::create_dir_all(r.0.join("etc/ployrix-gateway")).expect("etc");
    std::fs::write(r.0.join("etc/ployrix-gateway/install.json"), "{}").expect("record");
    std::fs::write(
        r.0.join("etc/os-release"),
        "NAME=Test\nPRETTY_NAME=\"Test Linux 1\"\n",
    )
    .expect("os-release");
    let list = checks::system(&host(&r, &fake, false));
    assert_eq!(find(&list, "Service manager").level, Level::Ok);
    let earlier = find(&list, "Earlier installation");
    assert_eq!(earlier.level, Level::Warn);
    assert!(earlier.detail.contains("upgrade, repair or uninstall"));
    let os = find(&list, "Operating system");
    if cfg!(target_os = "linux") {
        assert_eq!(os.detail, "Test Linux 1");
    } else {
        assert_eq!(os.level, Level::Fail, "the installer sets up Linux only");
    }
    assert!(fake.calls.lock().expect("calls").is_empty(), "no commands");
}

#[test]
fn a_missing_ca_bundle_is_a_warning_when_acme_is_on() {
    let r = root("ca");
    let fake = Fake::default();
    let h = host(&r, &fake, false);
    assert!(checks::ca_store(&h, false).is_empty(), "no ACME: not asked");
    let none = checks::ca_store(&h, true);
    let c = find(&none, "CA certificates");
    assert_eq!(c.level, Level::Warn, "{}", c.detail);
    assert!(c.detail.contains("ca-certificates"), "{}", c.detail);
    assert!(!checks::blocking(&none), "a warning, not a refusal");
    // An empty file is no bundle.
    let bundle = r.0.join("etc/ssl/certs/ca-certificates.crt");
    std::fs::create_dir_all(bundle.parent().expect("dir")).expect("dir");
    std::fs::write(&bundle, b"").expect("empty");
    assert_eq!(
        find(&checks::ca_store(&h, true), "CA certificates").level,
        Level::Warn
    );
    std::fs::write(&bundle, b"-----BEGIN CERTIFICATE-----\n").expect("bundle");
    let ok = checks::ca_store(&h, true);
    assert_eq!(find(&ok, "CA certificates").level, Level::Ok);
    assert!(
        find(&ok, "CA certificates")
            .detail
            .contains("ca-certificates.crt")
    );
}

/// A check that names a taken port says that an answers file can name
/// others: with that file it is about those.
#[test]
fn a_check_with_an_answers_file_is_about_the_ports_it_names() {
    let r = root("answers");
    let answers = r.0.join("answers.json");
    let given =
        br#"{"mode": "headless", "hostname": "gw1", "http_port": 8080, "https_port": 8443}"#;
    std::fs::write(&answers, given).expect("answers");
    let check = |more: &[&std::ffi::OsStr]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-installer"))
            .args(["check".as_ref(), "--root".as_ref(), r.0.as_os_str()])
            .args(more)
            .output()
            .expect("runs");
        let said = String::from_utf8_lossy(&o.stdout) + String::from_utf8_lossy(&o.stderr);
        let ports = said.lines().filter(|l| l.contains("] Port ")).count();
        (ports, said.into_owned())
    };
    let (ports, said) = check(&[]);
    assert!(ports == 3 && said.contains("Port 80 (HTTP)"), "{said}");
    let (ports, said) = check(&["--answers".as_ref(), answers.as_os_str()]);
    assert!(
        ports == 2 && said.contains("Port 8080 (HTTP)") && said.contains("Port 8443 (HTTPS)"),
        "{said}"
    );
    // Answers that the installation refuses are none that pass, and a
    // mistyped key is named.
    let given = br#"{"mode": "headless", "hostname": "gw1", "http_port": 8080,
        "https_port": 8080, "htp_port": false, "site_uploads": false, "_note": "x"}"#;
    std::fs::write(&answers, given).expect("answers");
    let (_, said) = check(&["--answers".as_ref(), answers.as_os_str()]);
    let wrong = |l: &str| l.starts_with("[FAIL] Answers") && l.ends_with("port 8080 is used twice");
    assert!(said.lines().any(wrong), "{said}");
    assert!(said.contains("there is no key \"htp_port\""), "{said}");
    assert!(
        !said.contains("_note") && !said.contains("site_uploads"),
        "{said}"
    );
    // A file that cannot be read as answers is no reason to check others.
    std::fs::write(&answers, b"{").expect("answers");
    let (ports, said) = check(&["--answers".as_ref(), answers.as_os_str()]);
    assert!(ports == 0 && said.contains("answers.json: "), "{said}");
}
