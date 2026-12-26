//! Ports for a gateway beside another web server: whoever moves from one on
//! the same machine keeps it running while the gateway is tried. The wizard
//! asks for other ports where the usual ones are taken, an answers file sets
//! them, and what is said at the end leads to the usual ones.

use crate::checks::{self, Check, Level, Place};
use crate::plan::{self, Answers};
use crate::sys::Host;
use ployrix_gateway_config::{Listener, ListenerProtocol};
use serde_json::Value;
use std::collections::BTreeSet;

// The ports of the answers, in the order of `Answers::ports`: HTTP, HTTPS
// and the panel's own.
const WHAT: [&str; 3] = ["HTTP", "HTTPS", "admin panel, loopback"];
const LABELS: [&str; 3] = [
    "Port for HTTP (80 later)",
    "Port for HTTPS (443 later)",
    "Local port of the panel process",
];
/// The first to offer in place of each.
const OTHERS: [u16; 3] = [8080, 8443, 9444];
/// The lowest that each may be (the panel's process has no right to a
/// lower one).
const LEAST: [u16; 3] = [1, 1, 1024];

fn of(a: &Answers) -> [u16; 3] {
    [a.http_port, a.https_port, a.panel_port]
}

fn set(a: &mut Answers, ports: [u16; 3]) {
    [a.http_port, a.https_port, a.panel_port] = ports;
}

/// What the wizard's step knows about the ports.
#[derive(Debug, Default)]
pub struct Choice {
    /// Those the gateway has with nothing in the way: the answers' when the
    /// step was first entered, and the panel's as it was typed since.
    usual: Option<[u16; 3]>,
    /// Which of them another program has; each is asked for in a field.
    taken: Vec<usize>,
    /// Those the step was left with.
    chosen: Option<[u16; 3]>,
}

impl Choice {
    /// Looks at the usual ports: the step's list, and a label with a port to
    /// offer for each that another program has.
    pub fn look(&mut self, host: &Host, a: &Answers) -> (Vec<Check>, Vec<(&'static str, u16)>) {
        let now = of(a);
        let usual = *self.usual.get_or_insert(now);
        self.taken.clear();
        let (mut list, mut fields) = (Vec::new(), Vec::new());
        for (i, port) in usual.into_iter().enumerate() {
            let mut c = checks::port(host, port, WHAT[i]);
            if c.level == Level::Fail {
                // Another port answers it: it is no reason to stop here.
                c.level = Level::Warn;
                self.taken.push(i);
                let other = if now[i] == port {
                    first_free(host, OTHERS[i], &usual)
                } else {
                    now[i]
                };
                fields.push((LABELS[i], other));
            }
            list.push(c);
        }
        list.extend(checks::web_servers(host));
        (list, fields)
    }

    /// Whether another program has one of the usual ports.
    pub fn any_taken(&self) -> bool {
        !self.taken.is_empty()
    }

    /// Takes what was typed into the fields of [`Choice::look`], and the
    /// usual ports where nothing was asked.
    pub fn take(&mut self, host: &Host, typed: &[String], a: &mut Answers) -> Result<(), String> {
        let mut ports = self.usual.unwrap_or_else(|| of(a));
        for (&i, text) in self.taken.iter().zip(typed) {
            let port = text.parse().ok().filter(|p| *p >= LEAST[i]);
            let port =
                port.ok_or_else(|| format!("{}: give a port, {}–65535", LABELS[i], LEAST[i]))?;
            let c = checks::port(host, port, WHAT[i]);
            if c.level == Level::Fail {
                return Err(format!("port {port} is {}: choose another", c.detail));
            }
            ports[i] = port;
        }
        for (i, port) in ports.iter().enumerate() {
            if ports[..i].contains(port) {
                return Err(format!("port {port} is there twice: each needs its own"));
            }
        }
        self.chosen = Some(ports);
        set(a, ports);
        Ok(())
    }

    /// The panel's own port was typed at a later step: the one to look at from
    /// now on, for whoever comes back here.
    pub fn panel_at(&mut self, port: u16) {
        for ports in [&mut self.usual, &mut self.chosen].into_iter().flatten() {
            ports[2] = port;
        }
    }

    /// The ports the step was left with, after kept data brought its own.
    pub fn put_back(&self, a: &mut Answers) {
        if let Some(ports) = self.chosen {
            set(a, ports);
        }
    }
}

fn first_free(host: &Host, first: u16, besides: &[u16]) -> u16 {
    let free =
        |p: &u16| !besides.contains(p) && checks::port(host, *p, WHAT[0]).level != Level::Fail;
    (first..first + 100).find(free).unwrap_or(first)
}

/// Where a configuration listens.
pub fn listeners(doc: &Value) -> Vec<Place> {
    let all = doc["listeners"].as_array().into_iter().flatten();
    all.filter_map(|l| serde_json::from_value::<Listener>(l.clone()).ok())
        .flat_map(|l| {
            let place = Place {
                at: l.address,
                udp: l.protocol == ListenerProtocol::Udp,
                what: match l.protocol {
                    ListenerProtocol::Http => WHAT[0],
                    ListenerProtocol::Https => WHAT[1],
                    ListenerProtocol::Tcp => "TCP",
                    ListenerProtocol::Udp => "UDP",
                },
            };
            // The same port once more, for QUIC.
            let quic = l.http3.map(|_| Place {
                udp: true,
                what: "HTTP/3",
                ..place
            });
            [Some(place), quic]
        })
        .flatten()
        .collect()
}

/// What the installation listens on. `kept`: where the kept configuration
/// does, which may have been moved since the ports of the answers were
/// recorded; empty where there is none.
pub fn in_use(a: &Answers, kept: &[Place]) -> Vec<Place> {
    let ports = a.ports().into_iter();
    let mut all: Vec<Place> = ports.map(|(p, what)| Place::everywhere(p, what)).collect();
    if !kept.is_empty() {
        // The first two are the gateway's, the third is the panel's process.
        all.splice(..2, kept.iter().copied());
    }
    all
}

/// Those of [`in_use`] that clients come to from other computers, by TCP.
pub fn public(a: &Answers, kept: &[Place]) -> Vec<u16> {
    match kept.is_empty() {
        true => a.public_ports(),
        false => outside(kept, false),
    }
}

/// And by UDP: HTTP/3 for one. A new installation has none.
pub fn public_udp(kept: &[Place]) -> Vec<u16> {
    outside(kept, true)
}

fn outside(kept: &[Place], udp: bool) -> Vec<u16> {
    let places = kept.iter().filter(|p| p.udp == udp);
    let places = places.filter(|p| !p.at.ip().is_loopback());
    let ports: BTreeSet<u16> = places.map(|p| p.at.port()).collect();
    ports.into_iter().collect()
}

/// `80 (HTTP), 443 (HTTPS)`.
pub fn list(places: &[Place]) -> String {
    let each = places
        .iter()
        .map(|p| format!("{} ({})", p.at.port(), p.what));
    each.collect::<Vec<_>>().join(", ")
}

/// A kept configuration is served as it was, so nobody else may have a port
/// of it: the gateway would not start. `instead` is the other way on.
pub fn free_for_the_kept(host: &Host, places: &[Place], instead: &str) -> Result<(), String> {
    for p in places {
        let c = checks::place(host, p);
        if c.level == Level::Fail {
            return Err(format!(
                "The kept configuration is served as it was, on port {} ({}) too, and that is {}. Stop that program first, or {instead}",
                p.at.port(),
                p.what,
                c.detail
            ));
        }
    }
    Ok(())
}

/// What there is to do where the gateway is installed: it has its ports
/// itself, and others would not help.
pub const INSTALLED_ALREADY: &str =
    "Ployrix Gateway is installed already: use upgrade, repair or uninstall";

/// Why an installation that asks nothing does not begin. `taken`: another
/// program has a port. `kept`: they are a kept configuration's, and answers
/// cannot name others.
pub fn not_ready(host: &Host, taken: bool, kept: bool) -> String {
    if host.exists(plan::MANIFEST) {
        return INSTALLED_ALREADY.into();
    }
    let mut why = "the system is not ready (see the checks above)".to_owned();
    if taken {
        why.push_str(". Another program has a port of the gateway: stop it, or ");
        why.push_str(if kept {
            "start anew with --fresh. The kept configuration is served as it was, on the ports it has"
        } else {
            "let the gateway run beside it on others. The interactive installer offers them, and an answers file names them: \"http_port\": 8080, \"https_port\": 8443"
        });
    }
    why
}

/// What the certificate step says about Let's Encrypt while another program
/// has port 80.
pub const NO_CERTIFICATE_YET: &str = "Let's Encrypt asks port 80 for this name, and another program has that port: the certificate comes only when the gateway has moved there, and until then no browser can open the panel at this name. Certificate files work at once, and so does a panel without a host name (one step back).";

/// How a new installation comes to the usual ports, for its last page; empty
/// where it has them.
pub fn afterwards(a: &Answers) -> Vec<String> {
    let mut out = Vec::new();
    if a.http_port != 80 {
        out.push(format!(
            "The gateway is on port {} for now. To move it to port 80, stop the program that has it (a service: `sudo systemctl disable --now <name>`), then",
            a.http_port
        ));
        if a.mode.has_api() {
            // Written by the program and removed at the end: it holds password
            // hashes, and a file that the shell makes is open to every account.
            out.push("  sudo ployrix-gateway config export --output gateway.json".into());
            out.push(format!(
                r#"  sudo sed -i 's/"0\.0\.0\.0:{}"/"0.0.0.0:80"/' gateway.json"#,
                a.http_port
            ));
            out.push("  sudo ployrix-gateway config apply gateway.json".into());
            out.push("  sudo rm gateway.json".into());
            if a.uses_acme() {
                // It was tried in vain, and would wait before it is tried again.
                out.push("  sudo ployrix-gateway certificate renew admin-panel".into());
            }
        } else {
            out.push(format!(
                "  change \"0.0.0.0:{}\" to \"0.0.0.0:80\" in {}, and run `systemctl reload ployrix-gateway`",
                a.http_port,
                plan::GATEWAY_CONFIG
            ));
        }
        out.push("Sites with HTTPS come after that: Let's Encrypt asks port 80 for their certificates, and visitors come to port 443.".into());
        if a.panel_host.is_some() {
            out.push(format!("The panel stays at {}.", a.public_url()));
        }
    } else if a.https_port != 443 {
        out.push(
            "Sites with HTTPS need port 443: stop the program that has it before you add the first one."
                .into(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Mode;
    use ployrix_gateway_admin::domains::{self, NewAcme};
    use ployrix_gateway_admin::{guard, migrate};
    use serde_json::json;

    fn said(a: &Answers) -> String {
        afterwards(a).join("\n")
    }

    #[test]
    fn only_a_gateway_on_other_ports_is_told_how_to_move() {
        for mode in [Mode::Panel, Mode::Terminal, Mode::Headless] {
            let usual = Answers {
                mode,
                ..Answers::default()
            };
            assert!(afterwards(&usual).is_empty(), "{mode:?}");
            // Port 80 is there; the first site with HTTPS needs the other.
            let s = said(&Answers {
                https_port: 8443,
                ..usual.clone()
            });
            assert!(s.contains("443") && !s.contains("0.0.0.0"), "{s}");
            // The address is changed where this mode keeps it.
            let s = said(&Answers {
                http_port: 8080,
                https_port: 8443,
                ..usual
            });
            let change = if mode.has_api() {
                r#"  sudo sed -i 's/"0\.0\.0\.0:8080"/"0.0.0.0:80"/' gateway.json"#
            } else {
                r#"  change "0.0.0.0:8080" to "0.0.0.0:80" in "#
            };
            assert!(s.contains(change), "{s}");
            assert_eq!(s.contains("config apply"), mode.has_api(), "{s}");
            // It holds password hashes: for its owner's eyes, and not for long.
            let private = s.contains("config export --output gateway.json\n");
            assert_eq!(private, mode.has_api(), "{s}");
            assert_eq!(s.contains("sudo rm gateway.json"), mode.has_api(), "{s}");
            assert_eq!(s.contains(plan::GATEWAY_CONFIG), !mode.has_api(), "{s}");
            assert!(!s.contains("The panel stays"), "{s}");
        }
    }

    /// The document after the change that the last page asks for, as
    /// `config apply` takes it.
    fn moved(a: &Answers, doc: &Value) -> Value {
        let said = said(a);
        let (_, change) = said.split_once("sed -i 's/").expect("what to change");
        let mut parts = change.split('/');
        let (from, to) = (parts.next().expect("from"), parts.next().expect("to"));
        let from = from.replace('\\', "");
        assert!(doc.to_string().contains(&from), "{from} is not in {doc}");
        let new = serde_json::from_str(&doc.to_string().replace(&from, to)).expect("json");
        assert_eq!(guard::panel_left_out(doc, &new), Vec::<String>::new());
        new
    }

    fn addresses(doc: &Value) -> Vec<&str> {
        let all = doc["listeners"].as_array().into_iter().flatten();
        all.filter_map(|l| l["address"].as_str()).collect()
    }

    fn with_a_named_panel() -> Answers {
        Answers {
            http_port: 8080,
            https_port: 8443,
            panel_host: Some("admin.example.com".into()),
            tls: Some(plan::Tls::Acme {
                email: "ops@example.com".into(),
                staging: false,
                agreed_to_terms: true,
            }),
            ..Answers::default()
        }
    }

    /// An import beside the old server, the move, and the same import again:
    /// the sites with HTTPS come with the second.
    #[test]
    fn after_the_move_the_sites_with_https_can_come() {
        let sites = "server { listen 80; server_name plain.example;
                location / { proxy_pass http://10.0.0.5:3000; } }
            server { listen 80; server_name safe.example;
                return 301 https://$host$request_uri; }
            server { listen 443 ssl; server_name safe.example;
                location / { proxy_pass http://10.0.0.6:3000; } }";
        let import = |doc: &Value| {
            let request = migrate::Request {
                source: migrate::Source::Nginx,
                text: sites.into(),
                tenant: None,
                acme: Some(NewAcme {
                    agree_to_terms: true,
                    ..NewAcme::default()
                }),
            };
            migrate::plan(doc, &request).expect("plan")
        };
        // The listeners that `host` is served on, and its certificates.
        let of = |doc: &Value, host: &str| {
            let has = |x: &&Value| x["hosts"].to_string().contains(host);
            let all = |list: &Value| -> Vec<Value> {
                list.as_array()
                    .into_iter()
                    .flatten()
                    .filter(has)
                    .cloned()
                    .collect()
            };
            let on: Vec<Value> = (all(&doc["routes"]).iter())
                .map(|r| r["listeners"].clone())
                .collect();
            (Value::from(on), all(&doc["acme"]["certificates"]).len())
        };
        let terminal = Answers {
            mode: Mode::Terminal,
            http_port: 8080,
            https_port: 8443,
            ..Answers::default()
        };
        // The panel's port is none that the visitors of a site come to.
        for (a, listens, secure) in [
            (
                terminal,
                &["0.0.0.0:80", "0.0.0.0:443"][..],
                json!(["websecure"]),
            ),
            (
                with_a_named_panel(),
                &["0.0.0.0:80", "0.0.0.0:8443", "0.0.0.0:443"],
                json!(["websecure", "websecure-2"]),
            ),
        ] {
            let beside = import(&plan::gateway_document(&a));
            let report = beside.report["not_converted"].to_string();
            for part in ["safe.example", "needs a listener for HTTPS"] {
                assert!(report.contains(part), "{report}");
            }
            let of_plain = (json!([["web"]]), 0);
            assert_eq!(of(&beside.document, "plain.example"), of_plain);
            assert_eq!(of(&beside.document, "safe.example"), of_plain);
            let after = import(&moved(&a, &beside.document)).document;
            assert_eq!(addresses(&after), listens);
            assert_eq!(of(&after, "plain.example"), of_plain);
            let (on, certificates) = of(&after, "safe.example");
            assert_eq!(on, json!([["web"], secure]));
            assert_eq!(certificates, 1);
        }
    }

    /// A panel with a name of its own keeps its address, and the first site
    /// with HTTPS has the port that visitors come to.
    #[test]
    fn a_panel_with_a_name_stays_where_it_is() {
        let a = with_a_named_panel();
        let s = said(&a);
        assert!(s.contains("The panel stays at https://admin.example.com:8443."));
        let first = plan::gateway_document(&a);
        let certificate = first["acme"]["certificates"][0]["name"].as_str();
        let renew = format!("certificate renew {}", certificate.expect("a certificate"));
        assert!(s.contains(&renew), "{s}");
        let site = |https: bool| -> domains::Request {
            let site = json!({"domain": "shop.example", "https": https, "target": "10.0.0.5:3000"});
            serde_json::from_value(site).expect("request")
        };
        // It can be tried by plain HTTP until then.
        let tried = domains::plan(&first, &site(false)).expect("plan").document;
        assert_eq!(addresses(&tried), addresses(&first));
        for doc in [&first, &tried] {
            let e = domains::plan(doc, &site(true)).expect_err("no port for visitors yet");
            for part in ["websecure", "8443", "port 80"] {
                assert!(e.contains(part), "{e}");
            }
        }
        let doc = domains::plan(&moved(&a, &tried), &site(true))
            .expect("plan")
            .document;
        assert_eq!(
            addresses(&doc),
            ["0.0.0.0:80", "0.0.0.0:8443", "0.0.0.0:443"]
        );
        let shop = |r: &&Value| r["id"] == "domain-shop-example";
        let routes = doc["routes"].as_array().expect("routes");
        let on = &routes.iter().find(shop).expect("the site's route")["listeners"];
        let new = doc["listeners"][2]["name"].as_str().expect("a name");
        assert!(on.to_string().contains(&format!("{new:?}")), "{on}");
        let own = |r: &&Value| r["id"] == "ployrix-admin-panel";
        let panel = routes.iter().find(own).expect("the panel's route");
        assert_eq!(panel["listeners"], json!(["websecure"]));
    }

    /// The ports of the answers are for a gateway that has no configuration
    /// yet; a kept one says itself where it listens.
    #[test]
    fn a_kept_configuration_says_where_it_listens() {
        let kept = listeners(&serde_json::json!({"listeners": [
            {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
            {"name": "websecure", "address": "[::]:443", "protocol": "https", "http3": {}},
            {"name": "inside", "address": "127.0.0.1:8081", "protocol": "http"},
            {"name": "db", "address": "0.0.0.0:5432", "protocol": "tcp"},
            {"name": "dns", "address": "0.0.0.0:53", "protocol": "udp"}]}));
        let mut a = Answers {
            http_port: 8080,
            https_port: 8443,
            ..Answers::default()
        };
        assert_eq!(
            list(&in_use(&a, &kept)),
            "80 (HTTP), 443 (HTTPS), 443 (HTTP/3), 8081 (HTTP), 5432 (TCP), 53 (UDP), 9443 (admin panel, loopback)"
        );
        assert_eq!(public(&a, &kept), [80, 443, 5432]);
        assert_eq!(public_udp(&kept), [53, 443]);
        assert_eq!(public_udp(&[]), Vec::<u16>::new());
        assert_eq!(public(&a, &kept[3..4]), Vec::<u16>::new());
        assert_eq!(
            list(&in_use(&a, &[])),
            "8080 (HTTP), 8443 (HTTPS), 9443 (admin panel, loopback)"
        );
        assert_eq!(public(&a, &[]), [8080, 8443]);
        // Without a panel there is no process with a port of its own.
        a.mode = Mode::Terminal;
        assert_eq!(list(&in_use(&a, &kept[..2])), "80 (HTTP), 443 (HTTPS)");
    }

    #[test]
    fn a_stopped_installation_names_the_keys_for_other_ports() {
        let root = std::env::temp_dir().join(format!("pgw-not-ready-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host {
            root: root.clone(),
            runner: Box::new(crate::sys::System),
            live: false,
        };
        let why = not_ready(&host, true, false);
        for key in ["\"http_port\": 8080", "\"https_port\": 8443"] {
            assert!(why.contains(key), "{why}");
        }
        // Kept data has its ports: others would be refused.
        let why = not_ready(&host, true, true);
        assert!(
            why.contains("--fresh") && !why.contains("http_port"),
            "{why}"
        );
        assert_eq!(
            not_ready(&host, false, false),
            "the system is not ready (see the checks above)"
        );
        // The gateway that is there already is no program to stop.
        let record = host.path(plan::MANIFEST);
        std::fs::create_dir_all(record.parent().expect("folder")).expect("folder");
        std::fs::write(&record, "{}").expect("record");
        let why = not_ready(&host, true, false);
        assert!(why.contains("upgrade, repair or uninstall"), "{why}");
        assert!(!why.contains("http_port"), "{why}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
