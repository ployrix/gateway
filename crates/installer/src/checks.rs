//! Read-only checks before anything is installed: system, privileges,
//! systemd, ports, other web servers, an earlier installation, the
//! firewall. Nothing here changes the system.

use crate::plan::{LEFTOVERS, MANIFEST};
use crate::sys::Host;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Check {
    pub name: String,
    pub level: Level,
    pub detail: String,
}

fn check(name: &str, level: Level, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        level,
        detail: detail.into(),
    }
}

/// Web servers and proxies whose ports a gateway usually needs.
pub const WEB_SERVERS: [&str; 8] = [
    "nginx", "apache2", "httpd", "caddy", "traefik", "haproxy", "lighttpd", "envoy",
];

pub fn system(host: &Host) -> Vec<Check> {
    let mut out = Vec::new();
    let linux = cfg!(target_os = "linux");
    out.push(if linux {
        let release = std::fs::read_to_string(host.path("/etc/os-release")).unwrap_or_default();
        let name = release
            .lines()
            .find_map(|l| l.strip_prefix("PRETTY_NAME="))
            .map(|v| v.trim_matches('"').to_owned())
            .unwrap_or_else(|| "Linux".into());
        check("Operating system", Level::Ok, name)
    } else {
        check(
            "Operating system",
            Level::Fail,
            format!(
                "{}: the installer sets up Linux servers",
                std::env::consts::OS
            ),
        )
    });
    let arch = std::env::consts::ARCH;
    out.push(match arch {
        "x86_64" | "aarch64" => check("Architecture", Level::Ok, arch),
        other => check(
            "Architecture",
            Level::Fail,
            format!("{other}: builds exist for x86_64 and aarch64"),
        ),
    });
    out.push(match effective_uid() {
        Some(0) => check("Privileges", Level::Ok, "running as root"),
        Some(u) => check(
            "Privileges",
            Level::Fail,
            format!("uid {u}: run the installer with sudo"),
        ),
        None => check(
            "Privileges",
            if linux { Level::Fail } else { Level::Warn },
            "cannot tell the user id",
        ),
    });
    out.push(if host.exists("/run/systemd/system") {
        check("Service manager", Level::Ok, "systemd")
    } else {
        check(
            "Service manager",
            Level::Fail,
            "systemd is not running; services cannot be installed",
        )
    });
    out.push(if host.exists(MANIFEST) {
        check(
            "Earlier installation",
            Level::Warn,
            "found: choose upgrade, repair or uninstall instead of a new install",
        )
    } else if host.exists(LEFTOVERS) {
        check(
            "Earlier installation",
            Level::Ok,
            format!(
                "uninstalled, its data kept ({LEFTOVERS}): `install` checks and reuses it, `install --fresh` moves it aside"
            ),
        )
    } else {
        check("Earlier installation", Level::Ok, "none")
    });
    out
}

/// Linux: the effective uid from `/proc/self/status`.
pub fn effective_uid() -> Option<u32> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Whether each port can be bound on all addresses (it is free), and which
/// known web servers are running.
pub fn ports(host: &Host, ports: &[(u16, &str)]) -> Vec<Check> {
    let mut out = Vec::new();
    for (port, what) in ports {
        let name = format!("Port {port} ({what})");
        out.push(if !host.live {
            check(&name, Level::Ok, "not checked (test root)")
        } else {
            match std::net::TcpListener::bind(("0.0.0.0", *port)) {
                Ok(_) => check(&name, Level::Ok, "free"),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    check(&name, Level::Fail, "in use by another program")
                }
                Err(e) => check(&name, Level::Warn, format!("cannot test: {e}")),
            }
        });
    }
    for s in WEB_SERVERS {
        let o = host.run(
            "systemctl",
            &["is-active", "--quiet", &format!("{s}.service")],
        );
        if o.ok {
            out.push(check(
                &format!("{s} is running"),
                Level::Warn,
                "it may hold ports 80/443; stop it or move it behind the gateway before switching",
            ));
        }
    }
    out
}

/// What the firewall looks like (never changed by the installer).
pub fn firewall(host: &Host, ports: &[u16]) -> Vec<Check> {
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut out = Vec::new();
    let ufw = host.run("ufw", &["status"]);
    if ufw.ok && ufw.stdout.contains("Status: active") {
        out.push(check(
            "ufw",
            Level::Warn,
            format!("active: make sure TCP {list} is allowed, e.g. `ufw allow {list}/tcp` (not changed by the installer)"),
        ));
    }
    let fw = host.run("firewall-cmd", &["--state"]);
    if fw.ok && fw.stdout.trim() == "running" {
        let cmds = ports
            .iter()
            .map(|p| format!("firewall-cmd --permanent --add-port={p}/tcp"))
            .collect::<Vec<_>>()
            .join("; ");
        out.push(check(
            "firewalld",
            Level::Warn,
            format!("running: allow TCP {list}, e.g. `{cmds}; firewall-cmd --reload`"),
        ));
    }
    let nft = host.run("nft", &["list", "tables"]);
    if nft.ok && !nft.stdout.trim().is_empty() && out.is_empty() {
        out.push(check(
            "nftables",
            Level::Warn,
            format!("rules are loaded: check that TCP {list} is accepted"),
        ));
    }
    if out.is_empty() {
        out.push(check(
            "Firewall",
            Level::Ok,
            "no active ufw, firewalld or nftables rules found",
        ));
    }
    out
}

/// Where Linux systems keep the bundle of trusted certificate
/// authorities, as the gateway's TLS client looks for it (the paths of
/// `openssl-probe`, which `rustls-platform-verifier` uses on Linux).
pub const CA_BUNDLES: [&str; 8] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/opt/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/certs/cacert.pem",
];

/// With ACME on (`acme`): whether the system has a CA bundle. Without one
/// the gateway cannot verify the ACME server's certificate, so no
/// certificate is ever obtained (the doctor reports ACME-001 as critical).
/// A warning, not a refusal: `SSL_CERT_FILE` in the unit may point
/// elsewhere.
pub fn ca_store(host: &Host, acme: bool) -> Vec<Check> {
    if !acme {
        return Vec::new();
    }
    let found = CA_BUNDLES
        .iter()
        .find(|p| std::fs::metadata(host.path(p)).is_ok_and(|m| m.is_file() && m.len() > 0));
    vec![match found {
        Some(p) => check("CA certificates", Level::Ok, *p),
        None => check(
            "CA certificates",
            Level::Warn,
            "no CA bundle found (for example /etc/ssl/certs/ca-certificates.crt): the gateway cannot verify the ACME server, so Let's Encrypt certificates would not be obtained. Install the CA certificates first (apt install ca-certificates, dnf install ca-certificates, apk add ca-certificates)",
        ),
    }]
}

pub fn blocking(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.level == Level::Fail)
}
