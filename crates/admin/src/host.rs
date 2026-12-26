//! Host operations the panel asks for but cannot do itself: it runs as an
//! unprivileged account, and replacing binaries, rewriting systemd units
//! or restarting services needs root.
//!
//! The panel writes one typed request ([`Envelope`], JSON, at most
//! [`MAX_REQUEST`] bytes) to `request.json` in its host directory. A root
//! systemd path unit starts `ployrix-gateway-installer apply-request`,
//! which reads it without following links, checks it again, carries it out
//! with the installer's own upgrade/repair code (with rollback), and writes
//! [`Status`] to a file the panel can read. No request carries a command,
//! a path to run or a file to write: only these variants.
//!
//! An upgrade is trusted only through the release key in the installation
//! record (root-owned): the panel downloads and checks the files, root
//! copies them to its own directory and checks the signature, the version
//! and every hash again before installing anything.

use serde::{Deserialize, Serialize};

/// The request file in the panel's host directory.
pub const REQUEST_FILE: &str = "request.json";
/// The staging directory (one release at a time) in the host directory.
pub const STAGING_DIR: &str = "staging";
/// A request is small; anything larger is refused unread.
pub const MAX_REQUEST: u64 = 64 * 1024;
/// Where the files a route source reads (catalog tokens, CA bundles) must
/// live when the panel sets them: a root-owned directory, so a panel
/// cannot point the gateway at another secret and send it elsewhere.
pub const SOURCE_FILES_DIR: &str = "/etc/ployrix-gateway/sources/";

/// What the panel asks root to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// Install the release staged in `staging/` (must be this version,
    /// newer than the installed one, and signed by the installation's
    /// release key).
    Upgrade { version: String },
    /// Change where the gateway discovers routes (rewrites its unit).
    Sources { sources: Sources },
    /// Restart the gateway (settings it reads only at start).
    RestartGateway,
}

impl Request {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Upgrade { .. } => "upgrade",
            Self::Sources { .. } => "sources",
            Self::RestartGateway => "restart-gateway",
        }
    }
}

/// A request with who asked and when (for the record and the status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Random, 32 hex digits; the status names it.
    pub id: String,
    pub requested_by: String,
    pub requested_at: u64,
    pub request: Request,
}

impl Envelope {
    pub fn check(&self) -> Result<(), String> {
        if self.id.len() != 32 || !self.id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("request id: 32 hex digits".into());
        }
        if self.requested_by.is_empty()
            || self.requested_by.len() > 320
            || self.requested_by.chars().any(char::is_control)
        {
            return Err("requested_by: an account name".into());
        }
        match &self.request {
            Request::Upgrade { version } => crate::release::Version::parse(version).map(|_| ()),
            Request::Sources { sources } => sources.check(),
            Request::RestartGateway => Ok(()),
        }
    }
}

/// What root last did, for the panel (`status.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Status {
    Running {
        id: String,
        action: String,
        step: String,
        started_at: u64,
    },
    Done {
        id: String,
        action: String,
        ok: bool,
        message: String,
        finished_at: u64,
    },
}

/// Where the gateway finds routes besides its configuration: none, a
/// Docker engine (labels), or a Consul or Nomad catalog (tags).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Sources {
    #[default]
    None,
    Docker(Docker),
    Consul(Catalog),
    Nomad(Catalog),
}

/// A Docker engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Docker {
    /// `unix:///var/run/docker.sock` or `tcp://host:port`.
    pub endpoint: String,
    /// Swarm services (`deploy.labels`) instead of containers.
    #[serde(default)]
    pub swarm: bool,
    /// The Docker network the gateway reaches containers on.
    #[serde(default)]
    pub network: Option<String>,
    /// Only containers with these labels (`label=value`).
    #[serde(default)]
    pub constraints: Vec<String>,
    /// Hosts labels may claim (`example.com`, `*.example.com`); empty:
    /// any.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// TLS files for a `tcp://` endpoint (absolute paths).
    #[serde(default)]
    pub tls_ca: Option<String>,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
}

/// A Consul or Nomad API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    /// `http://host:port` or `https://host:port`.
    pub url: String,
    /// A file holding the ACL token (absolute path, never the token).
    #[serde(default)]
    pub token_file: Option<String>,
    /// A CA bundle for an `https://` address (absolute path).
    #[serde(default)]
    pub tls_ca: Option<String>,
}

/// One systemd `ExecStart` word: no whitespace, quotes, backslashes,
/// `%` (specifiers) or `$` (variables), and not empty.
fn unit_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "\"'\\%$;`".contains(c))
}

fn abs_path(what: &str, p: &str) -> Result<(), String> {
    if !p.starts_with('/') || !unit_word(p) || p.split('/').any(|s| s == "..") {
        return Err(format!(
            "{what}: an absolute path without spaces, quotes, %, $ or .."
        ));
    }
    Ok(())
}

fn host_pattern(h: &str) -> bool {
    let name = h.strip_prefix("*.").unwrap_or(h);
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

impl Sources {
    pub fn check(&self) -> Result<(), String> {
        match self {
            Sources::None => Ok(()),
            Sources::Docker(Docker {
                endpoint,
                swarm: _,
                network,
                constraints,
                allow_hosts,
                tls_ca,
                tls_cert,
                tls_key,
            }) => {
                let unix = endpoint.strip_prefix("unix://");
                let tcp = endpoint.strip_prefix("tcp://");
                match (unix, tcp) {
                    (Some(p), _) => abs_path("Docker endpoint", p)?,
                    (_, Some(hp)) => {
                        if !unit_word(hp) || !hp.contains(':') || hp.contains('/') {
                            return Err("Docker endpoint: tcp://host:port".into());
                        }
                    }
                    _ => {
                        return Err(
                            "Docker endpoint: unix:///var/run/docker.sock or tcp://host:port"
                                .into(),
                        );
                    }
                }
                let tls = [tls_ca, tls_cert, tls_key];
                if unix.is_some() && tls.iter().any(|t| t.is_some()) {
                    return Err("Docker TLS files go with a tcp:// endpoint".into());
                }
                for (what, t) in ["TLS CA", "TLS certificate", "TLS key"].iter().zip(tls) {
                    if let Some(p) = t {
                        abs_path(what, p)?;
                    }
                }
                if let Some(n) = network
                    && (!unit_word(n) || n.len() > 255)
                {
                    return Err("Docker network: a network name".into());
                }
                if constraints.len() > 16 || allow_hosts.len() > 64 {
                    return Err("at most 16 constraints and 64 allowed hosts".into());
                }
                for c in constraints {
                    match c.split_once('=') {
                        Some((k, _)) if !k.is_empty() && unit_word(c) => {}
                        _ => return Err(format!("constraint {c:?}: label=value")),
                    }
                }
                for h in allow_hosts {
                    if !host_pattern(h) {
                        return Err(format!("allowed host {h:?}: a host name or *.domain"));
                    }
                }
                Ok(())
            }
            Sources::Consul(c) | Sources::Nomad(c) => {
                let rest = c
                    .url
                    .strip_prefix("https://")
                    .or_else(|| c.url.strip_prefix("http://"))
                    .ok_or("catalog address: http://host:port or https://host:port")?;
                if !unit_word(rest) || rest.contains('/') || rest.contains('@') {
                    return Err("catalog address: http://host:port or https://host:port".into());
                }
                if let Some(p) = &c.token_file {
                    abs_path("token file", p)?;
                }
                // (`docker::client::http_endpoint` of the gateway: with
                // anything else it does not start.)
                match (&c.tls_ca, c.url.starts_with("https://")) {
                    (Some(p), true) => abs_path("catalog CA", p),
                    (None, false) => Ok(()),
                    (Some(_), false) => Err("a catalog CA goes with an https:// address".into()),
                    (None, true) => Err("an https:// catalog address needs the file with its CA: the gateway trusts no public authority for it".into()),
                }
            }
        }
    }

    /// The gateway's command-line words for these sources (checked first).
    pub fn flags(&self) -> Result<Vec<String>, String> {
        self.check()?;
        let mut out = Vec::new();
        let mut push = |k: &str, v: &str| {
            out.push(k.to_owned());
            out.push(v.to_owned());
        };
        match self {
            Sources::None => {}
            Sources::Docker(Docker {
                endpoint,
                swarm,
                network,
                constraints,
                allow_hosts,
                tls_ca,
                tls_cert,
                tls_key,
            }) => {
                push("--docker", endpoint);
                if let Some(n) = network {
                    push("--docker-network", n);
                }
                for c in constraints {
                    push("--docker-constraint", c);
                }
                for h in allow_hosts {
                    push("--docker-allow-host", h);
                }
                for (k, v) in [
                    ("--docker-tls-ca", tls_ca),
                    ("--docker-tls-cert", tls_cert),
                    ("--docker-tls-key", tls_key),
                ] {
                    if let Some(p) = v {
                        push(k, p);
                    }
                }
                if *swarm {
                    out.push("--docker-swarm".into());
                }
            }
            Sources::Consul(c) | Sources::Nomad(c) => {
                let flag = if matches!(self, Sources::Consul(_)) {
                    "--consul"
                } else {
                    "--nomad"
                };
                push(flag, &c.url);
                if let Some(p) = &c.token_file {
                    push("--catalog-token-file", p);
                }
                if let Some(p) = &c.tls_ca {
                    push("--catalog-tls-ca", p);
                }
            }
        }
        Ok(out)
    }

    /// Whether the gateway needs the `docker` group (the local socket).
    pub fn needs_docker_group(&self) -> bool {
        matches!(self, Sources::Docker(d) if d.endpoint.starts_with("unix://"))
    }

    /// The narrower rules for a change the panel asks root for, given the
    /// sources installed now ([`Sources::check`] still applies):
    /// - Docker labels are turned on, or their engine changed, only by root
    ///   with the installer: a local engine puts the gateway in the docker
    ///   group (root on the host), and a remote one may claim any host name.
    ///   The panel may tune an engine root already chose.
    /// - A catalog's token and CA files live in [`SOURCE_FILES_DIR`].
    /// - A catalog's token file is the one root installed for this very
    ///   catalog (same kind, same URL): the gateway sends the token to that
    ///   URL, so the panel can neither aim an installed token at another
    ///   host nor pick another file of the folder for a host it chooses.
    /// - A catalog over plain `http://` is reached only at a loopback or
    ///   private address: its token is never sent in clear elsewhere.
    pub fn check_from_panel(&self, current: &Sources) -> Result<(), String> {
        self.check()?;
        match (self, current) {
            (Sources::Docker(new), Sources::Docker(old))
                if new.endpoint == old.endpoint
                    && new.tls_ca == old.tls_ca
                    && new.tls_cert == old.tls_cert
                    && new.tls_key == old.tls_key =>
            {
                Ok(())
            }
            (Sources::Docker(_), _) => Err(
                "Docker labels are turned on, or pointed at another engine, by root on the server: sudo ployrix-gateway-installer sources --json '{\"kind\":\"docker\",...}' (it adds the gateway to the docker group)".into(),
            ),
            (Sources::Consul(c) | Sources::Nomad(c), _) => {
                for (what, f) in [("token file", &c.token_file), ("catalog CA", &c.tls_ca)] {
                    if let Some(p) = f
                        && (!p.starts_with(SOURCE_FILES_DIR) || p.len() == SOURCE_FILES_DIR.len())
                    {
                        return Err(format!(
                            "{what}: a file in {SOURCE_FILES_DIR} (put it there as root)"
                        ));
                    }
                }
                if c.token_file.is_some() {
                    let installed = match (self, current) {
                        (Sources::Consul(_), Sources::Consul(old))
                        | (Sources::Nomad(_), Sources::Nomad(old)) => Some(old),
                        _ => None,
                    };
                    if !installed.is_some_and(|old| {
                        old.token_file == c.token_file && same_endpoint(&old.url, &c.url)
                    }) {
                        return Err("a catalog token is sent only to the catalog root set it up for: keep the installed kind, URL and token file, or set the new ones as root on the server: sudo ployrix-gateway-installer sources --json '{...}'".into());
                    }
                }
                if let Some(rest) = c.url.strip_prefix("http://") {
                    let host = rest.rsplit_once(':').map_or(rest, |(h, _)| h);
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    let near = match host.parse::<std::net::IpAddr>() {
                        Ok(std::net::IpAddr::V4(a)) => a.is_loopback() || a.is_private(),
                        Ok(std::net::IpAddr::V6(a)) => {
                            a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00
                        }
                        Err(_) => host.eq_ignore_ascii_case("localhost"),
                    };
                    if !near {
                        return Err("a catalog over plain http:// only at a loopback or private IP address; use https:// otherwise".into());
                    }
                }
                Ok(())
            }
            (Sources::None, _) => Ok(()),
        }
    }
}

/// Whether two catalog URLs (`scheme://host:port`, see [`Sources::check`])
/// name the same place a token goes to: as written, letter case aside.
fn same_endpoint(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The release source of an installation: a base URL that holds
/// `manifest.json`, `manifest.json.sig` and the files, and the Ed25519
/// public key (base64) that must have signed the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSource {
    pub url: String,
    pub public_key: String,
}

impl UpdateSource {
    pub fn check(&self) -> Result<(), String> {
        crate::outbound::parse(&self.url, "update URL")?;
        crate::release::parse_public(&self.public_key)?;
        Ok(())
    }
}

/// The part of the installer's record (`/etc/ployrix-gateway/installation.json`)
/// the panel reads: what is installed and how it is configured.
#[derive(Debug, Clone, Deserialize)]
pub struct Installation {
    #[serde(default)]
    pub release_version: Option<String>,
    pub installer_version: String,
    pub answers: InstalledAnswers,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InstalledAnswers {
    #[serde(default)]
    pub sources: Sources,
    #[serde(default)]
    pub update: Option<UpdateSource>,
}

impl Installation {
    pub fn version(&self) -> &str {
        self.release_version
            .as_deref()
            .unwrap_or(&self.installer_version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = "/etc/ployrix-gateway/sources/ca.pem";

    #[test]
    fn the_panel_never_turns_on_docker_or_reads_files_outside_its_folder() {
        let docker = |endpoint: &str| {
            Sources::Docker(Docker {
                endpoint: endpoint.into(),
                swarm: false,
                network: None,
                constraints: Vec::new(),
                allow_hosts: Vec::new(),
                tls_ca: None,
                tls_cert: None,
                tls_key: None,
            })
        };
        let local = docker("unix:///var/run/docker.sock");
        let e = local.check_from_panel(&Sources::None).unwrap_err();
        assert!(e.contains("sudo ployrix-gateway-installer sources"), "{e}");
        assert!(
            docker("tcp://203.0.113.9:2375")
                .check_from_panel(&Sources::None)
                .is_err()
        );
        assert!(
            docker("tcp://203.0.113.9:2375")
                .check_from_panel(&local)
                .is_err()
        );
        // Root chose the engine: the panel may tune it.
        let Sources::Docker(mut tuned) = local.clone() else {
            unreachable!()
        };
        tuned.network = Some("web".into());
        assert!(Sources::Docker(tuned).check_from_panel(&local).is_ok());
        // Catalogs: files in the sources folder, plain http only nearby.
        let consul = |url: &str, token: Option<&str>| {
            Sources::Consul(Catalog {
                url: url.into(),
                token_file: token.map(str::to_owned),
                tls_ca: url.starts_with("https://").then(|| CA.to_owned()),
            })
        };
        for (url, token, ok) in [
            ("http://127.0.0.1:8500", None, true),
            // A token only where root installed it (below).
            (
                "http://10.0.0.5:8500",
                Some("/etc/ployrix-gateway/sources/consul.token"),
                false,
            ),
            ("http://localhost:8500", None, true),
            ("http://[::1]:8500", None, true),
            ("https://consul.example.com:8501", None, true),
            ("http://203.0.113.9:80", None, false),
            ("http://consul.example.com:8500", None, false),
            (
                "http://127.0.0.1:8500",
                Some("/etc/ployrix-gateway/dns.token"),
                false,
            ),
            (
                "http://127.0.0.1:8500",
                Some("/etc/ployrix-gateway/sources/"),
                false,
            ),
        ] {
            assert_eq!(
                consul(url, token).check_from_panel(&Sources::None).is_ok(),
                ok,
                "{url} {token:?}"
            );
        }
        assert!(Sources::None.check_from_panel(&local).is_ok());
    }

    /// The gateway starts with no other catalog.
    #[test]
    fn an_https_catalog_needs_its_ca() {
        let catalog = |url: &str, ca: Option<&str>| {
            let c = Catalog {
                url: url.into(),
                token_file: None,
                tls_ca: ca.map(str::to_owned),
            };
            (Sources::Consul(c.clone()).check()).and(Sources::Nomad(c).check())
        };
        assert_eq!(catalog("https://10.0.0.5:8501", Some(CA)), Ok(()));
        assert_eq!(catalog("http://10.0.0.5:8500", None), Ok(()));
        let e = catalog("https://10.0.0.5:8501", None).expect_err("no CA");
        assert!(e.contains("needs the file with its CA"), "{e}");
        catalog("http://10.0.0.5:8500", Some(CA)).expect_err("nothing to check");
    }

    /// A token file root placed is sent only where root installed it for.
    #[test]
    fn the_panel_cannot_send_an_installed_catalog_token_elsewhere() {
        const TOKEN: &str = "/etc/ployrix-gateway/sources/consul.token";
        let catalog = |url: &str, token: Option<&str>, ca: Option<&str>| Catalog {
            url: url.into(),
            token_file: token.map(str::to_owned),
            tls_ca: ca
                .or(url.starts_with("https://").then_some(CA))
                .map(str::to_owned),
        };
        let installed = Sources::Consul(catalog("https://consul.internal:8501", Some(TOKEN), None));
        let refused = |s: Sources, current: &Sources| {
            let e = s.check_from_panel(current).expect_err("refused");
            assert!(e.contains("catalog"), "{e}");
        };
        // Another host, port or scheme with the installed token (a path or
        // user part is no catalog address at all).
        for url in [
            "https://attacker.example:8501",
            "https://consul.internal:8502",
            "https://consul.internal.attacker.example:8501",
            "https://consul.internal:8501@attacker.example",
            "https://consul.internal:8501/v1",
            "https://consul.internal:8501/",
            "http://127.0.0.1:8501",
        ] {
            refused(Sources::Consul(catalog(url, Some(TOKEN), None)), &installed);
        }
        // The other catalog kind (another header, another service).
        refused(
            Sources::Nomad(catalog("https://consul.internal:8501", Some(TOKEN), None)),
            &installed,
        );
        // Another file of the folder for the installed URL, and a token
        // where none (or no catalog) was installed.
        let other = "/etc/ployrix-gateway/sources/nomad.token";
        refused(
            Sources::Consul(catalog("https://consul.internal:8501", Some(other), None)),
            &installed,
        );
        let bare = Sources::Consul(catalog("https://consul.internal:8501", None, None));
        for current in [&bare, &Sources::None] {
            refused(
                Sources::Consul(catalog("https://consul.internal:8501", Some(TOKEN), None)),
                current,
            );
        }
        // Kept as installed (letter case aside), with the same CA bundle or
        // another; and without the token, anywhere.
        for (url, token, ca) in [
            ("https://consul.internal:8501", Some(TOKEN), None),
            ("https://Consul.Internal:8501", Some(TOKEN), None),
            (
                "https://consul.internal:8501",
                Some(TOKEN),
                Some("/etc/ployrix-gateway/sources/other.pem"),
            ),
            ("https://consul.example.com:8501", None, None),
        ] {
            let s = Sources::Consul(catalog(url, token, ca));
            assert!(s.check_from_panel(&installed).is_ok(), "{url} {token:?}");
        }
        assert!(
            Sources::Nomad(catalog("https://nomad.example.com:4646", None, None))
                .check_from_panel(&installed)
                .is_ok()
        );
    }

    fn d() -> Docker {
        Docker {
            endpoint: "unix:///var/run/docker.sock".into(),
            swarm: false,
            network: Some("web".into()),
            constraints: vec!["ployrix.expose=true".into()],
            allow_hosts: vec!["*.example.com".into()],
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
        }
    }

    fn docker() -> Sources {
        Sources::Docker(d())
    }

    #[test]
    fn sources_render_to_gateway_flags() {
        assert_eq!(Sources::None.flags().unwrap(), Vec::<String>::new());
        assert_eq!(
            docker().flags().unwrap(),
            [
                "--docker",
                "unix:///var/run/docker.sock",
                "--docker-network",
                "web",
                "--docker-constraint",
                "ployrix.expose=true",
                "--docker-allow-host",
                "*.example.com"
            ]
        );
        assert!(docker().needs_docker_group());
        let c = Sources::Consul(Catalog {
            url: "https://consul.internal:8501".into(),
            token_file: Some("/etc/ployrix-gateway/consul.token".into()),
            tls_ca: Some("/etc/ployrix-gateway/consul-ca.pem".into()),
        });
        assert_eq!(
            c.flags().unwrap(),
            [
                "--consul",
                "https://consul.internal:8501",
                "--catalog-token-file",
                "/etc/ployrix-gateway/consul.token",
                "--catalog-tls-ca",
                "/etc/ployrix-gateway/consul-ca.pem"
            ]
        );
        assert!(!c.needs_docker_group());
    }

    #[test]
    fn nothing_can_break_out_of_a_unit_word() {
        let bad = [
            Sources::Docker(Docker {
                endpoint: "unix:///var/run/docker.sock --admin 0.0.0.0:1".into(),
                ..d()
            }),
            Sources::Docker(Docker {
                endpoint: "unix://relative.sock".into(),
                ..d()
            }),
            Sources::Docker(Docker {
                endpoint: "unix:///run/../etc/x".into(),
                ..d()
            }),
            Sources::Docker(Docker {
                network: Some("a\nExecStartPre=/bin/sh".into()),
                ..d()
            }),
            Sources::Docker(Docker {
                constraints: vec!["k=%h".into()],
                ..d()
            }),
            Sources::Docker(Docker {
                constraints: vec!["=v".into()],
                ..d()
            }),
            Sources::Docker(Docker {
                allow_hosts: vec!["a b".into()],
                ..d()
            }),
            Sources::Docker(Docker {
                tls_ca: Some("/ca.pem".into()),
                ..d()
            }),
            Sources::Consul(Catalog {
                url: "https://user:pw@consul:8501".into(),
                token_file: None,
                tls_ca: None,
            }),
            Sources::Nomad(Catalog {
                url: "http://nomad:4646".into(),
                token_file: Some("$HOME/token".into()),
                tls_ca: None,
            }),
            Sources::Nomad(Catalog {
                url: "http://nomad:4646".into(),
                token_file: None,
                tls_ca: Some("/ca.pem".into()),
            }),
        ];
        for s in bad {
            assert!(s.flags().is_err(), "{s:?}");
        }
    }

    #[test]
    fn requests_are_closed_and_strict() {
        let e: Envelope = serde_json::from_str(
            r#"{"id":"0123456789abcdef0123456789abcdef","requested_by":"o@example.test",
                "requested_at":1,"request":{"action":"upgrade","version":"0.2.0"}}"#,
        )
        .unwrap();
        e.check().unwrap();
        for bad in [
            r#"{"id":"x","requested_by":"o","requested_at":1,"request":{"action":"upgrade","version":"0.2.0"}}"#,
            r#"{"id":"0123456789abcdef0123456789abcdef","requested_by":"o","requested_at":1,"request":{"action":"run","cmd":"sh"}}"#,
            r#"{"id":"0123456789abcdef0123456789abcdef","requested_by":"o","requested_at":1,"request":{"action":"upgrade","version":"0.2.0","url":"x"}}"#,
            r#"{"id":"0123456789abcdef0123456789abcdef","requested_by":"o","requested_at":1,"request":{"action":"upgrade","version":"../1"}}"#,
        ] {
            let parsed: Result<Envelope, _> = serde_json::from_str(bad);
            assert!(
                parsed.map(|e| e.check()).map_or(true, |r| r.is_err()),
                "{bad}"
            );
        }
    }
}
