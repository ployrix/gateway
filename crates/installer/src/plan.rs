//! What gets installed: the answers (no secrets), and the files rendered
//! from them — the gateway's first configuration, the systemd units and
//! the installation manifest.

use ployrix_gateway_admin::host::{Sources, UpdateSource};
use ployrix_gateway_admin::web::mail;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

pub const MANIFEST: &str = "/etc/ployrix-gateway/install.json";
pub const CONFIG_DIR: &str = "/etc/ployrix-gateway";
pub const GATEWAY_CONFIG: &str = "/etc/ployrix-gateway/gateway.json";
pub const GATEWAY_TOKEN: &str = "/etc/ployrix-gateway/admin-token";
/// The gateway's admin API: a Unix socket, no TCP port (owner
/// ployrix-gateway, group ployrix-gateway, mode 0660, in a 0750 directory).
pub const GATEWAY_SOCKET: &str = "/run/ployrix-gateway/admin.sock";
pub const TLS_DIR: &str = "/etc/ployrix-gateway/tls";
/// The panel's certificate and key when the answers give PEM files
/// ([`Tls::Files`]): root's 0644, and the gateway's 0600. A plain uninstall
/// keeps them with the gateway's state, for a reinstall that serves the
/// kept configuration (which names them).
pub const PANEL_CERT: &str = "/etc/ployrix-gateway/tls/admin-panel.crt";
pub const PANEL_KEY: &str = "/etc/ployrix-gateway/tls/admin-panel.key";
pub const BIN_GATEWAY: &str = "/usr/local/bin/ployrix-gateway";
pub const BIN_ADMIN: &str = "/usr/local/bin/ployrix-gateway-admin";
pub const UNIT_GATEWAY: &str = "/etc/systemd/system/ployrix-gateway.service";
pub const UNIT_ADMIN: &str = "/etc/systemd/system/ployrix-gateway-admin.service";
pub const STATE_DIR: &str = "/var/lib/ployrix-gateway";
/// The gateway's last known good document (its `--state-dir`).
pub const GATEWAY_LAST_KNOWN_GOOD: &str = "/var/lib/ployrix-gateway/last-known-good.json";
/// The sequence and digest of the last document the management API pushed
/// to the gateway (in its `--state-dir`): the gateway refuses a push with
/// a lower sequence, so new panel data cannot be put beside it.
pub const GATEWAY_PUSHED: &str = "/var/lib/ployrix-gateway/pushed.json";
pub const ADMIN_DATA_DIR: &str = "/var/lib/ployrix-gateway-admin";
/// Country databases the panel downloads (DB-IP Lite): written by the
/// panel's account, readable by the gateway's (0750, the gateway's group;
/// the panel's own data directory is 0700, so it cannot live there).
pub const GEOIP_DIR: &str = "/var/lib/ployrix-gateway-geoip";
/// Static sites uploaded in the panel (`site_uploads`): the panel's
/// account writes releases, the gateway's group reads them (0750).
pub const SITES_DIR: &str = "/srv/ployrix-sites";
/// The requests' log and its older files. systemd makes the folder for the
/// gateway's account (`LogsDirectory=`).
pub const LOG_DIR: &str = "/var/log/ployrix-gateway";
/// Requests have a file of their own: the journal takes so many lines a
/// second from one service and drops the rest, and what it drops then are
/// the gateway's own warnings.
pub const ACCESS_LOG: &str = "/var/log/ployrix-gateway/access.log";
/// What a plain `uninstall` left behind (data folders, accounts, files it
/// could not remove), so a later `uninstall --purge` can remove exactly
/// that.
pub const LEFTOVERS: &str = "/etc/ployrix-gateway/uninstalled.json";
pub const USER_GATEWAY: &str = "ployrix-gateway";
pub const USER_ADMIN: &str = "ployrix-gw-admin";
/// The panel's route and upstream in the gateway configuration.
pub const PANEL_ROUTE: &str = "ployrix-admin-panel";
/// The panel's socket for the gateway (panel mode with a public host
/// name): only the gateway's account, in the panel's group, can connect,
/// so the panel believes its `X-Forwarded-For` and nobody else's.
pub const PANEL_SOCKET: &str = "/run/ployrix-gateway-admin/panel.sock";
/// Terminal mode: root's socket (the admin account's, 0600). The panel
/// admits a connection on it only when the kernel reports the peer is
/// root, so no token is stored anywhere; `ployrix-gateway manage` and the
/// CLI use it when no URL or token is given.
pub const ROOT_SOCKET: &str = ployrix_gateway_admin::client::ROOT_SOCKET;
/// Where an earlier terminal installation kept root's API token; repair
/// removes it and revokes the token.
pub const LEGACY_TERMINAL_ACCESS: &str = "/etc/ployrix-gateway/terminal.json";
pub const BIN_INSTALLER: &str = "/usr/local/bin/ployrix-gateway-installer";
/// Root's private folder (0700, in memory on systemd systems, gone at a
/// reboot) for the copies of a kept panel database the installer reads:
/// one folder per run, named by its process id; folders of runs that
/// ended without cleaning up (a crash, `kill -9`) are removed by the next.
pub const INSTALLER_RUN_DIR: &str = "/run/ployrix-gateway-installer";
/// Where the panel leaves host requests and staged releases (its own).
pub const HOST_DIR: &str = "/var/lib/ployrix-gateway-admin/host";
/// Root's side: the status file the panel reads (root:admin 0750 / 0640)
/// and a private work directory for copies of staged releases.
pub const HOST_STATE_DIR: &str = "/var/lib/ployrix-gateway-host";
pub const HOST_STATUS: &str = "/var/lib/ployrix-gateway-host/status.json";
pub const HOST_WORK: &str = "/var/lib/ployrix-gateway-host/work";
pub const UNIT_HOST_SERVICE: &str = "/etc/systemd/system/ployrix-gateway-host.service";
pub const UNIT_HOST_PATH: &str = "/etc/systemd/system/ployrix-gateway-host.path";
pub const HOST_PATH_UNIT: &str = "ployrix-gateway-host.path";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// The gateway and the admin panel.
    Panel,
    /// The gateway and the management API without the web panel or any
    /// TCP listener: managed with `sudo ployrix-gateway manage` and the CLI
    /// on this server, through root's socket ([`ROOT_SOCKET`]).
    Terminal,
    /// The gateway alone, configured by a file.
    Headless,
    /// Managed by a Ployrix control plane (installed through its agent).
    Platform,
}

impl Mode {
    /// The management API (the admin process) runs: panel and terminal.
    pub fn has_api(self) -> bool {
        matches!(self, Self::Panel | Self::Terminal)
    }
}

/// How the panel's hostname gets its certificate (panel mode, served by
/// the gateway on 443).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Tls {
    /// Let's Encrypt (HTTP-01 on port 80); the operator accepted the CA's
    /// terms in the installer.
    Acme {
        email: String,
        staging: bool,
        agreed_to_terms: bool,
    },
    /// PEM files the installer copies to the configuration directory.
    Files { cert: String, key: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Answers {
    pub mode: Mode,
    /// The server's name (node id in logs and metrics).
    pub hostname: String,
    /// Panel mode: the hostname users open (`admin.example.com`); `None`:
    /// the panel stays on loopback (SSH tunnel). Read in lowercase: a
    /// browser sends the host in lowercase in its `Origin`, which the panel
    /// compares with its address.
    #[serde(default, deserialize_with = "lowercase_host")]
    pub panel_host: Option<String>,
    /// Loopback port of the admin process.
    #[serde(default = "default_panel_port")]
    pub panel_port: u16,
    #[serde(default)]
    pub tls: Option<Tls>,
    /// Panel mode: the first owner.
    #[serde(default)]
    pub admin_email: String,
    /// Optional SMTP for password resets (the password is a secret and is
    /// given separately).
    #[serde(default)]
    pub smtp: Option<mail::Settings>,
    #[serde(default = "default_http")]
    pub http_port: u16,
    #[serde(default = "default_https")]
    pub https_port: u16,
    /// The panel's breached-password service (`off` or a range URL).
    #[serde(default = "default_breached")]
    pub breached_passwords: String,
    /// Where the gateway discovers routes besides its configuration.
    #[serde(default)]
    pub sources: Sources,
    /// Panel mode: where signed updates come from and the key that signs
    /// them; `None`: updates are installed with `upgrade` by hand.
    #[serde(default = "default_update")]
    pub update: Option<UpdateSource>,
    /// Static site uploads in the panel (`--sites-dir` [`SITES_DIR`]).
    /// Off unless asked for: uploads let the panel write files the
    /// gateway serves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub site_uploads: bool,
}

/// The Ed25519 public key (base64, 32 bytes) releases are signed with,
/// built in at compile time from `PLOYRIX_GATEWAY_RELEASE_KEY`. Official
/// builds always carry it (`scripts/build-release-binaries.sh` refuses to
/// build a release without); `None`: a developer or self-built installer,
/// which cannot verify a release folder.
pub fn release_key() -> Option<&'static str> {
    option_env!("PLOYRIX_GATEWAY_RELEASE_KEY").filter(|k| !k.is_empty())
}

/// Where the releases of `ployrix/gateway` are published: the latest
/// release's files on GitHub Releases (each download is redirected to
/// GitHub's asset host; the panel follows that).
pub const GITHUB_RELEASES: &str = "https://github.com/ployrix/gateway/releases/latest/download/";

/// The update source of a fresh installation: [`GITHUB_RELEASES`], or the
/// mirror an official build names in `PLOYRIX_GATEWAY_RELEASE_URL`, with
/// the built-in key ([`release_key`]). Without that key there is none (a
/// developer build cannot verify a release). A record that already names a
/// source, or none (`update-source --off`), keeps what it says.
pub fn default_update() -> Option<UpdateSource> {
    let url = option_env!("PLOYRIX_GATEWAY_RELEASE_URL")
        .filter(|u| !u.is_empty())
        .unwrap_or(GITHUB_RELEASES);
    default_update_with(url, release_key())
}

fn default_update_with(url: &str, key: Option<&str>) -> Option<UpdateSource> {
    key.map(|key| UpdateSource {
        url: url.into(),
        public_key: key.into(),
    })
}

fn default_breached() -> String {
    ployrix_gateway_admin::breached::DEFAULT_URL.into()
}

fn default_panel_port() -> u16 {
    9443
}
fn default_http() -> u16 {
    80
}
fn default_https() -> u16 {
    443
}

impl Default for Answers {
    fn default() -> Self {
        Self {
            mode: Mode::Panel,
            hostname: String::new(),
            panel_host: None,
            panel_port: default_panel_port(),
            tls: None,
            admin_email: String::new(),
            smtp: None,
            http_port: default_http(),
            https_port: default_https(),
            breached_passwords: default_breached(),
            sources: Sources::None,
            update: default_update(),
            site_uploads: false,
        }
    }
}

/// A DNS name the gateway accepts as a host.
/// A host name as the panel's address uses it: in lowercase, as browsers
/// send it in `Origin` (host names are case-insensitive).
pub fn host_name(h: &str) -> String {
    h.trim().to_ascii_lowercase()
}

/// [`Answers::panel_host`] and [`Exposure::panel_host`], read in lowercase
/// ([`host_name`]).
fn lowercase_host<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(|h| host_name(&h)))
}

pub fn valid_host(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').count() >= 2
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A server name (node id) the installation accepts. It goes into the
/// gateway unit's `ExecStart`: no systemd specifiers (`%`) or variables
/// (`$`), only letters, digits, dots, dashes and underscores.
pub fn valid_node_name(h: &str) -> bool {
    let h = h.trim();
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl Answers {
    /// Ports the installation listens on, with what for.
    pub fn ports(&self) -> Vec<(u16, &'static str)> {
        let mut p = vec![(self.http_port, "HTTP"), (self.https_port, "HTTPS")];
        match self.mode {
            Mode::Panel => p.push((self.panel_port, "admin panel, loopback")),
            // Root's socket only: no port.
            Mode::Terminal | Mode::Headless | Mode::Platform => {}
        }
        p
    }

    /// Ports that must be open from outside.
    pub fn public_ports(&self) -> Vec<u16> {
        vec![self.http_port, self.https_port]
    }

    /// The keys of `given`, an answers file, that nothing here reads: a
    /// mistyped one would leave the usual value without a word. Those that
    /// begin with `_` or `$` are remarks. (Those inside `tls`, `smtp`,
    /// `sources` and `update` are not looked at.)
    pub fn unknown_keys(&self, given: &serde_json::Value) -> Vec<String> {
        let read = serde_json::to_value(self).unwrap_or_default();
        let given = given.as_object().into_iter().flatten();
        let keys = given.map(|(key, _)| key.clone());
        // (Written only where they are on: see `site_uploads`.)
        keys.filter(|key| read.get(key).is_none() && key != "site_uploads")
            .filter(|key| !key.starts_with(['_', '$']))
            .collect()
    }

    /// Everything wrong with the answers, for people.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        if !valid_node_name(&self.hostname) {
            p.push("the server name is missing or not valid".into());
        }
        let ports = self.ports();
        for (i, (a, _)) in ports.iter().enumerate() {
            if *a == 0 {
                p.push("a port is 0".into());
            }
            if ports[..i].iter().any(|(b, _)| b == a) {
                p.push(format!("port {a} is used twice"));
            }
        }
        if let Err(e) = self.sources.check() {
            p.push(format!("route sources: {e}"));
        }
        if self.mode.has_api() {
            if let Err(e) = ployrix_gateway_admin::breached::Breach::new(&self.breached_passwords) {
                p.push(e);
            }
            if let Some(u) = &self.update
                && let Err(e) = u.check()
            {
                p.push(format!("updates: {e}"));
            }
        }
        if self.site_uploads && !self.mode.has_api() {
            p.push("static site uploads need the management API (panel or terminal mode)".into());
        }
        if self.mode == Mode::Terminal {
            if self.panel_host.is_some() {
                p.push("terminal mode has no web panel, so no panel hostname".into());
            }
            if self.smtp.is_some() {
                p.push("terminal mode has no accounts to email, so no SMTP".into());
            }
        }
        if self.mode == Mode::Panel {
            if let Some(h) = &self.panel_host {
                if !valid_host(h) {
                    p.push(format!("{h} is not a host name"));
                }
                match &self.tls {
                    None => p.push(
                        "the panel's hostname needs a certificate (Let's Encrypt or files)".into(),
                    ),
                    Some(Tls::Acme {
                        email,
                        agreed_to_terms,
                        ..
                    }) => {
                        if !agreed_to_terms {
                            p.push("Let's Encrypt needs you to accept its terms of service".into());
                        }
                        if !email.contains('@') {
                            p.push("Let's Encrypt needs a contact email address".into());
                        }
                    }
                    Some(Tls::Files { cert, key }) => {
                        if !cert.starts_with('/') || !key.starts_with('/') {
                            p.push("give absolute paths to the certificate and key".into());
                        }
                    }
                }
            }
            if self.admin_email.trim().is_empty() || !self.admin_email.contains('@') {
                p.push("the administrator email address is missing".into());
            }
            if let Some(s) = &self.smtp
                && let Err(e) = s.check()
            {
                p.push(format!("email: {e}"));
            }
        }
        p
    }

    /// The gateway gets certificates from an ACME CA (Let's Encrypt).
    pub fn uses_acme(&self) -> bool {
        matches!(self.tls, Some(Tls::Acme { .. }))
    }

    pub fn public_url(&self) -> String {
        // Terminal mode listens on no port; the API still needs an origin
        // for its own checks, and no browser ever opens it.
        if self.mode == Mode::Terminal {
            return "http://localhost".into();
        }
        match self.panel_host.as_deref().map(host_name) {
            Some(h) if self.https_port == 443 => format!("https://{h}"),
            Some(h) => format!("https://{h}:{}", self.https_port),
            None => format!("http://127.0.0.1:{}", self.panel_port),
        }
    }
}

/// The gateway's first configuration document.
pub fn gateway_document(a: &Answers) -> serde_json::Value {
    let mut doc = json!({
        "version": 1,
        "revision": "installer",
        "listeners": [{"name": "web", "address": format!("0.0.0.0:{}", a.http_port), "protocol": "http"}],
    });
    if a.mode != Mode::Panel {
        return doc;
    }
    let Some(host) = a.panel_host.as_deref().map(host_name) else {
        return doc;
    };
    if let Some(l) = doc["listeners"].as_array_mut() {
        l.push(json!({"name": "websecure", "address": format!("0.0.0.0:{}", a.https_port), "protocol": "https"}));
    }
    doc["upstreams"] = json!([{
        "id": PANEL_ROUTE, "tenant": "system",
        "targets": [{"address": format!("unix:{PANEL_SOCKET}")}],
        "health_check": {"path": "/api/v1/health"}
    }]);
    let mut plain = json!({
        "id": format!("{PANEL_ROUTE}-https"), "tenant": "system", "listeners": ["web"], "hosts": [host],
        "action": {"type": "redirect_https"}
    });
    if a.https_port != 443 {
        // That action names no port, and on 443 is another web server.
        plain["action"] = json!({"type": "respond", "status": 404});
        plain["middlewares"] = json!({
            "redirect": {"to": a.public_url(), "permanent": true, "status": 308}
        });
    }
    doc["routes"] = json!([
        plain,
        {"id": PANEL_ROUTE, "tenant": "system", "listeners": ["websecure"], "hosts": [host],
         "action": {"type": "forward", "upstream": PANEL_ROUTE}}
    ]);
    match &a.tls {
        Some(Tls::Acme {
            email,
            staging,
            agreed_to_terms,
        }) => {
            doc["acme"] = json!({
                "directory_url": if *staging {
                    "https://acme-staging-v02.api.letsencrypt.org/directory"
                } else {
                    "https://acme-v02.api.letsencrypt.org/directory"
                },
                "agree_to_terms": agreed_to_terms,
                "contact": [format!("mailto:{email}")],
                "storage_dir": format!("{STATE_DIR}/acme"),
                "certificates": [{"name": "admin-panel", "hosts": [host]}]
            });
        }
        Some(Tls::Files { .. }) => {
            doc["certificates"] = json!([{
                "name": "admin-panel", "hosts": [host],
                "cert_path": PANEL_CERT,
                "key_path": PANEL_KEY
            }]);
        }
        None => {}
    }
    doc
}

const HARDENING: &str = "\
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
";

/// The gateway's unit. Panel and terminal mode: no configuration file
/// (the admin process applies documents; the last known good one is served
/// after restarts).
///
/// The gateway of an earlier release has to start with it too: whoever goes
/// back with that release's installer, or puts its program back by hand,
/// keeps this unit. So `ExecStart=` has no option that is newer than the
/// others: a gateway ends at one it does not know, and passes over a variable.
pub fn gateway_unit(a: &Answers) -> String {
    let config = if a.mode.has_api() {
        String::new()
    } else {
        format!(" \\\n    --config {GATEWAY_CONFIG}")
    };
    // Reaches the panel's socket (0660 in a 0750 directory of its group),
    // and the local Docker socket when Docker labels are a source.
    let mut group_list = Vec::new();
    if a.mode == Mode::Panel && a.panel_host.is_some() {
        group_list.push(USER_ADMIN);
    }
    if a.sources.needs_docker_group() {
        group_list.push("docker");
    }
    let groups = if group_list.is_empty() {
        String::new()
    } else {
        format!("SupplementaryGroups={}\n", group_list.join(" "))
    };
    // Checked words (no spaces, quotes, % or $): see `Sources::flags`.
    // `problems` refuses bad sources before anything is written.
    let mut sources = String::new();
    for w in a.sources.flags().unwrap_or_default() {
        if w.starts_with("--") {
            sources.push_str(" \\\n    ");
        } else {
            sources.push(' ');
        }
        sources.push_str(&w);
    }
    format!(
        "# Installed by ployrix-gateway-installer; `ployrix-gateway-installer repair` rewrites it.
[Unit]
Description=Ployrix Gateway
Wants=network-online.target
After=network-online.target

[Service]
User={USER_GATEWAY}
Group={USER_GATEWAY}
{groups}StateDirectory=ployrix-gateway
StateDirectoryMode=0700
RuntimeDirectory=ployrix-gateway
RuntimeDirectoryMode=0750
# The log of requests, 600 MiB at most: the gateway sees to that itself.
LogsDirectory=ployrix-gateway
LogsDirectoryMode=0750
Environment=GATEWAY_ACCESS_LOG_FILE={ACCESS_LOG}
Environment=GATEWAY_ACCESS_LOG_MAX_MIB=100
Environment=GATEWAY_ACCESS_LOG_KEEP=5
ExecStart={BIN_GATEWAY}{config} \\
    --state-dir {STATE_DIR} \\
    --admin off \\
    --admin-socket {GATEWAY_SOCKET} \\
    --admin-token-file {GATEWAY_TOKEN} \\
    --node-id {node} \\
    --drain-seconds 30 \\
    --log-format json{sources}
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGTERM
TimeoutStopSec=45
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576
ReadWritePaths={STATE_DIR}
{HARDENING}
[Install]
WantedBy=multi-user.target
",
        node = a.hostname.trim(),
    )
}

pub fn admin_unit(a: &Answers) -> String {
    // Public traffic comes through the gateway on the socket; the TCP
    // listener (for an SSH tunnel) believes no forwarding header.
    let mut proxy = if a.panel_host.is_some() {
        format!(" \\\n    --proxy-socket {PANEL_SOCKET}")
    } else {
        String::new()
    };
    // Both modes: root's socket, so `sudo ployrix-gateway manage` on this
    // server needs no token. Terminal mode adds only `--no-web` and no TCP
    // listener: nothing to open in a browser.
    proxy.push_str(&format!(" \\\n    --root-socket {ROOT_SOCKET}"));
    let listen = if a.mode == Mode::Terminal {
        proxy.push_str(" \\\n    --no-web");
        "off".to_owned()
    } else {
        format!("127.0.0.1:{}", a.panel_port)
    };
    // Uploaded sites: the panel writes them, so its sandbox lets it.
    let mut writable = format!("{ADMIN_DATA_DIR} {GEOIP_DIR}");
    let mut chown = "";
    if a.site_uploads {
        proxy.push_str(&format!(" \\\n    --sites-dir {SITES_DIR}"));
        writable.push_str(&format!(" {SITES_DIR}"));
        // After the hardening's `~@privileged`, which refuses fchown
        // (EPERM): the panel gives each release folder and
        // file the gateway's group with fchown on its own handle, since
        // `RestrictSUIDSGID=yes` refuses the setgid bit a folder would need
        // to pass the group on. Without a capability, fchown can only give
        // the panel's own files a group the panel is in.
        chown = "# Uploaded sites: the panel sets its files' group itself (no capability).\nSystemCallFilter=@chown\n";
    }
    format!(
        "# Installed by ployrix-gateway-installer; `ployrix-gateway-installer repair` rewrites it.
[Unit]
Description=Ployrix Gateway admin panel
Wants=network-online.target
After=network-online.target ployrix-gateway.service

[Service]
User={USER_ADMIN}
Group={USER_ADMIN}
# Reads the gateway's admin token (root:{USER_GATEWAY} 0640) and reaches
# its admin socket ({USER_GATEWAY}:{USER_GATEWAY} 0660).
SupplementaryGroups={USER_GATEWAY}
StateDirectory=ployrix-gateway-admin
StateDirectoryMode=0700
RuntimeDirectory=ployrix-gateway-admin
RuntimeDirectoryMode=0750
ExecStart={BIN_ADMIN} serve \\
    --data-dir {ADMIN_DATA_DIR} \\
    --listen {listen} \\
    --public-url {url} \\
    --gateway-admin unix:{GATEWAY_SOCKET} \\
    --gateway-token-file {GATEWAY_TOKEN} \\
    --breached-passwords {breached} \\
    --geoip-dir {GEOIP_DIR} \\
    --host-dir {HOST_DIR} \\
    --host-status {HOST_STATUS} \\
    --installation {MANIFEST}{proxy}
Restart=on-failure
RestartSec=2
CapabilityBoundingSet=
# Password hashing is bounded in the process; this keeps a runaway panel
# from taking memory the gateway needs.
MemoryMax=512M
ReadWritePaths={writable}
{HARDENING}{chown}
[Install]
WantedBy=multi-user.target
",
        url = a.public_url(),
        breached = a.breached_passwords.trim(),
    )
}

/// One file the installation owns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Owned {
    pub path: String,
    pub sha256: String,
}

/// What an installation put on the system, so upgrade, repair and
/// uninstall touch exactly that.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub installer_version: String,
    pub installed_at: u64,
    pub answers: Answers,
    pub files: Vec<Owned>,
    pub units: Vec<String>,
    pub users_created: Vec<String>,
    /// The release installed (`upgrade` records it; older records: the
    /// installer's version).
    #[serde(default)]
    pub release_version: Option<String>,
    /// Units enabled but not restarted with the services (the host path
    /// unit).
    #[serde(default)]
    pub extra_units: Vec<String>,
    /// The programs were replaced by hand from a folder that names no
    /// version (`upgrade --allow-unsigned --allow-downgrade`): nothing can
    /// tell whether a release is newer, so the panel's updates are refused
    /// until a release that names its version is installed by hand.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub release_version_unknown: bool,
    /// The installer made [`SITES_DIR`] (it was not there before), so
    /// `uninstall --purge` removes it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sites_dir_created: bool,
    /// The user id each account of [`Manifest::users_created`] had when the
    /// installer created it: an account is deleted only while its name
    /// still has that id (records of older installers have none, and their
    /// accounts are kept).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub user_ids: BTreeMap<String, u32>,
    /// The release before this one, when the panel's database is kept as
    /// that release left it: `upgrade --allow-downgrade` to exactly it puts
    /// that database back. One only; the next upgrade replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_database: Option<String>,
}

/// What a plain `uninstall` kept ([`LEFTOVERS`]): only paths and names the
/// installer itself creates. A later `uninstall --purge` removes them and
/// refuses a record that names anything else. Files the operator changed
/// are not listed for removal: they are the operator's, and stay with
/// either order of `uninstall` and `uninstall --purge` ([`Leftovers::changed`]
/// only names them).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Leftovers {
    /// Data folders (some of [`DATA_DIRS`] and [`SITES_DIR`]).
    pub dirs: Vec<String>,
    /// Service accounts the installation created.
    pub users: Vec<String>,
    /// Files still as the installer wrote them that could not be removed.
    pub files: Vec<LeftFile>,
    /// Files the operator changed after installing: kept, never removed;
    /// named so that purge can say so again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<String>,
    /// The user id of each account in [`Leftovers::users`] when it was
    /// created ([`Manifest::user_ids`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub user_ids: BTreeMap<String, u32>,
    /// The requests' log ([`LOG_DIR`]) was kept. Not one of
    /// [`Leftovers::dirs`]: an installer that does not know the folder
    /// refuses the whole record for it, and then installs nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_dir: bool,
    /// The mode of the installation whose panel data ([`ADMIN_DATA_DIR`])
    /// was kept: a reinstall reuses that data only in the same mode.
    /// Records of older installers have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// The user and group ids each service account had at the uninstall:
    /// the owners of the kept folders. A reinstall reuses a kept folder
    /// only while those ids are free or still held by the same names (a
    /// recycled id would hand the folder to another account), and only
    /// when every entry in it still belongs to them or to root. Records of
    /// older installers have none, and their data is not reused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub owners: BTreeMap<String, AccountIds>,
    /// How the panel whose data was kept was reached (panel mode): a
    /// reinstall that reuses the data serves the panel exactly so (its
    /// address, socket, certificate and session cookie belong together),
    /// and refuses answers that ask for another. Records of older
    /// installers have none, and their panel data is not reused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<Exposure>,
}

/// How a panel-mode installation is reached: what its panel unit
/// (`--public-url`, `--proxy-socket`, `--listen`), the gateway's unit
/// (`SupplementaryGroups=`) and the panel's session cookie (`__Host-` on
/// `https://`) follow from. A plain uninstall records it
/// ([`Leftovers::exposure`]); a reuse of the kept panel data takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    /// [`Answers::panel_host`] (read in lowercase, as it is).
    #[serde(default, deserialize_with = "lowercase_host")]
    pub panel_host: Option<String>,
    /// [`Answers::panel_port`].
    pub panel_port: u16,
    /// [`Answers::http_port`].
    pub http_port: u16,
    /// [`Answers::https_port`].
    pub https_port: u16,
    /// [`Answers::tls`]; certificate files are named where the installation
    /// keeps its copies ([`PANEL_CERT`], [`PANEL_KEY`]), not where the
    /// answers had them.
    pub tls: Option<Tls>,
}

/// The answers' keys an [`Exposure`] is made of.
pub const EXPOSURE_KEYS: [&str; 5] = ["panel_host", "panel_port", "http_port", "https_port", "tls"];

impl Exposure {
    /// How `a` exposes the panel.
    pub fn of(a: &Answers) -> Self {
        Self {
            panel_host: a.panel_host.as_deref().map(host_name),
            panel_port: a.panel_port,
            http_port: a.http_port,
            https_port: a.https_port,
            tls: a.tls.as_ref().map(|t| match t {
                Tls::Files { .. } => Tls::Files {
                    cert: PANEL_CERT.into(),
                    key: PANEL_KEY.into(),
                },
                acme => acme.clone(),
            }),
        }
    }

    /// Whether `a` asks for this exposure. Certificate files the answers
    /// give are the same exposure (they replace the kept copies).
    pub fn matches(&self, a: &Answers) -> bool {
        *self == Self::of(a)
    }

    /// `a` with this exposure; certificate files the answers give stay
    /// (they replace the kept copies).
    pub fn apply_to(&self, a: &mut Answers) {
        let given_files =
            matches!(a.tls, Some(Tls::Files { .. })) && matches!(self.tls, Some(Tls::Files { .. }));
        a.panel_host.clone_from(&self.panel_host);
        a.panel_port = self.panel_port;
        a.http_port = self.http_port;
        a.https_port = self.https_port;
        if !given_files {
            a.tls.clone_from(&self.tls);
        }
    }

    /// Fills each of [`EXPOSURE_KEYS`] that the answers' JSON leaves out
    /// with this exposure's value.
    pub fn fill(&self, answers: &mut serde_json::Value) {
        let mine = self.json();
        if let (Some(o), Some(m)) = (answers.as_object_mut(), mine.as_object()) {
            for k in EXPOSURE_KEYS {
                if !o.contains_key(k)
                    && let Some(v) = m.get(k)
                {
                    o.insert(k.to_owned(), v.clone());
                }
            }
        }
    }

    /// The answers' keys for this exposure, as an answers file has them.
    pub fn json(&self) -> serde_json::Value {
        json!({
            "panel_host": self.panel_host,
            "panel_port": self.panel_port,
            "http_port": self.http_port,
            "https_port": self.https_port,
            "tls": self.tls,
        })
    }

    /// One line for people: the address, the certificate and the ports of
    /// the installation.
    pub fn describe(&self) -> String {
        let process = match &self.panel_host {
            Some(_) => format!(", panel process on 127.0.0.1:{}", self.panel_port),
            None => String::new(),
        };
        format!(
            "{}; HTTP port {}, HTTPS port {}{process}",
            self.reached(),
            self.http_port,
            self.https_port
        )
    }

    /// The address and the certificate, for people.
    pub fn reached(&self) -> String {
        let tls = match &self.tls {
            None => "no certificate".to_owned(),
            Some(Tls::Acme { email, staging, .. }) => format!(
                "Let's Encrypt{} ({email})",
                if *staging { " staging" } else { "" }
            ),
            Some(Tls::Files { .. }) => format!("certificate files ({PANEL_CERT})"),
        };
        let url = Answers {
            mode: Mode::Panel,
            panel_host: self.panel_host.clone(),
            panel_port: self.panel_port,
            https_port: self.https_port,
            ..Answers::default()
        }
        .public_url();
        match &self.panel_host {
            Some(h) => format!("{url}: panel hostname {h} through the gateway, {tls}"),
            None => format!("{url}: loopback only (no panel hostname), {tls}"),
        }
    }

    /// Refuses an exposure no installation has: it goes into units.
    pub fn check(&self) -> Result<(), String> {
        let bad = |what: &str| Err(format!("{LEFTOVERS} records {what}; nothing was changed"));
        if let Some(h) = &self.panel_host
            && !valid_host(h)
        {
            return bad("a panel hostname that is not a host name");
        }
        if [self.panel_port, self.http_port, self.https_port].contains(&0) {
            return bad("port 0 for the panel");
        }
        match &self.tls {
            Some(Tls::Files { cert, key }) if cert != PANEL_CERT || key != PANEL_KEY => {
                bad("certificate files elsewhere than the installation keeps them")
            }
            Some(Tls::Acme { email, .. }) if email.chars().any(char::is_control) => {
                bad("an unusual Let's Encrypt contact")
            }
            _ => Ok(()),
        }
    }
}

/// A service account's ids as [`Leftovers::owners`] records them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountIds {
    pub uid: u32,
    pub gid: u32,
    /// The name of its primary group.
    pub group: String,
}

/// A user or group name as `useradd` makes them: lowercase letters,
/// digits, `_` and `-`, at most 32, not starting with `-`.
pub fn valid_account_name(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && !n.starts_with('-')
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A file in [`Leftovers::files`]: with the hash of what the installer
/// wrote, so purge removes it only while it still holds exactly that.
/// Records of older installers name only the path (a file the operator
/// changed); such a file is kept.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum LeftFile {
    Written(Owned),
    Unhashed(String),
}

impl LeftFile {
    pub fn path(&self) -> &str {
        match self {
            LeftFile::Written(o) => &o.path,
            LeftFile::Unhashed(p) => p,
        }
    }
}

/// What `install --fresh` moves aside to `<folder>.old-<time>` when it is
/// there: the panel's data, the gateway's state, the country databases.
pub const FRESH_ASIDE: [&str; 3] = [ADMIN_DATA_DIR, STATE_DIR, GEOIP_DIR];

/// The data folders every installation may leave.
pub const DATA_DIRS: [&str; 4] = [ADMIN_DATA_DIR, STATE_DIR, HOST_STATE_DIR, GEOIP_DIR];

/// The files the installer writes outside the data folders. One it was
/// writing when it was killed is left beside its place, under another name
/// ([`crate::sys::write_owned`]); the next run removes it.
pub const WRITTEN: [&str; 13] = [
    BIN_GATEWAY,
    BIN_ADMIN,
    BIN_INSTALLER,
    UNIT_GATEWAY,
    UNIT_ADMIN,
    UNIT_HOST_SERVICE,
    UNIT_HOST_PATH,
    GATEWAY_CONFIG,
    GATEWAY_TOKEN,
    PANEL_CERT,
    PANEL_KEY,
    MANIFEST,
    LEFTOVERS,
];

/// Files the installer writes (and so may keep after a plain uninstall):
/// its programs, its units, and files in its configuration folder.
pub fn installer_file(path: &str) -> bool {
    let plain = !path.split('/').any(|c| c == ".." || c == ".");
    plain
        && ([
            BIN_GATEWAY,
            BIN_ADMIN,
            BIN_INSTALLER,
            UNIT_GATEWAY,
            UNIT_ADMIN,
            UNIT_HOST_SERVICE,
            UNIT_HOST_PATH,
        ]
        .contains(&path)
            || path
                .strip_prefix(CONFIG_DIR)
                .and_then(|r| r.strip_prefix('/'))
                .is_some_and(|r| !r.is_empty()))
}

impl Leftovers {
    /// Refuses a record naming a folder, account or file the installer
    /// does not create.
    pub fn check(&self) -> Result<(), String> {
        for d in &self.dirs {
            if !DATA_DIRS.contains(&d.as_str()) && d != SITES_DIR {
                return Err(format!(
                    "{LEFTOVERS} names {d}, which is not a folder the installer creates; nothing was removed"
                ));
            }
        }
        if let Some(e) = &self.exposure {
            e.check()?;
        }
        for (u, ids) in &self.owners {
            if ids.uid == 0 || ids.gid == 0 || !valid_account_name(&ids.group) {
                return Err(format!(
                    "{LEFTOVERS} names root or an unusual group for the account {u}; nothing was removed"
                ));
            }
        }
        for u in self
            .users
            .iter()
            .chain(self.user_ids.keys())
            .chain(self.owners.keys())
        {
            if u != USER_GATEWAY && u != USER_ADMIN {
                return Err(format!(
                    "{LEFTOVERS} names the account {u}, which the installer does not create; nothing was removed"
                ));
            }
        }
        for f in self
            .files
            .iter()
            .map(LeftFile::path)
            .chain(self.changed.iter().map(String::as_str))
        {
            if !installer_file(f) {
                return Err(format!(
                    "{LEFTOVERS} names {f}, which is not a file the installer writes; nothing was removed"
                ));
            }
        }
        Ok(())
    }
}

/// Root's service for the panel's host requests (`apply-request`): a
/// oneshot started by [`host_path_unit`] when a request appears.
///
/// It runs as root because it replaces programs and units, but it is
/// confined to that work: the file system is read-only except for the
/// places an update or a sources change writes, the capabilities are the
/// two it uses (`CAP_CHOWN` for the status file's group, `CAP_DAC_OVERRIDE`
/// to read and clear the panel account's request directory and to reach
/// the gateway's socket), the network is loopback only (health checks),
/// and the system calls are those of an ordinary service plus `chown`.
/// Services are restarted by asking systemd (`systemctl`), which needs
/// none of what is taken away here.
pub fn host_service_unit() -> String {
    format!(
        "# Installed by ployrix-gateway-installer; `ployrix-gateway-installer repair` rewrites it.
[Unit]
Description=Ployrix Gateway host requests from the admin panel (upgrade, route sources, restart)
After=ployrix-gateway.service
# Requests come one after another (the panel allows one at a time and each
# run is short and bounded); systemd's default of 5 starts in 10 s would
# lock the path unit until the next boot.
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart={BIN_INSTALLER} apply-request
TimeoutStartSec=20min
# A stop is for the run alone, which ends by itself when it is half-way in
# an update, and not for the command it waits for.
KillMode=mixed
# An update stops the panel for a while. However this ends (killed, out of
# memory, too slow), the panel is started again; one that runs is left
# alone, and one without its database says so and does not start.
ExecStopPost=-/bin/systemctl start --no-block ployrix-gateway-admin.service
# systemctl, run without CAP_SYS_PTRACE, cannot tell that it is not in a
# chroot; told so, every systemd version carries the request out.
Environment={ignore_chroot}=1
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE
AmbientCapabilities=
# Programs, the installation record and token, units, root's status and
# work directory, the panel's request directory (inside its data directory,
# named by the parent the panel's account cannot replace).
ReadWritePaths={bin_dir} {CONFIG_DIR} {unit_dir} {HOST_STATE_DIR} {ADMIN_DATA_DIR}
IPAddressDeny=any
IPAddressAllow=localhost
{HARDENING}SystemCallFilter=@chown

",
        ignore_chroot = crate::sys::IGNORE_CHROOT,
        bin_dir = parent(BIN_INSTALLER),
        unit_dir = parent(UNIT_HOST_SERVICE)
    )
}

/// The directory of an absolute path constant.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("/", |(dir, _)| dir)
}

/// Starts [`host_service_unit`] when the panel leaves a request.
pub fn host_path_unit() -> String {
    format!(
        "# Installed by ployrix-gateway-installer; `ployrix-gateway-installer repair` rewrites it.
[Unit]
Description=Ployrix Gateway host requests from the admin panel

[Path]
PathExists={HOST_DIR}/{request}
Unit=ployrix-gateway-host.service

[Install]
WantedBy=multi-user.target
",
        request = ployrix_gateway_admin::host::REQUEST_FILE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_installation_takes_updates_from_github_releases() {
        // A valid base64 key of 32 bytes (the generator point; not a
        // small-order one).
        let key = "WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY=";
        let u = default_update_with(GITHUB_RELEASES, Some(key)).expect("a source");
        assert_eq!(
            u.url,
            "https://github.com/ployrix/gateway/releases/latest/download/"
        );
        u.check().expect("a source the panel accepts");
        // Without a release key nothing can be verified: no source.
        assert_eq!(default_update_with(GITHUB_RELEASES, None), None);
    }

    /// A panel host name given in capitals is used in lowercase everywhere
    /// the panel's address is built (its `--public-url`, the gateway's
    /// routes, the recorded exposure): a browser's `Origin` carries the host
    /// in lowercase, and the panel compares it with that address.
    #[test]
    fn the_panel_host_is_used_in_lowercase() {
        let a: Answers = serde_json::from_value(json!({
            "mode": "panel", "hostname": "gw1", "admin_email": "o@example.com",
            "panel_host": "GW.Example.COM",
            "tls": {"type": "acme", "email": "o@example.com", "staging": false, "agreed_to_terms": true}
        }))
        .expect("answers");
        assert_eq!(a.panel_host.as_deref(), Some("gw.example.com"));
        assert_eq!(a.public_url(), "https://gw.example.com");
        assert!(admin_unit(&a).contains("--public-url https://gw.example.com"));
        let doc = gateway_document(&a);
        assert!(
            doc["routes"]
                .as_array()
                .expect("routes")
                .iter()
                .all(|r| r["hosts"] == json!(["gw.example.com"])),
            "{doc}"
        );
        // Given in capitals by hand (not through a file): the same address.
        let by_hand = Answers {
            panel_host: Some("GW.Example.COM".into()),
            ..a.clone()
        };
        assert_eq!(by_hand.public_url(), "https://gw.example.com");
        assert!(Exposure::of(&a).matches(&by_hand));
        let e: Exposure = serde_json::from_value(json!({
            "panel_host": "GW.example.com", "panel_port": a.panel_port,
            "http_port": a.http_port, "https_port": a.https_port,
            "tls": serde_json::to_value(&a.tls).expect("tls")
        }))
        .expect("exposure");
        assert!(e.matches(&a), "{e:?}");
    }

    #[test]
    fn requests_in_a_row_never_lock_the_host_service() {
        let unit = host_service_unit();
        assert!(unit.contains("\nStartLimitIntervalSec=0\n"), "{unit}");
        assert!(unit.find("StartLimitIntervalSec").unwrap() < unit.find("[Service]").unwrap());
    }

    /// The value of the last `key=` line in the unit's `[Service]` part.
    fn directive<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
        unit.lines()
            .filter_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
            .collect()
    }

    /// What the unit in `deploy/systemd` shuts off, the installer's does too.
    #[test]
    fn the_gateways_unit_is_as_confined_as_the_shipped_one() {
        let shipped = include_str!("../../../deploy/systemd/ployrix-gateway.service");
        let ours = gateway_unit(&Answers::default());
        let keys = [
            "NoNewPrivileges",
            "ProtectSystem",
            "ProtectHome",
            "PrivateTmp",
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectControlGroups",
            "ProtectClock",
            "ProtectHostname",
            "ProtectProc",
            "ProcSubset",
            "RestrictNamespaces",
            "RestrictRealtime",
            "RestrictSUIDSGID",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "SystemCallArchitectures",
            "SystemCallFilter",
            "SystemCallErrorNumber",
            "CapabilityBoundingSet",
            "UMask",
        ];
        for key in keys {
            let want = directive(shipped, key);
            assert!(!want.is_empty(), "{key} is gone from the shipped unit");
            assert_eq!(directive(&ours, key), want, "{key}");
        }
    }

    /// Requests go to a file of their own in both units, and the folder is
    /// the gateway's account's alone.
    #[test]
    fn both_units_keep_the_requests_out_of_the_journal() {
        let shipped = include_str!("../../../deploy/systemd/ployrix-gateway.service");
        let ours = gateway_unit(&panel());
        for unit in [shipped, &ours] {
            assert_eq!(directive(unit, "LogsDirectory"), ["ployrix-gateway"]);
            assert_eq!(directive(unit, "LogsDirectoryMode"), ["0750"]);
            assert_eq!(
                directive(unit, "Environment"),
                [
                    "GATEWAY_ACCESS_LOG_FILE=/var/log/ployrix-gateway/access.log",
                    "GATEWAY_ACCESS_LOG_MAX_MIB=100",
                    "GATEWAY_ACCESS_LOG_KEEP=5",
                ]
            );
        }
    }

    /// The installer of the release before goes back to it and leaves the
    /// unit, and so does whoever puts its program back by hand. That gateway
    /// ends at an option it does not know.
    #[test]
    fn the_gateway_of_the_release_before_starts_with_both_units() {
        let known = [
            "--config",
            "--state-dir",
            "--admin",
            "--admin-socket",
            "--admin-token-file",
            "--node-id",
            "--drain-seconds",
            "--log-format",
        ];
        let shipped = include_str!("../../../deploy/systemd/ployrix-gateway.service");
        let headless = Answers {
            mode: Mode::Headless,
            ..Answers::default()
        };
        for unit in [shipped, &gateway_unit(&panel()), &gateway_unit(&headless)] {
            let settings = unit.lines().filter(|l| !l.starts_with('#'));
            let words = settings.flat_map(str::split_whitespace);
            let options: Vec<&str> = words.filter(|w| w.starts_with("--")).collect();
            assert!(options.contains(&"--log-format"), "{unit}");
            for option in options {
                assert!(known.contains(&option), "{option} is new: {unit}");
            }
        }
    }

    #[test]
    fn the_root_helper_is_confined_to_what_a_request_needs() {
        let unit = host_service_unit();
        // No privilege beyond changing an owner and passing file modes.
        assert_eq!(
            directive(&unit, "CapabilityBoundingSet"),
            ["CAP_CHOWN CAP_DAC_OVERRIDE"],
            "{unit}"
        );
        assert_eq!(directive(&unit, "AmbientCapabilities"), [""]);
        // The whole file system read-only but the places a request writes.
        assert_eq!(directive(&unit, "ProtectSystem"), ["strict"]);
        assert_eq!(
            directive(&unit, "ReadWritePaths"),
            [
                "/usr/local/bin /etc/ployrix-gateway /etc/systemd/system /var/lib/ployrix-gateway-host /var/lib/ployrix-gateway-admin"
            ]
        );
        for on in [
            "NoNewPrivileges",
            "ProtectHome",
            "PrivateTmp",
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectControlGroups",
            "ProtectClock",
            "ProtectHostname",
            "RestrictNamespaces",
            "RestrictRealtime",
            "RestrictSUIDSGID",
            "LockPersonality",
            "MemoryDenyWriteExecute",
        ] {
            assert_eq!(directive(&unit, on), ["yes"], "{on}");
        }
        // The panel is not left stopped by an update that was killed.
        assert_eq!(
            directive(&unit, "ExecStopPost"),
            ["-/bin/systemctl start --no-block ployrix-gateway-admin.service"]
        );
        assert_eq!(directive(&unit, "KillMode"), ["mixed"]);
        assert_eq!(directive(&unit, "SystemCallArchitectures"), ["native"]);
        assert_eq!(directive(&unit, "ProtectProc"), ["invisible"]);
        assert_eq!(directive(&unit, "ProcSubset"), ["pid"]);
        // An ordinary service's calls, none of the privileged ones but
        // chown (added back last: later lines change earlier ones).
        assert_eq!(
            directive(&unit, "SystemCallFilter"),
            ["@system-service", "~@privileged @resources", "@chown"]
        );
        assert_eq!(
            directive(&unit, "RestrictAddressFamilies"),
            ["AF_INET AF_INET6 AF_UNIX"]
        );
        assert_eq!(directive(&unit, "IPAddressDeny"), ["any"]);
        assert_eq!(directive(&unit, "IPAddressAllow"), ["localhost"]);
        assert_eq!(directive(&unit, "UMask"), ["0077"]);
        assert_eq!(directive(&unit, "Environment"), ["SYSTEMD_IGNORE_CHROOT=1"]);
        // One section each, nothing after [Service] that would end it early.
        assert_eq!(unit.matches("[Service]").count(), 1);
        assert!(!unit.contains("[Install]"), "started by the path unit only");
    }

    /// The services' own units keep every confinement they had.
    #[test]
    fn the_gateway_and_the_panel_keep_their_sandbox() {
        for unit in [gateway_unit(&panel()), admin_unit(&panel())] {
            assert_eq!(directive(&unit, "ProtectSystem"), ["strict"], "{unit}");
            assert_eq!(directive(&unit, "NoNewPrivileges"), ["yes"]);
            assert_eq!(directive(&unit, "ProtectProc"), ["invisible"]);
            assert_eq!(directive(&unit, "ProcSubset"), ["pid"]);
            assert_eq!(
                directive(&unit, "SystemCallFilter"),
                ["@system-service", "~@privileged @resources"]
            );
        }
    }

    fn panel() -> Answers {
        Answers {
            hostname: "gw1".into(),
            panel_host: Some("admin.example.com".into()),
            tls: Some(Tls::Acme {
                email: "ops@example.com".into(),
                staging: false,
                agreed_to_terms: true,
            }),
            admin_email: "ops@example.com".into(),
            ..Answers::default()
        }
    }

    #[test]
    fn rendered_documents_are_valid_gateway_configurations() {
        for a in [
            panel(),
            Answers {
                tls: Some(Tls::Files {
                    cert: "/c.pem".into(),
                    key: "/k.pem".into(),
                }),
                ..panel()
            },
            Answers {
                panel_host: None,
                tls: None,
                ..panel()
            },
            Answers {
                mode: Mode::Headless,
                ..Answers {
                    hostname: "gw1".into(),
                    ..Answers::default()
                }
            },
        ] {
            assert!(a.problems().is_empty(), "{:?}", a.problems());
            let doc = gateway_document(&a);
            ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes())
                .unwrap_or_else(|e| panic!("{e}: {doc}"));
        }
    }

    /// Who opens the panel's name by plain HTTP is led to the panel's own
    /// port. On 443 may be another web server, and later the sites.
    #[test]
    fn the_panels_plain_address_leads_to_the_panel() {
        let usual = gateway_document(&panel());
        assert_eq!(usual["routes"][0]["action"]["type"], "redirect_https");
        let a = Answers {
            http_port: 8080,
            https_port: 8443,
            ..panel()
        };
        let doc = gateway_document(&a);
        let read = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{e}: {doc}"));
        let route = &read.routes[0];
        assert_eq!(route.id, "ployrix-admin-panel-https");
        let to = route.middlewares.redirect.as_ref().expect("a redirect");
        assert_eq!(to.to, a.public_url());
        // (The page that was asked for, as `redirect_https` does it.)
        assert_eq!((to.code(), to.path.is_none()), (308, true));
    }

    /// Both modes give root its socket (`sudo ployrix-gateway manage` with
    /// no token); terminal mode adds only `--no-web` and no TCP listener.
    #[test]
    fn panel_and_terminal_mode_both_open_roots_socket() {
        let socket = format!("--root-socket {ROOT_SOCKET}");
        for a in [
            panel(),
            Answers {
                panel_host: None,
                tls: None,
                ..panel()
            },
        ] {
            let u = admin_unit(&a);
            assert!(u.contains(&socket), "{u}");
            assert!(!u.contains("--no-web"), "{u}");
            assert!(
                u.contains(&format!("--listen 127.0.0.1:{}", a.panel_port)),
                "{u}"
            );
        }
        let terminal = Answers {
            mode: Mode::Terminal,
            panel_host: None,
            tls: None,
            smtp: None,
            ..panel()
        };
        let t = admin_unit(&terminal);
        assert!(t.contains(&socket) && t.contains("--no-web") && t.contains("--listen off"));
        // Nothing else differs but those flags and the panel's own address.
        let strip = |u: &str| {
            u.replace(" \\\n    --no-web", "")
                .replace("--listen off", "")
                .replace(&format!("--listen 127.0.0.1:{}", terminal.panel_port), "")
                .replace(&terminal.public_url(), "")
        };
        let mut p = panel();
        p.panel_host = None;
        p.tls = None;
        let pu = admin_unit(&p).replace(&p.public_url(), "");
        assert_eq!(strip(&t), strip(&pu));
    }

    #[test]
    fn site_uploads_are_off_unless_asked_and_then_open_only_the_sites_folder() {
        let off = admin_unit(&panel());
        assert!(!off.contains("--sites-dir"), "{off}");
        assert!(
            !serde_json::to_string(&panel())
                .expect("json")
                .contains("site_uploads")
        );
        let a: Answers = serde_json::from_str(
            r#"{"mode":"panel","hostname":"gw1","admin_email":"o@example.com","site_uploads":true}"#,
        )
        .expect("answers");
        assert!(
            a.site_uploads && a.problems().is_empty(),
            "{:?}",
            a.problems()
        );
        let on = admin_unit(&a);
        assert!(on.contains("--sites-dir /srv/ployrix-sites"), "{on}");
        assert_eq!(
            directive(&on, "ReadWritePaths"),
            ["/var/lib/ployrix-gateway-admin /var/lib/ployrix-gateway-geoip /srv/ployrix-sites"]
        );
        let terminal = Answers {
            mode: Mode::Terminal,
            panel_host: None,
            tls: None,
            ..a.clone()
        };
        assert!(admin_unit(&terminal).contains("--sites-dir /srv/ployrix-sites"));
        // The panel sets its release files' group with fchown, which the
        // hardening's `~@privileged` refuses (EPERM): allowed back after it,
        // and only with site uploads on.
        let filters = directive(&on, "SystemCallFilter");
        assert_eq!(filters.last(), Some(&"@chown"), "{on}");
        assert!(filters.contains(&"~@privileged @resources"), "{on}");
        assert!(!directive(&off, "SystemCallFilter").contains(&"@chown"));
        assert!(!gateway_unit(&a).contains("@chown"));
        let headless = Answers {
            mode: Mode::Headless,
            ..a
        };
        assert!(
            headless
                .problems()
                .iter()
                .any(|p| p.contains("site uploads")),
            "{:?}",
            headless.problems()
        );
    }

    #[test]
    fn answers_are_checked() {
        let mut a = panel();
        a.breached_passwords = "https://mirror.example.com/%h/".into();
        assert!(
            a.problems()
                .iter()
                .any(|p| p.contains("--breached-passwords"))
        );
        a.breached_passwords = "off".into();
        assert!(a.problems().is_empty(), "{:?}", a.problems());
        assert!(admin_unit(&a).contains("--breached-passwords off"));
        a.panel_port = 443;
        assert!(a.problems().iter().any(|p| p.contains("twice")));
        let a = Answers {
            tls: Some(Tls::Acme {
                email: "x@y.z".into(),
                staging: false,
                agreed_to_terms: false,
            }),
            ..panel()
        };
        assert!(a.problems().iter().any(|p| p.contains("terms")));
        let a = Answers {
            panel_host: Some("not a host".into()),
            ..panel()
        };
        assert!(!a.problems().is_empty());
        let a = Answers {
            hostname: String::new(),
            ..panel()
        };
        assert!(!a.problems().is_empty());
        for bad in ["gw%n", "gw$HOME", "gw;x"] {
            let a = Answers {
                hostname: bad.into(),
                ..panel()
            };
            assert!(!a.problems().is_empty(), "{bad}");
        }
    }

    #[test]
    fn units_run_unprivileged_and_share_only_the_token_by_group() {
        let a = panel();
        assert!(gateway_unit(&a).contains("--admin off"));
        assert!(gateway_unit(&a).contains("--admin-socket /run/ployrix-gateway/admin.sock"));
        assert!(gateway_unit(&a).contains("RuntimeDirectoryMode=0750"));
        assert!(admin_unit(&a).contains("--gateway-admin unix:/run/ployrix-gateway/admin.sock"));
        assert!(admin_unit(&a).contains("MemoryMax="));
        let a = panel();
        let g = gateway_unit(&a);
        assert!(
            g.contains("User=ployrix-gateway")
                && g.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE")
        );
        assert!(
            !g.contains("--config"),
            "panel mode: the panel owns the configuration"
        );
        assert!(g.contains("--admin-token-file /etc/ployrix-gateway/admin-token"));
        assert!(admin_unit(&a).contains("SupplementaryGroups=ployrix-gateway"));
        let h = gateway_unit(&Answers {
            mode: Mode::Headless,
            ..panel()
        });
        assert!(h.contains("--config /etc/ployrix-gateway/gateway.json"));
        let u = admin_unit(&a);
        assert!(
            u.contains("--public-url https://admin.example.com")
                && u.contains("--proxy-socket /run/ployrix-gateway-admin/panel.sock")
                && u.contains("--breached-passwords https://api.pwnedpasswords.com/range/")
                && !u.contains("--trusted-proxy")
                && u.contains("RuntimeDirectoryMode=0750")
        );
        assert!(gateway_unit(&a).contains("SupplementaryGroups=ployrix-gw-admin"));
        assert!(
            !h.contains("SupplementaryGroups"),
            "headless: no panel to reach"
        );
        assert!(u.contains("CapabilityBoundingSet=\n"));
        assert!(
            u.contains("--geoip-dir /var/lib/ployrix-gateway-geoip")
                && u.contains(
                    "ReadWritePaths=/var/lib/ployrix-gateway-admin /var/lib/ployrix-gateway-geoip"
                ),
            "the panel writes country databases where the gateway can read them"
        );
    }
}
