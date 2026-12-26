//! Quick start: a whole configuration built from `--proxy` flags, so one
//! line runs a site with automatic HTTPS and no configuration file:
//!
//! ```text
//! ployrix-gateway --proxy example.com=127.0.0.1:8080
//! ```
//!
//! The document is an ordinary [`GatewayConfig`](ployrix_gateway_config::GatewayConfig)
//! and goes through the same validation as a file; `--print-config` writes
//! it out as the starting point for one.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Let's Encrypt's production directory, the default CA.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt's staging directory (`--acme-staging`): untrusted
/// certificates, generous rate limits.
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

const TENANT: &str = "quick";
const MAX_SITES: usize = 256;
const MAX_TARGETS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scheme {
    Http,
    Https,
}

/// What answers a site's requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum To {
    /// Applications that share them: `ip:port`, `name:port`,
    /// `https://name:port` or `unix:/path`.
    Targets(Vec<String>),
    /// The files of a folder, by its absolute path.
    Folder(String),
}

impl std::fmt::Display for To {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Targets(targets) => f.write_str(&targets.join(", ")),
            Self::Folder(folder) => f.write_str(folder),
        }
    }
}

/// One `--proxy <from>=<to>` flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub scheme: Scheme,
    /// `None`: every host name (`:8080=...`).
    pub host: Option<String>,
    pub port: u16,
    pub to: To,
}

impl Site {
    /// `https://example.com`, `http://:8080`: how the site is reached.
    pub fn url(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let default = match self.scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        let host = self.host.as_deref().unwrap_or("*");
        if self.port == default {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.port)
        }
    }
}

const EXAMPLE: &str = "for example --proxy example.com=127.0.0.1:8080, --proxy :8080=3000 \
                       or --proxy www.example.com=/srv/www";

/// Parses `<from>=<to>[,<to>...]`.
///
/// `from`: `example.com` (HTTPS with a certificate from the CA, port 80
/// redirects), `http://example.com` (plain HTTP), `:8080` (plain HTTP on that
/// port for every name), with an optional `:port`. Names that cannot get a
/// public certificate (`localhost`, `*.localhost`, `*.local`, `*.lan`,
/// `*.test`, `*.internal`, a name without a dot) default to plain HTTP.
///
/// `to`: `host:port`, `http://host:port` or a bare port (`3000` is
/// `127.0.0.1:3000`); several, comma-separated, share the traffic. Or a
/// folder whose files are the site: `/srv/www`, `./public`.
pub fn parse_site(spec: &str) -> Result<Site, String> {
    let (from, to) = spec.split_once('=').unwrap_or((spec, ""));
    // A folder is all of the text, a socket one of the targets.
    let folder = to.trim_start().starts_with(['/', '.', '~']);
    let named = |t: &str| t.contains('@') && !t.trim_start().starts_with("unix:");
    if from.contains('@') || !folder && to.split(',').any(named) {
        // Not repeated: this goes to the terminal and to logs.
        return Err(
            "--proxy: an address holds no user name or password (what stands before an @). To sign in to the application for its visitors, use a configuration file: a route's `request_headers`"
                .into(),
        );
    }
    // Nor is a query, which can hold a token. (In a folder's name or a
    // socket's path these are letters like others.)
    let asks = |t: &str| t.contains(['?', '#']) && !t.trim_start().starts_with("unix:");
    if asks(from) || !folder && to.split(',').any(asks) {
        return Err(
            "--proxy: an address ends before the ? or #; what a visitor asks for is passed on as it is"
                .into(),
        );
    }
    if !spec.contains('=') {
        return Err(format!("--proxy {spec:?}: expected <from>=<to>, {EXAMPLE}"));
    }
    let (explicit, rest) = if let Some(r) = from.strip_prefix("https://") {
        (Some(Scheme::Https), r)
    } else if let Some(r) = from.strip_prefix("http://") {
        (Some(Scheme::Http), r)
    } else {
        (None, from)
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains('/') {
        return Err(format!(
            "--proxy {spec:?}: a path in <from> is not supported here; use a configuration file (`--print-config` writes one to start from)"
        ));
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("--proxy {spec:?}: port {p} is not 1 to 65535"))?;
            (h, Some(port))
        }
        Some(_) => {
            return Err(format!(
                "--proxy {spec:?}: <from> is a name with an optional :port, {EXAMPLE}"
            ));
        }
        None => (rest, None),
    };
    let host = host.trim().to_ascii_lowercase();
    let host = if host.is_empty() {
        None
    } else {
        if host.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "--proxy {spec:?}: {host} is an address, not a name; use :{port} to answer on every name",
                port = port.unwrap_or(80)
            ));
        }
        if host.starts_with("*.") {
            return Err(format!(
                "--proxy {spec:?}: wildcard names need a DNS-01 certificate; use a configuration file (docs/CONFIGURATION.md, `acme.dns_provider` or `acme.dns_hook`)"
            ));
        }
        if !valid_name(&host) {
            return Err(format!(
                "--proxy {spec:?}: {host:?} is not a valid host name"
            ));
        }
        Some(host)
    };
    let scheme = match (explicit, &host) {
        (Some(Scheme::Https), None) => {
            return Err(format!(
                "--proxy {spec:?}: HTTPS needs a name to get a certificate for (https://example.com=...)"
            ));
        }
        (Some(Scheme::Https), Some(h)) if !public_name(h) => {
            return Err(format!(
                "--proxy {spec:?}: a public CA does not issue certificates for {h}; use http://{h} or a configuration file with your own certificate"
            ));
        }
        (Some(s), _) => s,
        (None, Some(h)) if public_name(h) => Scheme::Https,
        (None, _) => Scheme::Http,
    };
    let port = port.unwrap_or(match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    });
    let to = match parse_folder(spec, to.trim())? {
        Some(folder) => To::Folder(folder),
        None => To::Targets(parse_targets(spec, to)?),
    };
    Ok(Site {
        scheme,
        host,
        port,
        to,
    })
}

/// The folder `to` names, if it names one: a path from the root, or one
/// from the current folder that starts with a dot.
fn parse_folder(spec: &str, to: &str) -> Result<Option<String>, String> {
    if to.starts_with('~') {
        return Err(format!(
            "--proxy {spec:?}: the shell did not replace the ~; write the folder's whole path"
        ));
    }
    let from_here = matches!(to, "." | "..") || to.starts_with("./") || to.starts_with("../");
    if !from_here && !to.starts_with('/') {
        return Ok(None);
    }
    let folder = if from_here {
        std::fs::canonicalize(to).map_err(|e| format!("--proxy {spec:?}: {to}: {e}"))?
    } else {
        PathBuf::from(to.trim_end_matches('/'))
    };
    if folder.parent().is_none() {
        return Err(format!(
            "--proxy {spec:?}: that is this machine's whole file system; name the folder with the site's files"
        ));
    }
    folder
        .into_os_string()
        .into_string()
        .map(Some)
        .map_err(|_| format!("--proxy {spec:?}: the folder's path is not UTF-8"))
}

fn parse_targets(spec: &str, to: &str) -> Result<Vec<String>, String> {
    let mut targets = Vec::new();
    for t in to.split(',') {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        targets.push(parse_target(spec, t)?);
    }
    if targets.is_empty() {
        return Err(format!(
            "--proxy {spec:?}: nothing after '=' to send the requests to, {EXAMPLE}"
        ));
    }
    if targets.len() > MAX_TARGETS {
        return Err(format!("--proxy {spec:?}: at most {MAX_TARGETS} targets"));
    }
    targets.sort();
    if targets.windows(2).any(|w| w[0] == w[1]) {
        return Err(format!("--proxy {spec:?}: a target is given twice"));
    }
    Ok(targets)
}

fn parse_target(spec: &str, t: &str) -> Result<String, String> {
    if t.starts_with("unix:") || t.starts_with("https://") {
        return t
            .parse::<ployrix_gateway_config::TargetAddress>()
            .map(|a| a.to_string())
            .map_err(|why| format!("--proxy {spec:?}: {why}"));
    }
    let t = t.strip_prefix("http://").unwrap_or(t);
    let t = t.strip_suffix('/').unwrap_or(t);
    if t.contains('/') {
        return Err(format!(
            "--proxy {spec:?}: {t}: a path in a target is not supported here; use a configuration file"
        ));
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        let port = t
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("--proxy {spec:?}: port {t} is not 1 to 65535"))?;
        return Ok(format!("127.0.0.1:{port}"));
    }
    let Some((host, port)) = t.rsplit_once(':') else {
        return Err(if Path::new(t).is_dir() {
            format!("--proxy {spec:?}: write ./{t} to serve the files of that folder")
        } else {
            format!(
                "--proxy {spec:?}: {t} has no port (host:port, or just the port for this machine)"
            )
        });
    };
    if port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(format!(
            "--proxy {spec:?}: {t}: port {port} is not 1 to 65535"
        ));
    }
    // `localhost` may resolve to ::1 while the app listens on 127.0.0.1.
    let host = if host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1"
    } else {
        host
    };
    Ok(format!("{host}:{port}"))
}

pub(crate) fn valid_name(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A name a public CA can issue a certificate for.
pub(crate) fn public_name(h: &str) -> bool {
    const LOCAL: [&str; 7] = [
        ".localhost",
        ".local",
        ".lan",
        ".test",
        ".internal",
        ".home.arpa",
        ".example",
    ];
    h.contains('.') && h != "localhost" && !LOCAL.iter().any(|s| h.ends_with(s))
}

/// Settings beside the sites.
#[derive(Debug, Clone)]
pub struct Options {
    pub sites: Vec<Site>,
    /// Address the listeners bind (default every IPv4 address).
    pub bind: IpAddr,
    /// Contact address sent to the CA.
    pub email: Option<String>,
    pub acme_directory: String,
    /// Extra roots for the CA's own HTTPS endpoint (a private CA).
    pub acme_ca_bundle: Option<PathBuf>,
    /// Absolute; the ACME account and certificates go below it.
    pub state_dir: PathBuf,
}

/// Builds the configuration document. Every check the configuration's own
/// validation makes still runs when the document is loaded.
pub fn document(o: &Options) -> Result<Value, String> {
    if o.sites.is_empty() {
        return Err(format!("no --proxy given, {EXAMPLE}"));
    }
    if o.sites.len() > MAX_SITES {
        return Err(format!("at most {MAX_SITES} --proxy flags"));
    }
    if let Some(e) = &o.email
        && (e.len() > 254
            || !e.contains('@')
            || e.starts_with('@')
            || e.ends_with('@')
            || e.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"?,<>".contains(&b)))
    {
        return Err(format!("--email {e:?}: not an e-mail address"));
    }
    if !o.state_dir.is_absolute() {
        return Err("the state directory must be an absolute path".into());
    }
    let storage = o
        .state_dir
        .join("acme")
        .to_str()
        .map(str::to_owned)
        .ok_or("the state directory's path is not UTF-8")?;
    let ca_bundle = match &o.acme_ca_bundle {
        Some(b) => Some(
            b.to_str()
                .map(str::to_owned)
                .ok_or("--acme-ca-bundle: the path is not UTF-8")?,
        ),
        None => None,
    };

    // Listeners, one per (scheme, port). Sites on HTTPS also need port 80:
    // the CA checks HTTP-01 there, and on 443 it redirects to HTTPS.
    let mut listeners: BTreeMap<(Scheme, u16), String> = BTreeMap::new();
    let any_https = o.sites.iter().any(|s| s.scheme == Scheme::Https);
    for s in &o.sites {
        listeners
            .entry((s.scheme, s.port))
            .or_insert_with(|| listener_name(s.scheme, s.port));
    }
    if any_https {
        listeners
            .entry((Scheme::Http, 80))
            .or_insert_with(|| listener_name(Scheme::Http, 80));
    }
    let mut ports: BTreeMap<u16, Scheme> = BTreeMap::new();
    for &(scheme, port) in listeners.keys() {
        if let Some(other) = ports.insert(port, scheme)
            && other != scheme
        {
            return Err(format!(
                "port {port} is asked to serve both HTTP and HTTPS; give one of the sites another port"
            ));
        }
    }

    let mut seen: BTreeMap<(u16, String), usize> = BTreeMap::new();
    let mut redirects = std::collections::BTreeSet::new();
    let mut upstreams = Vec::new();
    let mut routes = Vec::new();
    let mut certificates = Vec::new();
    for (i, s) in o.sites.iter().enumerate() {
        let id = format!("site-{}", i + 1);
        let host = s.host.clone().unwrap_or_else(|| "*".into());
        if let Some(first) = seen.insert((s.port, host.clone()), i) {
            return Err(if redirects.contains(&(s.port, host.clone())) {
                format!(
                    "{} is also given as HTTPS (--proxy {}); drop it, port 80 redirects HTTPS sites already",
                    s.url(),
                    first + 1
                )
            } else {
                format!(
                    "{} is given twice (--proxy {} and {})",
                    s.url(),
                    first + 1,
                    i + 1
                )
            });
        }
        let mut route = json!({
            "id": id,
            "tenant": TENANT,
            "listeners": [listeners[&(s.scheme, s.port)]],
            "hosts": [host],
        });
        match &s.to {
            To::Targets(targets) => {
                upstreams.push(json!({
                    "id": id,
                    "tenant": TENANT,
                    "targets": targets.iter().map(|t| json!({"address": t})).collect::<Vec<_>>(),
                }));
                route["action"] = json!({"type": "forward", "upstream": id});
            }
            To::Folder(folder) => {
                // (Files are the same for everyone: nothing for BREACH to
                // guess, which is why a forwarded site does not have it.)
                route["middlewares"] = json!({"compress": true});
                route["action"] = json!({"type": "static", "root": folder});
            }
        }
        routes.push(route);
        if s.scheme == Scheme::Https {
            certificates.push(json!({"name": id, "hosts": [host]}));
            // Plain HTTP on 80 goes to HTTPS; a redirect to another port
            // would need that port in the URL, so only the default one.
            if s.port == 443 {
                let key = (80, host.clone());
                if let Some(first) = seen.get(&key) {
                    return Err(format!(
                        "{} is also given as plain HTTP (--proxy {}); drop one, port 80 redirects HTTPS sites already",
                        s.url(),
                        first + 1
                    ));
                }
                seen.insert(key.clone(), i);
                redirects.insert(key);
                routes.push(json!({
                    "id": format!("{id}-to-https"),
                    "tenant": TENANT,
                    "listeners": [listeners[&(Scheme::Http, 80)]],
                    "hosts": [host],
                    "action": {"type": "redirect_https"},
                }));
            }
        }
    }

    let mut doc = json!({
        "version": 1,
        "listeners": listeners.iter().map(|(&(scheme, port), name)| json!({
            "name": name,
            "address": std::net::SocketAddr::new(o.bind, port).to_string(),
            "protocol": match scheme { Scheme::Http => "http", Scheme::Https => "https" },
        })).collect::<Vec<_>>(),
        "upstreams": upstreams,
        "routes": routes,
    });
    if any_https {
        let mut acme = json!({
            "directory_url": o.acme_directory,
            "agree_to_terms": true,
            "storage_dir": storage,
            "certificates": certificates,
        });
        if let Some(e) = &o.email {
            acme["contact"] = json!([format!("mailto:{e}")]);
        }
        if let Some(b) = ca_bundle {
            acme["ca_bundle"] = json!(b);
        }
        doc["acme"] = acme;
    }
    Ok(doc)
}

/// Why the sites cannot be served from here, as far as that shows before
/// anything starts. ([`document`] is also made to be served elsewhere.)
pub fn ready(o: &Options) -> Result<(), String> {
    let public = [LETS_ENCRYPT, LETS_ENCRYPT_STAGING].contains(&o.acme_directory.as_str());
    for s in &o.sites {
        if public
            && s.scheme == Scheme::Https
            && let Some(host) = s.host.as_deref().filter(|h| only_an_example(h))
        {
            return Err(format!(
                "--proxy {host}: this name is for examples only, no certificate can be had for it: put your own domain in its place, or try it without one (http://{host}=..., :8080=...)"
            ));
        }
    }
    folders(o, true)
}

/// Why a folder among the sites is none to give to everybody. Without
/// `here` the document is only made, perhaps for another machine: the
/// folder need not be on this one.
pub fn folders(o: &Options, here: bool) -> Result<(), String> {
    o.sites.iter().try_for_each(|s| match &s.to {
        To::Folder(folder) => check_folder(folder, &o.state_dir, here),
        To::Targets(_) => Ok(()),
    })
}

/// The names that documents use, this one's too (RFC 2606).
fn only_an_example(host: &str) -> bool {
    ["example.com", "example.net", "example.org"]
        .iter()
        .any(|e| {
            host.strip_suffix(e)
                .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
        })
}

/// Folders of the system, and those its databases, mail, logs and backups
/// are in: what is in them is no site.
const SYSTEM: [&str; 23] = [
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/run",
    "/var/run",
    "/var/backups",
    "/var/log",
    "/var/mail",
    "/var/spool",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/docker/overlay2",
    "/var/lib/kubelet",
    "/var/lib/mariadb",
    "/var/lib/mongodb",
    "/var/lib/mysql",
    "/var/lib/pgsql",
    "/var/lib/postgresql",
    "/var/lib/redis",
    "/Library",
    "/System",
];
/// Folders that hold those of many programs or people. One in them may be
/// a site's.
const SHARED: [&str; 12] = [
    "/home",
    "/Users",
    "/root",
    "/var/root",
    "/var",
    "/var/lib",
    "/var/lib/docker",
    "/var/lib/docker/volumes",
    "/usr",
    "/opt",
    "/tmp",
    "/mnt",
];
/// Where the people of a machine have their home folders.
const HOMES: [&str; 2] = ["/home", "/Users"];
/// Hidden folders of a home that hold keys and passwords.
const KEYS: [&str; 7] = [
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config",
];

/// What makes `folder` too much to give to everybody.
fn too_much(folder: &Path) -> Option<&'static str> {
    // Each place, and where it really is: `/etc` is `/private/etc` on
    // macOS, `/home` is `/var/home` on some systems.
    let real = |places: &[&str]| -> Vec<PathBuf> {
        let real = places.iter().filter_map(|p| std::fs::canonicalize(p).ok());
        real.chain(places.iter().map(PathBuf::from)).collect()
    };
    let system = real(&SYSTEM);
    if system.iter().any(|place| folder.starts_with(place)) {
        return Some("a folder of the system");
    }
    let homes = real(&HOMES);
    let home = homes.iter().any(|h| folder.parent() == Some(h.as_path()));
    if home || real(&SHARED).iter().any(|place| folder == place) {
        return Some("more than a site: a whole home folder, or one that programs share");
    }
    if system.iter().any(|place| place.starts_with(folder)) {
        return Some("more than a site: folders of the system are in it");
    }
    // (Build tools keep a site in a hidden folder, `.vitepress/dist`.)
    let hidden = |name: &std::ffi::OsStr| name.as_encoded_bytes().starts_with(b".");
    let keys = |name: &std::ffi::OsStr| KEYS.iter().any(|k| name == *k);
    (folder.file_name().is_some_and(hidden) || folder.iter().any(keys))
        .then_some("hidden, or in a folder where programs keep settings, keys and passwords")
}

fn check_folder(folder: &str, state_dir: &Path, here: bool) -> Result<(), String> {
    let real = match std::fs::canonicalize(folder) {
        Err(e) if here => return Err(format!("--proxy: {folder}: {e}")),
        real => real.unwrap_or_else(|_| folder.into()),
    };
    if here {
        if !real.is_dir() {
            return Err(format!(
                "--proxy: {folder} is a file; name the folder it is in"
            ));
        }
        std::fs::read_dir(&real).map_err(|e| format!("--proxy: {folder}: {e}"))?;
    }
    let state = std::fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let mut own = [state_dir, &state].into_iter();
    if own.any(|own| own.starts_with(&real) || real.starts_with(own)) {
        return Err(format!(
            "--proxy: {folder} and the folder of the gateway's own keys and certificates ({}) are one in the other; keep the site's files in a folder of their own, or pick another --state-dir",
            state_dir.display()
        ));
    }
    if let Some(what) = too_much(&real) {
        return Err(format!(
            "--proxy: {folder} is {what}; everybody could read what is in it. Name the folder with the site's files"
        ));
    }
    Ok(())
}

/// Says which applications do not answer yet, which is what most first
/// starts fail on. Looks once.
pub async fn tell_of_absent(sites: Vec<Site>) {
    let in_container = ["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|p| Path::new(p).exists());
    for site in sites {
        let To::Targets(targets) = &site.to else {
            continue;
        };
        for target in targets {
            if let Err(why) = answers(target).await {
                let hint = absent_hint(target, in_container);
                tracing::warn!(site = %site.url(), "{target} does not answer ({why}): visitors get an error page until the application runs{hint}");
            }
        }
    }
}

/// Whether something listens at `target`.
async fn answers(target: &str) -> Result<(), String> {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
    let connecting = async {
        if let Some(path) = target.strip_prefix("unix:") {
            return tokio::net::UnixStream::connect(path).await.map(drop);
        }
        let address = target.strip_prefix("https://").unwrap_or(target);
        tokio::net::TcpStream::connect(address).await.map(drop)
    };
    match tokio::time::timeout(LIMIT, connecting).await {
        Ok(done) => done.map_err(|e| e.to_string()),
        Err(_) => Err(format!("no answer in {} s", LIMIT.as_secs())),
    }
}

/// In a container, `127.0.0.1` is not the machine people mean by it.
fn absent_hint(target: &str, in_container: bool) -> String {
    let address = target.strip_prefix("https://").unwrap_or(target);
    let Some((host, port)) = address.rsplit_once(':') else {
        return String::new();
    };
    let here = host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if !in_container || !here || target.starts_with("unix:") {
        return String::new();
    }
    format!(
        ". {host} is this container itself: use the name of the application's container, or host.docker.internal:{port} for a program on the machine (on Linux with --add-host host.docker.internal:host-gateway)"
    )
}

fn listener_name(scheme: Scheme, port: u16) -> String {
    match (scheme, port) {
        (Scheme::Http, 80) => "http".into(),
        (Scheme::Https, 443) => "https".into(),
        (Scheme::Http, p) => format!("http-{p}"),
        (Scheme::Https, p) => format!("https-{p}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::GatewayConfig;

    fn opts(specs: &[&str]) -> Options {
        Options {
            sites: specs.iter().map(|s| parse_site(s).expect(s)).collect(),
            bind: IpAddr::from([0, 0, 0, 0]),
            email: Some("ops@example.com".into()),
            acme_directory: LETS_ENCRYPT.into(),
            acme_ca_bundle: None,
            state_dir: "/var/lib/ployrix-gateway".into(),
        }
    }

    fn targets(spec: &str) -> Vec<String> {
        match parse_site(spec).expect(spec).to {
            To::Targets(targets) => targets,
            To::Folder(folder) => panic!("{spec}: a folder ({folder})"),
        }
    }

    fn load(specs: &[&str]) -> (Value, GatewayConfig) {
        let doc = document(&opts(specs)).expect("document");
        let cfg = GatewayConfig::from_json(doc.to_string().as_bytes()).expect("valid document");
        (doc, cfg)
    }

    #[test]
    fn a_public_name_gets_https_a_certificate_and_a_redirect() {
        let (doc, _) = load(&["example.com=127.0.0.1:8080"]);
        assert_eq!(doc["listeners"][0]["name"], "http");
        assert_eq!(doc["listeners"][0]["address"], "0.0.0.0:80");
        assert_eq!(doc["listeners"][1]["name"], "https");
        assert_eq!(doc["listeners"][1]["protocol"], "https");
        assert_eq!(doc["routes"][0]["listeners"][0], "https");
        assert_eq!(doc["routes"][0]["action"]["upstream"], "site-1");
        assert_eq!(doc["routes"][1]["listeners"][0], "http");
        assert_eq!(doc["routes"][1]["action"]["type"], "redirect_https");
        assert_eq!(doc["acme"]["certificates"][0]["hosts"][0], "example.com");
        assert_eq!(doc["acme"]["contact"][0], "mailto:ops@example.com");
        assert_eq!(doc["acme"]["storage_dir"], "/var/lib/ployrix-gateway/acme");
        assert_eq!(
            doc["upstreams"][0]["targets"][0]["address"],
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn local_names_and_bare_ports_are_plain_http_without_acme() {
        for spec in [
            "app.localhost=3000",
            "app.lan=3000",
            "intranet=3000",
            ":8080=3000",
        ] {
            let site = parse_site(spec).expect(spec);
            assert_eq!(site.scheme, Scheme::Http, "{spec}");
        }
        let (doc, _) = load(&[":8080=3000", "http://shop.example.com=10.0.0.5:80"]);
        assert!(doc.get("acme").is_none());
        assert_eq!(doc["routes"][0]["hosts"][0], "*");
        assert_eq!(doc["routes"][0]["listeners"][0], "http-8080");
        assert_eq!(
            doc["upstreams"][0]["targets"][0]["address"],
            "127.0.0.1:3000"
        );
    }

    #[test]
    fn several_targets_share_one_upstream() {
        let all = targets("api.example.com=http://10.0.0.6:80/, 10.0.0.5:80");
        assert_eq!(all, ["10.0.0.5:80", "10.0.0.6:80"]);
        assert!(parse_site("a.example.com=10.0.0.5:80,10.0.0.5:80").is_err());
    }

    #[test]
    fn a_unix_socket_is_a_target() {
        let all = targets("example.com=unix:/run/app/app.sock");
        assert_eq!(all, ["unix:/run/app/app.sock"]);
        let err = parse_site("example.com=unix:run/app.sock").unwrap_err();
        assert!(err.contains("must be absolute"), "{err}");
    }

    #[test]
    fn an_application_behind_tls_is_a_target() {
        let doc = document(&opts(&["example.com=https://app.internal:8443"])).unwrap();
        assert_eq!(
            doc["upstreams"][0]["targets"][0]["address"],
            "https://app.internal:8443"
        );
    }

    #[test]
    fn localhost_targets_use_the_ipv4_loopback() {
        assert_eq!(targets("example.com=localhost:8080"), ["127.0.0.1:8080"]);
    }

    #[test]
    fn mistakes_are_explained() {
        for (spec, says) in [
            ("example.com", "expected <from>=<to>"),
            ("example.com=", "nothing after '='"),
            ("example.com=10.0.0.5", "has no port"),
            ("example.com=src", "write ./src"),
            ("example.com=https://10.0.0.5/app", "without a path"),
            ("example.com/api=8080", "a path in <from>"),
            ("*.example.com=8080", "wildcard names"),
            ("10.0.0.1=8080", "is an address"),
            ("https://:443=8080", "HTTPS needs a name"),
            ("https://app.lan=8080", "does not issue certificates"),
            ("example.com:70000=8080", "is not 1 to 65535"),
            ("example.com=0", "is not 1 to 65535"),
            ("exa_mple.com=8080", "not a valid host name"),
            ("example.com=~/site", "did not replace the ~"),
            ("example.com=/", "whole file system"),
            ("example.com=./no such folder", "No such file"),
        ] {
            let e = parse_site(spec).expect_err(spec);
            assert!(e.contains(says), "{spec}: {e}");
        }
        // A password is not shown again, wherever it was written.
        for spec in [
            "example.com=https://user:s3cret@10.0.0.5",
            "example.com=user:s3cret@10.0.0.5:80",
            "example.com=10.0.0.6:80,http://user:s3cret@10.0.0.5:80/app",
            "example.com=https://user:s3,cret=1@10.0.0.5",
            "https://user:s3cret@example.com=8080",
            "https://user:s3cret@example.com",
            "https://user:s3=cret@example.com=8080",
            // Beside a socket, whose path may hold an @.
            "example.com=unix:/run/a.sock,https://user:s3cret@10.0.0.5",
            "example.com=unix:/run/a@b.sock, http://user:s3cret@host/app",
        ] {
            let e = parse_site(spec).expect_err(spec);
            assert!(e.contains("no user name or password"), "{spec}: {e}");
            assert!(!e.contains("s3") && !e.contains("cret"), "{spec}: {e}");
        }
        // Nor is what a query holds.
        for spec in [
            "example.com=https://10.0.0.5/?token=s3cret",
            "example.com=10.0.0.6:80,http://10.0.0.5:80#s3cret",
            "https://example.com/?token=s3cret",
            "https://example.com/?s3cret=8080",
        ] {
            let e = parse_site(spec).expect_err(spec);
            assert!(e.contains("ends before the ?"), "{spec}: {e}");
            assert!(!e.contains("s3cret"), "{spec}: {e}");
        }
        // One in a path is a letter like others.
        assert_eq!(
            targets("example.com=unix:/run/a@b.sock"),
            ["unix:/run/a@b.sock"]
        );
        assert_eq!(
            targets("example.com=10.0.0.5:80,unix:/run/a@b.sock"),
            ["10.0.0.5:80", "unix:/run/a@b.sock"]
        );
        for folder in ["/srv/a@b", "/srv/what?", "/srv/c#"] {
            let site = parse_site(&format!(":8080={folder}")).unwrap();
            assert_eq!(site.to, To::Folder(folder.into()));
        }
    }

    #[test]
    fn a_folder_is_a_site() {
        let (doc, _) = load(&["www.example.com=/srv/www/", "example.com=8080"]);
        assert_eq!(
            doc["routes"][0]["action"],
            json!({"type": "static", "root": "/srv/www"})
        );
        assert_eq!(doc["routes"][0]["middlewares"], json!({"compress": true}));
        assert_eq!(doc["routes"][1]["action"]["type"], "redirect_https");
        // What an application answers may hold a secret.
        assert_eq!(doc["routes"][2]["action"]["type"], "forward");
        assert!(doc["routes"][2].get("middlewares").is_none());
        assert_eq!(doc["upstreams"].as_array().unwrap().len(), 1);
        // From the current folder: the document has the whole path.
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        for (to, path) in [("./src", here.join("src")), (".", here.clone())] {
            let site = parse_site(&format!(":8080={to}")).unwrap();
            assert_eq!(site.to, To::Folder(path.to_str().unwrap().into()));
        }
    }

    #[test]
    fn what_cannot_be_served_is_said_before_the_start() {
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        let mut o = opts(&["shop.example.com=8080"]);
        let err = ready(&o).unwrap_err();
        assert!(err.contains("put your own domain"), "{err}");
        // A certificate authority of one's own may know the name.
        o.acme_directory = "https://ca.lan/directory".into();
        ready(&o).unwrap();
        for (spec, says) in [
            ("http://example.com=8080", None),
            ("notexample.com=8080", None),
            ("example.com.tr=8080", None),
            (":80=/no/such/folder", Some("No such file")),
            (":80=./Cargo.toml", Some("is a file")),
            (":80=./src", None),
        ] {
            let mut o = opts(&[spec]);
            o.state_dir = here.join("tests");
            match (ready(&o), says) {
                (Ok(()), None) => {}
                (Err(e), Some(says)) if e.contains(says) => {}
                (got, _) => panic!("{spec}: {got:?}"),
            }
        }
        // The keys must not be among the files, however deep, nor the files
        // among the keys.
        for (site, state) in [
            (":80=.", ""),
            (":80=.", "tests"),
            (":80=.", "tests/common"),
            (":80=./tests/common", "tests"),
        ] {
            let mut o = opts(&[site]);
            o.state_dir = here.join(state);
            let err = ready(&o).unwrap_err();
            assert!(err.contains("the gateway's own keys"), "{err}");
        }
        let mut o = opts(&[":80=."]);
        o.state_dir = "/var/lib/ployrix-gateway".into();
        ready(&o).unwrap();
        // Nor is the system a site, or everything of somebody.
        for (folder, what) in [
            ("/etc", "of the system"),
            ("/etc/ssl", "of the system"),
            ("/dev", "of the system"),
            ("/var/run", "of the system"),
            ("/var", "more than a site"),
            ("/usr", "more than a site"),
            ("/tmp", "more than a site"),
        ] {
            let mut o = opts(&[&format!(":80={folder}")]);
            // (The usual one of the root user is below /var.)
            o.state_dir = here.join("tests");
            let err = ready(&o).unwrap_err();
            assert!(err.contains(what), "{folder}: {err}");
        }
        for (folder, all) in [
            ("/home/me", true),
            ("/Users/me", true),
            ("/home/me/site", false),
            ("/home/me/.ssh", true),
            ("/home/me/.config/shop/public", true),
            ("/home/me/shop/.git", true),
            ("/home/me/shop/.vitepress/dist", false),
            ("/var/root", true),
            ("/srv", false),
            ("/var/www", false),
            ("/var/www/shop", false),
            ("/etcetera", false),
            ("/var/lib/postgresql/17/main", true),
            ("/var/backups/www", true),
            ("/var/log/nginx", true),
            ("/var/lib/docker", true),
            ("/var/lib/docker/volumes/shop/_data", false),
            ("/var/lib/shop/public", false),
        ] {
            assert_eq!(too_much(Path::new(folder)).is_some(), all, "{folder}");
        }
        // Under the names that links give them, too: macOS has its system
        // folders in `/private`.
        for place in ["/etc", "/var", "/tmp"] {
            let real = std::fs::canonicalize(place).unwrap();
            assert!(too_much(&real).is_some(), "{}", real.display());
            let above = real.parent().unwrap();
            assert!(too_much(above).is_some(), "{}", above.display());
        }
    }

    #[tokio::test]
    async fn an_application_that_does_not_run_is_noticed() {
        let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = app.local_addr().unwrap().to_string();
        answers(&at).await.unwrap();
        answers(&format!("https://{at}")).await.unwrap();
        drop(app);
        let why = answers(&at).await.unwrap_err();
        assert!(why.contains("refused"), "{why}");
        answers("unix:/no/such/app.sock").await.unwrap_err();
        // The hint is for what is meant to be another machine.
        for target in ["127.0.0.1:3000", "https://[::1]:3000"] {
            let hint = absent_hint(target, true);
            assert!(hint.contains("host.docker.internal:3000"), "{hint}");
            assert_eq!(absent_hint(target, false), "");
        }
        for target in ["app:3000", "10.0.0.5:80", "unix:/run/app.sock"] {
            assert_eq!(absent_hint(target, true), "", "{target}");
        }
    }

    #[test]
    fn conflicts_between_sites_are_refused() {
        let twice = document(&opts(&["example.com=1", "example.com=2"])).unwrap_err();
        assert!(twice.contains("given twice"), "{twice}");
        let both = document(&opts(&["example.com=1", "http://example.com=2"])).unwrap_err();
        assert!(both.contains("also given as HTTPS"), "{both}");
        let both = document(&opts(&["http://example.com=2", "example.com=1"])).unwrap_err();
        assert!(both.contains("also given as plain HTTP"), "{both}");
        let port = document(&opts(&["example.com:8000=1", "http://b.lan:8000=2"])).unwrap_err();
        assert!(port.contains("both HTTP and HTTPS"), "{port}");
        let mut o = opts(&["example.com=1"]);
        for bad in ["not an address", "ops@example.com?cc=x"] {
            o.email = Some(bad.into());
            assert!(document(&o).unwrap_err().contains("--email"), "{bad}");
        }
        o.email = None;
        use std::os::unix::ffi::OsStrExt;
        o.state_dir = PathBuf::from(std::ffi::OsStr::from_bytes(b"/var/lib/\xff"));
        assert!(document(&o).unwrap_err().contains("not UTF-8"));
    }

    #[test]
    fn an_https_site_on_another_port_still_answers_the_ca_on_80() {
        let (doc, _) = load(&["example.com:8443=8080"]);
        let names: Vec<_> = doc["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["http", "https-8443"]);
        // No redirect to a port the URL would have to name.
        assert_eq!(doc["routes"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn many_sites_load_as_one_valid_document() {
        let (_, cfg) = load(&[
            "example.com=8080",
            "www.example.com=8080",
            "api.example.com=10.0.0.5:80,10.0.0.6:80",
            "http://intranet.lan=9000",
            ":8081=9001",
        ]);
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json["routes"].as_array().unwrap().len(), 8);
    }
}
