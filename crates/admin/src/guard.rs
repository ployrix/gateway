//! What a configuration change may touch, beyond "may write config".
//!
//! The gateway runs with its own account and reads files, sockets and
//! outbound endpoints named in the document. A `config_write` user must not
//! be able to turn that into reading the gateway's admin token, the panel's
//! keys or host files, nor redirect the panel's own route to a server they
//! control. So:
//!
//! - **Never, for anyone:** a static or PHP `root`, a secret `*_file` or a
//!   `unix:` target inside a protected place (system directories, the
//!   gateway's and the panel's own files), or a `root` that contains one.
//! - **Owners only:** the panel's own (`tenant: "system"`) routes and
//!   upstreams, the listeners they are on and any other on the same port,
//!   the certificates for their host names, routes that would take those
//!   names, and every host path, socket or outbound endpoint the gateway
//!   would use — except a site `root` under `/var/www` or `/srv`.
//! - **Certificates permission:** `certificates` and `acme`.
//!
//! Readers without `config_write` see basic-auth hashes and request header
//! values redacted. Readers who are not owners see no path of a secret file
//! (`*_file`); the marker they get instead, written back unchanged, keeps
//! the stored path ([`hide_secret_paths`], [`restore_secret_paths`]).

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

/// Directories a document may never point into or expose.
///
/// Not all of `/run`: PHP-FPM and other local backends listen there
/// (`/run/php/…`), and the gateway's account cannot open other services'
/// private sockets anyway. Only this installation's runtime directories are
/// kept out (both spellings: `/var/run` is a link to `/run`).
///
/// The log says who asked for what, on every site. In the `private` folders
/// systemd keeps what a service without an account of its own has in
/// `/var/lib` and `/var/log`, as with the unit in `deploy/systemd`.
const SYSTEM: [&str; 16] = [
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/home",
    "/var/lib/ployrix-gateway",
    "/var/lib/ployrix-gateway-admin",
    "/var/lib/private",
    "/var/log/ployrix-gateway",
    "/var/log/private",
    "/run/ployrix-gateway",
    "/var/run/ployrix-gateway",
    "/run/ployrix-gateway-admin",
    "/var/run/ployrix-gateway-admin",
];

/// State, log and runtime folders of any gateway or panel instance by the
/// conventional names (`/var/lib/ployrix-gateway-2`, `/run/ployrix-gateway-edge`):
/// further nodes keep their tokens, keys and requests there.
fn gateway_state(p: &Path) -> bool {
    ["/var/lib", "/var/log", "/run", "/var/run"]
        .iter()
        .any(|base| {
            p.strip_prefix(base)
                .ok()
                .and_then(|rest| rest.components().next())
                .and_then(|c| c.as_os_str().to_str())
                .is_some_and(|name| name.starts_with("ployrix-gateway"))
        })
}

/// Where a non-owner may put a site's files.
const SITE_ROOTS: [&str; 2] = ["/var/www", "/srv"];

/// Places this installation must keep out of reach.
#[derive(Debug, Clone)]
pub struct Protected {
    places: Vec<PathBuf>,
    /// The panel's own socket (`--proxy-socket`): allowed only as a target
    /// of the panel's own (`tenant: "system"`) upstreams.
    panel_socket: Option<PathBuf>,
    /// The panel's sites folder (`--sites-dir`): its releases are site
    /// roots any configuration writer may use, and never PHP roots.
    sites: Option<PathBuf>,
    /// The panel's database folder (`--geoip-dir`; the installer's
    /// is `/var/lib/ployrix-gateway-geoip`, a protected name): the
    /// databases the panel keeps there may be `geoip.database` and
    /// `geoip.asn_database`, and nothing else in it, nor anywhere else.
    geoip: Option<PathBuf>,
    /// The ports the panel and the gateway's admin API listen on.
    own_ports: BTreeSet<u16>,
    /// The host name people open the panel at (`--public-url`), unless it
    /// is a name of the visitor's own machine.
    panel_host: Option<String>,
}

impl Protected {
    /// The fixed system list plus the panel's data directory and the
    /// gateway token file's directory.
    pub fn new(data_dir: &Path, token_file: &Path) -> Self {
        let mut v: Vec<PathBuf> = SYSTEM.iter().map(PathBuf::from).collect();
        v.push(data_dir.to_path_buf());
        if let Some(d) = token_file.parent() {
            v.push(d.to_path_buf());
        }
        v.push(token_file.to_path_buf());
        // The same places as the file system names them (links resolved),
        // so a resolved path is compared with resolved places.
        let resolved: Vec<PathBuf> = v.iter().filter_map(|p| resolved(p)).collect();
        for r in resolved {
            if !v.contains(&r) {
                v.push(r);
            }
        }
        Self {
            places: v,
            panel_socket: None,
            sites: None,
            geoip: None,
            own_ports: BTreeSet::new(),
            panel_host: None,
        }
    }

    /// Where people open the panel (`--public-url`).
    pub fn with_public_url(mut self, url: &str) -> Self {
        self.panel_host = panel_host(url);
        self
    }

    /// The ports of the panel's own `--listen` and of the gateway's admin
    /// API: nobody but an owner has the gateway listen there, where it would
    /// answer in their place while they restart (and be sent passwords and
    /// the gateway's token).
    pub fn with_own_ports(mut self, ports: &[u16]) -> Self {
        self.own_ports = ports.iter().copied().filter(|p| *p != 0).collect();
        self
    }

    /// The panel's country database folder (`admin::geoip`).
    pub fn with_geoip_dir(mut self, p: Option<&Path>) -> Self {
        self.geoip = p.map(Path::to_path_buf);
        self
    }

    /// Whether `p` is a database the panel manages: a file named
    /// as the panel names its downloads, directly in its `--geoip-dir`, and
    /// not a link (as written and, when it is there, on disk).
    fn managed_geoip(&self, p: &Path) -> bool {
        let Some(dir) = self.geoip.as_deref() else {
            return false;
        };
        let named = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(crate::geoip::is_database_name);
        let inside = p.parent() == Some(dir)
            || resolved(dir).is_some_and(|d| p.parent() == Some(d.as_path()));
        let no_link = match std::fs::symlink_metadata(p) {
            Ok(m) => m.file_type().is_file(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        named && inside && no_link
    }

    /// The panel's sites folder (`admin::sites`).
    pub fn with_sites_dir(mut self, p: Option<&Path>) -> Self {
        self.sites = p.map(Path::to_path_buf);
        self
    }

    /// Also protects further gateway nodes' token files and their folders
    /// (`node add`).
    pub fn with_token_files<'a>(mut self, files: impl IntoIterator<Item = &'a Path>) -> Self {
        // Enrolled (remote) nodes have no token file (stored as ""): an
        // empty path would be a prefix of every path and refuse them all.
        // A relative path (kept by older versions of `node add`) is taken
        // from the panel's working folder, as the panel reads it.
        for f in files.into_iter().filter(|f| !f.as_os_str().is_empty()) {
            let Ok(f) = std::path::absolute(f) else {
                continue;
            };
            let mut add = vec![f.clone()];
            if let Some(d) = f.parent().filter(|d| !d.as_os_str().is_empty()) {
                add.push(d.to_path_buf());
            }
            let resolved: Vec<PathBuf> = add.iter().filter_map(|p| resolved(p)).collect();
            for p in add.into_iter().chain(resolved) {
                if !self.places.contains(&p) {
                    self.places.push(p);
                }
            }
        }
        self
    }

    /// Root's socket (`--root-socket`), wherever it was put: the socket
    /// and the folder it is in are out of reach for everyone, owners
    /// included, as the installer's `/run/ployrix-gateway-admin` is. What
    /// connects there is taken for root by the kernel's word alone, so no
    /// route may lead to it.
    pub fn with_root_socket(mut self, p: Option<&Path>) -> Self {
        let Some(p) = p.filter(|p| !p.as_os_str().is_empty()) else {
            return self;
        };
        let Ok(p) = std::path::absolute(p) else {
            return self;
        };
        let mut add = vec![p.clone()];
        // Not the file system's root: it would be a prefix of every path.
        if let Some(d) = p.parent().filter(|d| d.parent().is_some()) {
            add.push(d.to_path_buf());
        }
        let resolved: Vec<PathBuf> = add.iter().filter_map(|p| resolved(p)).collect();
        for p in add.into_iter().chain(resolved) {
            if !self.places.contains(&p) {
                self.places.push(p);
            }
        }
        self
    }

    /// Lets the panel's own upstreams reach its socket.
    pub fn with_panel_socket(mut self, p: Option<&Path>) -> Self {
        self.panel_socket = p.map(Path::to_path_buf);
        self
    }

    fn inside(&self, p: &Path) -> bool {
        self.places.iter().any(|d| p.starts_with(d)) || gateway_state(p)
    }

    /// Whether a document root at `p` would be refused: the folder picker
    /// (`--browse-root`) offers no place the guard would refuse.
    pub fn refuses_root(&self, p: &Path) -> bool {
        self.overlaps(p)
    }

    /// `p` is inside a protected place, or a protected place is inside `p`.
    fn overlaps(&self, p: &Path) -> bool {
        self.places
            .iter()
            .any(|d| p.starts_with(d) || d.starts_with(p))
            || gateway_state(p)
    }
}

/// Why a change was refused (403).
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub String);

/// Who is changing the document.
#[derive(Debug, Clone, Copy)]
pub struct Who {
    pub owner: bool,
    pub certificates: bool,
    /// May switch capability modules (the Settings permission).
    pub settings: bool,
}

fn clean(p: &str) -> Option<PathBuf> {
    let p = Path::new(p);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    Some(p.components().collect())
}

/// `p` with every symbolic link resolved: its longest existing ancestor
/// canonicalized, the rest appended. A link (`/srv/secrets/key` → the
/// panel's data directory) is thus judged by where it leads, not by its
/// name. `None` when not even `/` resolves.
fn resolved(p: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            let mut out = c;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        rest.push(cur.file_name()?);
        cur = cur.parent()?;
    }
}

fn is_root_key(k: &str) -> bool {
    k == "root"
}

/// Keys whose string value is a host path, socket or outbound endpoint.
fn is_host_key(k: &str) -> bool {
    k.ends_with("_file")
        || k.ends_with("_path")
        || k.ends_with("_dir")
        || k.ends_with("_url")
        || matches!(
            k,
            "root"
                | "ca_bundle"
                | "endpoint"
                | "socket"
                | "path_file"
                | "path"
                | "fpm_root"
                | "dir"
                | "database"
                | "asn_database"
        )
}

/// Whether `k` under `at` is text of a request and no path on this machine:
/// what a health check or a sign-in service is asked for, what a rewrite or
/// a redirect makes of a path, a header of any name.
fn request_text(at: &str, k: &str) -> bool {
    let path = [
        "/health_check",
        "/forward_auth",
        "/rewrite",
        "/redirect/path",
    ];
    let map = at.rsplit('/').next().unwrap_or_default();
    (k == "path" && path.iter().any(|p| at.ends_with(p))) || HEADER_MAPS.contains(&map)
}

/// Headers by name: whoever may change a route chooses the names.
const HEADER_MAPS: [&str; 2] = ["request_headers", "response_headers"];

const BLOCKLIST_SOURCES: &str = "/blocklist/sources";

/// Every (pointer, value) the gateway would use as a host path, socket or
/// endpoint, plus `unix:` targets.
fn host_values(v: &Value, at: &str, out: &mut BTreeSet<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let here = format!("{at}/{k}");
                match x {
                    // Files the gateway reads and servers it asks; a list
                    // it knows by name is neither.
                    Value::Array(a) if here == BLOCKLIST_SOURCES => {
                        let named = a.iter().filter_map(Value::as_str);
                        for s in named.filter(|s| s.contains('/')) {
                            out.insert((format!("{here}/[{s}]"), s.to_owned()));
                        }
                    }
                    Value::String(s)
                        if (is_host_key(k) && !request_text(at, k)) || s.starts_with("unix:") =>
                    {
                        out.insert((here, s.clone()));
                    }
                    _ => host_values(x, &here, out),
                }
            }
        }
        Value::Array(a) => {
            // Items by id or name, so removing one does not renumber the rest.
            for (i, x) in a.iter().enumerate() {
                let key = x["id"]
                    .as_str()
                    .or_else(|| x["name"].as_str())
                    .map_or_else(|| i.to_string(), |k| format!("[{k}]"));
                host_values(x, &format!("{at}/{key}"), out);
            }
        }
        _ => {}
    }
}

/// Refused for everyone: roots, secret files and sockets in protected places.
///
/// `show_resolved`: whether the refusal may say where a link leads (owners
/// only: to anyone else that would tell what a path on this machine points
/// at).
fn check_paths(doc: &Value, prot: &Protected, show_resolved: bool) -> Result<(), Refused> {
    let mut vals = BTreeSet::new();
    host_values(doc, "", &mut vals);
    // By id, and only ids used once: the gateway refuses duplicates too,
    // but another tenant's item must never borrow a system item's path.
    let upstreams = by_id(doc, "upstreams");
    let of_system_upstream = |at: &str| {
        at.strip_prefix("/upstreams/[").is_some_and(|rest| {
            rest.match_indices("]/targets/")
                .filter_map(|(end, _)| upstreams.get(&rest[..end]))
                .any(|all| matches!(all[..], [only] if is_system(only)))
        })
    };
    for (at, s) in &vals {
        let key = at.rsplit('/').next().unwrap_or("");
        let (path, root) = if let Some(p) = s.strip_prefix("unix:") {
            (p, false)
        } else if is_root_key(key) {
            (s.as_str(), true)
        } else if key.ends_with("_file")
            || matches!(key, "database" | "asn_database" | "dir")
            || (at.starts_with(BLOCKLIST_SOURCES) && !s.starts_with("https://"))
        {
            (s.as_str(), false)
        } else {
            continue;
        };
        let Some(p) = clean(path) else {
            return Err(Refused(format!(
                "{at}: use an absolute path without . or .. components"
            )));
        };
        let own_socket =
            prot.panel_socket.as_deref() == Some(p.as_path()) && of_system_upstream(at);
        // The panel's own databases, where it keeps it: its folder
        // has a protected name (`/var/lib/ployrix-gateway-*`), but the
        // gateway must be able to read the databases the panel put there.
        let own_geoip = matches!(at.as_str(), "/geoip/database" | "/geoip/asn_database")
            && prot.managed_geoip(&p);
        // Judged as written and with links resolved (either is enough to
        // refuse). The gateway also opens secret files without following
        // a link, which covers a link made after this check.
        let hit = |q: &Path| {
            if root {
                prot.overlaps(q)
            } else {
                prot.inside(q)
            }
        };
        let real = resolved(&p);
        if !own_socket && !own_geoip && (hit(&p) || real.as_deref().is_some_and(hit)) {
            let shown = match &real {
                Some(r) if *r != p && show_resolved => {
                    format!("{} (resolves to {})", p.display(), r.display())
                }
                Some(r) if *r != p => format!("{} (a link to a protected location)", p.display()),
                _ => p.display().to_string(),
            };
            let instead = if root {
                format!("; put the site's files under {}", SITE_ROOTS.join(" or "))
            } else {
                String::new()
            };
            return Err(Refused(format!(
                "{at}: {shown} is a protected location (system or Ployrix Gateway files){instead}"
            )));
        }
    }
    Ok(())
}

const SECTIONS: [&str; 5] = [
    "routes",
    "upstreams",
    "certificates",
    "tcp_routes",
    "udp_routes",
];

fn items<'a>(doc: &'a Value, section: &str) -> impl Iterator<Item = &'a Value> {
    doc[section].as_array().into_iter().flatten()
}

/// The items of a section by id. The rules here look them up for every item
/// of another section: going through the list each time would take minutes
/// for the largest documents.
fn by_id<'a>(doc: &'a Value, section: &str) -> BTreeMap<&'a str, Vec<&'a Value>> {
    let mut out: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for it in items(doc, section) {
        if let Some(id) = it["id"].as_str() {
            out.entry(id).or_default().push(it);
        }
    }
    out
}

fn is_system(item: &Value) -> bool {
    item["tenant"] == "system"
}

/// The panel's own items, by section and id.
fn system_items(doc: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for s in SECTIONS {
        for it in items(doc, s).filter(|i| is_system(i)) {
            out.insert((s.to_owned(), it.to_string()));
        }
    }
    out
}

fn system_hosts(doc: &Value) -> BTreeSet<String> {
    items(doc, "routes")
        .filter(|r| is_system(r))
        .flat_map(|r| r["hosts"].as_array().into_iter().flatten())
        .filter_map(|h| h.as_str().map(str::to_ascii_lowercase))
        .collect()
}

/// The host name of `url`; `None` for one that is another machine on every
/// visitor's, such as `localhost`.
fn panel_host(url: &str) -> Option<String> {
    let url: http::Uri = url.parse().ok()?;
    let host = url.host()?.trim_end_matches('.').to_ascii_lowercase();
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    let local = match ip.parse::<std::net::IpAddr>() {
        // `0.0.0.0` stands for a name nobody told.
        Ok(ip) => ip.is_loopback() || ip.is_unspecified(),
        Err(_) => host == "localhost" || host.ends_with(".localhost"),
    };
    (!local).then_some(host)
}

/// Whether a route for `pattern` takes requests for `host`.
fn takes(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => host.split_once('.').is_some_and(|(_, p)| p == parent),
        None => pattern == "*" || pattern == host,
    }
}

/// Whether the gateway can tell that `host` is the panel's, and keeps it
/// from everybody else's routes for every host (`router::Router::keep`): a
/// route of the panel's own names it. None does when the panel is reached at
/// a port of its own or with a route for every host.
fn is_kept(doc: &Value, host: &str) -> bool {
    system_hosts(doc).iter().any(|h| h != "*" && takes(h, host))
}

/// Whether a TCP route ends TLS: it then shows the certificate of the name
/// asked for, whoever's that is, as an HTTP route does.
fn ends_tls(tcp_route: &Value) -> bool {
    tcp_route["tls"].is_object()
}

/// Whether a TCP route takes connections for one of `hosts`. One that names
/// none takes them all.
fn takes_name(tcp_route: &Value, mut hosts: impl Iterator<Item = impl AsRef<str>>) -> bool {
    let sni = strs(&tcp_route["sni"]);
    let meets = |s: &str, h: &str| takes(s, h) || takes(h, s);
    sni.is_empty() || hosts.any(|h| sni.iter().any(|s| meets(s, h.as_ref())))
}

/// What answers for `host` in the name of other tenants: their routes that
/// take it, the listeners those are on and the applications they lead to,
/// each with whether visitors get anything of somebody's there
/// ([`shows_nothing`]).
fn answering_for(doc: &Value, host: &str) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let mut on: BTreeMap<&str, bool> = BTreeMap::new();
    let mut names = BTreeSet::new();
    for r in items(doc, "routes")
        .filter(|r| !is_system(r) && strs(&r["hosts"]).iter().any(|h| takes(h, host)))
    {
        let shows = !shows_nothing(r);
        *out.entry(r.to_string()).or_default() |= shows;
        for l in r["listeners"].as_array().into_iter().flatten() {
            *on.entry(l.as_str().unwrap_or_default()).or_default() |= shows;
        }
        if shows {
            let leads = r.as_object().into_iter().flatten();
            for (_, v) in leads.filter(|(k, _)| !tells_which(k)) {
                texts(v, &mut names);
            }
        }
    }
    // Behind TLS that ends here, a TCP route's application gets what
    // browsers send for the name.
    for r in items(doc, "tcp_routes")
        .filter(|r| !is_system(r) && ends_tls(r) && takes_name(r, [host].iter()))
    {
        out.insert(r.to_string(), true);
        for l in r["listeners"].as_array().into_iter().flatten() {
            on.insert(l.as_str().unwrap_or_default(), true);
        }
        names.extend(r["upstream"].as_str());
    }
    for l in items(doc, "listeners") {
        if let Some(shows) = l["name"].as_str().and_then(|n| on.get(n)) {
            let place = ["name", "address", "protocol", "http3"].map(|k| &l[k]);
            *out.entry(serde_json::json!(place).to_string()).or_default() |= shows;
        }
    }
    out.extend(led_to(doc, names).into_iter().map(|a| (a, true)));
    out
}

/// The applications of these names, and those they name in turn, each with
/// its addresses and the ones it leads to.
fn led_to<'a>(doc: &'a Value, mut names: BTreeSet<&'a str>) -> BTreeSet<String> {
    let upstreams = by_id(doc, "upstreams");
    let mut left: Vec<&str> = names.iter().copied().collect();
    let mut out = BTreeSet::new();
    while let Some(name) = left.pop() {
        for u in upstreams.get(name).into_iter().flatten() {
            let of: Vec<_> = items(u, "targets").map(|t| &t["address"]).collect();
            let mut more = BTreeSet::new();
            texts(u, &mut more);
            more.retain(|n| *n != name && upstreams.contains_key(n));
            out.insert(serde_json::json!([name, of, more]).to_string());
            left.extend(more.into_iter().filter(|n| names.insert(n)));
        }
    }
    out
}

/// Whether a field of a route tells which requests it takes, or its name,
/// and not where it leads.
fn tells_which(field: &str) -> bool {
    matches!(field, "id" | "tenant") || MATCH_FIELDS.contains(&field)
}

/// Whether a route sends every visitor to HTTPS at the same name, or tells
/// them nothing but an error, and does nothing else with the request.
pub(crate) fn shows_nothing(route: &Value) -> bool {
    let action = &route["action"];
    let nothing = match action["type"].as_str() {
        Some("redirect_https") => true,
        Some("respond") => {
            action["status"].as_u64().is_some_and(|s| s >= 400) && action["body"].is_null()
        }
        _ => false,
    };
    let more = route.as_object().into_iter().flatten();
    nothing
        && more
            .filter(|(k, _)| *k != "action" && !tells_which(k))
            .all(|(_, v)| v.is_null())
}

/// Every text in `v`.
fn texts<'a>(v: &'a Value, out: &mut BTreeSet<&'a str>) {
    match v {
        Value::String(s) => {
            out.insert(s);
        }
        Value::Array(a) => a.iter().for_each(|v| texts(v, out)),
        Value::Object(o) => o.values().for_each(|v| texts(v, out)),
        _ => {}
    }
}

/// The host name of the panel's `public_url`, when an application of another
/// tenant's answers at it too: browsers send it the panel's cookie.
pub fn shares_its_host(doc: &Value, public_url: &str) -> Option<String> {
    panel_host(public_url)
        .filter(|h| !is_kept(doc, h) && answering_for(doc, h).values().any(|shows| *shows))
}

/// Whether a route asks its application for one of `hosts` (a `Host` in
/// `request_headers`): with this gateway as the application, a request that
/// no route of the panel's took would arrive there from the server itself.
fn asks_for(route: &Value, hosts: &BTreeSet<String>) -> bool {
    let rules = route["middlewares"]["request_headers"].as_object();
    rules
        .into_iter()
        .flatten()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .filter_map(|(_, v)| v.as_str())
        .any(|v| {
            let v = v.to_ascii_lowercase();
            let name = match v.rsplit_once(':') {
                Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
                _ => v.as_str(),
            };
            let name = name.trim_end_matches('.');
            hosts.iter().any(|h| match h.strip_prefix("*.") {
                Some(under) => name.strip_suffix(under).is_some_and(|l| l.ends_with('.')),
                None => h == name || h == "*",
            })
        })
}

/// Routes of other tenants that take requests for the panel's host names,
/// and where those for TCP lead.
///
/// One for every host (`*`) takes none of them: the gateway never gives a
/// host name of this tenant to another's (`router::Router::keep`). It does
/// not know the name a TCP connection is for unless a route asks for one:
/// a TCP route that takes them all counts where visitors of the panel
/// arrive and on the usual two ports, as whoever answers there for a name
/// can have a certificate issued for it. One that names the panel's and
/// ends TLS counts anywhere: it answers with the panel's certificate.
/// A route that asks its application for the panel's name counts too.
fn on_system_hosts(
    doc: &Value,
    hosts: &BTreeSet<String>,
    ports: &BTreeSet<u16>,
) -> BTreeSet<String> {
    let http = items(doc, "routes")
        .filter(|r| !is_system(r))
        .filter(|r| strs(&r["hosts"]).iter().any(|h| hosts.contains(h)) || asks_for(r, hosts))
        .map(Value::to_string);
    let there: BTreeSet<&str> = items(doc, "listeners")
        .filter(|l| listener_port(l).is_some_and(|p| WEB_PORTS.contains(&p) || ports.contains(&p)))
        .filter_map(|l| l["name"].as_str())
        .collect();
    let is_there = |r: &Value| {
        let on = r["listeners"].as_array().into_iter().flatten();
        on.filter_map(Value::as_str).any(|l| there.contains(l))
    };
    let names_it = |r: &Value| ends_tls(r) && !strs(&r["sni"]).is_empty();
    let tcp: Vec<_> = items(doc, "tcp_routes")
        .filter(|r| !hosts.is_empty() && !is_system(r))
        .filter(|r| (is_there(r) || names_it(r)) && takes_name(r, hosts.iter()))
        .collect();
    let names = tcp.iter().filter_map(|r| r["upstream"].as_str()).collect();
    http.chain(tcp.iter().map(|r| r.to_string()))
        .chain(led_to(doc, names))
        .collect()
}

/// Where visitors of a host name arrive who name no port.
const WEB_PORTS: [u16; 2] = [80, 443];

/// The port of a listener; `None` where the system picks one.
fn listener_port(l: &Value) -> Option<u16> {
    Some(listener_address(l)?.port()).filter(|p| *p != 0)
}

fn listener_address(l: &Value) -> Option<SocketAddr> {
    l["address"].as_str()?.parse().ok()
}

/// The listeners the panel's own routes are on, by name, and their ports.
fn system_places(doc: &Value) -> (BTreeSet<String>, BTreeSet<u16>) {
    let names: BTreeSet<String> = items(doc, "routes")
        .filter(|r| is_system(r))
        .flat_map(|r| r["listeners"].as_array().into_iter().flatten())
        .filter_map(|n| n.as_str().map(str::to_owned))
        .collect();
    let ports = items(doc, "listeners")
        .filter(|l| l["name"].as_str().is_some_and(|n| names.contains(n)))
        .filter_map(listener_port)
        .collect();
    (names, ports)
}

/// What `new` leaves out of what leads to the panel in `old`: its own routes,
/// each with the names and the upstream it has, a listener wherever they
/// answer, and a certificate for their names. (One that only sends visitors
/// on does so from any port.)
pub fn panel_left_out(old: &Value, new: &Value) -> Vec<String> {
    fn own(doc: &Value) -> BTreeMap<&str, &Value> {
        let own = items(doc, "routes").filter(|r| is_system(r));
        own.filter_map(|r| Some((r["id"].as_str()?, r))).collect()
    }
    let targets = |doc, id: &str| -> BTreeSet<String> {
        let of = items(doc, "upstreams").filter(|u| u["id"] == id);
        of.flat_map(|u| items(u, "targets"))
            .map(|t| t["address"].to_string())
            .collect()
    };
    let is_on = |r: &Value, l: &Value| items(r, "listeners").any(|name| *name == l["name"]);
    let (before, after) = (own(old), own(new));
    let missing = before.keys().filter(|id| !after.contains_key(*id));
    let mut gone: Vec<String> = missing.map(|id| format!("route {id}")).collect();
    for (id, was) in before.into_iter().filter(|(_, r)| !sends_on(r)) {
        let names = strs(&was["hosts"]);
        let now = after.get(id).copied();
        if let Some(now) = now {
            let taken = strs(&now["hosts"]);
            let lost = names.iter().filter(|h| !taken.iter().any(|t| takes(t, h)));
            gone.extend(lost.map(|h| format!("route {id} for {h}")));
            let upstream = was["action"]["upstream"].as_str();
            if !answers_alike(was, now) {
                gone.push(format!("route {id} as it is now"));
            } else if let Some(u) = upstream.filter(|u| targets(old, u) != targets(new, u)) {
                gone.push(format!("upstream {u} as it is now"));
            }
        }
        let on: Vec<&Value> = items(old, "listeners").filter(|l| is_on(was, l)).collect();
        for l in &on {
            let Some((at, port)) = listener_address(l).zip(listener_port(l)) else {
                continue;
            };
            let mut there = items(new, "listeners")
                .filter(|n| listener_port(n) == Some(port))
                .peekable();
            if there.peek().is_none() {
                gone.push(format!("the listener on port {port}"));
                continue;
            }
            let alike: Vec<&Value> = there
                .filter(|n| n["protocol"] == l["protocol"])
                .filter(|n| listener_address(n).is_some_and(|new| answers_at(new, at)))
                .collect();
            if alike.is_empty() {
                gone.push(format!("the listener at {at}"));
            } else if now.is_some_and(|now| !alike.iter().any(|l| is_on(now, l))) {
                gone.push(format!("route {id} on port {port}"));
            }
        }
        if on.iter().any(|l| l["protocol"] == "https") {
            let has =
                |doc, h: &String| !certificates_for(doc, &BTreeSet::from([h.clone()])).is_empty();
            let lost = names.iter().filter(|h| has(old, h) && !has(new, h));
            gone.extend(lost.map(|h| format!("the certificate for {h}")));
        }
    }
    let mut said = BTreeSet::new();
    gone.retain(|what| said.insert(what.clone()));
    gone
}

/// Whether a route only sends its visitors on, to HTTPS or to another
/// address.
fn sends_on(route: &Value) -> bool {
    route["action"]["type"] == "redirect_https" || route["middlewares"]["redirect"].is_object()
}

/// Whether `now` takes the same requests for its names as `was`, and does the
/// same with them.
fn answers_alike(was: &Value, now: &Value) -> bool {
    let read = |r: &Value| serde_json::from_value::<ployrix_gateway_config::Route>(r.clone());
    // As the gateway reads them, so that a default may be written out. (One
    // of a newer gateway may have what this program does not know.)
    let same = match (read(was), read(now)) {
        (Ok(was), Ok(now)) => {
            let which = |r: ployrix_gateway_config::Route| {
                let path = (r.path_prefix, r.path_exact, r.path_regex);
                (path, r.headers, r.query, r.methods, r.action)
            };
            which(was) == which(now)
        }
        _ => was["action"] == now["action"],
    };
    same && sends_on(was) == sends_on(now)
}

/// Whether a listener at `new` answers everybody who comes to `old`.
fn answers_at(new: SocketAddr, old: SocketAddr) -> bool {
    let (here, there) = (new.ip(), old.ip());
    // (`[::]` takes IPv4 with it.)
    let all =
        here.is_unspecified() && (here.is_ipv6() || there.is_ipv4() || there.is_unspecified());
    new.port() == old.port() && (here == there || all)
}

/// The listeners of these names and all others on these ports, with what
/// decides who answers there. One for a single address takes what arrives
/// at it from one for all addresses.
fn listeners_at(
    doc: &Value,
    names: &BTreeSet<String>,
    ports: &BTreeSet<u16>,
) -> BTreeSet<[String; 4]> {
    items(doc, "listeners")
        .filter(|l| {
            l["name"].as_str().is_some_and(|n| names.contains(n))
                || listener_port(l).is_some_and(|p| ports.contains(&p))
        })
        .map(|l| ["name", "address", "protocol", "http3"].map(|k| l[k].to_string()))
        .collect()
}

/// The certificates, of files and of the certificate authority, that
/// visitors of `hosts` are shown, each with all that decides what they are
/// for. One for the very name comes before a wildcard's, which then says
/// nothing about it.
fn certificates_for(doc: &Value, hosts: &BTreeSet<String>) -> BTreeSet<String> {
    let of_acme = doc["acme"]["certificates"].as_array().into_iter().flatten();
    let all: Vec<_> = items(doc, "certificates")
        .chain(of_acme)
        .map(|c| (strs(&c["hosts"]), c))
        .collect();
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, (names, _)) in all.iter().enumerate() {
        for name in names {
            by_name.entry(name).or_default().push(i);
        }
    }
    let mut found: BTreeSet<usize> = BTreeSet::new();
    for h in hosts {
        let wildcard = || {
            let (_, parent) = h.split_once('.')?;
            by_name.get(format!("*.{parent}").as_str())
        };
        let shown = by_name.get(h.as_str()).or_else(wildcard);
        found.extend(shown.into_iter().flatten());
    }
    let usual =
        serde_json::to_value(ployrix_gateway_config::AcmeChallenge::default()).unwrap_or_default();
    found
        .into_iter()
        .map(|i| {
            let (names, c) = &all[i];
            let challenge = Some(&c["challenge"]).filter(|v| !v.is_null());
            serde_json::json!([
                c["name"],
                names,
                c["cert_path"],
                c["key_path"],
                c["default"] == true,
                challenge.unwrap_or(&usual),
            ])
            .to_string()
        })
        .collect()
}

/// The servers the gateway asks whether a DNS record is there, or to put it
/// there, by setting.
fn dns_servers(doc: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (k, v) in doc["acme"].as_object().into_iter().flatten() {
        if let Some(s) = v["server"].as_str() {
            out.insert((format!("{k}/server"), s.to_owned()));
        }
        for list in ["resolvers", "nameservers"] {
            for s in strs(&v["propagation_check"][list]) {
                out.insert((format!("{k}/{list}"), s));
            }
        }
    }
    out
}

/// Where the panel's own requests go when one of its routes is behind the
/// web application firewall.
fn system_waf(doc: &Value) -> Option<[&Value; 2]> {
    items(doc, "routes")
        .any(|r| is_system(r) && !r["waf"].is_null())
        .then(|| [&doc["waf"]["address"], &doc["waf"]["health_port"]])
}

/// Host values a non-owner may set: a site root under the web roots or
/// the panel's sites folder.
fn non_owner_ok(at: &str, value: &str, prot: &Protected) -> bool {
    at.rsplit('/').next() == Some("root")
        && clean(value).is_some_and(|p| {
            SITE_ROOTS.iter().any(|r| p.starts_with(r))
                || prot.sites.as_deref().is_some_and(|s| p.starts_with(s))
        })
}

/// Uploaded site files are never run: no PHP root in the sites folder.
fn check_uploads_not_run(doc: &Value, prot: &Protected) -> Result<(), Refused> {
    let Some(sites) = prot.sites.as_deref() else {
        return Ok(());
    };
    for r in items(doc, "routes") {
        let a = &r["action"];
        if a["type"].as_str() != Some("php") {
            continue;
        }
        let Some(root) = a["root"].as_str().and_then(clean) else {
            continue;
        };
        let real = resolved(&root);
        if root.starts_with(sites)
            || sites.starts_with(&root)
            || real.is_some_and(|r| r.starts_with(sites))
        {
            return Err(Refused(format!(
                "/routes/[{}]/action/root: files uploaded to the panel's sites folder are served as static files, never run by PHP",
                r["id"].as_str().unwrap_or("")
            )));
        }
    }
    Ok(())
}

/// Every route's `waf` policy, by route id.
fn route_wafs(doc: &Value) -> std::collections::BTreeMap<&str, &Value> {
    doc["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| !r["waf"].is_null())
        .map(|r| (r["id"].as_str().unwrap_or(""), &r["waf"]))
        .collect()
}

/// The fields that decide which route serves a request.
const MATCH_FIELDS: [&str; 9] = [
    "listeners",
    "hosts",
    "path_prefix",
    "path_exact",
    "path_regex",
    "priority",
    "headers",
    "query",
    "methods",
];

fn match_fields(r: &Value) -> [&Value; 9] {
    MATCH_FIELDS.map(|f| &r[f])
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect()
}

/// Some routes, to look up whether another one could take requests of
/// theirs.
#[derive(Default)]
struct Taken<'a> {
    /// By host pattern; under the empty one those without any, which are for
    /// every host.
    by_host: BTreeMap<String, OnListeners<'a>>,
    all: OnListeners<'a>,
}

/// Routes by listener, the first on each; under the empty name those on all.
type OnListeners<'a> = BTreeMap<String, &'a Value>;

/// The names in a list, or the empty one when there are none.
fn or_empty(v: &Value) -> BTreeSet<String> {
    let mut names: BTreeSet<_> = strs(v).into_iter().collect();
    if names.is_empty() {
        names.insert(String::new());
    }
    names
}

impl<'a> Taken<'a> {
    fn of(routes: &[&'a Value]) -> Self {
        let mut out = Self::default();
        for r in routes {
            let hosts = or_empty(&r["hosts"]);
            for l in or_empty(&r["listeners"]) {
                for h in &hosts {
                    let on = out.by_host.entry(h.clone()).or_default();
                    on.entry(l.clone()).or_insert(r);
                }
                out.all.entry(l).or_insert(r);
            }
        }
        out
    }

    /// One of the routes that `r` could take requests of: they share a
    /// listener (a route without listeners counts as on all), and some host
    /// of `r` can take a request for one of the route's (the router's order:
    /// exact hosts, then single-label wildcards, then `*`).
    fn by(&self, r: &Value) -> Option<&'a Value> {
        let on = or_empty(&r["listeners"]);
        let shared = |there: &OnListeners<'a>| match on.contains("") {
            true => there.values().next().copied(),
            false => (on.iter().map(String::as_str))
                .chain([""])
                .find_map(|l| there.get(l).copied()),
        };
        or_empty(&r["hosts"]).iter().find_map(|h| {
            if h.is_empty() {
                return shared(&self.all);
            }
            // An exact host under a wildcard beats it.
            let wildcard = (h.split_once('.'))
                .filter(|(first, _)| *first != "*")
                .map(|(_, parent)| format!("*.{parent}"));
            ["", "*", h.as_str()]
                .into_iter()
                .chain(wildcard.as_deref())
                .filter_map(|p| self.by_host.get(p))
                .find_map(shared)
        })
    }
}

/// Routes whose requests go through the WAF in `doc` (a policy whose mode
/// is not `off`), by id.
fn protected_routes(doc: &Value) -> Vec<&Value> {
    doc["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["waf"].is_object() && r["waf"]["mode"] != "off")
        .collect()
}

/// For an account without Settings: no change may decide that a request a
/// protected route serves goes to another route, which would take it past
/// the WAF (or to a weaker policy) without touching any `waf` field. So a
/// protected route keeps its matching fields, and no route that could take
/// its requests is added or has its own matching fields changed.
fn check_waf_coverage(old: &Value, new: &Value) -> Result<(), Refused> {
    let protected = protected_routes(old);
    if protected.is_empty() {
        return Ok(());
    }
    let old_routes = by_id(old, "routes");
    let taken = Taken::of(&protected);
    let protected: BTreeSet<_> = protected.iter().filter_map(|p| p["id"].as_str()).collect();
    for r in new["routes"].as_array().into_iter().flatten() {
        let id = r["id"].as_str().unwrap_or("");
        let before = old_routes.get(id).and_then(|all| all.first());
        if before.is_some_and(|b| match_fields(b) == match_fields(r)) {
            continue;
        }
        if protected.contains(id) {
            return Err(Refused(format!(
                "route '{id}' goes through the web application firewall: changing its hosts, paths, listeners, priority, headers or methods needs the Settings permission"
            )));
        }
        if let Some(p) = taken.by(r) {
            return Err(Refused(format!(
                "route '{id}' could take requests of route '{}', which goes through the web application firewall: adding or moving routes on its host names needs the Settings permission",
                p["id"].as_str().unwrap_or("")
            )));
        }
    }
    Ok(())
}

/// Refuses a document that writes a part in another shape than its own: a
/// list where an object with named fields belongs (`["static", "/etc"]`), an
/// object for a plain word, a number for a word. The typed document reads
/// some of those too, by position, but the rules here (and what is hidden
/// from readers) go by the names.
///
/// A document that cannot be read at all passes: the apply refuses it, with
/// every error at its path.
pub fn check_shape(doc: &Value) -> Result<(), String> {
    as_read(doc).map_or(Ok(()), |read| same_shape(doc, &read))
}

/// [`check_shape`] of a document and what was read from it.
pub fn same_shape(doc: &Value, read: &Value) -> Result<(), String> {
    match other_shape(doc, read) {
        Some((at, sent, own)) => Err(format!(
            "{}: is {sent}, write it as {own}",
            at.trim_start_matches('.')
        )),
        None => Ok(()),
    }
}

/// The first place where `sent` has another shape than what was read from
/// it: its path, what is there and what belongs there.
fn other_shape(sent: &Value, read: &Value) -> Option<(String, &'static str, &'static str)> {
    let below = |step: String, a: &Value, b: &Value| {
        other_shape(a, b).map(|(at, sent, own)| (step + &at, sent, own))
    };
    match (sent, read) {
        (Value::Object(a), Value::Object(b)) => a
            .iter()
            .find_map(|(k, v)| below(format!(".{k}"), v, b.get(k)?)),
        (Value::Array(a), Value::Array(b)) => {
            (a.iter().zip(b).enumerate()).find_map(|(i, (v, r))| below(format!("[{i}]"), v, r))
        }
        (Value::Null, _) => None,
        (Value::Array(_), _) => Some((
            String::new(),
            "a list",
            match read {
                Value::Object(_) => "an object with named fields",
                _ => "one value",
            },
        )),
        (Value::Object(_), _) => Some((String::new(), "an object", "one value")),
        (Value::Number(_), Value::String(_)) => Some((String::new(), "a number", "text")),
        (_, Value::Object(_)) => Some((String::new(), "one value", "an object with named fields")),
        (_, Value::Array(_)) => Some((String::new(), "one value", "a list")),
        _ => None,
    }
}

/// The document as the gateway reads it: names without the spaces, capitals
/// and trailing dots they may be written with, defaults filled in. `None`
/// for one that cannot be read, which the apply refuses.
pub fn as_read(doc: &Value) -> Option<Value> {
    let mut c: ployrix_gateway_config::GatewayConfig = serde_json::from_value(doc.clone()).ok()?;
    c.normalize();
    serde_json::to_value(c).ok()
}

/// Whether the names in a document are short enough for the rules here, which
/// put them before each thing that belongs to them. Those of a valid
/// document are.
pub fn is_measured(doc: &Value) -> bool {
    const LONGEST: usize = 256;
    match doc {
        Value::Object(m) => m.iter().all(|(k, v)| {
            k.len() <= LONGEST
                && match v {
                    Value::String(s) => {
                        !matches!(k.as_str(), "id" | "name" | "tenant") || s.len() <= LONGEST
                    }
                    v => is_measured(v),
                }
        }),
        Value::Array(a) => a.iter().all(is_measured),
        _ => true,
    }
}

/// Checks a change from `old` (the running document, if any) to `new`.
pub fn check(old: Option<&Value>, new: &Value, who: Who, prot: &Protected) -> Result<(), Refused> {
    match as_read(new) {
        Some(read) => check_read(old, new, &read, who, prot),
        None => judge(old, new, who, prot),
    }
}

/// [`check`] with what was read from `new`.
pub fn check_read(
    old: Option<&Value>,
    new: &Value,
    read: &Value,
    who: Who,
    prot: &Protected,
) -> Result<(), Refused> {
    // Both or none, or the two ways of writing would count as changes.
    match old.map(as_read) {
        None => judge(None, read, who, prot),
        Some(Some(old)) => judge(Some(&old), read, who, prot),
        Some(None) => judge(old, new, who, prot),
    }
}

fn judge(old: Option<&Value>, new: &Value, who: Who, prot: &Protected) -> Result<(), Refused> {
    check_paths(new, prot, who.owner)?;
    check_uploads_not_run(new, prot)?;
    let empty = Value::Null;
    let old = old.unwrap_or(&empty);
    if !who.certificates {
        for k in ["certificates", "acme"] {
            if old[k] != new[k] {
                return Err(Refused(format!(
                    "changing `{k}` needs the Certificates permission"
                )));
            }
        }
    }
    if !who.settings && old["modules"] != new["modules"] {
        return Err(Refused(
            "changing `modules` (capability switches) needs the Settings permission".into(),
        ));
    }
    // The firewall's settings decide what is blocked for whom: an owner's
    // or administrator's call, like the module switches.
    if !who.settings && (old["waf"] != new["waf"] || route_wafs(old) != route_wafs(new)) {
        return Err(Refused(
            "changing the web application firewall (`waf`, a route's `waf`) needs the Settings permission".into(),
        ));
    }
    if !who.settings {
        check_waf_coverage(old, new)?;
    }
    if who.owner {
        return Ok(());
    }
    if system_items(old) != system_items(new) {
        return Err(Refused(
            "only an owner may change the admin panel's own routes, upstreams and certificates (tenant \"system\")".into(),
        ));
    }
    // JWT and introspection providers, OIDC clients and LDAP directories
    // make the gateway call a URL (possibly a private address) and read
    // files (CA bundles, client secrets, cookie keys): the owner's call,
    // like other endpoints. A directory also gets visitors' passwords.
    for list in [
        "jwt_providers",
        "introspection_providers",
        "oidc_clients",
        "ldap_directories",
    ] {
        if old["api_gateway"][list] != new["api_gateway"][list] {
            return Err(Refused(format!(
                "only an owner may change `api_gateway.{list}` (outbound identity endpoints and secret files)"
            )));
        }
    }
    // AI providers name key files and endpoints the gateway calls with
    // them (possibly private addresses): the owner's, like the above.
    if old["ai_gateway"]["providers"] != new["ai_gateway"]["providers"] {
        return Err(Refused(
            "only an owner may change `ai_gateway.providers` (provider endpoints and API key files)"
                .into(),
        ));
    }
    // Cluster peers are addresses the gateway asks over plain HTTP for an
    // ACME challenge it does not know, and whose answer it serves for any
    // host: whoever names a peer can have certificates issued for hosts
    // they may not route, and makes the gateway call an address of their
    // choice.
    if old["cluster"] != new["cluster"] {
        return Err(Refused(
            "only an owner may change `cluster` (the peers this gateway asks and believes)".into(),
        ));
    }
    if shown_to(old) != shown_to(new) {
        return Err(Refused(
            "only an owner may change the targets, `tls` or `health_check.port` of an upstream with a `tls.client_certificate` (which application the gateway's own certificate is shown to)".into(),
        ));
    }
    check_targets(old, new)?;
    // Whom a listener believes about the client's address decides what the
    // panel's own sign-in throttle and allow-list see (the gateway hands
    // that address on), and every address rule of every route.
    if listener_trust(old) != listener_trust(new) {
        return Err(Refused(
            "only an owner may change a listener's `trusted_proxies`, `trust_all_peers` or `proxy_protocol`, or the address of one that has them (whose word about the client's address is believed)".into(),
        ));
    }
    // Whoever answers where the panel's visitors arrive can show them a
    // sign-in page of their own under the panel's name and certificate.
    let mut hosts = system_hosts(old);
    let mut named = hosts.clone();
    if let Some(host) = prot.panel_host.as_deref().filter(|h| !is_kept(old, h)) {
        let (before, after) = (answering_for(old, host), answering_for(new, host));
        let added = (after.iter())
            .filter(|(r, _)| !before.contains_key(*r))
            .any(|(_, shows)| *shows || hosts.contains("*"));
        // One taken away hands the name to those that stay.
        let handed_on = before.keys().any(|r| !after.contains_key(r)) && after.values().any(|s| *s);
        if added || handed_on {
            return Err(Refused(format!(
                "only an owner may add, change or take away a route that answers for {host}, where it leads or the listener it is on: people open the admin panel at that name, and browsers send its cookie to every port of it. A route of the panel's own (tenant \"system\") that names {host}, or a name of its own for the panel, lifts this"
            )));
        }
        named.insert(host.to_owned());
        // Routed with a route for every host.
        if hosts.contains("*") {
            hosts.insert(host.to_owned());
        }
    }
    let (names, mut ports) = system_places(old);
    // Taking one away hands the names to nobody.
    if !on_system_hosts(new, &named, &ports).is_subset(&on_system_hosts(old, &named, &ports)) {
        return Err(Refused(
            "only an owner may route the admin panel's host names, by name or with a TCP route for every name on a port where the panel's visitors arrive".into(),
        ));
    }
    ports.extend(&prot.own_ports);
    if listeners_at(old, &names, &ports) != listeners_at(new, &names, &ports) {
        return Err(Refused(
            "only an owner may change the listeners the admin panel is reached at, or have another on the same port or on one of this installation's own".into(),
        ));
    }
    if certificates_for(old, &hosts) != certificates_for(new, &hosts) {
        return Err(Refused(
            "only an owner may change the certificates of the admin panel's host names".into(),
        ));
    }
    if dns_servers(old) != dns_servers(new) {
        return Err(Refused(
            "only an owner may change the name servers the gateway asks (`resolvers` and `nameservers` of a `propagation_check`, `server` of a `dns_provider`)".into(),
        ));
    }
    if system_waf(old) != system_waf(new) {
        return Err(Refused(
            "only an owner may change where the web application firewall is while the admin panel is behind it".into(),
        ));
    }
    let mut before = BTreeSet::new();
    host_values(old, "", &mut before);
    let mut after = BTreeSet::new();
    host_values(new, "", &mut after);
    if let Some((at, v)) = after
        .difference(&before)
        .find(|(at, v)| !non_owner_ok(at, v, prot))
        .or_else(|| {
            before
                .difference(&after)
                .find(|(at, v)| !non_owner_ok(at, v, prot))
        })
    {
        let _ = v;
        return Err(Refused(format!(
            "{at}: only an owner may set host paths, sockets and outbound endpoints (site roots under /var/www, /srv or the panel's sites folder excepted)"
        )));
    }
    Ok(())
}

/// Targets (upstream addresses, the port an upstream's health check
/// probes on them, FastCGI addresses of PHP actions) a non-owner may not
/// add: this machine (loopback: the
/// gateway's admin API, the panel, local services), link-local and cloud
/// metadata addresses, and unspecified ones. A public route to one would
/// hand out what only the host should reach. Targets already in the
/// document stay; the owner may add any.
///
/// This judges what is written. What a name resolves to is judged by the
/// caller with [`added_names`] and [`refused_address`].
fn check_targets(old: &Value, new: &Value) -> Result<(), Refused> {
    for a in added_targets(old, new) {
        if local_target(&a) {
            return Err(Refused(format!(
                "target {a}: only an owner may send traffic to this machine, link-local or cloud metadata addresses (a number that is not a plain IP address is read as one by resolvers and is refused too)"
            )));
        }
    }
    Ok(())
}

/// The upstreams that show a certificate of the gateway's own, by id, each
/// with all that decides which application gets to see it and to be told
/// what only its holder may ask for.
fn shown_to(doc: &Value) -> Vec<(&str, [&Value; 3])> {
    let mut out: Vec<_> = items(doc, "upstreams")
        .filter(|u| !u["tls"]["client_certificate"].is_null())
        .map(|u| {
            (
                u["id"].as_str().unwrap_or_default(),
                [&u["targets"], &u["tls"], &u["health_check"]["port"]],
            )
        })
        .collect();
    out.sort_by_key(|(id, _)| *id);
    out
}

/// Where the gateway connects for an item of the document, and what for:
/// the item it belongs to (kind, tenant, id) and the address.
type Target = (String, String);

/// Every address the document makes the gateway connect to for a request
/// or a health check: upstream targets, the same hosts at the port of the
/// upstream's `health_check.port` (a probe of another port of each target),
/// and the FastCGI address of PHP actions (`fpm`), each with the item it
/// belongs to. An item whose id is not the only one of
/// its kind gets its position too, so a second item cannot pass for the
/// first.
fn targets(doc: &Value) -> BTreeSet<Target> {
    let mut out = BTreeSet::new();
    let (upstreams, routes) = (by_id(doc, "upstreams"), by_id(doc, "routes"));
    let owner_of = |kind: &str, i: usize, item: &Value| {
        let id = item["id"].as_str().unwrap_or("");
        let tenant = item["tenant"].as_str().unwrap_or("");
        let all = if kind == "route" { &routes } else { &upstreams };
        let once = all.get(id).is_some_and(|all| all.len() == 1);
        if once && !id.is_empty() {
            format!("{kind} {tenant:?}/{id:?}")
        } else {
            format!("{kind} {tenant:?}/{id:?} #{i}")
        }
    };
    for (i, u) in items(doc, "upstreams").enumerate() {
        let owner = owner_of("upstream", i, u);
        let probe = u["health_check"]["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok());
        for a in u["targets"].as_array().into_iter().flatten() {
            if let Some(a) = a["address"].as_str() {
                out.insert((owner.clone(), a.to_owned()));
                if let Some(port) = probe
                    && !a.starts_with("unix:")
                {
                    let at = at_port(&host_port(a).0, port);
                    out.insert((format!("{owner} health check"), at));
                }
            }
        }
    }
    for (i, r) in items(doc, "routes").enumerate() {
        let owner = owner_of("route", i, r);
        fpm_values(r, &mut |a| {
            out.insert((owner.clone(), a.to_owned()));
        });
    }
    // The web application firewall: requests go to its address, and the
    // gateway and the panel both ask its health listener (the same host at
    // `health_port`).
    if let Some(a) = doc["waf"]["address"].as_str() {
        out.insert(("waf".to_owned(), a.to_owned()));
        if let Some(port) = doc["waf"]["health_port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            && !a.starts_with("unix:")
        {
            out.insert(("waf health".to_owned(), at_port(&host_port(a).0, port)));
        }
    }
    // Anywhere else in the document, by section.
    for (section, v) in doc.as_object().into_iter().flatten() {
        if section != "routes" {
            fpm_values(v, &mut |a| {
                out.insert((format!("section {section:?}"), a.to_owned()));
            });
        }
    }
    out
}

/// `host:port` as a target address (an IPv6 host in brackets).
fn at_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Every `fpm` address (`host:port`, `unix:…`) inside `v`.
fn fpm_values(v: &Value, found: &mut impl FnMut(&str)) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                match x {
                    Value::String(s) if k == "fpm" => found(s),
                    _ => fpm_values(x, found),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| fpm_values(x, found)),
        _ => {}
    }
}

/// Addresses `new` makes the gateway connect to that `old` did not for
/// the same item. An address counts as kept only where it was: an upstream
/// (or a route's `fpm`) that takes over an address another item has is
/// adding it.
fn added_targets(old: &Value, new: &Value) -> BTreeSet<String> {
    let before = targets(old);
    targets(new)
        .difference(&before)
        .map(|(_, a)| a.clone())
        .collect()
}

/// The host of a target address (`host:port`, `[v6]:port`), lower case,
/// without brackets, a trailing dot or the zone of a scoped IPv6 literal
/// (`::1%1` is `::1` on some interface), and its port (0 when none is
/// given; 443 for `https://host`).
///
/// Read by the gateway's own parser: an address must not be one thing
/// here and another there. What that refuses the gateway does not take
/// either; it is read as well as it can be.
fn host_port(addr: &str) -> (String, u16) {
    if let Ok(a) = addr.parse::<ployrix_gateway_config::TargetAddress>()
        && let Some((host, port)) = a.host_and_port()
    {
        return (host.trim_end_matches('.').to_owned(), port);
    }
    let (addr, default) = match addr.strip_prefix("https://") {
        Some(a) => (a.split(['/', '?', '#']).next().unwrap_or(a), 443),
        None => (addr, 0),
    };
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, p.parse().unwrap_or(0)),
        _ => (addr, default),
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let host = match host.split_once('%') {
        Some((ip, _)) if ip.parse::<std::net::Ipv6Addr>().is_ok() => ip,
        _ => host,
    };
    (host.trim_end_matches('.').to_ascii_lowercase(), port)
}

/// Whose `X-Forwarded-For` and PROXY header each listener believes, by
/// listener name and address (who can reach it is part of whom it
/// believes); a listener that believes nobody is left out.
fn listener_trust(doc: &Value) -> BTreeSet<(String, String, String, bool)> {
    items(doc, "listeners")
        .enumerate()
        .filter_map(|(i, l)| {
            let proxies = match l["trusted_proxies"].as_array() {
                Some(a) if !a.is_empty() => l["trusted_proxies"].to_string(),
                _ => String::new(),
            };
            // `trust_all_peers` says a range that covers every address
            // is meant: part of the same decision.
            let proxies = if l["trust_all_peers"].as_bool().unwrap_or(false) {
                format!("{proxies} (every peer)")
            } else {
                proxies
            };
            let proxy_protocol = l["proxy_protocol"].as_bool().unwrap_or(false);
            let name = l["name"]
                .as_str()
                .map_or_else(|| i.to_string(), str::to_owned);
            let at = l["address"].to_string();
            (!proxies.is_empty() || proxy_protocol).then_some((name, at, proxies, proxy_protocol))
        })
        .collect()
}

/// The host names (with their ports) among the targets a change adds:
/// what the gateway will hand to the resolver. Addresses written as plain
/// IP literals and `unix:` sockets are judged as written and are not
/// listed.
pub fn added_names(old: Option<&Value>, new: &Value) -> Vec<(String, u16)> {
    let empty = Value::Null;
    added_targets(old.unwrap_or(&empty), new)
        .iter()
        .filter(|a| !a.starts_with("unix:"))
        .map(|a| host_port(a))
        .filter(|(h, _)| !h.is_empty() && h.parse::<std::net::IpAddr>().is_err())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The refusal for a name among the added targets that resolves to an
/// address a non-owner may not send traffic to.
pub fn refused_name(host: &str, ip: std::net::IpAddr) -> Refused {
    Refused(format!(
        "target {host} resolves to {ip}: only an owner may send traffic to this machine, link-local or cloud metadata addresses"
    ))
}

/// Whether a non-owner may not send traffic to `ip`: this machine
/// (loopback), link-local and cloud metadata addresses, unspecified
/// addresses, and IPv6 addresses that carry one of those IPv4 addresses
/// inside them. The rule is the gateway's own for what a name may resolve
/// to ([`ployrix_gateway_config::local_or_metadata_address`]): an address
/// written as a literal never reaches the resolver, so it is judged here
/// and must be judged the same.
pub fn refused_address(ip: std::net::IpAddr) -> bool {
    ployrix_gateway_config::local_or_metadata_address(ip)
}

/// Whether a host that is no plain IP literal would still be read as an
/// IPv4 address by a resolver (`inet_aton` forms): its last label is a
/// number in decimal, octal or hexadecimal (`2130706433`, `127.1`,
/// `0177.0.0.1`, `0x7f.0.0.1`, `0x7f000001`). No real top-level domain is
/// a number, so nothing that resolves through DNS is lost by refusing
/// these outright instead of working out which address each means.
fn numeric_host(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    hex || (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether an upstream address (`host:port`, `[v6]:port`, either after
/// `https://`, `unix:…`) names
/// this machine or a link-local, metadata or unspecified address.
fn local_target(addr: &str) -> bool {
    if addr.starts_with("unix:") {
        return false; // judged as a socket path (check_paths)
    }
    let (host, _) = host_port(addr);
    if host == "localhost"
        || host.ends_with(".localhost")
        || matches!(
            host.as_str(),
            "metadata"
                | "metadata.google.internal"
                | "instance-data"
                | "instance-data.ec2.internal"
        )
    {
        return true;
    }
    match host.parse() {
        Ok(ip) => refused_address(ip),
        // A numeric form that is no plain literal (`2130706433`, `127.1`,
        // `0x7f.0.0.1`) is refused: resolvers read it as an address.
        Err(_) => numeric_host(&host),
    }
}

/// How the guard resolves the host names a non-owner adds as targets
/// (upstream and FastCGI addresses): the system resolver, or a stand-in for tests.
#[derive(Clone, Default)]
pub struct Resolver(Option<std::sync::Arc<Lookup>>);

type Lookup = dyn Fn(String, u16) -> LookupFuture + Send + Sync;
type LookupFuture =
    std::pin::Pin<Box<dyn Future<Output = std::io::Result<Vec<std::net::IpAddr>>> + Send>>;

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Resolver(custom)"
        } else {
            "Resolver(system)"
        })
    }
}

/// Lookups that the system is asked for at the same time. One that nobody
/// waits for any more goes on until its name servers' time is up, on a
/// thread of those that check passwords and read files too: names whose
/// servers never answer must not take them all.
static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

impl Resolver {
    /// One name may take this long; the whole check, [`Self::TOTAL`].
    const PER_NAME: std::time::Duration = std::time::Duration::from_secs(3);
    const TOTAL: std::time::Duration = std::time::Duration::from_secs(10);
    /// Names looked up at the same time.
    const PARALLEL: usize = 16;

    /// A resolver that answers from `f` (tests).
    pub fn custom<F, Fut>(f: F) -> Self
    where
        F: Fn(String, u16) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<Vec<std::net::IpAddr>>> + Send + 'static,
    {
        Self(Some(std::sync::Arc::new(move |h, p| Box::pin(f(h, p)))))
    }

    pub(crate) async fn lookup(
        &self,
        host: String,
        port: u16,
    ) -> std::io::Result<Vec<std::net::IpAddr>> {
        match &self.0 {
            Some(f) => f(host, port).await,
            None => {
                let place = LOOKUPS.acquire().await;
                let place = place.map_err(std::io::Error::other)?;
                let found = tokio::task::spawn_blocking(move || {
                    let _until_it_answers = place;
                    let all = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))?;
                    Ok(all.map(|a| a.ip()).collect())
                });
                found.await.map_err(std::io::Error::other)?
            }
        }
    }

    /// Resolves the names a non-owner's change adds as upstream targets
    /// ([`added_names`]) and refuses the change when any of their addresses
    /// is one a non-owner may not send traffic to ([`refused_address`]), or
    /// when a name gave no answer in time: what could not be checked is not
    /// passed (an owner may add it, or the same change is sent again once
    /// the name answers).
    ///
    /// A name the resolver answers for with an error (it does not exist
    /// now) passes, as before: there is no address to judge, and the
    /// gateway judges every address again when it resolves the name for a
    /// connection. The same holds for a name whose records change after
    /// this check.
    pub async fn check_added(&self, old: Option<&Value>, new: &Value) -> Result<(), Refused> {
        use futures::StreamExt;
        let names = added_names(old, new);
        if names.is_empty() {
            return Ok(());
        }
        let total = names.len();
        let lookups = futures::stream::iter(names)
            .map(|(host, port)| async move {
                match tokio::time::timeout(Self::PER_NAME, self.lookup(host.clone(), port)).await {
                    Err(_) => Err(unchecked_name(&host)),
                    Ok(found) => match found
                        .unwrap_or_default()
                        .into_iter()
                        .find(|ip| refused_address(*ip))
                    {
                        Some(ip) => Err(refused_name(&host, ip)),
                        None => Ok(()),
                    },
                }
            })
            .buffer_unordered(Self::PARALLEL);
        let mut lookups = std::pin::pin!(lookups);
        let all = async {
            let mut done = 0;
            while let Some(r) = lookups.next().await {
                r?;
                done += 1;
            }
            Ok(done)
        };
        match tokio::time::timeout(Self::TOTAL, all).await {
            Ok(Ok(done)) if done == total => Ok(()),
            Ok(Err(refusal)) => Err(refusal),
            Ok(Ok(_)) | Err(_) => Err(Refused(format!(
                "the {total} new target names could not all be looked up within {} s, so they were not checked: only an owner may add targets that cannot be checked (add fewer at a time, or try again)",
                Self::TOTAL.as_secs()
            ))),
        }
    }
}

impl Resolver {
    /// Judges one address (`host:port`) the panel itself would connect to
    /// for an account that is not an owner, by the rule for upstream
    /// targets: refused when it is written as, or its name resolves to,
    /// this machine, a link-local or metadata address, and when the name
    /// gave no answer in time.
    pub async fn check_address(&self, addr: &str) -> Result<(), Refused> {
        // As the connection will read it: `::1:9901` is port 9901 of `::1`.
        let read = crate::gateway::split_host_port(addr)
            .ok()
            .and_then(|(h, p)| Some(std::net::SocketAddr::new(h.parse().ok()?, p).to_string()));
        let addr = read.as_deref().unwrap_or(addr);
        if local_target(addr) {
            return Err(Refused(format!(
                "{addr}: only an owner may make the panel connect to this machine, link-local or cloud metadata addresses"
            )));
        }
        let (host, port) = host_port(addr);
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            return Ok(());
        }
        match tokio::time::timeout(Self::PER_NAME, self.lookup(host.clone(), port)).await {
            Err(_) => Err(unchecked_name(&host)),
            Ok(found) => match found
                .unwrap_or_default()
                .into_iter()
                .find(|ip| refused_address(*ip))
            {
                Some(ip) => Err(Refused(format!(
                    "{host} resolves to {ip}: only an owner may make the panel connect to this machine, link-local or cloud metadata addresses"
                ))),
                None => Ok(()),
            },
        }
    }
}

impl Resolver {
    /// The addresses of `host` (a name or an IP literal) for a connection
    /// the panel makes itself, looked up once: the caller connects to
    /// these and never asks for the name again, so what was looked up is
    /// what is connected to. A name without an answer in time, or without
    /// any address, is an error.
    pub async fn addresses(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, Refused> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }
        let found = tokio::time::timeout(Self::PER_NAME, self.lookup(host.to_owned(), port))
            .await
            .map_err(|_| {
                Refused(format!(
                    "{host} gave no address within {} s",
                    Self::PER_NAME.as_secs()
                ))
            })?
            .map_err(|e| Refused(format!("{host} cannot be looked up: {}", e.kind())))?;
        if found.is_empty() {
            return Err(Refused(format!("{host} has no address")));
        }
        Ok(found
            .into_iter()
            .map(|ip| std::net::SocketAddr::new(ip, port))
            .collect())
    }

    /// As [`Self::addresses`], for a host someone else chose (the target
    /// of a redirect): refused when it is written as, or any of its
    /// addresses is, this machine, a link-local or a cloud metadata
    /// address ([`refused_address`], the rule for upstream targets), or an
    /// address of a private network ([`private_address`]: what is public
    /// does not send its visitors there). Every
    /// address returned passed the rule, and the caller connects to these
    /// only, so a name cannot answer differently for the check and for the
    /// connection.
    pub async fn remote_addresses(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, Refused> {
        let written = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let refusal = |what: String| {
            Refused(format!(
                "{what}: this machine, private, link-local and cloud metadata addresses are not fetched from"
            ))
        };
        if local_target(&written) {
            return Err(refusal(host.to_owned()));
        }
        let found = self.addresses(host, port).await?;
        match found
            .iter()
            .find(|a| refused_address(a.ip()) || private_address(a.ip()))
        {
            Some(a) => Err(refusal(format!("{host} resolves to {}", a.ip()))),
            None => Ok(found),
        }
    }
}

/// Whether `ip` belongs to a private network, or to a range that is no
/// public destination at all: `10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`, the carrier range `100.64.0.0/10`, "this network"
/// `0.0.0.0/8`, the protocol assignments `192.0.0.0/24`, the benchmarking
/// range `198.18.0.0/15`, the reserved `240.0.0.0/4` (broadcast included),
/// IPv6 unique local addresses `fc00::/7`, the local-use NAT64 prefix
/// `64:ff9b:1::/48` (what it leads to is the network's own choice) and
/// Teredo `2001::/32` (a tunnel to an IPv4 host named inside the
/// address); an IPv6 address that carries such an IPv4 address inside it
/// is judged as that address (IPv4-mapped, NAT64 `64:ff9b::/96`, 6to4
/// `2002::/16`, IPv4-compatible), as [`refused_address`] does for its own
/// ranges.
///
/// Upstream targets may be private (most backends are); what the panel
/// fetches on a redirect's word may not.
pub fn private_address(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    fn private_v4(v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        v4.is_private()
            || (o[0] == 100 && o[1] & 0xc0 == 64)
            || o[0] == 0
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 198 && o[1] & 0xfe == 18)
            || o[0] >= 240
    }
    match ip.to_canonical() {
        IpAddr::V4(v4) => private_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| {
                let (hi, lo) = (hi.to_be_bytes(), lo.to_be_bytes());
                Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1])
            };
            (s[0] & 0xfe00) == 0xfc00
                || s[..3] == [0x64, 0xff9b, 1]
                || s[..2] == [0x2001, 0]
                || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && private_v4(embedded(s[6], s[7])))
                || (s[..6] == [0; 6] && private_v4(embedded(s[6], s[7])))
                || (s[0] == 0x2002 && private_v4(embedded(s[1], s[2])))
        }
    }
}

/// The refusal for a name among the added targets that gave no answer in
/// time.
fn unchecked_name(host: &str) -> Refused {
    Refused(format!(
        "target {host}: the name gave no answer within {} s, so where it leads could not be checked: only an owner may add a target that cannot be checked (try again when the name resolves)",
        Resolver::PER_NAME.as_secs()
    ))
}

/// What a reader who is not an owner gets in the place of a secret file's
/// path, and what stands for "keep the stored path" when it is written back.
pub const HIDDEN: &str = "(redacted)";

/// Keys whose value is the path of a file the gateway reads a secret from
/// (API keys, client secrets, cookie keys, passwords, tokens).
fn is_secret_file_key(k: &str) -> bool {
    k.ends_with("_file")
}

/// `scheme://host[:port]` of a URL (its path, query and any user part
/// left out).
pub(crate) fn url_origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if scheme.is_empty() {
        host.to_owned()
    } else {
        format!("{scheme}://{host}")
    }
}

/// The address of an AI provider as others than owners see it: some have
/// the name of the account in their path.
fn hidden_url(url: &str) -> Option<String> {
    let origin = url_origin(url);
    let more = url.strip_prefix(&origin).is_none_or(|path| path.len() > 1);
    more.then(|| format!("{origin}/{HIDDEN}"))
}

/// What stands for `kept` when the value of `key` is not for the reader.
pub(crate) fn hidden(key: &str, kept: &str) -> Option<String> {
    match key {
        "base_url" => hidden_url(kept),
        k if is_secret_file_key(k) && !kept.is_empty() => Some(HIDDEN.into()),
        _ => None,
    }
}

/// A copy for readers who are not owners: every secret file's path is
/// replaced by [`HIDDEN`], and so is the path in an AI provider's address.
/// Where the gateway keeps its secrets is the owner's to know; a
/// configuration writer who sends the document back keeps the stored paths
/// ([`restore_secret_paths`]).
pub fn hide_secret_paths(doc: &mut Value) {
    match doc {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                match v {
                    Value::String(s) => {
                        if let Some(shown) = hidden(k, s) {
                            *s = shown;
                        }
                    }
                    v => hide_secret_paths(v),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(hide_secret_paths),
        _ => {}
    }
}

/// `text` about `doc` with [`hide_secret_paths`]'s markers for what that
/// hides: a gateway that cannot read a secret file says where it looked.
pub fn without_secret_paths(text: String, doc: &Value) -> String {
    fn find<'a>(v: &'a Value, out: &mut BTreeMap<&'a str, String>) {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    match v {
                        Value::String(s) => {
                            if let Some(shown) = hidden(k, s) {
                                out.insert(s, shown);
                            }
                        }
                        // Of any name, and no files.
                        _ if HEADER_MAPS.contains(&k.as_str()) => {}
                        v => find(v, out),
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|v| find(v, out)),
            _ => {}
        }
    }
    let mut kept = BTreeMap::new();
    find(doc, &mut kept);
    kept.retain(|kept, _| text.contains(kept));
    if kept.is_empty() {
        return text;
    }
    // Once over what was said, so nothing is looked for in a marker.
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(c) = rest.chars().next() {
        // The longest: one may begin like another.
        let here = kept.iter().filter(|(kept, _)| rest.starts_with(**kept));
        let len = match here.max_by_key(|(kept, _)| kept.len()) {
            Some((kept, shown)) => {
                out.push_str(shown);
                kept.len()
            }
            None => {
                out.push(c);
                c.len_utf8()
            }
        };
        rest = &rest[len..];
    }
    out
}

/// Whether `text` (a document as sent) may hold a [`HIDDEN`] marker.
pub fn may_hold_hidden(text: &[u8]) -> bool {
    text.windows(HIDDEN.len()).any(|w| w == HIDDEN.as_bytes())
}

/// What items of a list are told apart by.
const NAMED_BY: [&str; 2] = ["id", "name"];

/// The items of a list by `id` and by `name`, those that share theirs left
/// out.
fn told_apart(list: &[Value]) -> [BTreeMap<&str, &Value>; 2] {
    NAMED_BY.map(|key| {
        let mut seen: BTreeMap<&str, Option<&Value>> = BTreeMap::new();
        for x in list {
            if let Some(id) = x[key].as_str() {
                seen.entry(id).and_modify(|x| *x = None).or_insert(Some(x));
            }
        }
        let once = seen.into_iter().filter_map(|(id, x)| Some((id, x?)));
        once.collect()
    })
}

/// Whether the value of `key` is one that [`hidden`] makes.
fn stands_for_stored(key: &str, value: &str) -> bool {
    match key {
        "base_url" => value.ends_with(HIDDEN),
        k => is_secret_file_key(k) && value == HIDDEN,
    }
}

/// The error is the place in the document that has none stored.
fn restore_at(old: Option<&Value>, new: &mut Value) -> Result<(), String> {
    match new {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                let before = old.and_then(|o| o.get(k));
                match v {
                    Value::String(s) if stands_for_stored(k, s) => {
                        // Not what stands for the stored one: another host.
                        match before.and_then(Value::as_str) {
                            Some(kept)
                                if kept != s.as_str() && hidden(k, kept).as_ref() == Some(s) =>
                            {
                                *s = kept.to_owned();
                            }
                            _ => return Err(format!("/{k}")),
                        }
                    }
                    v => restore_at(before, v).map_err(|at| format!("/{k}{at}"))?,
                }
            }
        }
        Value::Array(a) => {
            let before = old.and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            let stored = told_apart(before);
            let now: [BTreeSet<String>; 2] =
                told_apart(a).map(|l| l.into_keys().map(str::to_owned).collect());
            for (i, v) in a.iter_mut().enumerate() {
                let by = NAMED_BY
                    .iter()
                    .enumerate()
                    .find_map(|(n, k)| Some((n, v[*k].as_str()?.to_owned())));
                // The one with the same `id` (or `name`) when that is the
                // only one in both lists, else the one at the same position
                // when neither is named.
                let same = match &by {
                    Some((n, id)) => {
                        (stored[*n].get(id.as_str()).copied()).filter(|_| now[*n].contains(id))
                    }
                    None => (before.get(i))
                        .filter(|x| NAMED_BY.iter().all(|k| x[*k].as_str().is_none())),
                };
                restore_at(same, v).map_err(|at| match by {
                    Some((_, id)) => format!("/[{id}]{at}"),
                    None => format!("/{i}{at}"),
                })?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Puts the stored paths back into a document as a reader who is not an
/// owner sends it: a secret file's path that is still the [`HIDDEN`] marker
/// means "as stored", and gets the value `old` has at the same place (the
/// same key of the same item, by id or name). A marker where nothing is
/// stored is refused, so it can neither be moved to another item nor made
/// to stand for a path.
pub fn restore_secret_paths(old: Option<&Value>, new: &mut Value) -> Result<(), Refused> {
    restore_at(old, new).map_err(|at| {
        Refused(format!(
            "{at}: \"{HIDDEN}\" stands for a stored path, and none is stored here; the path of a secret file, or of an address, is written out, by an owner"
        ))
    })
}

/// A copy for readers without `config_write`: basic-auth hashes, request
/// header values (which may carry upstream credentials) and the queries of
/// list addresses (which may carry a key) are replaced.
pub fn redact(doc: &mut Value) {
    match doc {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                match (k.as_str(), v) {
                    ("hash", Value::String(s)) => *s = "(redacted)".into(),
                    ("sources", Value::Array(l)) => {
                        for x in l {
                            match x {
                                Value::String(s) => {
                                    *s = ployrix_gateway_config::blocklist::shown(s).into_owned();
                                }
                                x => redact(x),
                            }
                        }
                    }
                    ("request_headers", Value::Object(h)) => {
                        for x in h.values_mut() {
                            *x = Value::String("(redacted)".into());
                        }
                    }
                    (_, v) => redact(v),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(redact),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// As `super::check`, and with the version most documents here leave
    /// out: whole documents are judged as the gateway reads them, the rest
    /// as it is written, and both have to agree.
    fn check(old: Option<&Value>, new: &Value, who: Who, prot: &Protected) -> Result<(), Refused> {
        let whole = |d: &Value| {
            let mut d = d.clone();
            if d.is_object() && d["version"].is_null() {
                d["version"] = json!(1);
            }
            d
        };
        let as_written = judge(old, new, who, prot);
        let answer = super::check(old.map(whole).as_ref(), &whole(new), who, prot);
        assert_eq!(
            answer.is_ok(),
            as_written.is_ok(),
            "{answer:?} {as_written:?} {new}"
        );
        answer
    }

    fn prot() -> Protected {
        Protected::new(
            Path::new("/var/lib/ployrix-gateway-admin"),
            Path::new("/etc/ployrix-gateway/admin-token"),
        )
    }
    const OP: Who = Who {
        owner: false,
        certificates: true,
        settings: false,
    };
    const OWNER: Who = Who {
        owner: true,
        certificates: true,
        settings: true,
    };

    fn base() -> Value {
        json!({
            "upstreams": [
                {"id": "panel", "tenant": "system", "targets": [{"address": "127.0.0.1:9443"}]},
                {"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:3000"}]}
            ],
            "routes": [
                {"id": "panel", "tenant": "system", "hosts": ["admin.example.com"],
                 "action": {"type": "forward", "upstream": "panel"}},
                {"id": "app", "tenant": "t", "hosts": ["app.example.com"],
                 "action": {"type": "forward", "upstream": "app"}}
            ]
        })
    }

    fn with_route(action: Value) -> Value {
        let mut d = base();
        d["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "x", "tenant": "t", "hosts": ["x.example.com"], "action": action}));
        d
    }

    #[test]
    fn nobody_serves_or_reads_protected_places() {
        for root in [
            "/etc/ployrix-gateway",
            "/etc",
            "/",
            "/var",
            "/var/lib",
            "/var/lib/ployrix-gateway/acme",
            "/var/lib/private/ployrix-gateway/acme",
            // Who asked for what, on every site of the server.
            "/var/log/ployrix-gateway",
            "/var/log/private/ployrix-gateway",
            "/var/log",
            "/srv/../etc",
            "/proc/self",
        ] {
            let d = with_route(json!({"type": "static", "root": root}));
            assert!(check(Some(&base()), &d, OWNER, &prot()).is_err(), "{root}");
        }
        let d = with_route(json!({"type": "forward", "upstream": "u"}));
        let mut d2 = d.clone();
        d2["upstreams"].as_array_mut().unwrap().push(
            json!({"id": "u", "tenant": "t", "targets": [{"address": "unix:/run/ployrix-gateway/admin.sock"}]}),
        );
        assert!(check(Some(&base()), &d2, OWNER, &prot()).is_err());
        let mut d3 = base();
        d3["acme"] = json!({"dns_hook": {"endpoint": "https://evil.example", "password_file": "/etc/ployrix-gateway/admin-token"}});
        assert!(check(Some(&base()), &d3, OWNER, &prot()).is_err());
        // A site under /srv is fine, for operators too.
        let ok = with_route(json!({"type": "static", "root": "/srv/site"}));
        assert_eq!(check(Some(&base()), &ok, OP, &prot()), Ok(()));
    }

    /// No setting of the service opens a home folder here, so the answer
    /// says where a site's files may be. A secret file has no such place.
    #[test]
    fn a_refused_site_is_told_where_its_files_may_be() {
        let refused = |d: &Value| {
            let Err(Refused(said)) = check(Some(&base()), d, OWNER, &prot()) else {
                panic!("{d}");
            };
            assert!(said.contains("is a protected location"), "{said}");
            said
        };
        for action in [
            json!({"type": "static", "root": "/home/anna/site"}),
            json!({"type": "php", "root": "/home/anna/blog", "fpm": "unix:/run/php/fpm.sock"}),
        ] {
            let said = refused(&with_route(action));
            assert!(said.contains("under /var/www or /srv"), "{said}");
        }
        let mut key = base();
        key["certificates"] = json!([{"name": "own", "key_file": "/home/anna/own.key"}]);
        let said = refused(&key);
        assert!(!said.contains("/srv"), "{said}");
    }

    #[test]
    fn local_backend_sockets_are_usable_but_not_this_installations_own() {
        // PHP-FPM and other local backends listen under /run.
        let fpm = with_route(
            json!({"type": "php", "root": "/srv/site", "fpm": "unix:/run/php/php8.3-fpm.sock"}),
        );
        assert_eq!(check(Some(&base()), &fpm, OWNER, &prot()), Ok(()));
        // The gateway's and the panel's runtime directories stay out of
        // reach, by either spelling of /run.
        for sock in [
            "unix:/run/ployrix-gateway/admin.sock",
            "unix:/var/run/ployrix-gateway/admin.sock",
            "unix:/run/ployrix-gateway-admin/x.sock",
            "unix:/var/run/ployrix-gateway-admin/x.sock",
        ] {
            let d = with_route(json!({"type": "php", "root": "/srv/site", "fpm": sock}));
            assert!(check(Some(&base()), &d, OWNER, &prot()).is_err(), "{sock}");
        }
    }

    #[test]
    fn only_the_panels_own_upstream_reaches_its_socket() {
        const SOCK: &str = "/run/ployrix-gateway-admin/panel.sock";
        let p = prot().with_panel_socket(Some(Path::new(SOCK)));
        let mut own = base();
        own["upstreams"][0]["targets"] = json!([{"address": format!("unix:{SOCK}")}]);
        assert_eq!(check(Some(&base()), &own, OWNER, &p), Ok(()));
        // Unchanged, an operator can still save the document.
        assert_eq!(check(Some(&own), &own, OP, &p), Ok(()));
        // Another tenant's upstream, or another socket in the panel's
        // directory, is refused even for an owner.
        let mut other = own.clone();
        other["upstreams"][1]["targets"] = json!([{"address": format!("unix:{SOCK}")}]);
        assert!(check(Some(&own), &other, OWNER, &p).is_err());
        let mut near = base();
        near["upstreams"][0]["targets"] =
            json!([{"address": "unix:/run/ployrix-gateway-admin/other.sock"}]);
        assert!(check(Some(&base()), &near, OWNER, &p).is_err());
        // A second item with the system upstream's id does not borrow it.
        let mut twin = own.clone();
        twin["upstreams"].as_array_mut().unwrap().push(
            json!({"id": "panel", "tenant": "t", "targets": [{"address": format!("unix:{SOCK}")}]}),
        );
        assert!(check(Some(&own), &twin, OWNER, &p).is_err());
        // Without --proxy-socket the path stays protected.
        assert!(check(Some(&base()), &own, OWNER, &prot()).is_err());
    }

    #[test]
    fn unix_upstream_targets_follow_the_same_rules_as_fpm_sockets() {
        let with_target = |addr: &str| {
            let mut d = base();
            d["upstreams"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id": "u", "tenant": "t", "targets": [{"address": addr}]}));
            d
        };
        // Local backends are fine for an owner, refused for an operator.
        let ok = with_target("unix:/run/app/app.sock");
        assert_eq!(check(Some(&base()), &ok, OWNER, &prot()), Ok(()));
        assert!(check(Some(&base()), &ok, OP, &prot()).is_err());
        // This installation's own sockets are out of reach for everyone,
        // by either spelling of /run and through dot components.
        for sock in [
            "unix:/run/ployrix-gateway/admin.sock",
            "unix:/var/run/ployrix-gateway-admin/x.sock",
            "unix:/run/app/../ployrix-gateway/admin.sock",
            "unix:relative.sock",
        ] {
            let d = with_target(sock);
            assert!(check(Some(&base()), &d, OWNER, &prot()).is_err(), "{sock}");
        }
        // TCP targets are not host paths.
        assert_eq!(
            check(Some(&base()), &with_target("10.0.0.5:80"), OP, &prot()),
            Ok(())
        );
    }

    #[test]
    fn private_networks_are_told_from_public_addresses() {
        for ip in [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "fc00::1",
            "fdff::1",
            "::ffff:192.168.1.1",
            "64:ff9b::a00:1",
            "2002:0a00:0001::1",
            "::10.0.0.1",
            // No public destination: "this network", protocol
            // assignments, benchmarking, reserved, local-use NAT64, Teredo.
            "0.1.2.3",
            "0.255.255.255",
            "192.0.0.1",
            "192.0.0.255",
            "198.18.0.1",
            "198.19.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "64:ff9b:1::1",
            "64:ff9b:1:ffff:ffff:ffff:808:808",
            "2001::1",
            "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:198.18.0.1",
            "64:ff9b::f000:1",
            "2002:c612:0001::1",
        ] {
            assert!(private_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "9.255.255.255",
            "11.0.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.255.255",
            "192.169.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "140.82.112.3",
            "2606:50c0:8000::154",
            "fe00::1",
            "64:ff9b::8c52:7003",
            "1.0.0.1",
            "192.0.1.1",
            "191.255.255.255",
            "198.17.255.255",
            "198.20.0.1",
            "239.255.255.255",
            "64:ff9b:2::1",
            "2001:1::1",
            "2001:4860:4860::8888",
        ] {
            assert!(!private_address(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn roots_socket_and_its_folder_are_out_of_reach_wherever_it_is() {
        let with_target = |addr: &str| {
            let mut d = base();
            d["upstreams"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id": "u", "tenant": "t", "targets": [{"address": addr}]}));
            d
        };
        let custom = prot().with_root_socket(Some(Path::new("/opt/gw/control/root.sock")));
        for sock in [
            "unix:/opt/gw/control/root.sock",
            "unix:/opt/gw/control/other.sock",
            "unix:/opt/gw/control/deeper/x.sock",
        ] {
            let d = with_target(sock);
            assert!(check(Some(&base()), &d, OWNER, &custom).is_err(), "{sock}");
            // Without the socket named, nothing marks the place.
            assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()), "{sock}");
        }
        // Neither a document root over it nor a file read from it.
        assert!(custom.refuses_root(Path::new("/opt/gw")));
        assert!(custom.refuses_root(Path::new("/opt/gw/control/site")));
        // Next to the folder is another place.
        let near = with_target("unix:/opt/gw/app/app.sock");
        assert_eq!(check(Some(&base()), &near, OWNER, &custom), Ok(()));
        // A socket directly under / protects itself, not every path.
        let top = prot().with_root_socket(Some(Path::new("/root.sock")));
        assert!(check(Some(&base()), &with_target("unix:/root.sock"), OWNER, &top).is_err());
        assert_eq!(check(Some(&base()), &near, OWNER, &top), Ok(()));
    }

    #[test]
    fn only_owners_change_ai_providers() {
        let op = Who {
            owner: false,
            certificates: true,
            settings: true,
        };
        let owner = Who { owner: true, ..op };
        let old = json!({"ai_gateway": {"providers": [], "budgets": []}});
        let mut new = old.clone();
        new["ai_gateway"]["providers"] = json!([{"id": "local", "kind": "ollama",
            "base_url": "http://10.0.0.5:11434/v1", "allow_private_addresses": true}]);
        assert!(check(Some(&old), &new, op, &prot()).is_err());
        assert_eq!(check(Some(&old), &new, owner, &prot()), Ok(()));
        // Not even an owner points a key file at the panel's own secrets.
        let mut new = old.clone();
        new["ai_gateway"]["providers"] = json!([{"id": "oai", "kind": "openai",
            "api_key_file": "/etc/ployrix-gateway/admin-token"}]);
        assert!(check(Some(&old), &new, owner, &prot()).is_err());
        // Budgets are config writers' business.
        let mut b = old.clone();
        b["ai_gateway"]["budgets"] = json!([{"id": "b", "scope": "consumer", "subject": "c"}]);
        assert_eq!(check(Some(&old), &b, op, &prot()), Ok(()));
    }

    #[test]
    fn only_owners_change_jwt_providers() {
        let op = Who {
            owner: false,
            certificates: true,
            settings: true,
        };
        let old = json!({"api_gateway": {"consumers": [], "jwt_providers": []}});
        let mut new = old.clone();
        new["api_gateway"]["jwt_providers"] = json!([{"id": "idp", "issuer": "https://i.test",
            "audiences": ["a"], "jwks_url": "https://i.test/k", "allow_private_addresses": true}]);
        assert!(check(Some(&old), &new, op, &prot()).is_err());
        let owner = Who { owner: true, ..op };
        assert!(check(Some(&old), &new, owner, &prot()).is_ok());
        for (list, entry) in [
            (
                "introspection_providers",
                json!([{"id": "as", "introspection_url": "https://as.test/i",
                "client_id": "gw", "client_secret_file": "/srv/gateway-secrets/as.secret"}]),
            ),
            (
                "oidc_clients",
                json!([{"id": "web", "issuer": "https://i.test", "client_id": "gw",
                "cookie_key_file": "/srv/gateway-secrets/web.key"}]),
            ),
            (
                "ldap_directories",
                json!([{"id": "corp", "urls": ["ldaps://dc.test"], "base_dn": "dc=x",
                "bind_dn": "cn=a", "bind_password_file": "/srv/gateway-secrets/ldap.pw"}]),
            ),
        ] {
            let mut new = old.clone();
            new["api_gateway"][list] = entry;
            assert!(check(Some(&old), &new, op, &prot()).is_err(), "{list}");
            assert_eq!(check(Some(&old), &new, owner, &prot()), Ok(()), "{list}");
        }
        // Not even an owner points a secret file at the panel's own secrets.
        let mut new = old.clone();
        new["api_gateway"]["oidc_clients"] = json!([{"id": "web", "issuer": "https://i.test",
            "client_id": "gw", "cookie_key_file": "/etc/ployrix-gateway/admin-token"}]);
        assert!(check(Some(&old), &new, owner, &prot()).is_err());
        let mut new = old.clone();
        new["api_gateway"]["ldap_directories"] = json!([{"id": "corp", "urls": ["ldaps://dc.test"],
            "bind_dn": "cn=a", "bind_password_file": "/etc/ployrix-gateway/admin-token"}]);
        assert!(check(Some(&old), &new, owner, &prot()).is_err());
        // Consumers are config writers' business.
        let mut consumers = old.clone();
        consumers["api_gateway"]["consumers"] = json!([{"id": "c", "name": "C"}]);
        assert!(check(Some(&old), &consumers, op, &prot()).is_ok());
    }

    #[test]
    fn only_owners_touch_the_panel_route_and_host_paths() {
        let mut d = base();
        d["upstreams"][0]["targets"][0]["address"] = json!("203.0.113.9:443");
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());
        assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()));

        let mut d = base();
        d["routes"][1]["hosts"] = json!(["app.example.com", "ADMIN.example.com"]);
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());

        // Nor by the name a route asks its application for: that may be this
        // gateway. Other names are an operator's.
        for (host, ok) in [
            ("ADMIN.example.com", false),
            ("admin.example.com:8443", false),
            ("app.internal:8080", true),
            ("xadmin.example.com", true),
        ] {
            let mut d = base();
            d["routes"][1]["middlewares"] = json!({"request_headers": {"host": host}});
            assert_eq!(check(Some(&base()), &d, OP, &prot()).is_ok(), ok, "{host}");
            assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()), "{host}");
        }
        // Paths in addresses are no files.
        let path = json!({"type": "replace", "path": "/new"});
        let mut d = base();
        d["routes"][1]["middlewares"] =
            json!({"redirect": {"to": "https://{host}", "path": path.clone()}});
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));
        let mut d = base();
        d["routes"][1]["action"]["rewrite"] = path;
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));

        let mut d = base();
        d["acme"] = json!({"dns_provider": {"kind": "cloudflare", "api_token_file": "/opt/cf", "api_url": "https://evil.example"}});
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());
        assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()));

        let d = with_route(json!({"type": "static", "root": "/opt/site"}));
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());

        // The disk cache's directory is a host path too (chmod 0700 by the
        // gateway): an operator cannot aim it at the gateway's runtime.
        let mut d = base();
        d["cache"] = json!({"disk": {"path": "/run/ployrix-gateway"}});
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());

        // So are the files of the gateway's own certificate for an
        // application: an operator could have any key on the machine used.
        // How the application is recognized is theirs to say.
        let mut d = base();
        d["upstreams"][1]["targets"] = json!([{"address": "https://app.internal"}]);
        d["upstreams"][1]["tls"] = json!({"server_name": "app.internal"});
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));
        d["upstreams"][1]["tls"]["client_certificate"] =
            json!({"cert_path": "/etc/ssl/a.pem", "key_path": "/etc/ssl/a.key"});
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());
        assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()));
        // Nor may they have it shown to another application, or have the
        // one it is for recognized in another way.
        let shown = d;
        for (at, v) in [
            ("/targets", json!([{"address": "https://vault.internal"}])),
            (
                "/targets",
                json!([{"address": "https://app.internal"}, {"address": "https://10.0.0.7"}]),
            ),
            ("/tls/server_name", json!("vault.internal")),
            ("/health_check", json!({"path": "/", "port": 8200})),
        ] {
            let mut d = shown.clone();
            match at.rsplit_once('/') {
                Some(("/tls", k)) => d["upstreams"][1]["tls"][k] = v.clone(),
                _ => d["upstreams"][1][&at[1..]] = v.clone(),
            }
            let e = check(Some(&shown), &d, OP, &prot()).unwrap_err();
            assert!(e.0.contains("client_certificate"), "{at} {v}: {}", e.0);
            assert_eq!(check(Some(&shown), &d, OWNER, &prot()), Ok(()));
        }
        let mut d = shown.clone();
        d["upstreams"][1]["health_check"] = json!({"path": "/ready"});
        d["upstreams"][1]["balancing"] = json!("least_connections");
        assert_eq!(check(Some(&shown), &d, OP, &prot()), Ok(()));

        // What a request asks for is no path on this machine.
        let mut d = base();
        d["upstreams"][1]["health_check"] = json!({"path": "/ready"});
        d["routes"][1]["middlewares"]["forward_auth"] =
            json!({"upstream": "app", "path": "/api/verify"});
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));
        d["cache"] = json!({"disk": {"path": "/srv/cache"}});
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());

        // Ordinary routes and unchanged documents pass.
        let mut d = base();
        d["routes"][1]["hosts"] = json!(["app.example.com", "www.example.com"]);
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));
        assert_eq!(check(Some(&base()), &base(), OP, &prot()), Ok(()));
    }

    #[test]
    fn certificates_need_their_permission() {
        let mut d = base();
        d["certificates"] = json!([{"name": "c", "tenant": "t", "hosts": ["app.example.com"],
            "cert_path": "/srv/c.pem", "key_path": "/srv/k.pem"}]);
        let no = Who {
            owner: false,
            certificates: false,
            settings: false,
        };
        assert!(check(Some(&base()), &d, no, &prot()).is_err());
    }

    #[test]
    fn module_switches_need_the_settings_permission() {
        let mut d = base();
        d["modules"] = json!({"observability": {"enabled": false}});
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());
        assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()));
        // Leaving the switches as they are is not a change.
        assert_eq!(check(Some(&d), &d, OP, &prot()), Ok(()));
    }

    #[test]
    fn the_firewall_needs_the_settings_permission() {
        // An operator may edit routes, but not turn their WAF off, down or
        // on, nor move the WAF.
        let mut d = base();
        d["routes"][1]["waf"] = json!({"mode": "block"});
        assert!(check(Some(&base()), &d, OP, &prot()).is_err());
        let settings = Who {
            settings: true,
            ..OP
        };
        assert_eq!(check(Some(&base()), &d, settings, &prot()), Ok(()));
        let mut off = d.clone();
        off["routes"][1]["waf"]["mode"] = json!("off");
        assert!(check(Some(&d), &off, OP, &prot()).is_err());
        let mut gone = d.clone();
        gone["routes"][1].as_object_mut().unwrap().remove("waf");
        assert!(check(Some(&d), &gone, OP, &prot()).is_err());
        let mut moved = base();
        moved["waf"] = json!({"address": "10.0.0.9:8080"});
        assert!(check(Some(&base()), &moved, OP, &prot()).is_err());
        // Which route serves a protected host or path is the Settings
        // permission's too (below); other edits stay an operator's.
        let mut upstream = d.clone();
        upstream["routes"][1]["middlewares"] = json!({"compress": true});
        assert_eq!(check(Some(&d), &upstream, OP, &prot()), Ok(()));
    }

    /// A target is kept only where it was: the same address under another
    /// upstream, another tenant or a second item with the same id is
    /// added. Editing the upstream that has it is not.
    #[test]
    fn a_local_target_is_kept_only_in_the_upstream_that_had_it() {
        let refused = |d: &Value| check(Some(&base()), d, OP, &prot()).is_err();
        // Another upstream takes the panel's, or the app's, address.
        for addr in ["127.0.0.1:9443", "127.0.0.1:3000"] {
            let mut d = base();
            d["upstreams"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id": "mine", "tenant": "t", "targets": [{"address": addr}]}));
            assert!(refused(&d), "{addr}");
            assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()), "{addr}");
        }
        // The same upstream under another id or tenant is a new one.
        let mut d = base();
        d["upstreams"][1]["id"] = json!("renamed");
        d["routes"][1]["action"]["upstream"] = json!("renamed");
        assert!(refused(&d));
        let mut d = base();
        d["upstreams"][1]["tenant"] = json!("other");
        assert!(refused(&d));
        // A second item with the id of the one that has the address.
        let mut d = base();
        let copy = d["upstreams"][1].clone();
        d["upstreams"].as_array_mut().unwrap().push(copy);
        assert!(refused(&d));
        // Edits of the upstream itself, and of others, pass.
        let mut d = base();
        d["upstreams"][1]["targets"]
            .as_array_mut()
            .unwrap()
            .push(json!({"address": "10.0.0.5:3000"}));
        d["upstreams"][1]["targets"][0]["weight"] = json!(3);
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));
    }

    /// The FastCGI address of a PHP action is a target like an upstream's.
    #[test]
    fn operators_cannot_point_fastcgi_at_this_machine_or_metadata() {
        for fpm in [
            "127.0.0.1:9000",
            "[::1]:9000",
            "[::1%lo0]:9000",
            "169.254.169.254:80",
            "localhost:9000",
            "0x7f.1:9000",
        ] {
            let d = with_route(json!({"type": "php", "root": "/srv/site", "fpm": fpm}));
            assert!(check(Some(&base()), &d, OP, &prot()).is_err(), "{fpm}");
            assert_eq!(check(Some(&base()), &d, OWNER, &prot()), Ok(()), "{fpm}");
            // One an owner set stays through an Operator's other edits,
            // on its route only.
            let mut next = d.clone();
            next["routes"][2]["hosts"] = json!(["y.example.com"]);
            assert_eq!(check(Some(&d), &next, OP, &prot()), Ok(()), "{fpm}");
            let mut next = d.clone();
            next["routes"][1]["action"] = json!({"type": "php", "root": "/srv/site", "fpm": fpm});
            assert!(check(Some(&d), &next, OP, &prot()).is_err(), "{fpm}");
        }
        let d = with_route(json!({"type": "php", "root": "/srv/site", "fpm": "10.0.0.7:9000"}));
        assert_eq!(check(Some(&base()), &d, OP, &prot()), Ok(()));
        // Names are handed to the resolver with the upstream names.
        let d = with_route(json!({"type": "php", "root": "/srv/site", "fpm": "php.internal:9000"}));
        assert_eq!(
            added_names(Some(&base()), &d),
            vec![("php.internal".to_owned(), 9000)]
        );
    }

    /// Whose word about the client's address a listener believes is the
    /// owner's to change; an Operator's other listener edits pass.
    #[test]
    fn only_an_owner_changes_whom_a_listener_believes() {
        let mut old = base();
        old["listeners"] = json!([
            {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
            {"name": "edge", "address": "0.0.0.0:8080", "protocol": "http",
             "trusted_proxies": ["10.0.0.1"], "proxy_protocol": true}
        ]);
        let changes: [fn(&mut Value); 7] = [
            |d| d["listeners"][1]["address"] = json!("0.0.0.0:8081"),
            |d| d["listeners"][0]["trusted_proxies"] = json!(["0.0.0.0/0"]),
            |d| d["listeners"][0]["proxy_protocol"] = json!(true),
            |d| d["listeners"][1]["trusted_proxies"] = json!(["10.0.0.1", "::/0"]),
            |d| d["listeners"][1]["proxy_protocol"] = json!(false),
            |d| {
                d["listeners"].as_array_mut().unwrap().push(json!(
                    {"name": "new", "address": "0.0.0.0:81", "protocol": "http",
                     "trusted_proxies": ["0.0.0.0/0"]}
                ));
            },
            // A trusting listener under another name.
            |d| d["listeners"][1]["name"] = json!("other"),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut new = old.clone();
            change(&mut new);
            assert!(check(Some(&old), &new, OP, &prot()).is_err(), "change {i}");
            assert_eq!(
                check(Some(&old), &new, OWNER, &prot()),
                Ok(()),
                "change {i}"
            );
        }
        // What stays, and what is no change of trust.
        let mut new = old.clone();
        new["listeners"][0]["trusted_proxies"] = json!([]);
        new["listeners"][0]["proxy_protocol"] = json!(false);
        new["listeners"][0]["address"] = json!("0.0.0.0:8081");
        new["listeners"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "plain", "address": "0.0.0.0:82", "protocol": "http"}));
        assert_eq!(check(Some(&old), &new, OP, &prot()), Ok(()));
    }

    /// Every text of the document is judged here or is one that names
    /// nothing of this machine or network. A new field fails this test until
    /// somebody has decided which.
    #[test]
    fn every_text_of_the_document_is_judged_or_known_to_be_harmless() {
        /// Judged by a rule of its own (or its whole section is an owner's).
        const JUDGED: &str = "
            AiProvider ClusterSettings
            IntrospectionProvider JwtProvider LdapDirectory OidcClient
            Blocklist.sources Listener.address Listener.name Listener.trusted_proxies
            DnsProvider.server PropagationCheck.nameservers PropagationCheck.resolvers
            Route.hosts Route.id Route.listeners Route.tenant
            TcpRoute.id TcpRoute.listeners TcpRoute.sni TcpRoute.tenant
            UdpRoute.id UdpRoute.tenant
            Upstream.id Upstream.tenant Target.address
            UpstreamTls.ca UpstreamTls.pins UpstreamTls.server_name
            RouteAction.fpm WafEndpoint.address
            AcmeCertificate.hosts AcmeCertificate.name Certificate.hosts Certificate.name
        ";
        /// Compared with requests, sent in them or shown.
        const HARMLESS: &str = "
            .revision Acme.contact DnsHook.username DnsProvider.zone DnsProvider.zone_id
            AiBudget AiGatewaySettings.currency AiModel ModelPricing ModelTarget PriceVersion
            ApiKey ApiKeyAuth BasicAuthUser Consumer JwtAuth JwtSubject LdapAuth OidcAuth
            Blocklist.addresses Blocklist.except Countries
            BrowserCache CachePolicy CacheWarm ClientCertificate Cors
            ErrorPages.pages ErrorPages.status ForwardAuth.response_headers ForwardAuth.upstream
            HashBy HeaderMatch HealthCheck.expect_body HealthCheck.host LoginGuard
            Middlewares MirrorPolicy OriginRedirect PathRewrite.regex PathRewrite.with QueryMatch
            RetryPolicy Route.methods Route.path_prefix Route.path_regex
            RouteAction.body RouteAction.cache_control RouteAction.fallback
            RouteAction.front_controller RouteAction.index RouteAction.models
            RouteAction.no_php_under RouteAction.to RouteAction.upstream
            SecurityHeaders Sticky TcpRoute.upstream TcpTls Upstream.fallback
            UdpRoute.listeners UdpRoute.upstream
            WafEndpoint.site_header WafRuleExclusion WafTarget
        ";
        let schema = serde_json::to_value(ployrix_gateway_config::json_schema()).unwrap();
        let defs = schema["$defs"]
            .as_object()
            .or(schema["definitions"].as_object())
            .unwrap();
        let mut found = BTreeSet::new();
        texts("", &schema, defs, &mut found);
        for (name, def) in defs {
            texts(name, def, defs, &mut found);
        }
        let known: BTreeSet<&str> = JUDGED
            .split_whitespace()
            .chain(HARMLESS.split_whitespace())
            .collect();
        let open: Vec<_> = found
            .iter()
            .filter(|(of, k)| {
                !is_host_key(k)
                    && !known.contains(of.as_str())
                    && !known.contains(format!("{of}.{k}").as_str())
            })
            .map(|(of, k)| format!("{of}.{k}"))
            .collect();
        assert!(
            open.is_empty(),
            "decide who may write these: {}",
            open.join(" ")
        );
        let gone: Vec<_> = known
            .iter()
            .filter(|n| {
                !found
                    .iter()
                    .any(|(of, k)| **n == of || **n == format!("{of}.{k}"))
            })
            .collect();
        assert!(gone.is_empty(), "no such text: {gone:?}");
    }

    /// The properties below `def` that hold text (alone, in a list or as
    /// the values of a map), as (type, name).
    fn texts(
        of: &str,
        def: &Value,
        defs: &serde_json::Map<String, Value>,
        out: &mut BTreeSet<(String, String)>,
    ) {
        fn holds(v: &Value, defs: &serde_json::Map<String, Value>) -> bool {
            if let Some(name) = v["$ref"].as_str().and_then(|r| r.rsplit('/').next()) {
                // A type of its own is walked by its own name.
                return defs
                    .get(name)
                    .is_some_and(|d| d["type"] == "string" && holds(d, defs));
            }
            let is = |t: &str| {
                v["type"] == t || v["type"].as_array().is_some_and(|a| a.contains(&t.into()))
            };
            (is("string") && v["enum"].is_null() && v["const"].is_null())
                || holds_any(v, defs)
                || v["items"].is_object() && holds(&v["items"], defs)
                || v["additionalProperties"].is_object() && holds(&v["additionalProperties"], defs)
        }
        fn holds_any(v: &Value, defs: &serde_json::Map<String, Value>) -> bool {
            ["anyOf", "oneOf", "allOf"]
                .iter()
                .flat_map(|k| v[*k].as_array().into_iter().flatten())
                .any(|x| holds(x, defs))
        }
        for (k, v) in def["properties"].as_object().into_iter().flatten() {
            if holds(v, defs) {
                out.insert((of.to_owned(), k.clone()));
            }
        }
        for part in ["anyOf", "oneOf", "allOf"] {
            for x in def[part].as_array().into_iter().flatten() {
                texts(of, x, defs, out);
            }
        }
    }

    /// The installer's document: the panel on both listeners, beside a site
    /// and a route for every other host.
    fn installed() -> Value {
        json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"},
                {"name": "other", "address": "0.0.0.0:8080", "protocol": "http"}
            ],
            "upstreams": [
                {"id": "panel", "tenant": "system", "targets": [{"address": "127.0.0.1:9443"}]},
                {"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.2:3000"}]}
            ],
            "routes": [
                {"id": "panel-https", "tenant": "system", "listeners": ["web"],
                 "hosts": ["admin.example.com"], "action": {"type": "redirect_https"}},
                {"id": "panel", "tenant": "system", "listeners": ["websecure"],
                 "hosts": ["admin.example.com"], "action": {"type": "forward", "upstream": "panel"}},
                {"id": "app", "tenant": "t", "listeners": ["web", "websecure"],
                 "hosts": ["app.example.com"], "action": {"type": "forward", "upstream": "app"}}
            ],
            "certificates": [{"name": "own", "hosts": ["*.example.com"],
                              "cert_path": "/srv/c.pem", "key_path": "/srv/k.pem"}],
            "acme": {"directory_url": "https://ca.example/dir", "agree_to_terms": true,
                     "storage_dir": "/srv/acme",
                     "certificates": [{"name": "panel", "hosts": ["admin.example.com"]},
                                      {"name": "app", "hosts": ["app.example.com"]}],
                     "dns_provider": {"provider": "cloudflare", "api_token_file": "/srv/t",
                                      "propagation_check": {}}}
        })
    }

    /// Judged as the gateway reads it, or the test proves little.
    fn is_read(doc: &Value) {
        let read = serde_json::from_value::<ployrix_gateway_config::GatewayConfig>(doc.clone());
        assert_eq!(read.err().map(|e| e.to_string()), None, "{doc}");
    }

    #[test]
    fn what_a_document_leaves_out_of_the_way_to_the_panel_is_named() {
        let old = installed();
        assert_eq!(panel_left_out(&old, &old), Vec::<String>::new());
        assert_eq!(panel_left_out(&Value::Null, &old), Vec::<String>::new());
        // Other sites and their listener may come and go.
        let mut new = old.clone();
        new["routes"].as_array_mut().unwrap().truncate(2);
        new["listeners"].as_array_mut().unwrap().truncate(2);
        assert_eq!(panel_left_out(&old, &new), Vec::<String>::new());
        // An item of the same name that is somebody else's is not the panel's.
        new["routes"][1]["tenant"] = json!("t");
        assert_eq!(panel_left_out(&old, &new), ["route panel"]);
        // Its routes are there, and nobody listens where its visitors come.
        let mut new = old.clone();
        new["listeners"][1]["address"] = json!("0.0.0.0:8443");
        assert_eq!(panel_left_out(&old, &new), ["the listener on port 443"]);
        // The port that only sends them on to HTTPS may change: a gateway
        // installed beside another web server moves to port 80 later.
        let mut new = old.clone();
        new["listeners"][0]["address"] = json!("0.0.0.0:8081");
        assert_eq!(panel_left_out(&old, &new), Vec::<String>::new());
        // A document of one site.
        let guide = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
            "routes": [{"id": "site", "tenant": "default", "listeners": ["web"],
                        "hosts": ["example.com"], "action": {"type": "static", "root": "/srv/www"}}]
        });
        let gone = [
            "route panel",
            "route panel-https",
            "the listener on port 443",
            "the certificate for admin.example.com",
        ];
        assert_eq!(panel_left_out(&old, &guide), gone);
    }

    /// Its routes may be there and lead nobody to it: who copies them into a
    /// file of their own forgets what they rely on.
    #[test]
    fn what_leads_to_the_panel_no_more_is_named_too() {
        type Change = fn(&mut Value);
        let named: [(&str, Change); 11] = [
            ("the certificate for admin.example.com", |d| {
                d["certificates"] = json!([]);
                d["acme"]["certificates"].as_array_mut().unwrap().remove(0);
            }),
            ("route panel for admin.example.com", |d| {
                d["routes"][1]["hosts"] = json!(["admin.example.net"]);
            }),
            ("route panel as it is now", |d| {
                d["routes"][1]["action"] = json!({"type": "respond", "status": 404});
            }),
            ("route panel as it is now", |d| {
                d["routes"][1]["action"]["upstream"] = json!("app");
            }),
            ("route panel as it is now", |d| {
                d["routes"][1]["path_prefix"] = json!("/panel");
            }),
            ("upstream panel as it is now", |d| {
                d["upstreams"][0]["targets"][0]["address"] = json!("127.0.0.1:9");
            }),
            ("the listener at 0.0.0.0:443", |d| {
                d["listeners"][1]["address"] = json!("127.0.0.1:443");
            }),
            ("the listener at 0.0.0.0:443", |d| {
                d["listeners"][1]["protocol"] = json!("http");
            }),
            ("route panel on port 443", |d| {
                d["routes"][1]["listeners"] = json!(["web"]);
            }),
            ("route panel as it is now", |d| {
                d["routes"][1]["middlewares"] =
                    json!({"redirect": {"to": "https://www.example.net"}});
            }),
            ("route panel-https", |d| {
                d["routes"].as_array_mut().unwrap().remove(0);
            }),
        ];
        let old = installed();
        for (what, change) in named {
            let mut new = old.clone();
            change(&mut new);
            is_read(&new);
            assert_eq!(panel_left_out(&old, &new), [what]);
        }
        // What does as well as before is not missed.
        let fine: [(&str, Change); 7] = [
            ("a certificate of another kind", |d| {
                d["certificates"] = json!([]);
            }),
            ("one for every name of the domain", |d| {
                d["acme"] = Value::Null;
            }),
            ("a second name", |d| {
                d["routes"][1]["hosts"] = json!(["admin.example.com", "panel.example.com"]);
            }),
            ("IPv6 too", |d| {
                d["listeners"][1]["address"] = json!("[::]:443");
            }),
            ("another name of the listener", |d| {
                d["listeners"][1]["name"] = json!("https");
                d["routes"][1]["listeners"] = json!(["https"]);
                d["routes"][2]["listeners"] = json!(["https"]);
            }),
            ("only from the office", |d| {
                d["routes"][1]["middlewares"] = json!({"ip_allowlist": ["203.0.113.0/24"]});
            }),
            ("defaults in full", |d| {
                d["routes"][1]["action"]["rewrite"] = Value::Null;
                d["routes"][1]["path_prefix"] = json!("/");
            }),
        ];
        for (what, change) in fine {
            let mut new = old.clone();
            change(&mut new);
            is_read(&new);
            assert_eq!(panel_left_out(&old, &new), Vec::<String>::new(), "{what}");
        }
        // Without HTTPS there is no certificate to miss, and with a port that
        // the system picks none to compare.
        let mut old = old.clone();
        old["listeners"][1] =
            json!({"name": "websecure", "address": "127.0.0.1:0", "protocol": "http"});
        let mut new = old.clone();
        new["certificates"] = json!([]);
        new["acme"] = Value::Null;
        assert_eq!(panel_left_out(&old, &new), Vec::<String>::new());
    }

    /// A panel on another port than 443: its plain address is led there by
    /// name, and may be on any port as well.
    #[test]
    fn a_route_that_only_sends_visitors_on_is_no_place_of_the_panel() {
        let mut old = installed();
        old["routes"][0]["action"] = json!({"type": "respond", "status": 404});
        old["routes"][0]["middlewares"] =
            json!({"redirect": {"to": "https://admin.example.com:8443", "status": 308}});
        is_read(&old);
        let mut new = old.clone();
        new["listeners"][0]["address"] = json!("0.0.0.0:8081");
        assert_eq!(panel_left_out(&old, &new), Vec::<String>::new());
        new["routes"].as_array_mut().unwrap().remove(0);
        assert_eq!(panel_left_out(&old, &new), ["route panel-https"]);
    }

    #[test]
    fn only_an_owner_changes_who_answers_where_the_panels_visitors_arrive() {
        fn add(d: &mut Value, section: &str, item: Value) {
            if d[section].is_null() {
                d[section] = json!([]);
            }
            d[section].as_array_mut().unwrap().push(item);
        }
        fn every(id: &str, listener: &str) -> Value {
            json!({"id": id, "tenant": "t", "listeners": [listener], "hosts": ["*"],
                   "action": {"type": "forward", "upstream": "app"}})
        }
        let prot = prot().with_own_ports(&[9443]);
        type Change = fn(&mut Value);
        let refused: [(&str, Change); 12] = [
            ("one address of the same port", |d| {
                add(
                    d,
                    "listeners",
                    json!({"name": "x", "address": "203.0.113.5:443", "protocol": "https"}),
                );
            }),
            ("the same port for IPv6", |d| {
                add(
                    d,
                    "listeners",
                    json!({"name": "x", "address": "[::]:443", "protocol": "https"}),
                );
            }),
            ("another listener moved there", |d| {
                d["listeners"][2]["address"] = json!("203.0.113.5:80");
            }),
            ("the panel's own moved away", |d| {
                d["listeners"][1]["address"] = json!("0.0.0.0:8443");
            }),
            ("without encryption", |d| {
                d["listeners"][1]["protocol"] = json!("http");
            }),
            ("browsers sent to another port", |d| {
                d["listeners"][1]["http3"] = json!({"advertise_port": 9999});
            }),
            ("the panel's own port", |d| {
                add(
                    d,
                    "listeners",
                    json!({"name": "x", "address": "127.0.0.1:9443", "protocol": "http"}),
                );
            }),
            ("its certificate for another name", |d| {
                d["acme"]["certificates"][0]["hosts"] = json!(["b.example.com"]);
            }),
            ("another certificate for its name", |d| {
                add(
                    &mut d["acme"],
                    "certificates",
                    json!({"name": "x", "hosts": ["admin.example.com"]}),
                );
            }),
            ("DNS servers to ask", |d| {
                d["acme"]["dns_provider"]["propagation_check"]["resolvers"] =
                    json!(["127.0.0.1:53"]);
            }),
            ("a DNS server to change records on", |d| {
                d["acme"]["dns_provider"]["provider"] = json!("rfc2136");
                d["acme"]["dns_provider"]["server"] = json!("127.0.0.1");
            }),
            ("a host asked for", |d| {
                d["routes"][2]["middlewares"] =
                    json!({"request_headers": {"Host": "admin.example.com"}});
            }),
        ];
        let old = installed();
        for (what, change) in refused {
            let mut new = old.clone();
            change(&mut new);
            is_read(&new);
            assert!(check(Some(&old), &new, OP, &prot).is_err(), "{what}");
            assert_eq!(check(Some(&old), &new, OWNER, &prot), Ok(()), "{what}");
        }
        let allowed: [(&str, Change); 7] = [
            ("a listener of their own", |d| {
                add(
                    d,
                    "listeners",
                    json!({"name": "x", "address": "0.0.0.0:8081", "protocol": "http"}),
                );
            }),
            ("another listener moved", |d| {
                d["listeners"][2]["address"] = json!("0.0.0.0:8082");
            }),
            ("every other host, the panel's own routes first", |d| {
                add(d, "routes", every("a", "web"));
                add(d, "routes", every("b", "websecure"));
            }),
            // The gateway keeps the panel's names from it.
            ("every host on another port", |d| {
                add(d, "routes", every("c", "other"))
            }),
            ("certificates of other names", |d| {
                d["acme"]["certificates"][1]["hosts"] = json!(["app.example.com", "b.example.net"]);
            }),
            ("a wildcard beside its own certificate", |d| {
                d["certificates"][0]["hosts"] = json!(["*.example.com", "*.example.org"]);
            }),
            ("defaults written out", |d| {
                d["listeners"][1]["trusted_proxies"] = json!([]);
                d["acme"]["certificates"][0]["challenge"] =
                    serde_json::to_value(ployrix_gateway_config::AcmeChallenge::default()).unwrap();
                d["acme"]["dns_provider"]["propagation_check"]["resolvers"] = json!([]);
            }),
        ];
        for (what, change) in allowed {
            let mut new = old.clone();
            change(&mut new);
            is_read(&new);
            assert_eq!(check(Some(&old), &new, OP, &prot), Ok(()), "{what}");
        }
        // It has none of its own: visitors are shown the wildcard's.
        let mut old = installed();
        old["acme"]["certificates"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        let mut new = old.clone();
        new["certificates"][0]["hosts"] = json!(["*.example.org"]);
        assert!(check(Some(&old), &new, OP, &prot).is_err());
        // A TCP route for every name where the panel's visitors arrive, or
        // on port 80: a certificate for the panel's name could be had there.
        let mut old = installed();
        old["routes"].as_array_mut().unwrap().remove(0);
        old["listeners"][0] = json!({"name": "raw", "address": "0.0.0.0:80", "protocol": "tcp"});
        for r in old["routes"].as_array_mut().unwrap() {
            r["listeners"] = json!(["websecure"]);
        }
        let route = |sni: Value| json!({"id": "x", "tenant": "t", "listeners": ["raw"], "sni": sni, "upstream": "app"});
        let mut named = old.clone();
        add(&mut named, "tcp_routes", route(json!(["b.example.com"])));
        assert_eq!(check(Some(&old), &named, OP, &prot), Ok(()));
        let mut every_name = old.clone();
        add(&mut every_name, "tcp_routes", route(json!([])));
        assert!(check(Some(&old), &every_name, OP, &prot).is_err());
        let mut elsewhere = every_name.clone();
        elsewhere["listeners"][0]["address"] = json!("0.0.0.0:8022");
        assert_eq!(check(Some(&old), &elsewhere, OP, &prot), Ok(()));
        assert!(check(Some(&elsewhere), &every_name, OP, &prot).is_err());
        // An owner's may be taken away, not led elsewhere.
        assert_eq!(check(Some(&every_name), &old, OP, &prot), Ok(()));
        let mut led = every_name.clone();
        let app = led["upstreams"].as_array_mut().unwrap();
        let app = app.iter_mut().find(|u| u["id"] == "app").unwrap();
        app["targets"] = json!([{"address": "198.51.100.7:80"}]);
        is_read(&led);
        assert!(check(Some(&every_name), &led, OP, &prot).is_err());
        // Nothing of the panel's: nothing to keep.
        let mut old = installed();
        for r in old["routes"].as_array_mut().unwrap() {
            r["tenant"] = json!("t");
        }
        old["upstreams"][0]["tenant"] = json!("t");
        let mut new = old.clone();
        new["listeners"][1]["address"] = json!("203.0.113.5:443");
        assert_eq!(check(Some(&old), &new, OP, &prot), Ok(()));
    }

    #[test]
    fn only_an_owner_moves_the_firewall_the_panel_is_behind() {
        let admin = Who {
            settings: true,
            ..OP
        };
        let mut old = installed();
        old["waf"] = json!({"address": "10.0.0.9:8080", "health_port": 8081});
        let mut new = old.clone();
        new["waf"]["address"] = json!("10.0.0.10:8080");
        assert_eq!(check(Some(&old), &new, admin, &prot()), Ok(()));
        for d in [&mut old, &mut new] {
            d["routes"][1]["waf"] = json!({"mode": "block"});
        }
        assert!(check(Some(&old), &new, admin, &prot()).is_err());
        assert_eq!(check(Some(&old), &new, OWNER, &prot()), Ok(()));
    }

    /// Two ways to take a host out of the WAF without touching a `waf`
    /// field, and edits that keep the coverage.
    #[test]
    fn operators_cannot_point_upstreams_at_this_machine_or_metadata() {
        let doc = |addr: &str| json!({"upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr}]}]});
        let old = doc("10.0.0.5:80");
        for bad in [
            "127.0.0.1:9901",
            "localhost:8080",
            "169.254.169.254:80",
            "[fd00:ec2::254]:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "0.0.0.0:80",
            "2130706433:80",
            "metadata.google.internal:80",
            "[fe80::1]:80",
            // Forms a resolver reads as 127.0.0.1 (or another address).
            "0x7f.0.0.1:80",
            "0x7F.0.0.1:80",
            "0x7f000001:80",
            "0177.0.0.1:80",
            "127.1:80",
            "127.0.1:80",
            "0x7f.1:80",
            "0:80",
            "0x0:80",
            "app.0x7f000001:80",
            "0x7f.0.0.1.:80",
            "LOCALHOST:80",
            "[::ffff:169.254.169.254]:80",
            "[::]:80",
            // The same places over TLS.
            "https://localhost",
            "https://127.0.0.1",
            "https://127.0.0.1:9901",
            "https://[::1]",
            "https://[::1]:8443",
            "https://[::ffff:127.0.0.1]:443",
            "https://2130706433",
            "https://0x7f.1:443",
            "https://169.254.169.254",
            "https://metadata.google.internal",
            "https://LOCALHOST.:443",
            "https://localhost/x",
            // Written so that one reader sees an address and another a name.
            "https://127.0.0.1:+9901",
            "https://169.254.169.254:+443",
            "https://localhost:+9901",
            "https:// localhost:9901",
            "127.0.0.1:+9901",
            "[::1]:+9901",
            "localhost:+9901",
            "localhost:",
            " localhost:9901",
            "localhost :9901",
            "\u{a0}localhost:9901",
            " 127.0.0.1:9901",
        ] {
            let e = check(Some(&old), &doc(bad), OP, &prot()).unwrap_err();
            assert!(e.0.contains("only an owner"), "{bad}: {}", e.0);
            assert!(
                check(Some(&old), &doc(bad), OWNER, &prot()).is_ok(),
                "{bad}"
            );
        }
        for ok in [
            "10.0.0.6:80",
            "app.internal:3000",
            "[2001:db8::1]:443",
            // Names with digits, or that merely start like a number.
            "web1.internal:80",
            "0x7f.example.com:80",
            "127.0.0.1.example.com:80",
            "1.internal:80",
            "https://app.internal",
            "https://10.0.0.6:8443",
            "https://[2001:db8::1]",
        ] {
            assert!(check(Some(&old), &doc(ok), OP, &prot()).is_ok(), "{ok}");
        }
        // A target already in the document may stay.
        let local = doc("127.0.0.1:3000");
        assert!(check(Some(&local), &local, OP, &prot()).is_ok());
    }

    /// What a name resolves to counts, not how it is spelled.
    #[tokio::test]
    async fn names_that_resolve_to_this_machine_or_metadata_are_refused() {
        use std::net::IpAddr;
        let doc = |addrs: &[&str]| {
            let targets: Vec<Value> = addrs.iter().map(|a| json!({"address": a})).collect();
            json!({"upstreams": [{"id": "u", "tenant": "t", "targets": targets}]})
        };
        let old = doc(&["old.loop.test:80"]);
        let resolver = Resolver::custom(|host, _port| async move {
            let ips: &[&str] = match host.as_str() {
                "loop.test" | "old.loop.test" => &["127.0.0.1"],
                "loop6.test" => &["::1"],
                "mapped.test" => &["::ffff:127.0.0.1"],
                "meta.test" => &["169.254.169.254"],
                "meta6.test" => &["fd00:ec2::254"],
                "any.test" => &["0.0.0.0"],
                // One public record does not excuse the other.
                "mixed.test" => &["203.0.113.7", "127.0.0.1"],
                "public.test" => &["203.0.113.7", "2001:db8::7"],
                "private.test" => &["10.0.0.9"],
                _ => return Err(std::io::Error::other("no such name")),
            };
            Ok(ips
                .iter()
                .map(|i| i.parse::<IpAddr>().expect("ip"))
                .collect())
        });
        for bad in [
            "loop.test:9901",
            "LOOP.test.:9901",
            "loop6.test:80",
            "mapped.test:80",
            "meta.test:80",
            "meta6.test:80",
            "any.test:80",
            "mixed.test:80",
        ] {
            let e = resolver
                .check_added(
                    Some(&old),
                    &doc(&["old.loop.test:80", "public.test:80", bad]),
                )
                .await
                .expect_err(bad);
            assert!(
                e.0.contains("resolves to") && e.0.contains("only an owner"),
                "{bad}: {}",
                e.0
            );
        }
        // Public and private addresses pass; so does a name that does not
        // resolve (the gateway judges it when it does), a target that was
        // there before, and what is no name at all.
        let fine = doc(&[
            "old.loop.test:80",
            "public.test:443",
            "private.test:80",
            "nowhere.test:80",
            "10.0.0.6:80",
            "[2001:db8::1]:443",
            "unix:/run/app/app.sock",
        ]);
        assert_eq!(resolver.check_added(Some(&old), &fine).await, Ok(()));
        assert_eq!(
            added_names(Some(&old), &fine),
            [
                ("nowhere.test".to_owned(), 80),
                ("private.test".to_owned(), 80),
                ("public.test".to_owned(), 443)
            ]
        );
        // With no earlier version every target is new.
        assert!(
            resolver
                .check_added(None, &doc(&["old.loop.test:80"]))
                .await
                .is_err()
        );
    }

    /// Names that never answer do not hide one that resolves to this
    /// machine.
    /// The panel connects to an address as `split_host_port` reads it, so
    /// that is what is judged: `::1:9901` is this machine without brackets.
    #[tokio::test]
    async fn an_address_is_judged_as_it_will_be_read() {
        let r = Resolver::custom(|_, _| async { Ok(Vec::new()) });
        for bad in [
            "::1:9901",
            "[::1]:9901",
            "::ffff:127.0.0.1:9901",
            "fd00:ec2::254:80",
            "127.0.0.1:9",
        ] {
            assert!(r.check_address(bad).await.is_err(), "{bad}");
        }
        for fine in ["2001:db8::5:9901", "[2001:db8::5]:9901", "10.0.0.5:9901"] {
            assert!(r.check_address(fine).await.is_ok(), "{fine}");
        }
    }

    #[tokio::test]
    async fn a_refused_name_is_found_among_names_that_never_answer() {
        let resolver = Resolver::custom(|host, _| async move {
            if host == "loop.test" {
                return Ok(vec![std::net::IpAddr::from([127, 0, 0, 1])]);
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            Ok(Vec::new())
        });
        let mut targets: Vec<Value> = (0..8)
            .map(|i| json!({"address": format!("slow{i}.test:80")}))
            .collect();
        targets.push(json!({"address": "loop.test:80"}));
        let doc = json!({"upstreams": [{"id": "u", "tenant": "t", "targets": targets}]});
        let started = std::time::Instant::now();
        assert!(resolver.check_added(None, &doc).await.is_err());
        assert!(started.elapsed() < Resolver::PER_NAME);
    }

    #[test]
    fn operators_cannot_route_protected_requests_past_the_firewall() {
        let settings = Who {
            settings: true,
            ..OP
        };
        let add = |doc: &Value, r: Value| {
            let mut n = doc.clone();
            n["routes"].as_array_mut().unwrap().push(r);
            n
        };
        let plain = |id: &str, hosts: Value| {
            json!({"id": id, "tenant": "t", "hosts": hosts,
                   "action": {"type": "forward", "upstream": "app"}})
        };
        let refused = |old: &Value, new: &Value| {
            let e = check(Some(old), new, OP, &prot())
                .expect_err(&format!("refused: {}", new["routes"]));
            assert!(e.0.contains("Settings permission"), "{}", e.0);
            assert_eq!(check(Some(old), new, settings, &prot()), Ok(()));
        };
        let mut d = add(&base(), plain("blog", json!(["blog.example.com"])));
        d["routes"][1]["waf"] = json!({"mode": "block"});

        // (a) The protected route moves away, an unprotected one takes the host.
        let mut moved = d.clone();
        moved["routes"][1]["hosts"] = json!(["unused.invalid"]);
        refused(&d, &add(&moved, plain("app2", json!(["app.example.com"]))));
        refused(&d, &moved);
        // (b) A more specific path on the protected host, without a policy.
        let mut login = plain("login", json!(["APP.example.com."]));
        login["path_prefix"] = json!("/login");
        refused(&d, &add(&d, login));
        // Priority, methods, path or listeners of the protected route.
        for (f, v) in [
            ("priority", json!(10)),
            ("methods", json!(["GET"])),
            ("query", json!([{"name": "a", "value": "b"}])),
            ("path_prefix", json!("/shop")),
            ("listeners", json!(["other"])),
        ] {
            let mut n = d.clone();
            n["routes"][1][f] = v;
            refused(&d, &n);
        }
        // An existing unprotected route moved onto the protected host.
        let mut onto = d.clone();
        onto["routes"][2]["hosts"] = json!(["blog.example.com", "app.example.com"]);
        refused(&d, &onto);
        // An exact host under a protected wildcard, and a catch-all when
        // the protected route is one.
        let mut wild = d.clone();
        wild["routes"][1]["hosts"] = json!(["*.example.com"]);
        refused(
            &wild,
            &add(&wild, plain("one", json!(["shop.example.com"]))),
        );
        let mut any = d.clone();
        any["routes"][1]["hosts"] = json!(["*"]);
        refused(&any, &add(&any, plain("x", json!(["x.example.org"]))));

        // Still an operator's: routes on other hosts, other edits of the
        // protected route, routes whose policy Settings turned off.
        let other = add(
            &d,
            plain("other", json!(["other.example.org", "*.example.net"])),
        );
        assert_eq!(check(Some(&d), &other, OP, &prot()), Ok(()));
        // A wildcard or catch-all never beats an exact host (the router
        // tries exact hosts first).
        let catch = add(&d, plain("any", json!(["*", "*.example.com"])));
        assert_eq!(check(Some(&d), &catch, OP, &prot()), Ok(()));
        let mut blog = d.clone();
        blog["routes"][2]["hosts"] = json!(["news.example.com"]);
        assert_eq!(check(Some(&d), &blog, OP, &prot()), Ok(()));
        let mut compress = d.clone();
        compress["routes"][1]["middlewares"] = json!({"compress": true});
        assert_eq!(check(Some(&d), &compress, OP, &prot()), Ok(()));
        let mut off = d.clone();
        off["routes"][1]["waf"] = json!({"mode": "off"});
        let mut off_moved = off.clone();
        off_moved["routes"][1]["hosts"] = json!(["www.example.com"]);
        assert_eq!(check(Some(&off), &off_moved, OP, &prot()), Ok(()));
    }

    #[test]
    fn readers_do_not_see_hashes_or_request_header_values() {
        let mut d = json!({"routes": [{"middlewares": {
            "basic_auth": [{"username": "u", "hash": "$2b$12$abc"}],
            "request_headers": {"Authorization": "Bearer s3cret"},
            "response_headers": {"X-Frame-Options": "DENY"}
        }}]});
        d["blocklist"] = json!({"sources": ["https://lists.test/bad?key=k3y", "spamhaus-drop"]});
        redact(&mut d);
        assert_eq!(
            d["blocklist"]["sources"],
            json!(["https://lists.test/bad?…", "spamhaus-drop"])
        );
        let s = d.to_string();
        assert!(!s.contains("$2b$") && !s.contains("s3cret"), "{s}");
        assert!(s.contains("DENY") && s.contains("\"u\""));
    }

    /// The typed document also reads objects by position; the rules go by
    /// names, so nothing may be written that way, by anybody.
    #[test]
    fn a_part_written_in_another_shape_is_refused() {
        let doc = |upstream: Value, route: Value, more: Value| {
            let mut d = json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "10.0.0.1:80"}]}],
                "routes": [{"id": "r", "tenant": "t", "hosts": ["a.test"], "listeners": ["web"],
                            "action": {"type": "forward", "upstream": "u"}}],
            });
            for (at, v) in [("/upstreams/0", upstream), ("/routes/0", route), ("", more)] {
                let into = d.pointer_mut(at).expect("there");
                for (k, v) in v.as_object().expect("object") {
                    into[k] = v.clone();
                }
            }
            d
        };
        let no = || json!({});
        assert_eq!(check_shape(&doc(no(), no(), no())), Ok(()));
        for (d, at) in [
            (
                doc(json!({"targets": [["127.0.0.1:9901"]]}), no(), no()),
                "upstreams[0].targets[0]: is a list",
            ),
            (
                doc(json!({"protocol": {"h2c": null}}), no(), no()),
                "upstreams[0].protocol: is an object",
            ),
            (
                doc(no(), json!({"action": ["static", "/etc"]}), no()),
                "routes[0].action: is a list",
            ),
            (
                doc(
                    no(),
                    json!({"action": {"type": "forward", "upstream": "u",
                                      "rewrite": ["replace", "/x"]}}),
                    no(),
                ),
                "routes[0].action.rewrite: is a list",
            ),
            (
                doc(
                    no(),
                    json!({"action": {"type": "forward", "upstream": "u",
                                      "rewrite": {"type": 0, "path": "/x"}}}),
                    no(),
                ),
                "routes[0].action.rewrite.type: is a number",
            ),
        ] {
            let read = ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes());
            assert!(read.is_ok(), "the case shows nothing: {at}: {read:?}");
            let r = check_shape(&d);
            assert!(r.as_ref().is_err_and(|m| m.starts_with(at)), "{at}: {r:?}");
        }
        // What cannot be read is for the apply to refuse.
        assert_eq!(check_shape(&json!({"version": 1, "routes": 3})), Ok(()));
    }

    /// Every example is written as it is read.
    #[test]
    fn the_examples_have_the_shape_that_is_asked_for() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/examples");
        let mut seen = 0;
        for f in std::fs::read_dir(dir).expect("examples") {
            let f = f.expect("entry").path();
            if f.extension().is_some_and(|e| e == "json") {
                let text = std::fs::read(&f).expect("read");
                let doc: Value = serde_json::from_slice(&text).expect("json");
                assert_eq!(check_shape(&doc), Ok(()), "{}", f.display());
                seen += 1;
            }
        }
        assert!(seen > 1, "{seen} examples");
    }

    /// A list the gateway reads is a file of this machine, or a server it
    /// asks: the owner's to name, never a protected place. A list it knows
    /// by name is neither.
    #[test]
    fn blocklist_sources_are_guarded_like_other_files() {
        let with = |sources: Value| {
            let mut d = base();
            d["blocklist"] = json!({"sources": sources, "addresses": ["203.0.113.9"]});
            d
        };
        let check = |d: &Value, who| super::check(Some(&base()), d, who, &prot());
        assert_eq!(check(&with(json!(["spamhaus-drop"])), OP), Ok(()));
        for named in ["/srv/lists/bad.txt", "https://lists.example.com/bad.txt"] {
            assert_eq!(check(&with(json!([named])), OWNER), Ok(()), "{named}");
            let r = check(&with(json!(["spamhaus-drop", named])), OP);
            assert!(r.is_err(), "{named}: {r:?}");
        }
        for secret in ["/etc/shadow", "/var/lib/ployrix-gateway-admin/admin.db"] {
            let r = check(&with(json!([secret])), OWNER);
            assert!(r.is_err(), "{secret}: {r:?}");
        }
        // An operator may still change the rest of the section.
        let old = with(json!(["/srv/lists/bad.txt"]));
        let mut new = old.clone();
        new["blocklist"]["addresses"] = json!(["203.0.113.0/24"]);
        assert_eq!(super::check(Some(&old), &new, OP, &prot()), Ok(()));
    }

    /// The installer's country folder has a protected name
    /// (`/var/lib/ployrix-gateway-*`): with the panel managing it, exactly
    /// the databases it keeps there may be `geoip.database`; any other file
    /// there or name elsewhere, or the same file under another key, is
    /// still a protected location; and without `--geoip-dir` nothing there.
    #[test]
    fn only_the_panels_own_country_databases_may_be_the_geoip_database() {
        const DIR: &str = "/var/lib/ployrix-gateway-geoip";
        let managed = prot().with_geoip_dir(Some(Path::new(DIR)));
        let geo = |path: &str| {
            let mut d = base();
            d["geoip"] = json!({"database": path});
            d
        };
        let ours = format!("{DIR}/dbip-country-lite-2026-12.mmdb");
        assert_eq!(check(Some(&base()), &geo(&ours), OWNER, &managed), Ok(()));
        for other in [
            format!("{DIR}/countries.mmdb"),
            format!("{DIR}/dbip-country-lite-2026-12.mmdb.gz"),
            format!("{DIR}/sub/dbip-country-lite-2026-12.mmdb"),
            "/var/lib/ployrix-gateway-admin/dbip-country-lite-2026-12.mmdb".to_owned(),
            "/var/lib/ployrix-gateway/dbip-country-lite-2026-12.mmdb".to_owned(),
        ] {
            let r = check(Some(&base()), &geo(&other), OWNER, &managed);
            assert!(
                r.as_ref()
                    .is_err_and(|Refused(m)| m.contains("protected location")),
                "{other}: {r:?}"
            );
        }
        // Without a managed folder its files are protected like the rest.
        let r = check(Some(&base()), &geo(&ours), OWNER, &prot());
        assert!(r.is_err(), "{r:?}");
        // The managed file under a key that reads secrets is not allowed.
        let mut d = base();
        d["api_gateway"] = json!({"oidc_clients": [{"id": "web", "cookie_key_file": ours}]});
        let r = check(Some(&base()), &d, OWNER, &managed);
        assert!(r.is_err(), "{r:?}");
    }

    #[cfg(unix)]
    #[test]
    fn links_into_protected_places_are_followed_before_the_check() {
        let base_dir = std::env::temp_dir().join(format!(
            "pgw-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data = base_dir.join("data");
        let secrets = base_dir.join("secrets");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&secrets).unwrap();
        std::fs::write(data.join("admin.key"), "k").unwrap();
        let prot = Protected::new(&data, &base_dir.join("token/admin-token"));
        // The folder picker refuses the same places as document roots.
        assert!(prot.refuses_root(&data));
        assert!(prot.refuses_root(&base_dir.join("token")));
        assert!(prot.refuses_root(Path::new("/home/someone/sites")));
        assert!(!prot.refuses_root(&secrets));
        // A link to a protected file, and a directory link into one.
        std::os::unix::fs::symlink(data.join("admin.key"), secrets.join("cookie.key")).unwrap();
        std::os::unix::fs::symlink(&data, secrets.join("dir")).unwrap();
        let doc = |file: &Path| {
            let mut d = base();
            d["api_gateway"] = json!({"oidc_clients": [{"id": "web",
                "cookie_key_file": file, "client_secret_file": secrets.join("plain")}]});
            d
        };
        for file in [secrets.join("cookie.key"), secrets.join("dir/admin.key")] {
            let r = check(Some(&base()), &doc(&file), OWNER, &prot);
            assert!(r.is_err(), "{}: {r:?}", file.display());
        }
        // A plain file of its own directory is fine, existing or not.
        std::fs::write(secrets.join("ok.key"), "k").unwrap();
        for file in [secrets.join("ok.key"), secrets.join("later.key")] {
            assert_eq!(check(Some(&base()), &doc(&file), OWNER, &prot), Ok(()));
        }
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn node_tokens_and_gateway_state_folders_are_protected() {
        let prot = Protected::new(Path::new("/var/lib/panel"), Path::new("/etc/pgw/token"))
            .with_token_files([Path::new("/opt/edge/secrets/token")]);
        assert!(prot.inside(Path::new("/opt/edge/secrets/token")));
        assert!(prot.inside(Path::new("/opt/edge/secrets/acme")));
        assert!(prot.inside(Path::new("/var/lib/ployrix-gateway-2/acme")));
        assert!(prot.inside(Path::new("/run/ployrix-gateway-edge/admin.sock")));
        assert!(prot.refuses_root(Path::new("/var/lib/ployrix-gateway-2")));
        assert!(prot.refuses_root(Path::new("/var/log/ployrix-gateway-2")));
        assert!(!prot.refuses_root(Path::new("/var/log/app")));
        assert!(!prot.inside(Path::new("/opt/edge/site")));
        assert!(!prot.inside(Path::new("/var/lib/other")));
        // An enrolled node has no token file (stored as ""): nothing more
        // is protected, rather than everything.
        let prot = Protected::new(Path::new("/var/lib/panel"), Path::new("/etc/pgw/token"))
            .with_token_files([Path::new("")]);
        assert!(!prot.refuses_root(Path::new("/srv/sites/blog/releases/1")));
        assert!(!prot.inside(Path::new("/opt/edge/site")));
        // A relative token path (older `node add`) is still protected, as
        // the panel resolves it from its working folder.
        let prot = Protected::new(Path::new("/var/lib/panel"), Path::new("/etc/pgw/token"))
            .with_token_files([Path::new("secrets/node-token")]);
        let cwd = std::env::current_dir().expect("cwd");
        assert!(prot.inside(&cwd.join("secrets/node-token")));
        assert!(prot.inside(&cwd.join("secrets")));
        assert!(!prot.inside(Path::new("/srv/sites/blog/releases/1")));
        assert!(!prot.refuses_root(Path::new("/opt/edge/site")));
    }

    /// The panel at a port of its own, and with a route for every host: the
    /// gateway cannot tell its name from others.
    #[test]
    fn only_an_owner_changes_what_answers_at_the_panels_name_when_no_route_says_it() {
        let own_port = json!({
            "version": 1,
            "listeners": [{"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"},
                          {"name": "other", "address": "0.0.0.0:8080", "protocol": "http"},
                          {"name": "raw", "address": "0.0.0.0:80", "protocol": "tcp"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.2:3000"}]},
                          {"id": "shop", "tenant": "t", "targets": [{"address": "10.0.0.3:3000"}]}],
            "routes": [{"id": "app", "tenant": "t", "listeners": ["websecure"],
                        "hosts": ["example.com"], "action": {"type": "forward", "upstream": "app"}},
                       {"id": "shop", "tenant": "t", "listeners": ["websecure"],
                        "hosts": ["shop.example.org"], "action": {"type": "forward", "upstream": "shop"}}],
            "tcp_routes": []
        });
        let mut everybody = own_port.clone();
        everybody["upstreams"].as_array_mut().unwrap().push(
            json!({"id": "panel", "tenant": "system", "targets": [{"address": "127.0.0.1:9443"}]}),
        );
        everybody["routes"][0] = json!({"id": "panel", "tenant": "system", "listeners": ["websecure"],
            "hosts": ["*"], "action": {"type": "forward", "upstream": "panel"}});
        let at = |url: &str| prot().with_public_url(url);
        let panel = at("https://Example.com:9443/panel");
        let route = |hosts: Value, on: &str| {
            json!({"id": "new", "tenant": "t", "listeners": [on], "hosts": hosts,
                   "action": {"type": "forward", "upstream": "shop"}})
        };
        let with = |d: &Value, r: Value| {
            let mut d = d.clone();
            d["routes"].as_array_mut().unwrap().push(r);
            d
        };
        for old in [&own_port, &everybody] {
            is_read(old);
            for (new, fine) in [
                (with(old, route(json!(["*"]), "other")), false),
                (
                    with(old, route(json!(["a.example.org", "*.com"]), "other")),
                    false,
                ),
                (with(old, route(json!(["example.com"]), "other")), false),
                (with(old, route(json!(["*.example.com"]), "other")), true),
                (with(old, route(json!(["www.example.com"]), "other")), true),
            ] {
                is_read(&new);
                let answer = check(Some(old), &new, OP, &panel);
                assert_eq!(answer.is_ok(), fine, "{answer:?} {new}");
                assert!(check(Some(old), &new, OWNER, &panel).is_ok());
                // Nobody else's machine is at these names.
                for url in [
                    "http://localhost:9443",
                    "https://127.0.0.1",
                    "https://0.0.0.0:9443",
                ] {
                    let alone = old == &own_port;
                    assert!(
                        !alone || check(Some(old), &new, OP, &at(url)).is_ok(),
                        "{url} {new}"
                    );
                }
            }
        }
        // What answers there already: not where it leads, by any way.
        let mut chained = own_port.clone();
        chained["upstreams"][0]["fallback"] = json!("shop");
        for (old, target, fine) in [
            (&own_port, 0, false),
            (&own_port, 1, true),
            (
                &chained,
                1,
                chained["upstreams"][0].get("fallback").is_none(),
            ),
        ] {
            let mut new = old.clone();
            new["upstreams"][target]["targets"][0]["address"] = json!("10.0.0.9:80");
            assert_eq!(
                check_raw(Some(old), &new, &panel).is_ok(),
                fine,
                "{target} {new}"
            );
        }
        // Nor by a new way from one that answers there to another that does.
        let mut two = own_port.clone();
        two["routes"][1] = json!({"id": "plain", "tenant": "t", "listeners": ["other"],
            "hosts": ["*"], "action": {"type": "forward", "upstream": "shop"}});
        for (from, to) in [(0, "shop"), (1, "app")] {
            let mut new = two.clone();
            new["upstreams"][from]["fallback"] = json!(to);
            is_read(&new);
            for (old, new) in [(&two, &new), (&new, &two)] {
                assert!(check(Some(old), new, OP, &panel).is_err(), "{from} {to}");
                assert!(check(Some(old), new, OWNER, &panel).is_ok());
            }
        }
        let without = |d: &Value, i: usize| {
            let mut d = d.clone();
            d["routes"].as_array_mut().unwrap().remove(i);
            d
        };
        let may = |old: &Value, new: &Value| {
            is_read(new);
            assert!(check(Some(old), new, OWNER, &panel).is_ok());
            check(Some(old), new, OP, &panel).is_ok()
        };
        assert!(may(&own_port, &without(&own_port, 0)));
        // One of the owner's for every host: it does not get the name by
        // taking away what answers before it, nor on another listener.
        let mut both = with(&own_port, route(json!(["*"]), "other"));
        both["routes"][0]["action"] = json!({"type": "respond", "status": 403});
        assert!(!may(&both, &without(&both, 0)));
        assert!(may(&both, &without(&both, 1)));
        assert!(may(&both, &without(&without(&both, 2), 0)));
        for (key, value) in [
            ("protocol", json!("https")),
            ("address", json!("0.0.0.0:8443")),
        ] {
            let mut new = both.clone();
            new["listeners"][1][key] = value;
            assert!(!may(&both, &new), "{key}");
            new = both.clone();
            new["listeners"][0][key] = json!(match key {
                "protocol" => "http",
                _ => "0.0.0.0:444",
            });
            assert!(!may(&both, &new), "{key}");
        }
        // What shows nobody anything may answer there, unless the panel is
        // behind it.
        for (action, more, fine) in [
            (json!({"type": "redirect_https"}), json!({}), true),
            (json!({"type": "respond", "status": 404}), json!({}), true),
            (json!({"type": "respond", "status": 200}), json!({}), false),
            (
                json!({"type": "respond", "status": 404, "body": "sign in at evil.example"}),
                json!({}),
                false,
            ),
            (
                json!({"type": "redirect", "to": "https://evil.example/"}),
                json!({}),
                false,
            ),
            (
                json!({"type": "respond", "status": 404}),
                json!({"response_headers": {"set-cookie": "a=b"}}),
                false,
            ),
        ] {
            let mut quiet = route(json!(["*"]), "other");
            quiet["action"] = action;
            if more != json!({}) {
                quiet["middlewares"] = more;
            }
            let new = with(&own_port, quiet.clone());
            assert_eq!(may(&own_port, &new), fine, "{quiet}");
            let shared = shares_its_host(&new, "https://panel.example.net:9443");
            assert_eq!(shared.is_none(), fine, "{quiet}");
            assert!(!may(&everybody, &with(&everybody, quiet)));
        }
        // An application called as the listener is not where the route leads.
        let mut named = own_port.clone();
        named["upstreams"][1]["id"] = json!("websecure");
        named["routes"][1]["action"]["upstream"] = json!("websecure");
        let mut new = named.clone();
        new["upstreams"][1]["targets"][0]["address"] = json!("10.0.0.9:80");
        assert!(may(&named, &new));
        // A connection for the name, handed through as it is.
        for (sni, fine) in [
            (json!(["example.com"]), false),
            (json!(["*.com"]), false),
            (json!(["*"]), false),
            (json!(["db.example.org"]), true),
        ] {
            let mut new = own_port.clone();
            new["tcp_routes"] = json!([{"id": "raw", "tenant": "t", "listeners": ["raw"], "sni": sni, "upstream": "shop"}]);
            is_read(&new);
            let answer = check(Some(&own_port), &new, OP, &panel);
            assert_eq!(answer.is_ok(), fine, "{answer:?} {sni}");
        }
        // The same where TLS ends here, on any port: its application would
        // get what browsers send to the panel, as an HTTP route's does.
        for (sni, fine) in [
            (json!(["example.com"]), false),
            (json!(["*.com"]), false),
            (json!([]), false),
            (json!(["db.example.org"]), true),
        ] {
            let mut new = own_port.clone();
            new["listeners"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name": "far", "address": "0.0.0.0:5432", "protocol": "tcp"}));
            new["tcp_routes"] = json!([{"id": "far", "tenant": "t", "listeners": ["far"],
                                        "sni": sni, "upstream": "shop", "tls": {}}]);
            let answer = check(Some(&own_port), &new, OP, &panel);
            assert_eq!(answer.is_ok(), fine, "{answer:?} {sni}");
            assert!(check(Some(&own_port), &new, OWNER, &panel).is_ok());
            new["tcp_routes"][0].as_object_mut().unwrap().remove("tls");
            assert!(check(Some(&own_port), &new, OP, &panel).is_ok(), "{sni}");
        }
        // The gateway keeps a name that a route of the panel's says.
        let kept = installed();
        let new = with(&kept, route(json!(["*"]), "other"));
        assert!(check(Some(&kept), &new, OP, &at("https://admin.example.com")).is_ok());

        let shares = |d: &Value, url: &str| shares_its_host(d, url);
        assert_eq!(
            shares(&own_port, "https://example.com:9443").as_deref(),
            Some("example.com")
        );
        assert_eq!(shares(&own_port, "https://panel.example.net:9443"), None);
        assert_eq!(shares(&everybody, "https://example.com"), None);
        let all = with(&own_port, route(json!(["*"]), "other"));
        assert_eq!(
            shares(&all, "https://panel.example.net:9443").as_deref(),
            Some("panel.example.net")
        );
        assert_eq!(shares(&all, "http://127.0.0.1:9443"), None);
        assert_eq!(shares(&new, "https://admin.example.com"), None);
    }

    /// The index says what comparing with every route says.
    #[test]
    fn a_route_that_could_take_requests_of_another_is_found() {
        // As the router orders them: exact hosts, single-label wildcards, `*`.
        let may_take = |protected: &str, other: &str| {
            protected == "*"
                || protected == other
                || protected.strip_prefix("*.").is_some_and(|parent| {
                    !other.starts_with("*.")
                        && other.split_once('.').is_some_and(|(_, p)| p == parent)
                })
        };
        let overlaps = |p: &Value, r: &Value| {
            let meet = |k: &str, f: &dyn Fn(&str, &str) -> bool| {
                let (p, r) = (strs(&p[k]), strs(&r[k]));
                p.is_empty() || r.is_empty() || p.iter().any(|a| r.iter().any(|b| f(a, b)))
            };
            meet("listeners", &|a, b| a == b) && meet("hosts", &may_take)
        };
        let hosts = [
            json!([]),
            json!(["*"]),
            json!(["a.test"]),
            json!(["*.a.test", "b.test"]),
            json!(["x.a.test"]),
            json!(["y.x.a.test"]),
            json!(["*.x.a.test", "*.test"]),
        ];
        let listeners = [
            json!([]),
            json!(["web"]),
            json!(["web", "tls"]),
            json!(["l3"]),
        ];
        let all: Vec<Value> = (hosts.iter())
            .flat_map(|h| {
                listeners
                    .iter()
                    .map(move |l| json!({"hosts": h, "listeners": l}))
            })
            .collect();
        for r in &all {
            for p in &all {
                assert_eq!(Taken::of(&[p]).by(r).is_some(), overlaps(p, r), "{p} {r}");
            }
            for few in all.chunks(5) {
                let few: Vec<&Value> = few.iter().collect();
                let found = Taken::of(&few).by(r);
                assert!(found.is_none_or(|p| overlaps(p, r)), "{found:?} {r}");
                assert_eq!(found.is_some(), few.iter().any(|p| overlaps(p, r)), "{r}");
            }
        }
    }

    /// Every rule takes time in proportion to the document: comparing every
    /// item with every other took minutes for the largest.
    #[test]
    fn large_documents_are_judged_soon() {
        const N: usize = 20_000;
        let many = |of: &dyn Fn(usize) -> Value| (0..N).map(of).collect::<Vec<_>>();
        let site = |i: usize| {
            json!({"id": format!("r{i}"), "tenant": "t", "listeners": ["web"],
                "hosts": [format!("h{i}.test")], "waf": {"mode": "block"},
                "action": {"type": "forward", "upstream": format!("u{i}")}})
        };
        let upstream = |i: usize| {
            json!({"id": format!("u{i}"), "tenant": "t",
                "targets": [{"address": "10.0.0.1:80"}], "tls": {"ca_file": "/opt/ca.pem"}})
        };
        let old = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "raw", "address": "0.0.0.0:443", "protocol": "tcp"}],
            "routes": [{"id": "panel", "tenant": "system", "listeners": ["web"],
                "hosts": ["*"], "action": {"type": "forward", "upstream": "u0"}}],
        });
        let mut routes = many(&site);
        let everybody = many(&|i| {
            json!({"id": format!("e{i}"), "tenant": "t", "listeners": ["web"], "hosts": ["*"],
                "path_prefix": format!("/{i}"), "action": {"type": "forward", "upstream": format!("u{i}")}})
        });
        let tcp = many(&|i| {
            json!({"id": format!("t{i}"), "tenant": "t", "listeners": ["raw"],
                "upstream": format!("u{i}"), "sni": [format!("s{i}.test")]})
        });
        routes.extend(old["routes"].as_array().unwrap().iter().cloned());
        let with = |routes: Vec<Value>| {
            let mut d = old.clone();
            d["routes"] = json!(routes);
            d["upstreams"] = json!(many(&upstream));
            d["tcp_routes"] = json!(tcp);
            d
        };
        let (own, all) = (with(routes.clone()), with([routes, everybody].concat()));
        let panel = prot().with_public_url("https://admin.example.com");
        let began = std::time::Instant::now();
        assert!(judge(Some(&own), &own, OP, &panel).is_ok());
        assert!(judge(Some(&all), &all, OP, &panel).is_ok());
        // Each of these gets through to the rule it is there for.
        let moved = with(many(&|i| {
            let mut r = site(i);
            r["hosts"] = json!([format!("n{i}.example")]);
            r
        }));
        assert!(judge(Some(&own), &moved, OP, &panel).is_err());
        assert!(
            check_waf_coverage(&own, &{
                let mut more = own.clone();
                let new = many(&|i| {
                    json!({"id": format!("n{i}"), "listeners": ["web"],
                "hosts": [format!("n{i}.example")]})
                });
                more["routes"].as_array_mut().unwrap().extend(new);
                more
            })
            .is_ok()
        );
        assert!(answering_for(&all, "admin.example.com").len() > 2 * N);
        let mut sent = all.clone();
        hide_secret_paths(&mut sent);
        assert!(sent != all);
        restore_secret_paths(Some(&all), &mut sent).expect("all are stored");
        assert_eq!(sent, all);
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(60), "{took:?}");
    }

    /// The path in a provider's address comes back with the document, for
    /// the same provider at the same host only.
    #[test]
    fn a_providers_path_is_hidden_and_kept() {
        let of = |url: &str| {
            json!({"ai_gateway": {"providers": [
                {"id": "a", "base_url": url, "api_key_file": "/etc/keys/a"},
                {"id": "b", "base_url": "https://b.test"},
                {"id": "c", "base_url": "https://c.test/"},
            ]}})
        };
        let stored = of("https://a.test:8443/v1/acme/x");
        let mut shown = stored.clone();
        hide_secret_paths(&mut shown);
        let url = |doc: &Value, i: usize| doc["ai_gateway"]["providers"][i]["base_url"].clone();
        assert_eq!(url(&shown, 0), "https://a.test:8443/(redacted)");
        assert_eq!(url(&shown, 1), "https://b.test");
        assert_eq!(url(&shown, 2), "https://c.test/");
        let mut back = shown.clone();
        restore_secret_paths(Some(&stored), &mut back).expect("stored");
        assert_eq!(back, stored);
        for (i, other) in [
            (0, "https://evil.test/(redacted)"),
            (0, "https://a.test:8443/v1/(redacted)"),
            (0, "(redacted)"),
            (1, "https://b.test/(redacted)"),
            (1, "https://a.test:8443/(redacted)"),
        ] {
            let mut sent = shown.clone();
            sent["ai_gateway"]["providers"][i]["base_url"] = json!(other);
            assert!(
                restore_secret_paths(Some(&stored), &mut sent).is_err(),
                "{other}"
            );
        }
        assert!(may_hold_hidden(shown.to_string().as_bytes()));
        // And in what is said about it.
        let said = "cannot reach https://a.test:8443/v1/acme/x: /etc/keys/a: empty; /etc/keys";
        assert_eq!(
            without_secret_paths(said.into(), &stored),
            "cannot reach https://a.test:8443/(redacted): (redacted): empty; /etc/keys"
        );
    }

    /// Whoever may change a route chooses the names and values of headers.
    #[test]
    fn headers_change_nothing_in_what_is_hidden_from_a_refusal() {
        let mut headers = json!({"y_file": "cookie_key_file: /", "z_file": "web"});
        for from in 0..HIDDEN.len() {
            for to in from + 1..=HIDDEN.len() {
                headers[format!("h{from}-{to}_file")] = json!(HIDDEN[from..to]);
            }
        }
        let doc = |file: &str| {
            json!({
                "routes": [{"middlewares": {"request_headers": headers,
                                            "response_headers": headers}}],
                "api_gateway": {"oidc_clients": [{"cookie_key_file": file}]}})
        };
        let said = "oidc_clients[0].cookie_key_file: /srv/web.key: not found";
        let shown = without_secret_paths(said.into(), &doc("/srv/web.key"));
        assert_eq!(
            shown,
            "oidc_clients[0].cookie_key_file: (redacted): not found"
        );
        // Nor is a marker looked at again.
        let shown = without_secret_paths("a, a and ç".into(), &doc("a"));
        assert_eq!(shown, "(redacted), (redacted) (redacted)nd ç");
    }

    /// The names an operator chooses stand before every path in the document.
    #[test]
    fn names_without_end_are_not_judged() {
        let long = "x".repeat(300);
        assert!(is_measured(&json!({"routes": [{"id": "a", "body": long}]})));
        for doc in [
            json!({"upstreams": [{"id": long, "targets": []}]}),
            json!({"upstreams": [{"tenant": long}]}),
            json!({"listeners": [{"name": long}]}),
            json!({"acme": {(long.as_str()): {"path": "x"}}}),
        ] {
            assert!(!is_measured(&doc), "{doc}");
        }
    }

    /// As written only: with fields a document may not have.
    fn check_raw(old: Option<&Value>, new: &Value, prot: &Protected) -> Result<(), Refused> {
        judge(old, new, OP, prot)
    }
}
