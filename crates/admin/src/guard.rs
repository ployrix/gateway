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
//! - **Owners only:** the panel's own (`tenant: "system"`) routes, upstreams
//!   and certificates, routes on their host names, and every host path,
//!   socket or outbound endpoint the gateway would use — except a site
//!   `root` under `/var/www` or `/srv`.
//! - **Certificates permission:** `certificates` and `acme`.
//!
//! Readers without `config_write` see basic-auth hashes and request header
//! values redacted. Readers who are not owners see no path of a secret file
//! (`*_file`); the marker they get instead, written back unchanged, keeps
//! the stored path ([`hide_secret_paths`], [`restore_secret_paths`]).

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// Directories a document may never point into or expose.
///
/// Not all of `/run`: PHP-FPM and other local backends listen there
/// (`/run/php/…`), and the gateway's account cannot open other services'
/// private sockets anyway. Only this installation's runtime directories are
/// kept out (both spellings: `/var/run` is a link to `/run`).
const SYSTEM: [&str; 13] = [
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/home",
    "/var/lib/ployrix-gateway",
    "/var/lib/ployrix-gateway-admin",
    "/run/ployrix-gateway",
    "/var/run/ployrix-gateway",
    "/run/ployrix-gateway-admin",
    "/var/run/ployrix-gateway-admin",
];

/// State and runtime folders of any gateway or panel instance by the
/// conventional names (`/var/lib/ployrix-gateway-2`, `/run/ployrix-gateway-edge`):
/// further nodes keep their tokens and keys there.
fn gateway_state(p: &Path) -> bool {
    ["/var/lib", "/run", "/var/run"].iter().any(|base| {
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
    /// The panel's country database folder (`--geoip-dir`; the installer's
    /// is `/var/lib/ployrix-gateway-geoip`, a protected name): the
    /// databases the panel keeps there may be `geoip.database`, and nothing
    /// else in it, nor anywhere else.
    geoip: Option<PathBuf>,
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
        }
    }

    /// The panel's country database folder (`admin::geoip`).
    pub fn with_geoip_dir(mut self, p: Option<&Path>) -> Self {
        self.geoip = p.map(Path::to_path_buf);
        self
    }

    /// Whether `p` is a country database the panel manages: a file named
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
        )
}

/// Whether `path` under `at` is what a request asks for and no path on this
/// machine: a health check's or a sign-in service's.
fn request_path(at: &str, k: &str) -> bool {
    k == "path" && (at.ends_with("/health_check") || at.ends_with("/forward_auth"))
}

/// Every (pointer, value) the gateway would use as a host path, socket or
/// endpoint, plus `unix:` targets.
fn host_values(v: &Value, at: &str, out: &mut BTreeSet<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let here = format!("{at}/{k}");
                match x {
                    Value::String(s)
                        if (is_host_key(k) && !request_path(at, k)) || s.starts_with("unix:") =>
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
    let ids = |u: &Value| u["id"].as_str().map(str::to_owned);
    let all: Vec<String> = items(doc, "upstreams").filter_map(ids).collect();
    let system_upstreams: Vec<String> = items(doc, "upstreams")
        .filter(|u| is_system(u))
        .filter_map(ids)
        .filter(|id| all.iter().filter(|x| *x == id).count() == 1)
        .map(|id| format!("/upstreams/[{id}]/targets/"))
        .collect();
    for (at, s) in &vals {
        let key = at.rsplit('/').next().unwrap_or("");
        let (path, root) = if let Some(p) = s.strip_prefix("unix:") {
            (p, false)
        } else if is_root_key(key) {
            (s.as_str(), true)
        } else if key.ends_with("_file") || key == "database" || key == "dir" {
            (s.as_str(), false)
        } else {
            continue;
        };
        let Some(p) = clean(path) else {
            return Err(Refused(format!(
                "{at}: use an absolute path without . or .. components"
            )));
        };
        let own_socket = prot.panel_socket.as_deref() == Some(p.as_path())
            && system_upstreams.iter().any(|u| at.starts_with(u.as_str()));
        // The panel's own country database, where it keeps it: its folder
        // has a protected name (`/var/lib/ployrix-gateway-*`), but the
        // gateway must be able to read the databases the panel put there.
        let own_geoip = at == "/geoip/database" && prot.managed_geoip(&p);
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
            return Err(Refused(format!(
                "{at}: {shown} is a protected location (system or Ployrix Gateway files)"
            )));
        }
    }
    Ok(())
}

const SECTIONS: [&str; 4] = ["routes", "upstreams", "certificates", "tcp_routes"];

fn items<'a>(doc: &'a Value, section: &str) -> impl Iterator<Item = &'a Value> {
    doc[section].as_array().into_iter().flatten()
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

/// Routes of other tenants on the panel's host names.
fn on_system_hosts(doc: &Value, hosts: &BTreeSet<String>) -> BTreeSet<String> {
    items(doc, "routes")
        .filter(|r| !is_system(r))
        .filter(|r| {
            r["hosts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|h| hosts.contains(&h.to_ascii_lowercase()))
        })
        .map(Value::to_string)
        .collect()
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

/// Checks a change from `old` (the running document, if any) to `new`.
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
const MATCH_FIELDS: [&str; 8] = [
    "listeners",
    "hosts",
    "path_prefix",
    "path_exact",
    "priority",
    "headers",
    "query",
    "methods",
];

fn match_fields(r: &Value) -> [&Value; 8] {
    MATCH_FIELDS.map(|f| &r[f])
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
        .collect()
}

/// Whether a route on host pattern `other` can take a request that a route
/// on `protected` would serve (the router's order: exact hosts, then
/// single-label wildcards, then `*`).
fn may_take(protected: &str, other: &str) -> bool {
    if protected == "*" || protected == other {
        return true;
    }
    match protected.strip_prefix("*.") {
        // An exact host under the wildcard beats it.
        Some(parent) => {
            !other.starts_with("*.") && other.split_once('.').is_some_and(|(_, p)| p == parent)
        }
        None => false,
    }
}

/// Whether route `r` could take requests the protected route `p` serves:
/// they share a listener (a route without listeners counts as on all) and
/// some host of `r` may take one of `p`'s.
fn overlaps(p: &Value, r: &Value) -> bool {
    let (pl, rl) = (strs(&p["listeners"]), strs(&r["listeners"]));
    let listeners = pl.is_empty() || rl.is_empty() || pl.iter().any(|l| rl.contains(l));
    let (ph, rh) = (strs(&p["hosts"]), strs(&r["hosts"]));
    let hosts =
        ph.is_empty() || rh.is_empty() || ph.iter().any(|a| rh.iter().any(|b| may_take(a, b)));
    listeners && hosts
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
    let old_routes: Vec<&Value> = old["routes"].as_array().into_iter().flatten().collect();
    for r in new["routes"].as_array().into_iter().flatten() {
        let id = r["id"].as_str().unwrap_or("");
        let before = old_routes.iter().find(|o| o["id"] == r["id"]);
        if before.is_some_and(|b| match_fields(b) == match_fields(r)) {
            continue;
        }
        if protected.iter().any(|p| p["id"] == r["id"]) {
            return Err(Refused(format!(
                "route '{id}' goes through the web application firewall: changing its hosts, paths, listeners, priority, headers or methods needs the Settings permission"
            )));
        }
        if let Some(p) = protected.iter().find(|p| overlaps(p, r)) {
            return Err(Refused(format!(
                "route '{id}' could take requests of route '{}', which goes through the web application firewall: adding or moving routes on its host names needs the Settings permission",
                p["id"].as_str().unwrap_or("")
            )));
        }
    }
    Ok(())
}

pub fn check(old: Option<&Value>, new: &Value, who: Who, prot: &Protected) -> Result<(), Refused> {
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
    // JWT and introspection providers and OIDC clients make the gateway
    // call a URL (possibly a private address) and read files (CA bundles,
    // client secrets, cookie keys): the owner's call, like other endpoints.
    for list in ["jwt_providers", "introspection_providers", "oidc_clients"] {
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
            "only an owner may change a listener's `trusted_proxies`, `trust_all_peers` or `proxy_protocol` (whose word about the client's address is believed)".into(),
        ));
    }
    let hosts = system_hosts(old);
    if on_system_hosts(old, &hosts) != on_system_hosts(new, &hosts) {
        return Err(Refused(
            "only an owner may route the admin panel's host names".into(),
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
    let owner_of = |kind: &str, section: &str, i: usize, item: &Value| {
        let id = item["id"].as_str().unwrap_or("");
        let tenant = item["tenant"].as_str().unwrap_or("");
        let once = items(doc, section)
            .filter(|x| x["id"].as_str() == Some(id))
            .count()
            == 1;
        if once && !id.is_empty() {
            format!("{kind} {tenant:?}/{id:?}")
        } else {
            format!("{kind} {tenant:?}/{id:?} #{i}")
        }
    };
    for (i, u) in items(doc, "upstreams").enumerate() {
        let owner = owner_of("upstream", "upstreams", i, u);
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
        let owner = owner_of("route", "routes", i, r);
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
/// listener name; a listener that believes nobody is left out.
fn listener_trust(doc: &Value) -> BTreeSet<(String, String, bool)> {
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
            (!proxies.is_empty() || proxy_protocol).then_some((name, proxies, proxy_protocol))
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

    async fn lookup(&self, host: String, port: u16) -> std::io::Result<Vec<std::net::IpAddr>> {
        match &self.0 {
            Some(f) => f(host, port).await,
            None => Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .map(|a| a.ip())
                .collect()),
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

/// A copy for readers who are not owners: every secret file's path is
/// replaced by [`HIDDEN`]. Where the gateway keeps its secrets is the
/// owner's to know; a configuration writer who sends the document back
/// keeps the stored paths ([`restore_secret_paths`]).
pub fn hide_secret_paths(doc: &mut Value) {
    match doc {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                match v {
                    Value::String(s) if is_secret_file_key(k) && !s.is_empty() => {
                        *s = HIDDEN.into();
                    }
                    v => hide_secret_paths(v),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(hide_secret_paths),
        _ => {}
    }
}

/// Whether `text` (a document as sent) may hold a [`HIDDEN`] marker.
pub fn may_hold_hidden(text: &[u8]) -> bool {
    text.windows(HIDDEN.len()).any(|w| w == HIDDEN.as_bytes())
}

/// The item of `list` that stands for `item`: the one with the same `id`
/// (or `name`) when that is the only one in both lists, else the one at
/// the same position when neither is named.
fn same_item<'a>(list: &'a [Value], new: &[Value], i: usize, item: &Value) -> Option<&'a Value> {
    for key in ["id", "name"] {
        if let Some(id) = item[key].as_str() {
            let once = |l: &[Value]| l.iter().filter(|x| x[key].as_str() == Some(id)).count() == 1;
            return (once(list) && once(new))
                .then(|| list.iter().find(|x| x[key].as_str() == Some(id)))
                .flatten();
        }
    }
    list.get(i)
        .filter(|x| x["id"].as_str().is_none() && x["name"].as_str().is_none())
}

fn restore_at(old: Option<&Value>, new: &mut Value, at: &str) -> Result<(), Refused> {
    match new {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                let here = format!("{at}/{k}");
                let before = old.and_then(|o| o.get(k));
                match v {
                    Value::String(s) if is_secret_file_key(k) && s == HIDDEN => {
                        match before.and_then(Value::as_str) {
                            Some(kept) if !kept.is_empty() && kept != HIDDEN => {
                                *s = kept.to_owned();
                            }
                            _ => {
                                return Err(Refused(format!(
                                    "{here}: \"{HIDDEN}\" stands for a stored path, and none is stored here; the path of a secret file is written out, by an owner"
                                )));
                            }
                        }
                    }
                    v => restore_at(before, v, &here)?,
                }
            }
        }
        Value::Array(a) => {
            let before = old.and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            let now = a.clone();
            for (i, v) in a.iter_mut().enumerate() {
                let name = v["id"]
                    .as_str()
                    .or_else(|| v["name"].as_str())
                    .map_or_else(|| i.to_string(), |k| format!("[{k}]"));
                restore_at(same_item(before, &now, i, v), v, &format!("{at}/{name}"))?;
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
    restore_at(old, new, "")
}

/// A copy for readers without `config_write`: basic-auth hashes and request
/// header values (which may carry upstream credentials) are replaced.
pub fn redact(doc: &mut Value) {
    match doc {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                match (k.as_str(), v) {
                    ("hash", Value::String(s)) => *s = "(redacted)".into(),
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
        let changes: [fn(&mut Value); 6] = [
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
        new["listeners"][1]["address"] = json!("0.0.0.0:8081");
        new["listeners"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "plain", "address": "0.0.0.0:82", "protocol": "http"}));
        assert_eq!(check(Some(&old), &new, OP, &prot()), Ok(()));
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
        redact(&mut d);
        let s = d.to_string();
        assert!(!s.contains("$2b$") && !s.contains("s3cret"), "{s}");
        assert!(s.contains("DENY") && s.contains("\"u\""));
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
}
