//! Migration assistant: reads another proxy's configuration (NGINX, Traefik
//! or Caddy) and plans the gateway upstreams and routes it describes, with a
//! report of every part it did not convert and why. Read-only: the answer is
//! a plan to preview and apply like any other version.
//!
//! The text is untrusted input: it is size-bounded, never executed, and
//! nothing it names (included files, certificate files, password files) is
//! read.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};

pub mod caddy;
pub mod nginx;
pub mod traefik;

/// Largest configuration text accepted.
pub const MAX_TEXT: usize = 256 * 1024;
/// Most sites, upstreams and report lines one import may produce.
const MAX_ITEMS: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Nginx,
    Traefik,
    Caddy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub source: Source,
    /// The configuration: NGINX config text, Traefik dynamic configuration
    /// or `/api/rawdata` as JSON, or Caddy's JSON (`caddy adapt`).
    pub text: String,
    /// Owner of the imported upstreams and routes; defaults to the first
    /// upstream's (or route's) tenant.
    #[serde(default)]
    pub tenant: Option<String>,
}

/// What a source describes, before it becomes gateway objects.
#[derive(Debug, Default)]
pub struct Import {
    pub sites: Vec<Site>,
    pub groups: Vec<Group>,
    pub skipped: Vec<Skip>,
    /// Steps spent following chains and subroutes; see [`Import::spend`].
    work: usize,
    /// Group names in use, and the next suffix to try for each base name,
    /// so naming a group never scans the list.
    names: std::collections::HashSet<String>,
    suffixes: std::collections::HashMap<String, usize>,
    /// The group of each service already converted, by its full name in
    /// the source.
    services: std::collections::HashMap<String, String>,
}

/// Most chain or subroute steps one import may take: a source whose
/// references fan out (a chain naming itself many times, subroutes with
/// many paths per level) is refused instead of expanding without end.
pub const MAX_WORK: usize = 100_000;

/// A backend group (an NGINX `upstream`, a Traefik service, a Caddy
/// `reverse_proxy`'s upstreams).
#[derive(Debug, Clone, Default)]
pub struct Group {
    pub name: String,
    /// `host:port`, `https://host[:port]` or `unix:/path`, with a weight.
    pub targets: Vec<(String, u32)>,
    pub balancing: Option<&'static str>,
    pub sticky: Option<ployrix_gateway_config::Sticky>,
    /// How `https://` targets are recognized, when the source says so.
    pub tls: Option<ployrix_gateway_config::UpstreamTls>,
    /// What `consistent_hash` goes by, when not the client.
    pub hash_by: ployrix_gateway_config::HashBy,
    pub health_check: Option<ployrix_gateway_config::HealthCheck>,
}

impl Group {
    /// Whether they differ in nothing but their names.
    fn same_as(&self, other: &Self) -> bool {
        // Named one by one: a new field does not compile until it is here.
        let Self {
            name: _,
            targets,
            balancing,
            sticky,
            tls,
            hash_by,
            health_check,
        } = self;
        *targets == other.targets
            && *balancing == other.balancing
            && *sticky == other.sticky
            && *tls == other.tls
            && *hash_by == other.hash_by
            && *health_check == other.health_check
    }
}

/// Host names served together, with their paths.
#[derive(Debug, Clone)]
pub struct Site {
    /// Where it came from, for the report (`line 12`, `router web@file`).
    pub at: String,
    pub hosts: Vec<String>,
    pub tls: bool,
    pub locations: Vec<Location>,
}

#[derive(Debug, Clone)]
pub struct Location {
    pub at: String,
    /// `/` or a path; a trailing slash is dropped (the gateway's prefixes
    /// match on segment boundaries).
    pub prefix: String,
    pub exact: bool,
    /// Upper-case methods; empty matches every method.
    pub methods: Vec<String>,
    pub action: Action,
    pub mw: Mw,
}

#[derive(Debug, Clone, Default)]
pub struct Mw {
    pub request_headers: BTreeMap<String, String>,
    pub response_headers: BTreeMap<String, String>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub cors: Option<ployrix_gateway_config::Cors>,
    pub compress: bool,
    /// Username and bcrypt hash.
    pub basic_auth: Vec<(String, String)>,
    /// Requests per client address.
    pub rate_limit: Option<RateLimit>,
    pub forward_auth: Option<ForwardAuth>,
}

/// An external sign-in service: the group it runs in, the path asked and
/// the headers taken from its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardAuth {
    pub group: String,
    pub path: String,
    pub response_headers: Vec<String>,
}

/// A token bucket per client address, as the gateway's `rate_limit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    pub average: u32,
    pub burst: u32,
    pub period_seconds: u32,
    /// The source's bucket (an NGINX zone, a Traefik router): one bucket
    /// there, one per route here, which is reported when it serves several
    /// routes.
    pub bucket: String,
}

/// Largest `average` and `burst`, and longest period, the gateway takes.
pub const MAX_RATE: u32 = 1_000_000;
pub const MAX_RATE_PERIOD_SECONDS: u32 = 3_600;

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// To a group; `rewrite` replaces the matched prefix (or, for an exact
    /// path, the whole path).
    Proxy {
        group: String,
        rewrite: Option<String>,
    },
    RedirectHttps(u16),
    /// To another origin (`https://host`), path and query kept.
    Redirect {
        to: String,
        status: u16,
    },
    Respond(u16),
    Static {
        root: String,
        index: Vec<String>,
        fallback: Option<String>,
    },
}

/// A part of the source that was not converted.
#[derive(Debug, Clone, PartialEq)]
pub struct Skip {
    pub at: String,
    pub what: String,
    pub reason: String,
    /// The gateway's own default does the same job; nothing to decide.
    pub harmless: bool,
}

/// The gateway's cookie with the source's name and age, as far as it takes
/// them; a source's own default name is not kept.
pub(super) fn sticky(name: Option<&str>, age: Option<u64>) -> ployrix_gateway_config::Sticky {
    ployrix_gateway_config::Sticky {
        cookie: name
            .filter(|n| {
                (1..=64).contains(&n.len())
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            .map(str::to_owned),
        max_age_seconds: age
            .and_then(|a| u32::try_from(a).ok())
            .filter(|a| (1..=ployrix_gateway_config::MAX_STICKY_AGE_SECONDS).contains(a)),
    }
}

/// A health check of the source with its times, in milliseconds, and counts
/// made to fit the gateway's bounds. `None` when its path is not one here.
pub(super) fn health_check(
    path: &str,
    interval_ms: Option<u64>,
    timeout_ms: Option<u64>,
) -> Option<ployrix_gateway_config::HealthCheck> {
    let interval = interval_ms.map(|i| i.clamp(100, 3_600_000));
    let mut check = json!({"path": path});
    if let Some(i) = interval {
        check["interval_ms"] = json!(i);
    }
    let longest = interval.unwrap_or(5_000);
    match timeout_ms {
        Some(t) => check["timeout_ms"] = json!(t.clamp(50, longest)),
        None if longest < 2_000 => check["timeout_ms"] = json!(longest),
        None => {}
    }
    ployrix_gateway_config::check_path_prefix(path).ok()?;
    serde_json::from_value(check).ok()
}

pub(super) const NO_SUCH_STATUS: &str =
    "checks expect a status from 200 to 599: any of 200 to 399 passes until you set one";
pub(super) const NO_CHECK_HOST: &str = "checks send a plain host name, without a port";

/// A host for the checks as the gateway writes it; `None` when it has a
/// port or is no name.
pub(super) fn check_host(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    ployrix_gateway_config::check_host_pattern(&host)
        .is_ok()
        .then_some(host)
}

impl Import {
    /// Counts one step; `false` once [`MAX_WORK`] is used up.
    pub fn spend(&mut self) -> bool {
        self.work = self.work.saturating_add(1);
        self.work <= MAX_WORK
    }

    /// Whether [`MAX_WORK`] was used up: the import is then refused, not
    /// returned in part.
    pub fn exhausted(&self) -> bool {
        self.work > MAX_WORK
    }

    pub fn skip(&mut self, at: impl Into<String>, what: impl Into<String>, reason: &str) {
        self.push_skip(at.into(), what.into(), reason, false);
    }
    pub fn default_applies(&mut self, at: impl Into<String>, what: impl Into<String>) {
        self.push_skip(
            at.into(),
            what.into(),
            "the gateway's own setting applies",
            true,
        );
    }
    fn push_skip(&mut self, at: String, what: String, reason: &str, harmless: bool) {
        if self.skipped.len() < MAX_ITEMS {
            self.skipped.push(Skip {
                at,
                what: clip(&what),
                reason: reason.to_owned(),
                harmless,
            });
        }
    }

    /// The group with these targets, added if new; inline backends get a
    /// name from their first address.
    pub fn group_for(&mut self, targets: Vec<(String, u32)>) -> String {
        self.group_with(Group {
            targets,
            ..Group::default()
        })
    }

    /// [`Import::group_for`] with more to say than its targets. Its name is
    /// not read.
    pub fn group_with(&mut self, mut group: Group) -> String {
        // Each lookup scans the groups: counted, so a source with many
        // backends and many `proxy_pass` lines is refused, not ground through.
        self.work = self.work.saturating_add(self.groups.len() / 64 + 1);
        if let Some(g) = self.groups.iter().find(|g| g.same_as(&group)) {
            return g.name.clone();
        }
        // With its `https://`: without, a later `http://` of the same host
        // would find this group by its name and be taken for it.
        group.name = group
            .targets
            .first()
            .map_or("backend", |t| t.0.as_str())
            .to_owned();
        self.add_named(group)
    }

    /// Adds a group under its name, or under the next free one when another
    /// has that already; the name it got.
    pub fn add_named(&mut self, mut g: Group) -> String {
        if self.names.contains(&g.name) {
            let n = self.suffixes.entry(g.name.clone()).or_insert(2);
            let base = std::mem::take(&mut g.name);
            while g.name.is_empty() || self.names.contains(&g.name) {
                g.name = format!("{base}-{n}");
                *n += 1;
            }
        }
        let name = g.name.clone();
        self.add_group(g);
        name
    }

    pub fn add_group(&mut self, g: Group) {
        if self.groups.len() < MAX_ITEMS && !self.names.contains(&g.name) {
            self.names.insert(g.name.clone());
            self.groups.push(g);
        }
    }

    pub fn add_site(&mut self, s: Site) {
        if self.sites.len() < MAX_ITEMS {
            self.sites.push(s);
        }
    }
}

/// The refusal for a source that needs more than [`MAX_WORK`] steps.
pub fn too_much_work() -> String {
    format!(
        "the configuration expands into more than {MAX_WORK} conversion steps; import it in parts"
    )
}

/// A certificate's base64 text as PEM.
pub(super) fn pem_certificate(base64: &str) -> String {
    let text: Vec<char> = base64.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.chunks(64) {
        out.extend(line);
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Report text is bounded, so a hostile file cannot make the answer huge.
fn clip(s: &str) -> String {
    const MAX: usize = 200;
    if s.len() <= MAX {
        return s.to_owned();
    }
    let mut end = MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// What [`plan`] built.
#[derive(Debug, Clone)]
pub struct Plan {
    pub document: Value,
    pub notes: Vec<String>,
    /// `{routes, upstreams, not_converted: [{at, what, reason, harmless}]}`.
    pub report: Value,
}

pub fn plan(doc: &Value, r: &Request) -> Result<Plan, String> {
    if r.text.len() > MAX_TEXT {
        return Err(format!(
            "the configuration is larger than {} KiB",
            MAX_TEXT / 1024
        ));
    }
    if r.text.trim().is_empty() {
        return Err("the configuration is empty".into());
    }
    let imp = match r.source {
        Source::Nginx => nginx::read(&r.text)?,
        Source::Traefik => traefik::read(&r.text)?,
        Source::Caddy => caddy::read(&r.text)?,
    };
    if imp.exhausted() {
        return Err(too_much_work());
    }
    build(doc, imp, r.tenant.as_deref())
}

/// Lowercase names; `*.example.com` allowed (one label), nothing else
/// wild.
pub fn valid_host(h: &str) -> bool {
    let name = h.strip_prefix("*.").unwrap_or(h);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// `host:port`, `[v6]:port`, `https://host[:port]` or `unix:/path`: a
/// target the gateway takes.
pub fn valid_target(t: &str) -> bool {
    if t.starts_with("https://") {
        use ployrix_gateway_config::{HttpsHost, TargetAddress};
        return match t.parse() {
            Ok(TargetAddress::Https(a)) => {
                a.port > 0
                    && match &a.host {
                        HttpsHost::Ip(_) => true,
                        HttpsHost::Name(n) => valid_host(&n.to_ascii_lowercase()),
                    }
            }
            _ => false,
        };
    }
    if let Some(p) = t.strip_prefix("unix:") {
        return p.starts_with('/') && p.len() < 108 && !p.contains('\0');
    }
    let Some((host, port)) = t.rsplit_once(':') else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    port.parse::<u16>().is_ok_and(|p| p > 0)
        && !host.is_empty()
        && (host.parse::<std::net::IpAddr>().is_ok() || valid_host(&host.to_ascii_lowercase()))
}

/// A path prefix as the gateway writes it: leading slash, no trailing one.
pub fn prefix_of(p: &str) -> String {
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        "/".into()
    } else if t.starts_with('/') {
        t.to_owned()
    } else {
        format!("/{t}")
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let t = out.trim_matches('-');
    let t = if t.is_empty() { "root" } else { t };
    t.chars().take(48).collect()
}

fn listeners(doc: &Value, proto: &str) -> Vec<String> {
    doc["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| l["protocol"] == proto)
        .filter_map(|l| l["name"].as_str().map(str::to_owned))
        .collect()
}

/// One of the operator's routes.
struct Owner {
    route: String,
    methods: Vec<String>,
}

impl Owner {
    /// Whether it answers every request with one of `methods` (empty: any).
    fn serves(&self, methods: &[String]) -> bool {
        self.methods.is_empty()
            || (!methods.is_empty() && methods.iter().all(|m| self.methods.contains(m)))
    }
}

fn put(doc: &mut Value, key: &str, obj: Value) {
    if !doc[key].is_array() {
        doc[key] = json!([]);
    }
    if let Some(list) = doc[key].as_array_mut() {
        match list.iter().position(|x| x["id"] == obj["id"]) {
            Some(i) => list[i] = obj,
            None => list.push(obj),
        }
    }
}

/// Turns an import into gateway objects on top of `doc`. Ids start with
/// `import-` and are derived from names, so importing the same source
/// again replaces its own objects. Routes the operator made are never
/// changed: a host and path they already serve is reported, not taken.
pub fn build(doc: &Value, mut imp: Import, tenant: Option<&str>) -> Result<Plan, String> {
    if !doc.is_object() {
        return Err("no configuration yet; apply one first".into());
    }
    let (http, https) = (listeners(doc, "http"), listeners(doc, "https"));
    if http.is_empty() {
        return Err("the configuration has no plain HTTP listener; add one (port 80) first".into());
    }
    let tenant = match tenant.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => t.to_owned(),
        // The first operator tenant; never the panel's own (`system`).
        None => doc["upstreams"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(doc["routes"].as_array().into_iter().flatten())
            .filter_map(|x| x["tenant"].as_str())
            .find(|t| *t != "system")
            .ok_or("no tenant: give one")?
            .to_owned(),
    };
    let acme = doc["acme"].is_object();
    let mut out = doc.clone();
    let mut notes = Vec::new();

    // Upstreams; groups with a target the gateway cannot reach are left out
    // with the routes that use them.
    // Only upstreams a converted route uses are added (after the routes).
    let mut upstream_of = BTreeMap::new();
    let mut pending: BTreeMap<String, (Value, String)> = BTreeMap::new();
    for g in std::mem::take(&mut imp.groups) {
        if g.targets.is_empty() {
            imp.skip(format!("backend {}", g.name), &g.name, "no usable servers");
            continue;
        }
        if let Some((bad, _)) = g.targets.iter().find(|(t, _)| !valid_target(t)) {
            imp.skip(
                format!("backend {}", g.name),
                bad.clone(),
                "not an address the gateway can reach (host:port, https://host:port or unix:/path)",
            );
            continue;
        }
        // Two names can give one slug; neither may take the other's place.
        let base = format!("import-{}", slug(&g.name));
        let mut id = base.clone();
        let mut n = 2;
        while pending.contains_key(&id) {
            id = format!("{base}-{n}");
            n += 1;
        }
        let targets: Vec<Value> = g
            .targets
            .iter()
            .map(|(a, w)| {
                if *w > 1 {
                    json!({"address": a, "weight": (*w).min(1000)})
                } else {
                    json!({"address": a})
                }
            })
            .collect();
        let mut up = json!({"id": id, "tenant": tenant, "targets": targets});
        if let Some(b) = g.balancing {
            up["balancing"] = json!(b);
        }
        if g.hash_by != ployrix_gateway_config::HashBy::Client {
            up["hash_by"] = json!(g.hash_by);
        }
        if let Some(h) = &g.health_check {
            up["health_check"] = json!(h);
        }
        if let Some(s) = &g.sticky {
            up["sticky"] = json!(s);
        }
        if let Some(t) = &g.tls {
            up["tls"] = json!(t);
        }
        let note = format!(
            "upstream {id}: {}",
            g.targets
                .iter()
                .map(|t| t.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        pending.insert(id.clone(), (up, note));
        upstream_of.insert(g.name, id);
    }

    // Listener, host and path the operator's own routes already serve, with
    // their methods. A route that needs a header or parameter leaves the rest to others,
    // and so does one with a negative priority: imported ones come first.
    let mut taken: BTreeMap<(String, String, String, bool), Vec<Owner>> = BTreeMap::new();
    for r in doc["routes"].as_array().into_iter().flatten() {
        let id = r["id"].as_str().unwrap_or_default();
        if id.starts_with("import-") {
            continue;
        }
        let prefix = r["path_prefix"].as_str().unwrap_or("/").to_owned();
        let exact = r["path_exact"].as_bool().unwrap_or(false);
        if ["headers", "query"]
            .iter()
            .any(|k| r[*k].as_array().is_some_and(|h| !h.is_empty()))
            || r["priority"].as_i64().is_some_and(|p| p < 0)
        {
            continue;
        }
        let texts = |k: &str| -> Vec<String> {
            r[k].as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        };
        let (on, methods, hosts) = (texts("listeners"), texts("methods"), texts("hosts"));
        for l in &on {
            for h in &hosts {
                taken
                    .entry((l.clone(), h.clone(), prefix.clone(), exact))
                    .or_default()
                    .push(Owner {
                        route: id.to_owned(),
                        methods: methods.clone(),
                    });
            }
        }
    }

    let mut ids = BTreeSet::new();
    let mut used = BTreeSet::new();
    // Hosts each (scheme, path, methods) already has from this import: the
    // gateway refuses two routes for the same request, and in the sources
    // the first match answers (Caddy's routes in order, NGINX's first
    // server of a name).
    let mut claimed: BTreeMap<(bool, String, bool, Vec<String>), BTreeSet<String>> =
        BTreeMap::new();
    // Routes per source rate-limit bucket.
    let mut buckets: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut certs: Vec<(String, Vec<String>)> = Vec::new();
    let mut routes = 0usize;
    for site in std::mem::take(&mut imp.sites) {
        let mut hosts = Vec::new();
        for h in &site.hosts {
            let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
            if valid_host(&h) {
                if !hosts.contains(&h) {
                    hosts.push(h);
                }
            } else {
                imp.skip(
                    site.at.clone(),
                    h,
                    "not a host name the gateway matches (exact names and *.example.com only)",
                );
            }
        }
        if hosts.is_empty() {
            continue;
        }
        let on = if site.tls {
            if https.is_empty() || !acme {
                imp.skip(
                    site.at.clone(),
                    format!("HTTPS for {}", hosts.join(", ")),
                    "needs an HTTPS listener and certificates (ACME) set up first; then import again",
                );
                continue;
            }
            &https
        } else {
            &http
        };
        for loc in &site.locations {
            let guard = loc
                .mw
                .forward_auth
                .as_ref()
                .map(|f| (f, upstream_of.get(&f.group)));
            let (action, mw_redirect) = match &loc.action {
                // Without its sign-in service the route would be open.
                _ if matches!(guard, Some((_, None))) => {
                    imp.skip(
                        loc.at.clone(),
                        format!("{} {}", hosts[0], loc.prefix),
                        "its sign-in service was not converted: the route answers 403 until you convert it by hand",
                    );
                    (json!({"type": "respond", "status": 403}), None)
                }
                Action::Proxy { group, rewrite } => {
                    let up = upstream_of.get(group);
                    if up.is_none() {
                        // Left out, a broader route would serve its paths.
                        imp.skip(
                            loc.at.clone(),
                            format!("{} {}", hosts[0], loc.prefix),
                            "its backend was not converted: the route answers 503 until you convert it by hand",
                        );
                    }
                    let mut a = json!({"type": "forward", "upstream": up});
                    if up.is_none() {
                        a = json!({"type": "respond", "status": 503});
                    }
                    match rewrite.as_ref().filter(|_| up.is_some()) {
                        Some(w) if loc.exact => {
                            a["rewrite"] = json!({"type": "replace", "path": w})
                        }
                        Some(w) if *w != loc.prefix => {
                            a["rewrite"] = json!({"type": "replace_prefix", "with": w});
                        }
                        _ => {}
                    }
                    (a, None)
                }
                Action::RedirectHttps(s) => (json!({"type": "redirect_https", "status": s}), None),
                Action::Redirect { to, status } => (
                    json!({"type": "respond", "status": 404}),
                    Some(
                        json!({"to": to, "permanent": matches!(status, 301 | 308), "status": status}),
                    ),
                ),
                Action::Respond(s) => (json!({"type": "respond", "status": s}), None),
                Action::Static {
                    root,
                    index,
                    fallback,
                } => {
                    let mut a = json!({"type": "static", "root": root});
                    if !index.is_empty() {
                        a["index"] = json!(index);
                    }
                    if let Some(f) = fallback {
                        a["fallback"] = json!(f);
                    }
                    (a, None)
                }
            };
            // The listeners each host is still free on.
            let mut free: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for h in &hosts {
                let owner = |l: &String| {
                    taken
                        .get(&(l.clone(), h.clone(), loc.prefix.clone(), loc.exact))?
                        .iter()
                        .find(|o| o.serves(&loc.methods))
                };
                if let Some((l, o)) = on.iter().find_map(|l| Some((l, owner(l)?))) {
                    let reason = format!(
                        "already served by route {} (listener {l}); change that route by hand",
                        o.route
                    );
                    imp.skip(loc.at.clone(), format!("{h} {}", loc.prefix), &reason);
                }
                let left: Vec<String> = on.iter().filter(|l| owner(l).is_none()).cloned().collect();
                if !left.is_empty() {
                    free.insert(h.clone(), left);
                }
            }
            let hosts: Vec<String> = hosts
                .iter()
                .filter(|h| free.contains_key(*h))
                .cloned()
                .collect();
            if hosts.is_empty() {
                continue;
            }
            let mut methods = loc.methods.clone();
            methods.sort();
            let seen = claimed
                .entry((site.tls, loc.prefix.clone(), loc.exact, methods))
                .or_default();
            let (loc_hosts, shadowed): (Vec<String>, Vec<String>) =
                hosts.iter().cloned().partition(|h| !seen.contains(h));
            if !shadowed.is_empty() {
                imp.skip(
                    loc.at.clone(),
                    format!("{} {}", shadowed.join(", "), loc.prefix),
                    "an earlier part of the source already answers these requests (the first match wins there): only that one is converted",
                );
            }
            if loc_hosts.is_empty() {
                continue;
            }
            seen.extend(loc_hosts.iter().cloned());
            let base = format!(
                "import-{}{}",
                slug(&hosts[0]),
                if loc.prefix == "/" {
                    String::new()
                } else {
                    format!("-{}", slug(&loc.prefix))
                }
            );
            let base = if site.tls {
                base
            } else {
                format!("{base}-http")
            };
            let mut id = base.clone();
            let mut n = 2;
            while !ids.insert(id.clone()) {
                id = format!("{base}-{n}");
                n += 1;
            }
            let mut route = json!({
                "id": id, "tenant": tenant, "listeners": on, "hosts": loc_hosts,
                "action": action,
            });
            if loc.prefix != "/" || loc.exact {
                route["path_prefix"] = json!(loc.prefix);
            }
            if loc.exact {
                route["path_exact"] = json!(true);
            }
            if !loc.methods.is_empty() {
                route["methods"] = json!(loc.methods);
            }
            let mut mw = serde_json::Map::new();
            if let Some(r) = mw_redirect {
                mw.insert("redirect".into(), r);
            }
            if !loc.mw.request_headers.is_empty() {
                mw.insert("request_headers".into(), json!(loc.mw.request_headers));
            }
            let mut response_headers = loc.mw.response_headers.clone();
            if loc.mw.cors.is_some() {
                let before = response_headers.len();
                response_headers
                    .retain(|k, _| !k.to_ascii_lowercase().starts_with("access-control-"));
                if response_headers.len() < before {
                    imp.skip(
                        loc.at.clone(),
                        "Access-Control response headers".to_owned(),
                        "the route's CORS policy writes these headers",
                    );
                }
            }
            if !response_headers.is_empty() {
                mw.insert("response_headers".into(), json!(response_headers));
            }
            if !loc.mw.deny.is_empty() {
                mw.insert("ip_denylist".into(), json!(loc.mw.deny));
            }
            if let Some(c) = &loc.mw.cors {
                mw.insert("cors".into(), json!(c));
            }
            if !loc.mw.allow.is_empty() {
                mw.insert("ip_allowlist".into(), json!(loc.mw.allow));
            }
            if loc.mw.compress {
                mw.insert("compress".into(), json!(true));
            }
            if let Some(rl) = &loc.mw.rate_limit {
                mw.insert(
                    "rate_limit".into(),
                    json!({"average": rl.average, "burst": rl.burst, "period_seconds": rl.period_seconds}),
                );
            }
            if !loc.mw.basic_auth.is_empty() {
                let users: Vec<Value> = loc
                    .mw
                    .basic_auth
                    .iter()
                    .map(|(u, h)| json!({"username": u, "hash": h}))
                    .collect();
                mw.insert("basic_auth".into(), Value::Array(users));
            }
            if let Some((f, Some(up))) = guard {
                let mut fa = json!({"upstream": up, "path": f.path});
                if !f.response_headers.is_empty() {
                    fa["response_headers"] = json!(f.response_headers);
                }
                mw.insert("forward_auth".into(), fa);
                if !matches!(loc.action, Action::RedirectHttps(_)) {
                    used.insert(up.clone());
                }
            }
            if !mw.is_empty() && !matches!(loc.action, Action::RedirectHttps(_)) {
                route["middlewares"] = Value::Object(mw);
                if let Some(rl) = &loc.mw.rate_limit {
                    buckets
                        .entry(rl.bucket.clone())
                        .or_insert_with(|| (loc.at.clone(), 0))
                        .1 += 1;
                }
            }
            let scheme = if site.tls { "https" } else { "http" };
            notes.push(format!(
                "{scheme}://{}{}{} → {}",
                loc_hosts.join(" | "),
                if loc.prefix == "/" { "/" } else { &loc.prefix },
                if loc.exact { " (exact)" } else { "" },
                describe(&loc.action, &upstream_of)
            ));
            if let Some(up) = route["action"]["upstream"].as_str() {
                used.insert(up.to_owned());
            }
            // One route per set of listeners; nearly always one.
            let mut parts: BTreeMap<&[String], Vec<&String>> = BTreeMap::new();
            for h in &loc_hosts {
                parts
                    .entry(free.get(h).map_or(&[], Vec::as_slice))
                    .or_default()
                    .push(h);
            }
            for (i, (on, hosts)) in parts.into_iter().enumerate() {
                let mut part = route.clone();
                part["listeners"] = json!(on);
                part["hosts"] = json!(hosts);
                if i > 0 {
                    while !ids.insert(id.clone()) {
                        id = format!("{base}-{n}");
                        n += 1;
                    }
                    part["id"] = json!(id);
                }
                put(&mut out, "routes", part);
                routes += 1;
            }
        }
        if site.tls {
            let name = format!("import-{}", slug(&hosts[0]));
            match certs.iter_mut().find(|c| c.0 == name) {
                Some(c) => {
                    for h in &hosts {
                        if !c.1.contains(h) {
                            c.1.push(h.clone());
                        }
                    }
                }
                None => certs.push((name, hosts.clone())),
            }
        }
    }
    for (bucket, (at, n)) in buckets {
        if n > 1 {
            imp.skip(
                at,
                format!("rate limit {bucket} on {n} routes"),
                "the source counted these requests together; the gateway counts each route on its own, so a client can make the limit's requests on each: lower the limits or merge the routes by hand",
            );
        }
    }
    let mut up_notes = Vec::new();
    for id in &used {
        if let Some((up, note)) = pending.remove(id) {
            put(&mut out, "upstreams", up);
            up_notes.push(note);
        }
    }
    up_notes.append(&mut notes);
    let mut notes = up_notes;
    if !certs.is_empty() {
        let list = out["acme"]
            .as_object_mut()
            .ok_or("the acme section is not an object")?
            .entry("certificates")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("acme.certificates is not a list")?;
        for (name, hosts) in certs {
            list.retain(|c| c["name"] != name.as_str());
            notes.push(format!(
                "certificate {name} (ACME) for {}",
                hosts.join(", ")
            ));
            list.push(json!({"name": name, "hosts": hosts}));
        }
    }
    let skipped: Vec<Value> = imp
        .skipped
        .iter()
        .map(|s| json!({"at": s.at, "what": s.what, "reason": s.reason, "harmless": s.harmless}))
        .collect();
    if routes == 0 {
        let first = imp
            .skipped
            .iter()
            .find(|s| !s.harmless)
            .map(|s| format!(": {} ({})", s.what, s.reason))
            .unwrap_or_default();
        return Err(format!("nothing in it could be converted{first}"));
    }
    Ok(Plan {
        document: out,
        notes,
        report: json!({"routes": routes, "upstreams": used.len(), "not_converted": skipped}),
    })
}

fn describe(a: &Action, ups: &BTreeMap<String, String>) -> String {
    match a {
        Action::Proxy { group, rewrite } => format!(
            "upstream {}{}",
            ups.get(group).map_or(group.as_str(), String::as_str),
            rewrite
                .as_ref()
                .map(|w| format!(" (path rewritten to {w})"))
                .unwrap_or_default()
        ),
        Action::RedirectHttps(s) => format!("redirect to HTTPS ({s})"),
        Action::Redirect { to, status } => format!("redirect to {to} ({status}, path kept)"),
        Action::Respond(s) => format!("answer {s}"),
        Action::Static { root, .. } => format!("files from {root}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
            "upstreams": [{"id": "own", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
            "routes": [{"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": ["taken.test"],
                        "action": {"type": "forward", "upstream": "own"}}]
        })
    }

    fn site(host: &str, tls: bool, action: Action) -> Site {
        Site {
            at: "line 1".into(),
            hosts: vec![host.into()],
            tls,
            locations: vec![Location {
                at: "line 2".into(),
                prefix: "/".into(),
                exact: false,
                methods: Vec::new(),
                action,
                mw: Mw::default(),
            }],
        }
    }

    #[test]
    fn hosts_and_targets_are_checked() {
        assert!(valid_host("a.example.com") && valid_host("*.example.com"));
        assert!(
            !valid_host("*")
                && !valid_host("a.*.com")
                && !valid_host("-a.com")
                && !valid_host("A.com")
        );
        assert!(
            valid_target("10.0.0.1:80") && valid_target("app:8080") && valid_target("[::1]:80")
        );
        assert!(valid_target("unix:/run/app.sock"));
        assert!(valid_target("https://app") && valid_target("https://[::1]:8443"));
        assert!(
            !valid_target("https://")
                && !valid_target("https://a b")
                && !valid_target("https://app:0")
        );
        assert!(!valid_target("app") && !valid_target("app:0") && !valid_target("unix:rel"));
        assert_eq!(prefix_of("/api/"), "/api");
        assert_eq!(prefix_of("/"), "/");
        assert_eq!(prefix_of(""), "/");
    }

    #[test]
    fn builds_routes_keeps_operator_routes_and_reports_the_rest() {
        let mut imp = Import::default();
        let g = imp.group_for(vec![("10.0.0.5:8080".into(), 1)]);
        imp.add_site(site(
            "app.test",
            false,
            Action::Proxy {
                group: g.clone(),
                rewrite: None,
            },
        ));
        imp.add_site(site(
            "taken.test",
            false,
            Action::Proxy {
                group: g,
                rewrite: None,
            },
        ));
        imp.add_site(site("secure.test", true, Action::Respond(204)));
        imp.add_site(site("~^re$", false, Action::Respond(204)));
        let p = build(&base(), imp, None).expect("plan");
        let routes = p.document["routes"].as_array().expect("routes");
        assert!(routes.iter().any(|r| r["id"] == "mine"));
        let app = routes
            .iter()
            .find(|r| r["hosts"][0] == "app.test")
            .expect("app");
        assert_eq!(app["tenant"], "t");
        assert_eq!(app["action"]["upstream"], "import-10-0-0-5-8080");
        let mut imp = Import::default();
        let g = imp.group_for(vec![("10.0.0.9:80".into(), 1)]);
        imp.add_site(site("app2.test", false, Action::Respond(204)));
        imp.add_site(site(
            "taken.test",
            false,
            Action::Proxy {
                group: g,
                rewrite: None,
            },
        ));
        let only = build(&base(), imp, None).expect("plan");
        assert_eq!(
            only.document["upstreams"].as_array().map(Vec::len),
            Some(1),
            "an unused upstream is not added"
        );
        assert_eq!(only.report["upstreams"], 0);
        assert_eq!(p.report["routes"], 1);
        let report = p.report["not_converted"].to_string();
        assert!(report.contains("already served by route mine"), "{report}");
        assert!(
            report.contains("needs an HTTPS listener and certificates"),
            "{report}"
        );
        assert!(report.contains("not a host name"), "{report}");
        let bytes = serde_json::to_vec(&p.document).expect("json");
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
    }

    #[test]
    fn a_later_route_for_the_same_request_is_reported_and_the_first_kept() {
        // Caddy's `respond @outside 403` before `reverse_proxy` in one
        // handle block: both cover /internal, the first answers.
        let mut imp = Import::default();
        let g = imp.group_for(vec![("10.0.0.5:8080".into(), 1)]);
        let mut first = site("a.test", false, Action::Respond(403));
        first.locations[0].prefix = "/internal".into();
        let mut second = site(
            "a.test",
            false,
            Action::Proxy {
                group: g,
                rewrite: None,
            },
        );
        second.hosts.push("b.test".into());
        second.locations[0].prefix = "/internal".into();
        imp.add_site(first);
        imp.add_site(second);
        let p = build(&base(), imp, None).expect("plan");
        let routes: Vec<&Value> = p.document["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .filter(|r| r["path_prefix"] == "/internal")
            .collect();
        assert_eq!(routes.len(), 2, "{routes:#?}");
        assert_eq!(routes[0]["hosts"], json!(["a.test"]));
        assert_eq!(routes[0]["action"]["status"], 403);
        assert_eq!(
            routes[1]["hosts"],
            json!(["b.test"]),
            "a.test stays with the first"
        );
        assert!(
            p.report["not_converted"]
                .to_string()
                .contains("the first match wins"),
            "{}",
            p.report
        );
        let bytes = serde_json::to_vec(&p.document).expect("json");
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
    }

    #[test]
    fn https_sites_get_acme_certificates_and_nothing_is_an_error() {
        let mut d = base();
        if let Some(l) = d["listeners"].as_array_mut() {
            l.push(json!({"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}));
        }
        d["acme"] = json!({"directory_url": "https://acme.test/dir", "agree_to_terms": true,
                           "storage_dir": "/var/lib/gw/acme", "certificates": []});
        let mut imp = Import::default();
        imp.add_site(site(
            "secure.test",
            true,
            Action::Redirect {
                to: "https://www.secure.test".into(),
                status: 301,
            },
        ));
        imp.add_site(site("secure.test", false, Action::RedirectHttps(308)));
        let p = build(&d, imp, Some("t")).expect("plan");
        assert_eq!(
            p.document["acme"]["certificates"][0]["hosts"],
            json!(["secure.test"])
        );
        let r = &p.document["routes"].as_array().expect("routes")[1];
        assert_eq!(
            r["middlewares"]["redirect"]["to"],
            "https://www.secure.test"
        );
        let bytes = serde_json::to_vec(&p.document).expect("json");
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");

        let mut imp = Import::default();
        imp.skip("line 3", "if ($x)", "conditions are not converted");
        let e = build(&d, imp, None).expect_err("empty");
        assert!(
            e.contains("nothing in it could be converted: if ($x)"),
            "{e}"
        );
    }
}
