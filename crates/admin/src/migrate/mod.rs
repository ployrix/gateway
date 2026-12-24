//! Migration assistant: reads another proxy's configuration (NGINX, Traefik
//! or Caddy) and plans the gateway upstreams and routes it describes, with a
//! report of every part it did not convert and why. Read-only: the answer is
//! a plan to preview and apply like any other version.
//!
//! The text is untrusted input: it is size-bounded, never executed, and
//! nothing it names (included files, certificate files, password files) is
//! read.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use ployrix_gateway_config::path_regex::PathRegex;
use ployrix_gateway_config::ruled_header;
use serde::Deserialize;
use serde_json::{Value, json};

pub mod caddy;
pub mod nginx;
pub mod traefik;

/// Largest configuration text accepted.
pub const MAX_TEXT: usize = 256 * 1024;
/// Most sites, upstreams and report lines one import may produce.
const MAX_ITEMS: usize = 2_000;
/// Most memory for compiled expressions that are kept, in bytes.
const MAX_TABLES: usize = 16 * 1024 * 1024;
/// Most parts of hosts; Caddy and Traefik have one for each route.
const MAX_SITES: usize = 10_000;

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
    names: HashSet<String>,
    suffixes: HashMap<String, usize>,
    /// The group of each service already converted, by its full name in
    /// the source.
    services: HashMap<String, String>,
    /// Compiled expressions; see [`Import::compiled`].
    expressions: HashMap<String, Result<Rc<PathRegex>, String>>,
    /// Bytes their tables take.
    tables: usize,
    /// What [`Import::takes_folders`] found.
    folders: HashMap<String, bool>,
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

/// What a server of a source listens on; the least is the one most
/// visitors reached.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Listener {
    /// A port other than 80 and 443.
    other_port: bool,
    /// Some addresses of the machine only.
    some_addresses: bool,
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
    /// An expression the path must also match, and where the route stands
    /// among the host's: sources that have expressions order by hand.
    pub regex: Option<String>,
    /// What it takes in the source, as one expression, where the path here
    /// takes less: other letter case, or `/administrator` for `/admin`.
    pub taken: Option<String>,
    /// The path of the location `regex` was made for, where it stands for
    /// names that begin with it. In the source, locations for longer paths
    /// come before it; before any other expression they may not.
    pub begins: Option<String>,
    pub priority: i32,
    /// Upper-case methods; empty matches every method.
    pub methods: Vec<String>,
    pub action: Action,
    pub mw: Mw,
}

impl Location {
    /// `/` with this action and nothing else.
    fn whole(at: String, action: Action) -> Self {
        Self {
            at,
            prefix: "/".into(),
            exact: false,
            regex: None,
            taken: None,
            begins: None,
            priority: 0,
            methods: Vec::new(),
            action,
            mw: Mw::default(),
        }
    }

    /// It serves every path of its host.
    fn is_whole(&self) -> bool {
        self.prefix == "/" && !self.exact && self.regex.is_none() && self.methods.is_empty()
    }

    /// It turns some visitors away, or all.
    fn restricts(&self) -> bool {
        matches!(self.action, Action::Respond(s) if s >= 400) || self.guarded()
    }

    /// The same, apart from what it answers.
    fn guarded(&self) -> bool {
        let mw = &self.mw;
        !mw.allow.is_empty()
            || !mw.deny.is_empty()
            || !mw.basic_auth.is_empty()
            || mw.forward_auth.is_some()
            || mw.rate_limit.is_some()
    }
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

/// Puts what a configuration does to the header `name` into `list`; a `+`
/// before the name adds the value, an empty value removes the header.
/// What the gateway would refuse is not put there, and why is returned.
pub(super) fn put_header(
    list: &mut BTreeMap<String, String>,
    name: &str,
    value: &str,
    of_request: bool,
) -> Result<(), &'static str> {
    let of = ruled_header(name).to_ascii_lowercase();
    let mut value = value.to_owned();
    if of == "host" && of_request {
        value = value.trim_end_matches('.').to_ascii_lowercase();
        if of.len() < name.len()
            || ployrix_gateway_config::check_origin(&format!("http://{value}")).is_err()
        {
            return Err("not a host name the gateway can ask the application for");
        }
    } else if ployrix_gateway_config::RESERVED_HEADERS.contains(&of.as_str()) {
        return Err("the gateway writes this header itself");
    }
    if of.len() < name.len() && value.is_empty() {
        return Err("no value to add");
    }
    let same = |k: &String| k.eq_ignore_ascii_case(name);
    let had = (list.iter().find(|(k, _)| same(k))).map(|(_, v)| v.clone());
    list.retain(|k, _| !same(k));
    let mut lost = false;
    if let Some(had) = had.filter(|_| name.starts_with('+')) {
        match both_values(&of, &had, &value) {
            Some(both) => value = both,
            None => lost = true,
        }
    }
    list.insert(name.to_owned(), value);
    if lost {
        return Err(LAST_VALUE);
    }
    Ok(())
}

/// Said where [`both_values`] has no answer.
pub(super) const LAST_VALUE: &str = "one value of this header is converted: the last one counts";

/// Headers the gateway tells applications itself.
pub(super) const OWN_HEADERS: &[&str] = &[
    "host",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "upgrade",
    "connection",
];

/// Two lines of a header as one that says the same (RFC 9110, 5.3); `None`
/// where whoever reads it takes one line for one value.
pub(super) fn both_values(name: &str, first: &str, second: &str) -> Option<String> {
    let single = [
        "authorization",
        "content-type",
        "cookie",
        "expires",
        "host",
        "location",
        "set-cookie",
        "strict-transport-security",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n));
    let both = format!("{first}, {second}");
    let fits = both.len() <= ployrix_gateway_config::bounds::MAX_SET_HEADER_VALUE_LEN;
    (!single && fits && !first.is_empty() && !second.is_empty()).then_some(both)
}

/// Response headers whose values hold together, so that an application's own
/// must stay beside another: lists, and those where the strictest one counts
/// (`Content-Security-Policy`, `Cache-Control`).
pub(super) fn has_many_values(name: &str) -> bool {
    [
        "set-cookie",
        "link",
        "vary",
        "server-timing",
        "cache-control",
        "content-security-policy",
        "content-security-policy-report-only",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

/// `host:port` of a backend as a `Host` header names it: without the port
/// everybody expects.
pub(super) fn host_of(address: &str) -> String {
    let (rest, usual) = match address.strip_prefix("https://") {
        Some(rest) => (rest, ":443"),
        None => (address, ":80"),
    };
    rest.strip_suffix(usual).unwrap_or(rest).to_owned()
}

impl Import {
    /// Counts one step; `false` once [`MAX_WORK`] is used up.
    pub fn spend(&mut self) -> bool {
        self.charge(1)
    }

    /// Counts `steps`, for what takes longer than one.
    fn charge(&mut self, steps: usize) -> bool {
        self.work = self.work.saturating_add(steps);
        self.work <= MAX_WORK
    }

    /// Counts what one more route with `mw` and `action` takes.
    fn charge_route(&mut self, mw: &Mw, action: &Action) -> bool {
        let bytes = match action {
            Action::Static {
                root,
                index,
                fallback,
            } => (index.iter().chain(fallback).chain([root]))
                .map(String::len)
                .sum(),
            Action::Redirect { to, .. } => to.len(),
            _ => 0,
        };
        self.charge(bytes / 128) && self.charge_lists(mw)
    }

    /// Counts what one more route with the lists and headers of `mw` takes:
    /// each is there several times, as a document and as the answer.
    fn charge_lists(&mut self, mw: &Mw) -> bool {
        let entries = mw.allow.len()
            + mw.deny.len()
            + mw.basic_auth.len()
            + mw.request_headers.len()
            + mw.response_headers.len();
        let headers = mw.request_headers.iter().chain(&mw.response_headers);
        let users = mw.basic_auth.iter().map(|(n, h)| n.len() + h.len());
        let bytes: usize = headers.map(|(k, v)| k.len() + v.len()).chain(users).sum();
        self.charge(entries / 2 + bytes / 128)
    }

    /// Compiles an expression, which counts by what that takes.
    fn compile(&mut self, pattern: &str) -> Result<PathRegex, String> {
        if self.exhausted() {
            return Err(too_much_work());
        }
        let x = PathRegex::new(pattern);
        self.charge(x.as_ref().map_or(200, |x| {
            let size = x.size();
            size.steps / 50_000 + size.memory / 1024
        }));
        x
    }

    /// The same, kept for the next time it is asked for.
    fn compiled(&mut self, pattern: &str) -> Result<Rc<PathRegex>, String> {
        if let Some(x) = self.expressions.get(pattern) {
            return x.clone();
        }
        let x = self.compile(pattern).map(Rc::new);
        self.tables += x.as_ref().map_or(0, |x| x.memory());
        if self.tables > MAX_TABLES {
            self.tables = 0;
            self.expressions.clear();
        }
        self.expressions.insert(pattern.to_owned(), x.clone());
        x
    }

    /// Whether an expression matches some path with a slash at its end,
    /// which a folder is asked for by.
    fn takes_folders(&mut self, pattern: &str) -> bool {
        if let Some(known) = self.folders.get(pattern) {
            return *known;
        }
        let Ok(x) = self.compiled(pattern) else {
            return false;
        };
        // As much is looked at as was to build it.
        if !self.charge(10 + x.memory() / 1024) {
            return false;
        }
        let takes = x.matches_ending(b'/');
        self.folders.insert(pattern.to_owned(), takes);
        takes
    }

    /// An expression of another proxy as a `path_regex`; an error when it
    /// cannot be one.
    fn path_regex(&mut self, pattern: &str) -> Result<String, String> {
        means_the_same(pattern)?;
        self.compiled(pattern)?;
        Ok(pattern.to_owned())
    }

    /// Runs `f` without its reports, which were made elsewhere.
    fn unsaid<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let said = std::mem::take(&mut self.skipped);
        let out = f(self);
        self.skipped = said;
        out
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
        } else if self.skipped.len() == MAX_ITEMS {
            self.skipped.push(Skip {
                at: "the rest".into(),
                what: "more that was not converted".into(),
                reason: "this list is full: import the source in parts to see all of it".into(),
                harmless: false,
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

    /// Adds what several servers of a source serve. A host two of them have
    /// is served by one there, by the address and port asked; here all are
    /// on the same ports. One of each host is taken as a whole: joined,
    /// the paths of a server for few would be open on the one for all.
    ///
    /// The same goes for a name beside a wildcard that covers it (`deep`: at
    /// any depth): the wildcard's server has it when it alone is on the
    /// usual port. Otherwise the name's own has all its paths; here, those
    /// it says nothing about would go on to the wildcard's routes, so they
    /// get an answer of their own.
    fn add_servers(&mut self, sites: Vec<(usize, Listener, Site)>, deep: bool) {
        let mut best: HashMap<(bool, String), (Listener, usize)> = HashMap::new();
        for (n, on, s) in &sites {
            for h in &s.hosts {
                let e = best
                    .entry((s.tls, plain_host(h)))
                    .or_insert_with(|| (*on, *n));
                *e = (*e).min((*on, *n));
            }
        }
        let nearer = |tls: bool, h: &str, on: Listener| {
            let mut rest = match h.strip_prefix("*.") {
                Some(_) if !deep => return false,
                Some(rest) => rest,
                None => h,
            };
            while let Some((_, parent)) = rest.split_once('.') {
                if best
                    .get(&(tls, format!("*.{parent}")))
                    .is_some_and(|b| b.0 < on)
                {
                    return true;
                }
                if !deep {
                    break;
                }
                rest = parent;
            }
            false
        };
        let mut kept = Vec::with_capacity(sites.len());
        for (n, on, mut s) in sites {
            let (mut own, mut other, mut covered) = (Vec::new(), Vec::new(), Vec::new());
            for h in std::mem::take(&mut s.hosts) {
                let name = plain_host(&h);
                if nearer(s.tls, &name, on) {
                    covered.push(h);
                } else if best.get(&(s.tls, name)).is_some_and(|b| b.1 == n) {
                    own.push(h);
                } else {
                    other.push(h);
                }
            }
            for (hosts, why) in [
                (
                    other,
                    "another server of the source has this name too: only one is converted, the first that listens on every address of port 80 or 443",
                ),
                (
                    covered,
                    "a server with a wildcard name answers for this name on the usual port, and this one elsewhere only: not converted",
                ),
            ] {
                if !hosts.is_empty() {
                    self.skip(s.at.clone(), hosts.join(", "), why);
                }
            }
            if !own.is_empty() {
                s.hosts = own;
                kept.push(s);
            }
        }
        let (mut whole, mut wild) = (HashSet::new(), HashSet::new());
        for s in &kept {
            let all = s.locations.iter().any(Location::is_whole);
            for h in &s.hosts {
                let h = plain_host(h);
                if h.starts_with("*.") && !s.locations.is_empty() {
                    wild.insert((s.tls, h.clone()));
                }
                if all {
                    whole.insert((s.tls, h));
                }
            }
        }
        let mut rest = Vec::new();
        for s in &kept {
            let mut hosts = s.hosts.clone();
            hosts.retain(|h| {
                let h = plain_host(h);
                let Some((_, parent)) = h.split_once('.') else {
                    return false;
                };
                wild.contains(&(s.tls, format!("*.{parent}"))) && whole.insert((s.tls, h.clone()))
            });
            if !hosts.is_empty() {
                rest.push(Site {
                    at: s.at.clone(),
                    hosts,
                    tls: s.tls,
                    locations: vec![Location::whole(s.at.clone(), Action::Respond(404))],
                });
            }
        }
        for s in kept.into_iter().chain(rest) {
            if !s.locations.is_empty() {
                self.add_site(s);
            }
        }
    }

    pub fn add_site(&mut self, s: Site) {
        if self.sites.len() < MAX_SITES {
            self.sites.push(s);
        } else {
            // One left out may be what protects something.
            self.work = usize::MAX;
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
    // `*.com` is no name a document may have.
    ployrix_gateway_config::check_host_pattern(h).is_ok()
        && !name.is_empty()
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

/// Whether every path the gateway matches for `inner` is also matched by
/// `outer` (prefixes match whole segments).
fn within(outer: (&str, bool), inner: (&str, bool)) -> bool {
    match outer {
        (o, true) => inner.1 && inner.0 == o,
        ("/", false) => true,
        (o, false) => inner.0 == o || inner.0.strip_prefix(o).is_some_and(|r| r.starts_with('/')),
    }
}

fn plain_host(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Whether an expression of another proxy is about the same paths here. Both
/// match the path with its escapes read, but control characters stay escaped
/// here: what may be about them does not mean the same.
fn means_the_same(pattern: &str) -> Result<(), String> {
    // The names of groups are not text to match.
    let mut text = pattern.replace("(?P<", "(?<");
    while let Some(i) = text.find("(?<") {
        match text[i..].find('>') {
            Some(n) => text.replace_range(i..=i + n, "("),
            None => break,
        }
    }
    let classes = [
        "\\s",
        "\\x",
        "\\p",
        "\\P",
        "\\h",
        "\\Q",
        "\\n",
        "\\r",
        "\\t",
        "\\v",
        "\\f",
        "\\a",
        "\\0",
        "[:space:]",
        "[:cntrl:]",
        "[:^",
    ];
    if text.contains(';') {
        return Err("it is about ; and the gateway matches paths without their parameters".into());
    }
    if text.contains(char::is_control) || classes.iter().any(|c| text.contains(c)) {
        return Err("it matches control characters".into());
    }
    Ok(())
}

/// `text` as an expression that matches it.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Answers no document may hold (a redirect that names no target, or with a
/// status the gateway does not send) keep their paths closed instead, and
/// are reported.
fn closed_where_unsaid(imp: &mut Import) {
    let mut sites = std::mem::take(&mut imp.sites);
    for l in sites.iter_mut().flat_map(|s| &mut s.locations) {
        let (sent, fits) = match l.action {
            Action::Respond(s) => (
                s,
                (200..=599).contains(&s) && !ployrix_gateway_config::is_redirect_status(s),
            ),
            Action::RedirectHttps(s) | Action::Redirect { status: s, .. } => {
                (s, matches!(s, 301 | 302 | 307 | 308))
            }
            _ => continue,
        };
        // Redirects have their target; no other answer here has one.
        let target = |k: &String| ruled_header(k).eq_ignore_ascii_case("location");
        let named = l.mw.response_headers.keys().any(target);
        l.mw.response_headers.retain(|k, _| !target(k));
        if !fits {
            // One to a sign-in page, perhaps, keeps visitors out.
            let status = if matches!(sent, 302 | 303 | 307) {
                403
            } else {
                503
            };
            l.action = Action::Respond(status);
            imp.skip(
                l.at.clone(),
                format!("the answer {sent} for {}", l.prefix),
                &format!("not one the gateway gives by itself (a redirect needs its target in the same line): it answers {status} until you add it by hand"),
            );
        } else if named {
            imp.skip(
                l.at.clone(),
                format!("the header Location for {}", l.prefix),
                "only redirects have one: it is left out",
            );
        }
    }
    imp.sites = sites;
}

/// Paths a document cannot name (`/ürün`, `/a b`, `/.`) become expressions,
/// which see the path with percent-encoding read.
fn as_expressions(imp: &mut Import) {
    use ployrix_gateway_config::check_path_prefix;
    let mut sites = std::mem::take(&mut imp.sites);
    for s in &mut sites {
        let mut lost = false;
        s.locations.retain_mut(|l| {
            if check_path_prefix(&l.prefix).is_ok() {
                return true;
            }
            let (folder, last) = l.prefix.rsplit_once('/').unwrap_or(("", &l.prefix));
            let dots = |seg: &str| matches!(seg, "." | "..");
            // The first names of such a path are all there is of it.
            let open = dots(last) && !l.exact;
            if folder.split('/').any(dots) || (dots(last) && l.exact) || l.prefix.contains("//") || l.prefix.contains(';') {
                imp.skip(
                    l.at.clone(),
                    l.prefix.clone(),
                    "no request has such a path once it is cleaned up: not converted",
                );
                return false;
            }
            let end = match (l.exact, open) {
                (true, _) => "$",
                (_, true) => "",
                _ => "(?:/|$)",
            };
            let all = (l.taken.take()).or_else(|| l.regex.is_none().then(|| format!("^{}{end}", quoted(&l.prefix))));
            let Some(x) = all.filter(|x| imp.path_regex(x).is_ok()) else {
                imp.skip(
                    l.at.clone(),
                    l.prefix.clone(),
                    "the gateway cannot name this path: every route of the site answers 403 until you add it by hand",
                );
                lost = true;
                return false;
            };
            if matches!(l.action, Action::Proxy { rewrite: Some(_), .. }) {
                imp.skip(
                    l.at.clone(),
                    l.prefix.clone(),
                    "a rewrite of this path is not converted: it answers 503 until you add it by hand",
                );
                l.action = Action::Respond(503);
            }
            l.prefix = "/".into();
            l.exact = false;
            l.regex = Some(x);
            true
        });
        if lost {
            s.locations = vec![Location::whole(s.at.clone(), Action::Respond(403))];
        }
    }
    imp.sites = sites;
}

/// A source that refuses `/admin` may refuse `/ADMIN` or `/administrator`
/// with it. Where another route here would serve those, the one that
/// refuses becomes an expression for all of them. Not next to routes of the
/// operator's own (`own`), where an expression has no place in the order.
fn widen(imp: &mut Import, own: impl Fn(&str, bool) -> bool) {
    type Guards<'a> = (
        &'a [(String, String)],
        &'a [String],
        &'a [String],
        Option<&'a ForwardAuth>,
    );
    let refuses = |l: &Location| {
        l.guarded()
            || match l.action {
                Action::Respond(s) => s >= 400,
                // To a sign-in page, perhaps.
                Action::Redirect { status, .. } => matches!(status, 302 | 303 | 307),
                _ => false,
            }
    };
    let rewrites = |l: &Location| {
        matches!(
            l.action,
            Action::Proxy {
                rewrite: Some(_),
                ..
            }
        )
    };
    // Whom each lets in, as a number; `None` when nobody gets anything.
    let mut numbers: HashMap<Guards<'_>, usize> = HashMap::new();
    let mut guards = Vec::with_capacity(imp.sites.len());
    for s in &imp.sites {
        let of = |l: &'_ Location| match l.action {
            Action::Respond(s) if s >= 400 => false,
            Action::RedirectHttps(_) | Action::Redirect { .. } => false,
            _ => true,
        };
        let mut here = Vec::with_capacity(s.locations.len());
        for l in &s.locations {
            let next = numbers.len();
            here.push(of(l).then(|| {
                let mw = &l.mw;
                *numbers
                    .entry((
                        &mw.basic_auth,
                        &mw.allow,
                        &mw.deny,
                        mw.forward_auth.as_ref(),
                    ))
                    .or_insert(next)
            }));
        }
        guards.push(here);
    }
    // Of those on a host two that differ say as much as all.
    let mut on: HashMap<(String, bool), (usize, Option<usize>)> = HashMap::new();
    for (s, guards) in imp.sites.iter().zip(&guards) {
        for h in &s.hosts {
            for n in guards.iter().flatten() {
                let (first, second) = on.entry((plain_host(h), s.tls)).or_insert((*n, None));
                if first != n {
                    second.get_or_insert(*n);
                }
            }
        }
    }
    // One that becomes two needs a number between it and the next.
    let pairs = (imp.sites.iter().flat_map(|s| &s.locations))
        .any(|l| l.taken.is_some() && l.restricts() && rewrites(l));
    let mut out = Vec::with_capacity(imp.sites.len());
    for (mut s, guards) in std::mem::take(&mut imp.sites).into_iter().zip(guards) {
        // Whether another route of a host lets in whom this one does not.
        let asks = |l: &Location, n: Option<usize>, hosts: &[String]| {
            l.taken.is_some()
                && refuses(l)
                && hosts.iter().any(|h| {
                    on.get(&(plain_host(h), s.tls)).is_some_and(|o| {
                        matches!(l.action, Action::Respond(_) | Action::Redirect { .. })
                            || o.1.is_some()
                            || Some(o.0) != n
                    })
                })
        };
        let wide = |hosts: &[String]| -> Vec<bool> {
            let each = s.locations.iter().zip(&guards);
            each.map(|(l, n)| asks(l, *n, hosts)).collect()
        };
        let (theirs, free): (Vec<_>, Vec<_>) = if wide(&s.hosts).contains(&true) {
            (s.hosts.iter().cloned()).partition(|h| own(&plain_host(h), s.tls))
        } else {
            (Vec::new(), s.hosts.clone())
        };
        let (left, wide) = (wide(&theirs), wide(&free));
        if pairs {
            for l in &mut s.locations {
                l.priority = l.priority.saturating_mul(2);
            }
        }
        if !theirs.is_empty() {
            let mut t = Site {
                hosts: theirs,
                ..s.clone()
            };
            for (l, left) in t.locations.iter_mut().zip(left) {
                if let Some(x) = l.taken.take().filter(|_| left) {
                    let reason = format!(
                        "the source refuses other ways to write this path with it, and you have routes of your own for {}: only the path itself is closed there, so add the expression by hand if another route serves them",
                        t.hosts.join(", ")
                    );
                    imp.skip(l.at.clone(), x, &reason);
                }
            }
            out.push(t);
        }
        if free.is_empty() {
            continue;
        }
        s.hosts = free;
        let mut locations = Vec::with_capacity(s.locations.len());
        for (mut l, wide) in std::mem::take(&mut s.locations).into_iter().zip(wide) {
            let Some(x) = l.taken.take().filter(|_| wide) else {
                locations.push(l);
                continue;
            };
            let mut any = Location {
                prefix: "/".into(),
                exact: false,
                regex: Some(x),
                ..l.clone()
            };
            // The prefix is what a rewrite is about: it stays, and other
            // ways to write it are refused.
            if rewrites(&l) {
                any.action = Action::Respond(403);
                any.mw = Mw::default();
                l.priority = l.priority.saturating_add(1);
                locations.push(l);
            }
            locations.push(any);
        }
        s.locations = locations;
        out.push(s);
    }
    imp.sites = out;
}

/// The gateway orders routes by their paths; a path expression has none to
/// compare. Hosts that have one keep the order of the source (as route
/// priorities), all others the gateway's. Next to routes of the operator's
/// own such priorities would take over what those serve: there, expressions
/// are left to the operator, and what they would have protected is closed.
fn in_source_order(imp: &mut Import, own: impl Fn(&str, bool) -> bool) {
    let mut with = BTreeSet::new();
    // Per host the paths they would have protected: `None` for any, else
    // those that begin with one.
    let mut close: BTreeMap<(String, bool), BTreeSet<Option<String>>> = BTreeMap::new();
    for s in &imp.sites {
        for l in s.locations.iter().filter(|l| l.regex.is_some()) {
            for h in s.hosts.iter().map(|h| (plain_host(h), s.tls)) {
                if l.restricts() && own(&h.0, h.1) {
                    let paths = close.entry(h.clone()).or_default();
                    paths.insert(l.begins.clone());
                }
                with.insert(h);
            }
        }
    }
    let mut out = Vec::with_capacity(imp.sites.len());
    for mut site in std::mem::take(&mut imp.sites) {
        let (ordered, plain): (Vec<_>, Vec<_>) = std::mem::take(&mut site.hosts)
            .into_iter()
            .partition(|h| with.contains(&(plain_host(h), site.tls)));
        let (theirs, ordered): (Vec<_>, Vec<_>) = ordered
            .into_iter()
            .partition(|h| own(&plain_host(h), site.tls));
        let (closed, theirs): (Vec<_>, Vec<_>) = theirs
            .into_iter()
            .partition(|h| close.contains_key(&(plain_host(h), site.tls)));
        let closed = closed.into_iter().map(|h| {
            let paths = close.get(&(plain_host(&h), site.tls));
            (vec![h], false, paths)
        });
        for (hosts, keep, shut) in [
            (ordered, true, None),
            (plain, false, None),
            (theirs, false, None),
        ]
        .into_iter()
        .chain(closed)
        {
            if hosts.is_empty() {
                continue;
            }
            let mut s = Site {
                hosts,
                ..site.clone()
            };
            if !keep {
                for l in s.locations.iter().filter(|l| l.regex.is_some()) {
                    let reason = format!(
                        "you have routes of your own for {}: add this path expression by hand, with a priority that fits them",
                        s.hosts.join(", ")
                    );
                    imp.skip(l.at.clone(), l.regex.clone().unwrap_or_default(), &reason);
                }
                s.locations.retain(|l| l.regex.is_none());
                s.locations.iter_mut().for_each(|l| l.priority = 0);
            }
            if let Some(paths) = shut {
                // A location for the path itself, or a longer one, has what
                // the source gives it; a broader one would serve the rest.
                let broader = |l: &Location, p: &str| {
                    let rest = p.strip_prefix(l.prefix.trim_end_matches('/'));
                    !l.exact && rest.is_some_and(|r| r.len() > 1 && r.starts_with('/'))
                };
                for l in &mut s.locations {
                    let serves = (paths.iter()).any(|p| p.as_ref().is_none_or(|p| broader(l, p)));
                    if serves && !matches!(l.action, Action::RedirectHttps(_)) {
                        l.action = Action::Respond(403);
                        l.mw = Mw::default();
                    }
                }
            }
            if !s.locations.is_empty() {
                out.push(s);
            }
        }
    }
    imp.sites = out;
    let hosts: BTreeSet<String> = close.into_keys().map(|(h, _)| h).collect();
    for h in hosts {
        imp.skip(
            format!("host {h}"),
            "a path expression that protects something",
            "it was not converted, and another route would serve its paths: the imported routes of the host that would do so answer 403 until you have added it by hand",
        );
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
    let pairs = (imp.sites.iter())
        .map(|s| s.hosts.len().saturating_mul(s.locations.len().max(1)))
        .fold(0, usize::saturating_add);
    if !imp.charge(pairs / 2) {
        return Err(too_much_work());
    }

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
    // Hosts the operator has any route for.
    let mut own: BTreeSet<(String, String)> = BTreeSet::new();
    for r in doc["routes"].as_array().into_iter().flatten() {
        let id = r["id"].as_str().unwrap_or_default();
        if id.starts_with("import-") {
            continue;
        }
        let prefix = r["path_prefix"].as_str().unwrap_or("/").to_owned();
        let exact = r["path_exact"].as_bool().unwrap_or(false);
        let texts = |k: &str| -> Vec<String> {
            r[k].as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        };
        let (on, methods, hosts) = (texts("listeners"), texts("methods"), texts("hosts"));
        own.extend(
            on.iter()
                .flat_map(|l| hosts.iter().map(|h| (l.clone(), h.clone()))),
        );
        if ["headers", "query"]
            .iter()
            .any(|k| r[*k].as_array().is_some_and(|h| !h.is_empty()))
            || r["path_regex"].is_string()
            || r["priority"].as_i64().is_some_and(|p| p < 0)
        {
            continue;
        }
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

    let own = |h: &str, tls: bool| {
        let on = if tls { &https } else { &http };
        on.iter().any(|l| own.contains(&(l.clone(), h.to_owned())))
    };
    closed_where_unsaid(&mut imp);
    as_expressions(&mut imp);
    widen(&mut imp, own);
    in_source_order(&mut imp, own);

    let mut ids = BTreeSet::new();
    let mut used = BTreeSet::new();
    // Hosts each (scheme, path, methods) already has from this import: the
    // gateway refuses two routes for the same request, and in the sources
    // the first match answers (Caddy's routes in order, NGINX's first
    // server of a name).
    type Asked = (bool, String, bool, Option<String>, Vec<String>);
    let mut claimed: BTreeMap<Asked, BTreeSet<String>> = BTreeMap::new();
    // Routes per source rate-limit bucket.
    let mut buckets: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut certs: BTreeMap<String, (usize, Vec<String>, HashSet<String>)> = BTreeMap::new();
    let mut numbers: HashMap<String, usize> = HashMap::new();
    let mut routes = 0usize;
    for site in std::mem::take(&mut imp.sites) {
        let (mut hosts, mut seen) = (Vec::new(), HashSet::new());
        for h in &site.hosts {
            let h = plain_host(h);
            if valid_host(&h) {
                if seen.insert(h.clone()) {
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
                    if loc.regex.is_some() {
                        return None;
                    }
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
                .entry((
                    site.tls,
                    loc.prefix.clone(),
                    loc.exact,
                    loc.regex.clone(),
                    methods,
                ))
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
                if loc.regex.is_some() {
                    "-match".to_owned()
                } else if loc.prefix == "/" {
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
            let mut fresh = || {
                let n = numbers.entry(base.clone()).or_insert(1);
                loop {
                    let id = match *n {
                        1 => base.clone(),
                        n => format!("{base}-{n}"),
                    };
                    *n += 1;
                    if ids.insert(id.clone()) {
                        return id;
                    }
                }
            };
            let mut route = json!({
                "id": fresh(), "tenant": tenant, "listeners": on, "hosts": loc_hosts,
                "action": action,
            });
            if loc.prefix != "/" || loc.exact {
                route["path_prefix"] = json!(loc.prefix);
            }
            if loc.exact {
                route["path_exact"] = json!(true);
            }
            if let Some(x) = &loc.regex {
                route["path_regex"] = json!(x);
            }
            if loc.priority != 0 {
                route["priority"] = json!(loc.priority);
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
                response_headers.retain(|k, _| {
                    !ruled_header(k)
                        .to_ascii_lowercase()
                        .starts_with("access-control-")
                });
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
                    part["id"] = json!(fresh());
                }
                put(&mut out, "routes", part);
                routes += 1;
            }
        }
        if site.tls {
            let number = certs.len();
            let (_, all, has) = certs
                .entry(format!("import-{}", slug(&hosts[0])))
                .or_insert_with(|| (number, Vec::new(), HashSet::new()));
            // The certificate of a wildcard holds the names under it.
            let wild: HashSet<&str> = hosts.iter().filter_map(|h| h.strip_prefix("*.")).collect();
            let needed = |h: &&String| {
                h.split_once('.')
                    .is_none_or(|(label, parent)| label == "*" || !wild.contains(parent))
            };
            all.extend(
                hosts
                    .iter()
                    .filter(needed)
                    .filter(|h| has.insert((*h).clone()))
                    .cloned(),
            );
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
    let mut certs: Vec<_> = certs.into_iter().collect();
    certs.sort_by_key(|(_, (number, ..))| *number);
    if !certs.is_empty() {
        let list = out["acme"]
            .as_object_mut()
            .ok_or("the acme section is not an object")?
            .entry("certificates")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("acme.certificates is not a list")?;
        for (name, (_, hosts, _)) in certs {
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

/// The routes of an import into an empty gateway.
#[cfg(test)]
fn planned(source: Source, text: &str) -> Vec<Value> {
    let doc = json!({"version": 1, "listeners": [
        {"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]});
    let request = Request {
        source,
        text: text.to_owned(),
        tenant: Some("t".into()),
    };
    let plan = plan(&doc, &request).expect("plan");
    let config: ployrix_gateway_config::GatewayConfig =
        serde_json::from_value(plan.document.clone()).expect("document");
    let problems = config.validate();
    assert!(problems.is_ok(), "{problems:?}");
    let routes = plan.document["routes"].as_array().cloned();
    routes.unwrap_or_default()
}

/// What an import does with a request: `open`, `ask` or the status. Routes
/// are looked at in the gateway's order (`Router::finish`).
#[cfg(test)]
fn answer(source: Source, text: &str, host: &str, path: &str) -> String {
    let expression = |r: &Value| {
        let x = r["path_regex"].as_str()?;
        Some(ployrix_gateway_config::path_regex::PathRegex::new(x).expect(x))
    };
    let mut routes = planned(source, text);
    routes.sort_by_key(|r| {
        let x = expression(r);
        let prefix = r["path_prefix"].as_str().unwrap_or("/").len();
        std::cmp::Reverse((
            r["priority"].as_i64().unwrap_or(0),
            r["path_exact"] == true,
            prefix.max(x.as_ref().map_or(0, |x| x.fixed().len())),
            x.map_or(0, |x| x.pattern().len()),
        ))
    });
    let serves = |r: &Value, host: &str| {
        let prefix = r["path_prefix"].as_str().unwrap_or("/");
        r["hosts"]
            .as_array()
            .is_some_and(|h| h.contains(&json!(host)))
            && within((prefix, r["path_exact"] == true), (path, true))
            && expression(r).is_none_or(|x| x.is_match(path))
    };
    // A name of its own first, then `*.` and the rest of it.
    let wild = host
        .split_once('.')
        .map(|(_, parent)| format!("*.{parent}"));
    let found = [Some(host), wild.as_deref()]
        .into_iter()
        .flatten()
        .find_map(|h| routes.iter().find(|r| serves(r, h)));
    let Some(r) = found else {
        return "none".into();
    };
    if let Some(s) = r["action"]["status"]
        .as_u64()
        .filter(|_| r["action"]["type"] == "respond")
    {
        return s.to_string();
    }
    if (r["action"]["type"].as_str()).is_some_and(|t| t.starts_with("redirect")) {
        return "away".into();
    }
    let ask = r["middlewares"]["basic_auth"].is_array();
    if ask { "ask" } else { "open" }.into()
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
                regex: None,
                taken: None,
                begins: None,
                priority: 0,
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
    fn next_to_routes_of_your_own_expressions_are_left_to_you() {
        let loc = |regex: Option<&str>, priority, action| Location {
            regex: regex.map(str::to_owned),
            taken: None,
            begins: None,
            priority,
            ..site("x.test", false, action).locations.remove(0)
        };
        let build = |status: u16| {
            let mut imp = Import::default();
            imp.add_site(Site {
                hosts: vec!["mine.test".into(), "free.test".into()],
                locations: vec![
                    loc(Some("^/x"), 2, Action::Respond(status)),
                    loc(None, 1, Action::Respond(204)),
                ],
                ..site("x.test", false, Action::Respond(204))
            });
            let mut d = json!({"version": 1, "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}], "upstreams": []});
            d["routes"] = json!([{"id": "own", "tenant": "t", "listeners": ["web"], "hosts": ["mine.test"],
                "path_prefix": "/own", "action": {"type": "respond", "status": 200}}]);
            let p = build(&d, imp, Some("t")).expect("plan");
            let of = |h: &str| -> Vec<(bool, i64, u64)> {
                p.document["routes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["hosts"][0] == h && r["id"] != "own")
                    .map(|r| {
                        (
                            r["path_regex"].is_string(),
                            r["priority"].as_i64().unwrap_or(0),
                            r["action"]["status"].as_u64().unwrap_or(0),
                        )
                    })
                    .collect()
            };
            (of("mine.test"), of("free.test"))
        };
        assert_eq!(
            build(201),
            (vec![(false, 0, 204)], vec![(true, 2, 201), (false, 1, 204)])
        );
        // What the expression refused is not served by the other route.
        assert_eq!(
            build(403),
            (vec![(false, 0, 403)], vec![(true, 2, 403), (false, 1, 204)])
        );
    }

    #[test]
    fn beside_routes_of_your_own_only_what_would_be_opened_is_closed() {
        let mut d = json!({"version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]});
        d["routes"] = json!([{"id": "own", "tenant": "t", "listeners": ["web"], "hosts": ["mine.test"],
            "path_prefix": "/mine", "action": {"type": "forward", "upstream": "own"}}]);
        d["upstreams"] =
            json!([{"id": "own", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}]);
        let plan = |locations: &str| {
            let app = "proxy_pass http://127.0.0.1:9000;";
            let conf = format!(
                "server {{ listen 80; server_name mine.test; {} }}",
                locations.replace("APP", app)
            );
            let imp = super::nginx::read(&conf).expect("read");
            let p = build(&d, imp, Some("t")).expect("plan");
            let routes = p.document["routes"].as_array().expect("routes").clone();
            let of = |r: &Value| {
                let path = r["path_prefix"].as_str().unwrap_or("/").to_owned();
                (path, r["action"]["status"].as_u64())
            };
            let imported = routes.iter().filter(|r| r["id"] != "own");
            imported.map(of).collect::<BTreeMap<_, _>>()
        };
        let of = |all: &[(&str, Option<u64>)]| -> BTreeMap<String, Option<u64>> {
            all.iter().map(|(p, s)| ((*p).to_owned(), *s)).collect()
        };
        // Only `/a` would serve `/a/fav.ico`, only `/` `/fav.ico`.
        assert_eq!(
            plan("location /shop/ { APP } location /a/ { APP } location /a/fav { deny all; }"),
            of(&[("/shop", None), ("/a", Some(403)), ("/a/fav", Some(403))])
        );
        assert_eq!(
            plan("location / { APP } location /fav { deny all; } location /favs/ { APP }"),
            of(&[("/", Some(403)), ("/fav", Some(403)), ("/favs", None)])
        );
        // Other expressions come before what else there is for their paths.
        for refused in [
            "location ~ /adm { deny all; }",
            "location ~ ^/adm { deny all; }",
            "rewrite ^/adm/ /login redirect;",
            "location /x/ { rewrite ^/x/adm /login redirect; APP }",
        ] {
            let all = plan(&format!(
                "location /adm/ {{ APP }} location = /adm/x {{ APP }} {refused}"
            ));
            assert!(all.len() > 1, "{refused}: {all:?}");
            assert!(all.values().all(|s| *s == Some(403)), "{refused}: {all:?}");
        }
    }

    /// What is not converted keeps its path closed however it is written.
    #[test]
    fn what_is_not_converted_is_closed_in_every_letter_case() {
        let to = |dial: &str| json!([{"handler": "reverse_proxy", "upstreams": [{"dial": dial}]}]);
        let doc = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
            {"match": [{"host": ["a.test"], "path": ["/adm/*"]}],
             "handle": [{"handler": "file_server"}]},
            {"match": [{"host": ["a.test"]}], "handle": to("127.0.0.1:1")}
        ]}}}}})
        .to_string();
        for (path, wanted) in [("/adm/x", "503"), ("/ADM/x", "503"), ("/x", "open")] {
            let got = answer(Source::Caddy, &doc, "a.test", path);
            assert_eq!(got, wanted, "{path}");
        }
    }

    #[test]
    fn redirects_that_keep_visitors_out_of_nginx_locations_do() {
        const P: &str = "proxy_pass http://127.0.0.1:9000;";
        let site = |body: &str| {
            let body = body.replace("APP", P);
            format!("server {{ listen 80; server_name s.test; {body} }}")
        };
        for (body, path, wanted) in [
            // What comes before the application decides.
            ("location /adm/ { return 302 /login; APP }", "/adm/x", "403"),
            (
                "location /adm/ { return 302 https://login.test/; APP }",
                "/adm/x",
                "403",
            ),
            ("location /adm/ { return $code; APP }", "/adm/x", "403"),
            (
                "location /adm/ { return https://login.test/; APP }",
                "/adm/x",
                "403",
            ),
            ("location /adm/ { return 301 /new/; APP }", "/adm/x", "503"),
            (
                "location /adm/ { return 404; return 200; APP }",
                "/adm/x",
                "404",
            ),
            (
                "location /adm/ { rewrite ^ /login redirect; APP }",
                "/adm/x",
                "403",
            ),
            (
                "location /adm/ { rewrite ^ http://login.test/ last; APP }",
                "/adm/x",
                "403",
            ),
            (
                "location / { APP } location ~ ^/adm { return 302 /login; APP }",
                "/adm/x",
                "403",
            ),
            // Some paths only.
            (
                "location / { rewrite ^/adm/ /login redirect; APP }",
                "/adm/x",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /login redirect; APP }",
                "/x",
                "open",
            ),
            (
                "location / { rewrite ^/adm/ /login permanent; APP }",
                "/adm/x",
                "503",
            ),
            (
                "rewrite ^/adm/ /login redirect; location / { APP } location /adm/ { APP }",
                "/adm/x",
                "403",
            ),
            (
                "rewrite ^/adm/ /login redirect; location / { APP }",
                "/x",
                "open",
            ),
            (
                "location /shop/ { rewrite /$ /login redirect; APP } location / { APP }",
                "/shop/",
                "403",
            ),
            (
                "location /shop/ { rewrite /$ /login redirect; APP } location / { APP }",
                "/x/",
                "open",
            ),
            (
                "location = /adm { rewrite ^/adm /login redirect; APP } location / { APP }",
                "/adm",
                "403",
            ),
            (
                "location = /adm { rewrite ^/x /login redirect; APP } location / { APP }",
                "/adm",
                "open",
            ),
            // `/adm` is sent to `/adm/` first, unless it is a location too.
            (
                "location /adm/ { rewrite ^/adm/ /login redirect; APP } location / { APP }",
                "/adm",
                "403",
            ),
            (
                "rewrite ^/adm/ /login redirect; location /adm/ { APP } location / { APP }",
                "/adm",
                "403",
            ),
            (
                "rewrite ^/adm/ /login redirect; location /adm/ { APP } location = /adm { APP }",
                "/adm",
                "open",
            ),
            (
                "rewrite ^/adm/ /login redirect; location /adm { APP }",
                "/adm",
                "open",
            ),
            // The same expression in both.
            (
                "rewrite \\.php$ /login redirect; location ~ \\.php$ { APP } location / { APP }",
                "/x.php",
                "403",
            ),
            // The path may be another one by then, or is not known.
            (
                "location / { rewrite ^/a/(.*)$ /$1; rewrite ^/adm/ /login redirect; APP }",
                "/a/adm/x",
                "403",
            ),
            (
                "location / { rewrite (a)\\1 /login redirect; APP }",
                "/x",
                "403",
            ),
            // Names that begin with the path.
            (
                "location / { APP } location /adm { return 302 /login; }",
                "/adm.php",
                "403",
            ),
            (
                "location / { APP } location /adm { return 302 /login; }",
                "/x",
                "open",
            ),
            (
                "location / { APP } location /adm { return 302 /login; } location /admin-help { APP }",
                "/admin-help/x",
                "open",
            ),
            (
                "location / { APP } location /old { return 301 /new; }",
                "/older",
                "503",
            ),
            (
                "location / { APP } location /adm { rewrite ^ /login redirect; }",
                "/administrator",
                "403",
            ),
            (
                "location / { APP } location /adm { return 301 https://$host$request_uri; }",
                "/adm.php",
                "away",
            ),
            (
                "location / { APP } location /adm { } location /adm-help { APP }",
                "/adm.php",
                "404",
            ),
            (
                "location / { APP } location /adm { } location /adm-help { APP }",
                "/adm-help/x",
                "open",
            ),
            (
                "auth_basic a; auth_basic_user_file /f; location / { auth_basic off; rewrite ^/adm/ /no/ last; APP } location /no/ { APP }",
                "/adm/x",
                "403",
            ),
            (
                "auth_basic a; auth_basic_user_file /f; location / { auth_basic off; if ($uri ~ ^/adm/) { rewrite ^ /no/ last; } APP } location /no/ { APP }",
                "/adm/x",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /step/ last; APP } location /step/ { rewrite ^ /no/ last; } location /no/ { deny all; }",
                "/adm/x",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /s/a last; APP } location ~ ^/s/ { rewrite ^ /t/ last; } location /t/ { if ($uri) { rewrite ^ /no/ last; } } location /no/ { deny all; }",
                "/adm/x",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /closed last; APP } location = /closed { return 200 closed; }",
                "/adm/x",
                "403",
            ),
            (
                "location / { if ($uri ~ ^/adm/) { rewrite ^ /no/ last; } APP } location /no/ { deny all; }",
                "/adm/x",
                "403",
            ),
            (
                "if ($request_uri ~ ^/adm/) { rewrite ^ /no/ last; } location /no/ { deny all; } location / { APP }",
                "/adm/x",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /no last; APP } location /no/ { deny all; APP }",
                "/adm/x",
                "403",
            ),
            (
                "location / { if ($request_method = POST) { return 302 /login; } APP }",
                "/x",
                "403",
            ),
            (
                "location / { rewrite ^/old/(.*)$ /new/$1 last; APP } location /new/ { APP } location /no/ { deny all; }",
                "/old/x",
                "open",
            ),
            (
                "location / { if ($uri ~ ^/old/) { rewrite ^ /new/ last; } APP } location /new/ { APP } location /no/ { deny all; }",
                "/old/x",
                "open",
            ),
            (
                "location / { deny all; } location /old/ { rewrite ^ /new/x last; APP } location /new/ { APP }",
                "/old/x",
                "open",
            ),
            (
                "location / { if (!-e $request_filename) { rewrite ^ /index.php last; } APP } location /no/ { deny all; }",
                "/x",
                "open",
            ),
            (
                "location / { rewrite ^/a/ /b/ last; APP } location /b/ { rewrite ^ /c/ last; APP } location /c/ { rewrite ^ /b/ last; APP }",
                "/a/x",
                "open",
            ),
            (
                "deny 10.9.9.9; location / { APP } location /adm { }",
                "/adm.php",
                "403",
            ),
            (
                "location /adm { } location ~ ^/adm { } location ~ /ok/ { APP }",
                "/adm/ok/x",
                "404",
            ),
            (
                "location /adm/ { deny all; APP } location / { location = /adm { APP } }",
                "/adm",
                "403",
            ),
            (
                "location /adm/ { deny all; } location / { location = /adm { APP } }",
                "/adm",
                "open",
            ),
            (
                "location / { APP } location /adm { alias /srv/x; }",
                "/adm.php",
                "503",
            ),
            (
                "location / { if ($request_filename ~ \"-f\") { return 302 /login; } APP }",
                "/adm-f",
                "403",
            ),
            (
                "location / { if ( !-f $request_filename ) { return 302 /missing; } APP }",
                "/x",
                "open",
            ),
            // Not all paths, but the guard is on the other side.
            (
                "rewrite ^/adm/(.*)$ https://$host/adm/$1 permanent; location / { APP }",
                "/adm/x",
                "503",
            ),
            (
                "rewrite ^(/.*)$ https://$host$1 permanent; location / { APP }",
                "/x",
                "away",
            ),
            // To a location that refuses, and to others.
            (
                "rewrite ^/adm/ /no/ last; location /no/ { deny all; } location / { APP }",
                "/adm/x",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /no/x last; APP } location /no/ { return 302 /login; }",
                "/adm/x",
                "403",
            ),
            (
                "rewrite ^/a/(.*)$ /b/$1 last; location /b/no/ { deny all; } location / { APP }",
                "/a/no/x",
                "403",
            ),
            (
                "rewrite ^/a /x.sql; location ~ \\.sql$ { deny all; } location / { APP }",
                "/a",
                "403",
            ),
            (
                "location / { rewrite ^/adm/ /no/x break; APP } location /no/ { deny all; }",
                "/adm/x",
                "open",
            ),
            (
                "rewrite ^/(.*)$ /index.php?q=$1 last; location /no/ { deny all; } location ~ /\\.ht { deny all; } location / { APP }",
                "/x",
                "open",
            ),
            // `last` ends it: what follows is for other paths.
            (
                "rewrite ^/a/ /b/ last; rewrite ^/adm/ /login redirect; location / { APP }",
                "/x",
                "open",
            ),
            // Conditions about the path, and those that are not.
            (
                "location / { if ($request_filename ~ /adm) { return 302 /login; } APP }",
                "/x",
                "403",
            ),
            (
                "location / { if (\"$uri:$request_method\" = \"/adm:GET\") { return 302 /login; } APP }",
                "/x",
                "403",
            ),
            (
                "location / { if (!-f $request_filename) { return 302 /missing; } APP }",
                "/x",
                "open",
            ),
            (
                "location / { if ($request_uri ~ ^/adm) { return 302 /login; } APP }",
                "/x",
                "403",
            ),
            (
                "location / { if ($http_user_agent ~ Mobile) { return 302 https://m.s.test$request_uri; } APP }",
                "/x",
                "open",
            ),
            (
                "location / { if ($scheme = http) { rewrite ^ https://$host$request_uri? redirect; } APP }",
                "/x",
                "open",
            ),
        ] {
            assert_eq!(
                answer(Source::Nginx, &site(body), "s.test", path),
                wanted,
                "{body} {path}"
            );
        }
        for (body, action) in [
            (
                "rewrite ^ https://$host$request_uri? permanent;",
                json!({"type": "redirect_https", "status": 301}),
            ),
            (
                "rewrite ^(.*)$ https://$host$1 redirect;",
                json!({"type": "redirect_https", "status": 302}),
            ),
            (
                "rewrite ^/(.*)$ https://$server_name/$1;",
                json!({"type": "redirect_https", "status": 302}),
            ),
        ] {
            let routes = planned(
                Source::Nginx,
                &site(&format!("{body} location / {{ {P} }}")),
            );
            assert_eq!(routes.len(), 1, "{routes:?}");
            assert_eq!(routes[0]["action"], action, "{body}");
        }
    }

    #[test]
    fn copies_of_long_lists_and_headers_are_counted() {
        let many = |head: &str, each: &str| {
            let each: String = (0..1000)
                .map(|i| each.replace('#', &i.to_string()))
                .collect();
            format!("server {{ listen 80; server_name s.test; {head} {each} }}")
        };
        let long = "v".repeat(50_000);
        let denied: String = (0..1000)
            .map(|i| format!("deny 10.0.{}.{};", i / 250, i % 250))
            .collect();
        for text in [
            many(
                &format!("add_header X-A {long};"),
                "location /#/ { return 404; }",
            ),
            many(&format!("root /{long};"), "location /#/ { }"),
            many(&denied, "location /#/ { return 404; }"),
            many(
                &format!(
                    "location ~ ^/ {{ add_header X-A {long}; proxy_pass http://127.0.0.1:9000; }}"
                ),
                "location /# { return 404; } location /#/ { return 404; }",
            ),
        ] {
            let refused = nginx::read(&text).is_err_and(|e| e.contains("steps"));
            assert!(refused, "{}", &text[..120]);
        }
        let usual = many(
            "add_header X-A \"max-age=31536000; includeSubDomains\";",
            "location /#/ { return 404; }",
        );
        assert!(nginx::read(&usual).is_ok());
    }

    #[test]
    fn paths_a_document_cannot_name_become_expressions() {
        let nginx = "server { listen 80; server_name a.test;
            location / { proxy_pass http://127.0.0.1:9000; }
            location /ürün/ { deny all; } location '/a b/' { deny all; } location = /ç { return 404; }
            location /. { return 404; } location /x/../y/ { deny all; } }";
        let traefik = json!({"http": {
            "routers": {"r": {"rule": "Host(`a.test`) && PathPrefix(`/ürün`)", "service": "s"}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}}});
        let caddy = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
            {"match": [{"host": ["a.test"], "path": ["/.*", "/ürün/*"]}],
             "handle": [{"handler": "static_response", "status_code": 404}]},
            {"match": [{"host": ["a.test"]}],
             "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]}]}]}}}}});
        for (source, text, wanted) in [
            (
                Source::Nginx,
                nginx.to_owned(),
                vec!["^/\\.", "^/a b(?:/|$)", "^/ç$", "^/ürün(?:/|$)"],
            ),
            (Source::Traefik, traefik.to_string(), vec!["^/ürün"]),
            (
                Source::Caddy,
                caddy.to_string(),
                vec!["(?i)^/\\.", "(?i)^/ürün(?:/|$)"],
            ),
        ] {
            let routes = planned(source, &text);
            let mut got: Vec<_> = (routes.iter())
                .filter_map(|r| r["path_regex"].as_str())
                .collect();
            got.sort_unstable();
            assert_eq!(got, wanted, "{routes:?}");
            let app = |r: &&Value| r["action"]["type"] == "forward";
            assert_eq!(routes.iter().filter(app).count(), 1, "{routes:?}");
        }
    }

    #[test]
    fn expressions_that_mean_the_same_here_are_taken() {
        for ok in [
            r"^/a/\d+$",
            r"\.(?:php|phtml)$",
            "^/(?<id>[a-z]+)/",
            "(?P<x>a)",
            "^/a b",
            "^/ü",
            "^/@fs/",
            "<a>",
        ] {
            assert_eq!(Import::default().path_regex(ok).as_deref(), Ok(ok));
        }
        for no in [
            r"/a\s",
            r"/a\x20",
            r"[\r\n]",
            "[[:space:]]",
            "^/(?!x)",
            r"(a)\1",
            "(",
        ] {
            assert!(Import::default().path_regex(no).is_err(), "{no}");
        }
    }

    /// `header Location /login` with `respond 302` and the like: a document
    /// that says so would be refused as a whole.
    #[test]
    fn an_answer_no_document_may_hold_closes_its_path() {
        let to = |status| Action::Redirect {
            to: "https://b.test".into(),
            status,
        };
        for (action, header, want, said) in [
            (Action::Respond(302), "Location", 403, 1),
            (Action::Respond(301), "", 503, 1),
            (Action::Respond(999), "", 503, 1),
            (Action::Respond(201), "+location", 201, 1),
            (Action::Respond(304), "X-A", 304, 0),
            (Action::RedirectHttps(303), "", 403, 1),
            (to(200), "", 503, 1),
            (to(302), "Location", 302, 1),
        ] {
            let what = format!("{action:?} {header}");
            let mut imp = Import::default();
            let mut s = site("a.test", false, action);
            if !header.is_empty() {
                let rule = (header.to_owned(), "/login".to_owned());
                s.locations[0].mw.response_headers.insert(rule.0, rule.1);
            }
            imp.add_site(s);
            let p = build(&base(), imp, None).expect("plan");
            let read =
                ployrix_gateway_config::GatewayConfig::from_json(p.document.to_string().as_bytes());
            assert!(read.is_ok(), "{what}: {read:?}");
            let r = (p.document["routes"].as_array().into_iter().flatten())
                .find(|r| r["hosts"][0] == "a.test")
                .expect("route");
            let status = r.pointer("/middlewares/redirect/status");
            let status = status.unwrap_or(&r["action"]["status"]);
            assert_eq!(status, want, "{what}: {r}");
            let lost = p.report["not_converted"].as_array().map_or(0, Vec::len);
            assert_eq!(lost, said, "{what}: {}", p.report);
        }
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

    #[test]
    fn a_wildcards_certificate_holds_the_names_under_it() {
        let doc = json!({"version": 1, "acme": {"directory_url": "https://ca.test/dir",
                "contact": ["mailto:a@a.test"], "agree_to_terms": true, "storage_dir": "/var/lib/x"},
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}]});
        let request = Request {
            source: Source::Nginx,
            text: "server { listen 443 ssl; server_name *.s.test a.s.test s.test a.b.s.test; return 204; }".into(),
            tenant: Some("t".into()),
        };
        let plan = plan(&doc, &request).expect("plan");
        assert_eq!(
            plan.document["acme"]["certificates"][0]["hosts"],
            json!(["*.s.test", "s.test", "a.b.s.test"])
        );
    }
}
