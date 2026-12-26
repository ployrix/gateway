//! Migration assistant: reads another proxy's configuration (NGINX, Traefik
//! or Caddy) and plans the gateway upstreams and routes it describes, with a
//! report of every part it did not convert and why. Read-only: the answer is
//! a plan to preview and apply like any other version.
//!
//! The text is untrusted input: it is size-bounded, never executed, and
//! nothing it names (included files, certificate files, password files) is
//! read.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use crate::domains::{Certified, Wide, numbered};
use ployrix_gateway_config::path_regex::{PathRegex, quoted};
use ployrix_gateway_config::ruled_header;
use serde::Deserialize;
use serde_json::{Value, json};

mod again;
pub mod caddy;
mod conditions;
pub mod nginx;
mod spelling;
pub mod streams;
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
    /// Turns automatic certificates on where they are not yet, for the
    /// sites with HTTPS.
    #[serde(default)]
    pub acme: Option<crate::domains::NewAcme>,
}

/// What a source describes, before it becomes gateway objects.
#[derive(Debug, Default)]
pub struct Import {
    pub sites: Vec<Site>,
    pub groups: Vec<Group>,
    pub streams: Vec<streams::Stream>,
    /// Those that were left out.
    pub stream_gaps: Vec<streams::Gap>,
    pub skipped: Vec<Skip>,
    /// Hosts for which the source wants no redirect to HTTPS.
    pub https_alone: HashSet<String>,
    /// Steps spent following chains and subroutes; see [`Import::spend`].
    work: usize,
    /// Group names in use, and the next suffix to try for each base name,
    /// so naming a group never scans the list.
    names: HashSet<String>,
    suffixes: HashMap<String, usize>,
    /// The group of each service already converted, by its full name in
    /// the source.
    services: HashMap<String, String>,
    /// Compiled expressions, for paths and for other values; see
    /// [`Import::compiled`].
    expressions: [HashMap<String, Result<Rc<PathRegex>, String>>; 2],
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
    /// Every address, but of IPv6 only.
    ipv6_only: bool,
}

/// Host names served together, with their paths.
#[derive(Debug, Clone)]
pub struct Site {
    /// Where it came from, for the report (`line 12`, `router web@file`).
    pub at: String,
    pub hosts: Vec<String>,
    pub tls: bool,
    /// Only for requests with these headers, by which a proxy in front says
    /// how they came to it; the others get what a site without them has.
    pub forwarded: Option<conditions::Said>,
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

    /// It gives everybody what they ask for.
    fn lets_in(&self) -> bool {
        let away = matches!(
            self.action,
            Action::RedirectHttps(_) | Action::Redirect { .. }
        );
        !away && !self.restricts()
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
    /// Largest request body in bytes, when the source says so.
    pub max_body: Option<u64>,
}

impl Mw {
    /// A limit that comes on top of the one there may be: the smaller
    /// holds. The sources write 0 for none, which here takes no body.
    fn limit_body(&mut self, bytes: u64) {
        let bytes = match bytes {
            0 => ployrix_gateway_config::MAX_BODY_LIMIT,
            n => n.min(ployrix_gateway_config::MAX_BODY_LIMIT),
        };
        self.max_body = Some(self.max_body.map_or(bytes, |had| had.min(bytes)));
    }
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
    /// To a group.
    Proxy {
        group: String,
        rewrite: Option<Rewrite>,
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

/// How the path changes on its way to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rewrite {
    /// In place of the matched prefix (or, for an exact path, of the whole
    /// path).
    Matched(String),
    /// In place of every path.
    Whole(String),
    /// In place of what an expression finds in it.
    Found { regex: String, with: String },
}

impl std::fmt::Display for Rewrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Matched(w) | Self::Whole(w) => f.write_str(w),
            Self::Found { regex, with } => write!(f, "{with} for {regex}"),
        }
    }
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
    } else if !ployrix_gateway_config::may_set_header(&of, of_request) {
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
        self.compile_as(pattern, PathRegex::new)
    }

    fn compile_as(
        &mut self,
        pattern: &str,
        make: fn(&str) -> Result<PathRegex, String>,
    ) -> Result<PathRegex, String> {
        if self.exhausted() {
            return Err(too_much_work());
        }
        let x = make(pattern);
        self.charge(x.as_ref().map_or(200, |x| {
            let size = x.size();
            size.steps / 50_000 + size.memory / 1024
        }));
        x
    }

    /// The same, kept for the next time it is asked for.
    fn compiled(&mut self, pattern: &str) -> Result<Rc<PathRegex>, String> {
        self.compiled_as(pattern, 0, PathRegex::new)
    }

    /// [`Import::compiled`] for other values than paths.
    fn value_regex(&mut self, pattern: &str) -> Result<Rc<PathRegex>, String> {
        self.compiled_as(pattern, 1, PathRegex::for_value)
    }

    fn compiled_as(
        &mut self,
        pattern: &str,
        kind: usize,
        make: fn(&str) -> Result<PathRegex, String>,
    ) -> Result<Rc<PathRegex>, String> {
        if let Some(x) = self.expressions[kind].get(pattern) {
            return x.clone();
        }
        let x = self.compile_as(pattern, make).map(Rc::new);
        self.tables += x.as_ref().map_or(0, |x| x.memory());
        if self.tables > MAX_TABLES {
            self.tables = 0;
            self.expressions = Default::default();
        }
        self.expressions[kind].insert(pattern.to_owned(), x.clone());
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
    /// What needs no hand, and why.
    pub fn harmless(&mut self, at: impl Into<String>, what: impl Into<String>, why: &str) {
        self.push_skip(at.into(), what.into(), why, true);
    }
    pub fn default_applies(&mut self, at: impl Into<String>, what: impl Into<String>) {
        self.harmless(at, what, "the gateway's own setting applies");
    }
    fn push_skip(&mut self, at: String, what: String, reason: &str, harmless: bool) {
        if self.skipped.len() < MAX_ITEMS {
            // Before they are cut: half a password is one too.
            let shown = |s: &str| ployrix_gateway_config::hide_passwords(s).into_owned();
            let said = Skip {
                at: shown(&at),
                what: clip(&shown(&what)),
                reason: shown(reason),
                harmless,
            };
            // The same lines are read once for each way to reach a site.
            if !self.skipped.contains(&said) {
                self.skipped.push(said);
            }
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
        for s in kept.iter().filter(|s| s.forwarded.is_none()) {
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
                    forwarded: None,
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

/// Why a site served by HTTPS stays out while nothing gives it a certificate.
pub(crate) const NEEDS_A_CERTIFICATE: &str = "needs a certificate: agree to Let's Encrypt's terms of service for automatic ones, set up another authority or add your own, then import again";

/// Why one stays out while the only port for HTTPS is the panel's.
pub(crate) const NEEDS_PORT_80: &str = "needs a listener for HTTPS: the one there is on a port that is the panel's alone. Put plain HTTP on port 80, then import again, and one is added beside it";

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
    if !doc.is_object() {
        return Err("no configuration yet; apply one first".into());
    }
    let mut doc = doc.clone();
    let brought = crate::domains::Brought::add(&mut doc, r.acme.as_ref())?;
    let mut plan = build(&doc, imp, r.tenant.as_deref())?;
    let orders = |doc: &Value| doc["acme"]["certificates"].as_array().map_or(0, Vec::len);
    let ordered = orders(&plan.document) > orders(&doc);
    brought.keep(&mut plan.document, ordered, &mut plan.notes);
    Ok(plan)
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
    /// Where it asks for headers or parameters: how many headers, and how
    /// many of them by their value.
    asks: Option<(usize, usize)>,
}

impl Owner {
    /// Whether it answers every request with one of `methods` (empty: any).
    fn serves(&self, methods: &[String]) -> bool {
        self.asks.is_none()
            && (self.methods.is_empty()
                || (!methods.is_empty() && methods.iter().all(|m| self.methods.contains(m))))
    }

    /// Whether one for the same path that asks for so many headers may take
    /// its requests.
    fn is_behind(&self, asks: (usize, usize)) -> bool {
        self.methods.is_empty() && self.asks.is_some_and(|own| own <= asks)
    }
}

fn add(doc: &mut Value, key: &str, obj: Value) {
    if !doc[key].is_array() {
        doc[key] = json!([]);
    }
    if let Some(list) = doc[key].as_array_mut() {
        list.push(obj);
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
            if of_the_prefix(&l.action) {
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

/// Whether the action rewrites the path the location is for: it has no
/// meaning at another one.
fn of_the_prefix(a: &Action) -> bool {
    matches!(
        a,
        Action::Proxy {
            rewrite: Some(Rewrite::Matched(_)),
            ..
        }
    )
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
    let rewrites = |l: &Location| of_the_prefix(&l.action);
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

/// Routes that need a header come before all others of their host, those
/// that say more about it before those that say less. Beside the
/// operator's own (`own`) they would come before those too: there each kind
/// of request has a route at every path that one of them has, and the
/// gateway looks at the routes of a path with headers first.
fn headers_first(imp: &mut Import, own: impl Fn(&str, bool) -> bool) {
    if imp.sites.iter().all(|s| s.forwarded.is_none()) {
        return;
    }
    let mut sites = std::mem::take(&mut imp.sites);
    // The kinds of requests to each host, as places in `sites`.
    let mut kinds: BTreeMap<(&str, bool, &str), Vec<usize>> = BTreeMap::new();
    for (i, s) in sites.iter().enumerate() {
        for h in s.hosts.iter().filter(|h| own(&plain_host(h), s.tls)) {
            kinds.entry((&s.at, s.tls, h)).or_default().push(i);
        }
    }
    let mut alike: BTreeMap<Vec<usize>, Vec<String>> = BTreeMap::new();
    for ((.., host), kinds) in kinds {
        alike.entry(kinds).or_default().push(host.to_owned());
    }
    let mut beside = Vec::new();
    for (kinds, hosts) in alike {
        let kinds = || kinds.iter().map(|i| &sites[*i]);
        let paths: BTreeSet<_> = kinds()
            .flat_map(|s| &s.locations)
            .map(|l| (l.prefix.as_str(), l.exact))
            .collect();
        // Those that say more come first, and get the lower ids: the
        // gateway goes by these where nothing else tells two apart.
        for s in kinds().filter(|s| s.forwarded.is_some()) {
            if !imp.charge(1 + hosts.len() * paths.len() / 2) {
                break;
            }
            let mut there: HashMap<_, Vec<_>> = HashMap::new();
            for l in &s.locations {
                let path = (l.prefix.as_str(), l.exact);
                there.entry(path).or_default().push(l);
            }
            let locations: Vec<_> = (paths.iter())
                .flat_map(|path| at_path(&there, *path))
                .take_while(|l| imp.charge_route(&l.mw, &l.action))
                .collect();
            beside.push(Site {
                at: s.at.clone(),
                hosts: hosts.clone(),
                tls: s.tls,
                forwarded: s.forwarded.clone(),
                locations,
            });
        }
    }
    let all = sites.iter().flat_map(|s| &s.locations);
    let top = all.map(|l| l.priority).max();
    let above = top.unwrap_or(0).saturating_add(1);
    for s in &mut sites {
        let Some(said) = &s.forwarded else { continue };
        let above = above.saturating_mul(said.rank);
        s.hosts.retain(|h| !own(&plain_host(h), s.tls));
        for l in &mut s.locations {
            l.priority = l.priority.saturating_add(above);
        }
    }
    sites.retain(|s| !s.hosts.is_empty());
    sites.append(&mut beside);
    imp.sites = sites;
}

/// What the locations in `all` do at a path: those for it, or the nearest
/// above as if they were made for it.
fn at_path(
    all: &HashMap<(&str, bool), Vec<&Location>>,
    (path, exact): (&str, bool),
) -> Vec<Location> {
    let mut above = path;
    let mut found = all.get(&(path, exact));
    while found.is_none() {
        found = all.get(&(above, false));
        above = match above.rsplit_once('/') {
            Some(("", "")) | None => break,
            Some(("", _)) => "/",
            Some((above, _)) => above,
        };
    }
    let here = |l: &&Location| {
        let mut l = (*l).clone();
        if let Action::Proxy {
            rewrite: Some(Rewrite::Matched(with)),
            ..
        } = &mut l.action
            && path != l.prefix
            && let Some(rest) = path.strip_prefix(l.prefix.trim_end_matches('/'))
        {
            *with = format!("{}{rest}", with.trim_end_matches('/'));
        }
        (l.prefix, l.exact) = (path.to_owned(), exact);
        l
    };
    found.into_iter().flatten().map(here).collect()
}

/// A route of the source, before it is known which of its hosts get it.
struct Made {
    /// The id it has if that is free.
    wish: String,
    tls: bool,
    /// Which site of the source it is of.
    site: usize,
    /// All of it but id, hosts and listeners.
    route: Value,
    /// The same as [`again::route`] has it.
    does: Rc<str>,
    /// Its hosts, each with the listeners it is free on.
    on: Vec<(String, Vec<String>)>,
    /// What it answers, and with what.
    said: (String, String),
    /// The rate limit it has in the source, and where.
    bucket: Option<(String, String)>,
    /// The upstreams it leads to.
    used: Vec<String>,
}

impl Made {
    /// The route in words, after how it keeps visitors out: those that do
    /// first.
    fn told(&self) -> (u8, String) {
        const GUARDS: &[&str] = &[
            "basic_auth",
            "client_certificate",
            "forward_auth",
            "ip_allowlist",
            "ip_denylist",
        ];
        let by = if self.tls { "HTTPS" } else { "plain HTTP" };
        let (answers, with) = &self.said;
        let has = |g: &str| !self.route["middlewares"][g].is_null();
        let guards: Vec<&str> = GUARDS.iter().filter(|g| has(g)).copied().collect();
        let (rank, guards) = match self.route["action"]["status"].as_u64() {
            // (A redirect to an address has this for what it does not take.)
            Some(400..) if !has("redirect") => (0, String::new()),
            _ if !guards.is_empty() => (1, format!(" ({})", guards.join(", "))),
            Some(300..) => (2, String::new()),
            _ => (3, String::new()),
        };
        (rank, format!("{answers} by {by} -> {with}{guards}"))
    }
}

/// The first of `names`, and how many of `all` they leave out.
fn a_few(names: &[&str], all: usize) -> String {
    const SHOWN: usize = 5;
    let shown = names.len().min(SHOWN);
    let more = match all - shown {
        0 => String::new(),
        n if shown == 0 => n.to_string(),
        n => format!(" and {n} more"),
    };
    format!("{}{more}", names[..shown].join(", "))
}

/// Most names one certificate is asked for.
const MOST_NAMES: usize = 100;

fn order_one(
    doc: &mut Value,
    certified: &mut Certified,
    hosts: &[String],
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let name = format!("{}{}", again::OURS, slug(&hosts[0]));
    let name = certified.order(doc, &name, hosts, None)?;
    notes.push(format!(
        "certificate {name} (ACME) for {}",
        hosts.join(", ")
    ));
    Ok(())
}

/// Has the gateway get certificates for the names of `sites` that have
/// none.
fn certify(
    doc: &mut Value,
    certified: &mut Certified,
    mut sites: Vec<Vec<String>>,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    /// One for each name while there are no more than this, so that a name
    /// that does not lead here yet holds up no other. Of more, or of more
    /// under one domain than an authority gives in a week, each site has
    /// one, as in the source.
    const EACH: usize = 100;
    const EACH_OF_DOMAIN: usize = 20;
    // A wildcard's is one for the names below it too.
    let wild: Vec<String> = (sites.iter().flatten())
        .filter(|h| h.starts_with("*."))
        .cloned()
        .collect();
    for h in wild {
        if certified.covering(&h).is_none() {
            order_one(doc, certified, &[h], notes)?;
        }
    }
    let mut seen = HashSet::new();
    for names in &mut sites {
        names.retain(|h| certified.covering(h).is_none() && seen.insert(h.clone()));
    }
    let mut of_domain: HashMap<&str, usize> = HashMap::new();
    for h in &seen {
        let at = h.rmatch_indices('.').nth(1).map_or(0, |(at, _)| at + 1);
        *of_domain.entry(&h[at..]).or_default() += 1;
    }
    if seen.len() <= EACH && of_domain.values().all(|n| *n <= EACH_OF_DOMAIN) {
        // Those that sites are known by come first, their aliases last.
        let most = sites.iter().map(Vec::len).max().unwrap_or(0);
        for i in 0..most {
            for name in sites.iter().filter_map(|names| names.get(i)) {
                order_one(doc, certified, std::slice::from_ref(name), notes)?;
            }
        }
    } else {
        for names in sites.iter().flat_map(|names| names.chunks(MOST_NAMES)) {
            order_one(doc, certified, names, notes)?;
        }
    }
    Ok(())
}

/// Turns an import into gateway objects on top of `doc`. Ids start with
/// `import-` and are derived from names. Nothing that is there is changed:
/// a host and path that the operator's own routes serve is reported, not
/// taken, and so is a host whose routes an earlier import made and that are
/// not what the source says now (see [`again`]).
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
            .unwrap_or("default")
            .to_owned(),
    };
    let mut certified = Certified::read(doc);
    let of_the_panel = crate::domains::only_the_panels(doc).is_some();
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
    let mut pending: BTreeMap<String, (Value, Option<String>)> = BTreeMap::new();
    // Those that are there, as they are compared.
    let there: HashMap<&str, Option<String>> = (doc["upstreams"].as_array().into_iter().flatten())
        .filter_map(|u| u["id"].as_str().map(|id| (id, u)))
        .map(|(id, u)| (id, id.starts_with(again::OURS).then(|| again::upstream(u))))
        .collect();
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
        let mut up = json!({"tenant": tenant, "targets": targets});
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
        // Two names can give one slug, and neither may take the other's
        // place, nor that of one that is there. One that is there and the
        // same is used.
        let as_there = Some(again::upstream(&up));
        let id = numbered(&format!("{}{}", again::OURS, slug(&g.name)))
            .filter(|id| !pending.contains_key(id))
            .find(|id| there.get(id.as_str()).is_none_or(|have| *have == as_there))
            .unwrap_or_default();
        up["id"] = json!(id);
        let note = (!there.contains_key(id.as_str())).then(|| {
            let targets: Vec<&str> = g.targets.iter().map(|t| t.0.as_str()).collect();
            format!("upstream {id}: {}", targets.join(", "))
        });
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
        if id.starts_with(again::OURS) {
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
        let headers = r["headers"].as_array().map_or(&[][..], Vec::as_slice);
        let query = r["query"].as_array().is_some_and(|q| !q.is_empty());
        let asks = (query || !headers.is_empty()).then(|| {
            let exact = headers.iter().filter(|h| h["value"].is_string());
            (headers.len(), exact.count())
        });
        let priority = r["priority"].as_i64().unwrap_or(0);
        if r["path_regex"].is_string() || priority < 0 || asks.is_some() && priority > 0 {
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
                        asks,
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
    headers_first(&mut imp, own);
    if imp.exhausted() {
        return Err(too_much_work());
    }

    let mut made: Vec<Made> = Vec::new();
    // Hosts each (scheme, path, methods) already has from this import: the
    // gateway refuses two routes for the same request, and in the sources
    // the first match answers (Caddy's routes in order, NGINX's first
    // server of a name).
    type Asked = (
        (bool, Option<conditions::Said>),
        String,
        bool,
        Option<String>,
        Vec<String>,
    );
    let mut claimed: BTreeMap<Asked, BTreeSet<String>> = BTreeMap::new();
    for (number, site) in std::mem::take(&mut imp.sites).into_iter().enumerate() {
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
        if site.tls {
            let missing = |h: &String| {
                if https.is_empty() {
                    Some("needs a listener for HTTPS: add one, then import again")
                } else if of_the_panel {
                    Some(NEEDS_PORT_80)
                } else if certified.covering(h).is_some() || Certified::can_be_had(doc, h) {
                    None
                } else if doc["acme"].is_object() {
                    Some(
                        "a certificate for all names of a domain needs DNS validation: set up acme.dns_provider (or dns_hook) or add your own, then import again",
                    )
                } else {
                    Some(NEEDS_A_CERTIFICATE)
                }
            };
            let mut without: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            hosts.retain(|h| match missing(h) {
                Some(why) => {
                    without.entry(why).or_default().push(h.clone());
                    false
                }
                None => true,
            });
            for (why, names) in without {
                let what = format!("HTTPS for {}", names.join(", "));
                imp.skip(site.at.clone(), what, why);
            }
        }
        if hosts.is_empty() {
            continue;
        }
        let on = if site.tls { &https } else { &http };
        let with = (site.forwarded.as_ref()).map(|said| format!(" (with {said})"));
        let with = with.unwrap_or_default();
        let asks = site.forwarded.as_ref().map(conditions::Said::asks);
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
                        Some(Rewrite::Matched(w)) if loc.exact => {
                            a["rewrite"] = json!({"type": "replace", "path": w})
                        }
                        Some(Rewrite::Matched(w)) if *w != loc.prefix => {
                            a["rewrite"] = json!({"type": "replace_prefix", "with": w});
                        }
                        Some(Rewrite::Whole(w)) => {
                            a["rewrite"] = json!({"type": "replace", "path": w})
                        }
                        Some(Rewrite::Found { regex, with }) => {
                            a["rewrite"] =
                                json!({"type": "replace_regex", "regex": regex, "with": with});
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
                        .find(|o| {
                            let behind = asks.is_some_and(|asks| o.is_behind(asks));
                            o.serves(&loc.methods) || behind && loc.lets_in()
                        })
                };
                if let Some((l, o)) = on.iter().find_map(|l| Some((l, owner(l)?))) {
                    let reason = match o.asks {
                        None => format!(
                            "already served by route {} (listener {l}); change that route by hand",
                            o.route
                        ),
                        Some(_) => format!(
                            "it would take requests from route {} of your own, which asks for something else at this path: add it by hand, with a priority that fits them",
                            o.route
                        ),
                    };
                    let what = format!("{h} {}{with}", loc.prefix);
                    imp.skip(loc.at.clone(), what, &reason);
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
                    (site.tls, site.forwarded.clone()),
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
            let base = match (&site.forwarded, site.tls) {
                (None, true) => base,
                (None, false) => format!("{base}-http"),
                (Some(_), true) => format!("{base}-forwarded"),
                (Some(_), false) => format!("{base}-http-forwarded"),
            };
            let mut used = Vec::new();
            let mut route = json!({"tenant": tenant, "action": action});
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
            if let Some(said) = &site.forwarded {
                let one = |h: &conditions::Header| {
                    let (kind, asked) = match &h.has {
                        conditions::Has::Text(text) if text.is_empty() => ("regex", "^$"),
                        conditions::Has::Text(text) => ("value", text.as_str()),
                        conditions::Has::Like(x) => ("regex", x.as_str()),
                        conditions::Has::Other => ("regex", conditions::ANY),
                    };
                    json!({"name": h.name, kind: asked, "joined": true})
                };
                route["headers"] = said.headers.iter().map(one).collect();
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
                    used.push(up.clone());
                }
            }
            let mut bucket = None;
            if !mw.is_empty() && !matches!(loc.action, Action::RedirectHttps(_)) {
                route["middlewares"] = Value::Object(mw);
                bucket = (loc.mw.rate_limit.as_ref()).map(|rl| (rl.bucket.clone(), loc.at.clone()));
            }
            if let Some(most) = loc.mw.max_body
                && !matches!(loc.action, Action::RedirectHttps(_))
            {
                route["limits"] = json!({ "max_request_body_bytes": most });
            }
            let exact = if loc.exact { " (exact)" } else { "" };
            let answers = format!("{}{exact}{with}", loc.prefix);
            used.extend(route["action"]["upstream"].as_str().map(str::to_owned));
            let on = (loc_hosts.into_iter())
                .map(|h| {
                    let on = free.remove(&h).unwrap_or_default();
                    (h, on)
                })
                .collect();
            made.push(Made {
                wish: base,
                tls: site.tls,
                site: number,
                does: again::route(&route),
                route,
                on,
                said: (answers, describe(&loc.action, &upstream_of)),
                bucket,
                used,
            });
        }
    }

    // Who types a name comes by plain HTTP. One that is served by HTTPS
    // alone leads there: in the source that is often done for all names at
    // once, by a default server or a setting of the entry point.
    let plain: HashSet<&str> = (made.iter().filter(|m| !m.tls))
        .flat_map(|m| m.on.iter().map(|(h, _)| h.as_str()))
        .collect();
    let answers = |h: &str| {
        let all = h.split_once('.').map(|(_, parent)| format!("*.{parent}"));
        let mut names = [Some(h), all.as_deref(), Some("*")].into_iter().flatten();
        names.any(|n| own(n, false) || plain.contains(n))
    };
    let mut led: HashSet<&str> = HashSet::new();
    let mut to_https = Vec::new();
    for m in made.iter().filter(|m| m.tls) {
        let hosts: Vec<&str> = (m.on.iter().map(|(h, _)| h.as_str()))
            .filter(|h| !imp.https_alone.contains(*h) && !answers(h) && led.insert(h))
            .collect();
        let Some(first) = hosts.first() else { continue };
        let action = Action::RedirectHttps(308);
        let route = json!({"tenant": tenant, "action": {"type": "redirect_https", "status": 308}});
        to_https.push(Made {
            wish: format!("{}{}-http", again::OURS, slug(first)),
            tls: false,
            site: m.site,
            does: again::route(&route),
            route,
            on: (hosts.iter().map(|h| ((*h).to_owned(), http.clone()))).collect(),
            said: ("/".into(), describe(&action, &upstream_of)),
            bucket: None,
            used: Vec::new(),
        });
    }
    made.append(&mut to_https);

    // What an earlier import left of a host stays as it is.
    let mut does: BTreeMap<&str, again::Does<'_>> = BTreeMap::new();
    for m in &made {
        for (h, _) in &m.on {
            does.entry(h).or_default()[usize::from(m.tls)].insert(&m.does);
        }
    }
    let earlier = again::Earlier::read(doc, &https);
    let fates: BTreeMap<String, again::Fate> = (does.into_iter())
        .map(|(h, does)| (h.to_owned(), earlier.fate(h, &does)))
        .collect();
    // What the source has for the hosts that keep what they have, and they
    // have not.
    let mut lacking: HashMap<&str, BTreeSet<(u8, String)>> = HashMap::new();
    for m in &made {
        for (h, _) in &m.on {
            if matches!(fates.get(h), Some(again::Fate::Keeps(_)))
                && !earlier.has(h, m.tls, &m.does)
            {
                lacking.entry(h).or_default().insert(m.told());
            }
        }
    }
    let mut kept: BTreeMap<(String, Cow<'_, str>), Vec<&str>> = BTreeMap::new();
    let mut unchanged: Vec<&str> = Vec::new();
    for (h, fate) in &fates {
        let (ids, why) = match fate {
            again::Fate::Keeps(ids) => {
                const TOLD: usize = 3;
                let mut why = "an earlier import made these routes, and they or where they lead are not as the source has them now: they stay, and no others are added beside them. To take the source's, delete them and import again".to_owned();
                if let Some(all) = lacking.get(h.as_str()) {
                    let first: Vec<&str> = all.iter().take(TOLD).map(|(_, s)| &**s).collect();
                    let more = match all.len().saturating_sub(TOLD) {
                        0 => String::new(),
                        n => format!("; and {n} more"),
                    };
                    why += &format!(". The source has: {}{more}", first.join("; "));
                }
                (ids, why.into())
            }
            again::Fate::Lacks(ids) => (
                ids,
                "an earlier import made these routes, and the host has none for plain HTTP. You may have deleted it, so it is not added. To have it, delete these routes and import again".into(),
            ),
            again::Fate::Adds([true, true]) => continue,
            again::Fate::Adds(_) => {
                unchanged.push(h);
                continue;
            }
        };
        kept.entry((ids.join(", "), why)).or_default().push(h);
    }
    for ((ids, why), hosts) in &kept {
        imp.skip(format!("route(s) {ids}"), hosts.join(", "), why);
    }

    let mut ids: HashSet<String> = (doc["routes"].as_array().into_iter().flatten())
        .filter_map(|r| r["id"].as_str().map(str::to_owned))
        .collect();
    let mut numbers: HashMap<String, u32> = HashMap::new();
    // Routes per source rate-limit bucket.
    let mut buckets: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut used = BTreeSet::new();
    let mut certs: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut fresh: BTreeSet<String> = BTreeSet::new();
    let mut routes = 0usize;
    for m in made {
        // One route per set of listeners; nearly always one.
        let mut parts: BTreeMap<&[String], Vec<&String>> = BTreeMap::new();
        let mut hosts = Vec::new();
        for (h, on) in &m.on {
            if let Some(again::Fate::Adds(added)) = fates.get(h)
                && added[usize::from(m.tls)]
            {
                parts.entry(on).or_default().push(h);
                hosts.push(h.as_str());
            }
        }
        if hosts.is_empty() {
            continue;
        }
        fresh.extend(hosts.iter().map(|h| (*h).to_owned()));
        let scheme = if m.tls { "https" } else { "http" };
        let (answers, with) = &m.said;
        notes.push(format!(
            "{scheme}://{}{answers} → {with}",
            hosts.join(" | ")
        ));
        for (on, hosts) in parts {
            let n = numbers.entry(m.wish.clone()).or_insert(1);
            let id = loop {
                let id = match *n {
                    1 => m.wish.clone(),
                    // Their order counts, and ids are compared as text.
                    n if m.route["headers"].is_array() => format!("{}-{n:03}", m.wish),
                    n => format!("{}-{n}", m.wish),
                };
                *n += 1;
                if ids.insert(id.clone()) {
                    break id;
                }
            };
            let mut part = m.route.clone();
            part["id"] = json!(id);
            part["listeners"] = json!(on);
            part["hosts"] = json!(hosts);
            add(&mut out, "routes", part);
            routes += 1;
        }
        if m.tls {
            let site = certs.entry(m.site).or_default();
            site.extend(hosts.into_iter().map(str::to_owned));
        }
        if let Some((bucket, at)) = m.bucket {
            buckets.entry(bucket).or_insert((at, 0)).1 += 1;
        }
        used.extend(m.used);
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
    let by_group = upstream_of.iter().filter_map(|(group, id)| {
        let (item, _) = pending.get(id)?;
        Some((group.as_str(), (id.as_str(), item)))
    });
    let added = streams::add(&mut out, &mut imp, &tenant, &by_group.collect(), &certified);
    routes += added.routes;
    used.extend(added.used);
    notes.extend(added.notes);
    let mut new = Vec::new();
    for id in &used {
        if let Some((up, Some(note))) = pending.remove(id) {
            add(&mut out, "upstreams", up);
            new.push(note);
        }
    }
    let upstreams = new.len();
    new.append(&mut notes);
    let mut notes = new;
    let certs = certs.into_values().chain(added.certificates).collect();
    certify(&mut out, &mut certified, certs, &mut notes)?;
    let there = unchanged.len() + added.there;
    if there > 0 {
        let names = a_few(&unchanged, there);
        notes.push(format!("already there from an earlier import: {names}"));
    }
    // A host with routes of its own leaves the one for all of a domain.
    let everywhere: Vec<String> = http.iter().chain(&https).cloned().collect();
    for wide in Wide::all(doc, &everywhere) {
        let left: Vec<&str> = (fresh.iter())
            .filter(|h| wide.over(h).is_some())
            .map(String::as_str)
            .collect();
        if !left.is_empty() {
            notes.push(format!(
                "not under the rules of route {} any more ({}): {}. Set them on the new routes too if they need them",
                wide.id,
                wide.rules,
                a_few(&left, left.len())
            ));
        }
    }
    let skipped: Vec<Value> = imp
        .skipped
        .iter()
        .map(|s| json!({"at": s.at, "what": s.what, "reason": s.reason, "harmless": s.harmless}))
        .collect();
    if routes == 0 && there == 0 && kept.is_empty() && added.kept == 0 {
        let first = imp
            .skipped
            .iter()
            .find(|s| !s.harmless)
            .map(|s| format!(": {} ({})", s.what, s.reason))
            .unwrap_or_default();
        return Err(format!("nothing in it could be converted{first}"));
    }
    for n in &mut notes {
        *n = ployrix_gateway_config::hide_passwords(n).into_owned();
    }
    Ok(Plan {
        document: out,
        notes,
        report: json!({"routes": routes, "upstreams": upstreams, "not_converted": skipped}),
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

/// How long this thread has worked. Unlike the clock it says nothing about
/// what else the computer does, so a busy one fails no test.
#[cfg(test)]
fn worked() -> std::time::Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    std::time::Duration::from_secs(t.tv_sec.unsigned_abs())
        + std::time::Duration::from_nanos(t.tv_nsec.unsigned_abs())
}

/// The routes of an import into an empty gateway.
#[cfg(test)]
fn planned(source: Source, text: &str) -> Vec<Value> {
    let doc = json!({"version": 1, "listeners": [
        {"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]});
    planned_on(&doc, source, text)
}

/// The same into one with HTTPS, for visitors who come by `scheme`.
#[cfg(test)]
fn planned_for(scheme: &str, source: Source, text: &str) -> Vec<Value> {
    let doc = json!({"version": 1, "listeners": [
        {"name": "http", "address": "0.0.0.0:80", "protocol": "http"},
        {"name": "https", "address": "0.0.0.0:443", "protocol": "https"}],
        "acme": {"directory_url": "https://ca.test/directory", "agree_to_terms": true,
                 "storage_dir": "/var/lib/x",
                 "certificates": [{"name": "own", "hosts": ["own.test"]}]}});
    let mut routes = planned_on(&doc, source, text);
    routes.retain(|r| r["listeners"] == json!([scheme]));
    routes
}

#[cfg(test)]
fn planned_on(doc: &Value, source: Source, text: &str) -> Vec<Value> {
    let request = Request {
        acme: None,
        source,
        text: text.to_owned(),
        tenant: Some("t".into()),
    };
    let plan = plan(doc, &request).expect("plan");
    let config: ployrix_gateway_config::GatewayConfig =
        serde_json::from_value(plan.document.clone()).expect("document");
    let problems = config.validate();
    assert!(problems.is_ok(), "{problems:?}");
    let routes = plan.document["routes"].as_array().cloned();
    routes.unwrap_or_default()
}

/// What an import does with a request: `open`, `ask` or the status.
#[cfg(test)]
fn answer(source: Source, text: &str, host: &str, path: &str) -> String {
    answer_to(&planned(source, text), host, path, &[])
}

/// The same for one that comes with the header lines `sent`. Routes are
/// looked at in the gateway's order (`Router::finish`).
#[cfg(test)]
fn answer_to(routes: &[Value], host: &str, path: &str, sent: &[(&str, &str)]) -> String {
    let expression = |r: &Value| {
        let x = r["path_regex"].as_str()?;
        Some(ployrix_gateway_config::path_regex::PathRegex::new(x).expect(x))
    };
    let has = |h: &Value| {
        let own = sent.iter().filter(|(n, _)| h["name"] == *n);
        let mut lines: Vec<String> = own.map(|(_, v)| (*v).to_owned()).collect();
        if h["joined"] == true && !lines.is_empty() {
            lines = vec![lines.join(", ")];
        }
        let like = h["regex"]
            .as_str()
            .map(|x| ployrix_gateway_config::path_regex::PathRegex::for_value(x).expect(x));
        lines.iter().any(|v| match &like {
            Some(x) => x.is_value(v.as_bytes()),
            None => h["value"] == **v,
        })
    };
    let mut routes: Vec<_> = routes.iter().collect();
    routes.sort_by_key(|r| {
        let x = expression(r);
        let prefix = r["path_prefix"].as_str().unwrap_or("/").len();
        let headers = r["headers"].as_array().map_or(&[][..], Vec::as_slice);
        let first = std::cmp::Reverse((
            r["priority"].as_i64().unwrap_or(0),
            r["path_exact"] == true,
            prefix.max(x.as_ref().map_or(0, |x| x.closeness())),
            x.map_or(0, |x| x.pattern().len()),
            r["methods"].is_array(),
            headers.len(),
            headers.iter().filter(|h| h["value"].is_string()).count(),
        ));
        (first, r["id"].as_str().unwrap_or_default())
    });
    let serves = |r: &Value, host: &str| {
        let prefix = r["path_prefix"].as_str().unwrap_or("/");
        r["hosts"]
            .as_array()
            .is_some_and(|h| h.contains(&json!(host)))
            && (r["headers"].as_array().into_iter().flatten()).all(has)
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
            forwarded: None,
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
    fn body_limits_come_along() {
        let limits = |source: Source, text: &str| -> Vec<(String, Option<u64>)> {
            planned(source, text)
                .iter()
                .map(|r| {
                    let path = r["path_prefix"].as_str().unwrap_or("/").to_owned();
                    let most = r["limits"]["max_request_body_bytes"].as_u64();
                    (path, most)
                })
                .collect()
        };
        let has = |got: &[(String, Option<u64>)], path: &str, most: Option<u64>| {
            assert!(got.contains(&(path.to_owned(), most)), "{path}: {got:?}");
        };
        // A location has the server's unless it says its own; 0 is no limit.
        let got = limits(
            Source::Nginx,
            "server { listen 80; server_name a.test; client_max_body_size 8M;
                   location / { proxy_pass http://127.0.0.1:1; }
                   location /up { client_max_body_size 2g; proxy_pass http://127.0.0.1:1; }
                   location /any { client_max_body_size 0; proxy_pass http://127.0.0.1:1; } }",
        );
        has(&got, "/", Some(8 << 20));
        has(&got, "/up", Some(2 << 30));
        has(&got, "/any", Some(1 << 40));
        let none = "server { listen 80; server_name a.test; client_max_body_size 8x;
                   location / { proxy_pass http://127.0.0.1:1; } }";
        has(&limits(Source::Nginx, none), "/", None);

        // Of two on one router the smaller holds, as both are asked there.
        let doc = json!({"http": {
                "routers": {"r": {"rule": "Host(`a.test`)", "entryPoints": ["web"], "service": "s",
                                  "middlewares": ["big", "small", "none", "web"]}},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:1"}]}}},
                "middlewares": {
                    "big": {"buffering": {"maxRequestBodyBytes": 5000}},
                    "small": {"buffering": {"maxRequestBodyBytes": "700", "memRequestBodyBytes": 10}},
                    "none": {"buffering": {"maxRequestBodyBytes": 0}},
                    "web": {"grpcWeb": {"allowOrigins": ["*"]}}}}});
        has(&limits(Source::Traefik, &doc.to_string()), "/", Some(700));

        // One for some paths only, and one around them.
        let doc = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
        {"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
            {"handle": [{"handler": "request_body", "max_size": 9000}]},
            {"match": [{"path": ["/up/*"]}], "handle": [
                {"handler": "request_body", "max_size": 100},
                {"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:1"}]}]},
            {"handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:1"}]}]}
        ]}]}]}}}}});
        let got = limits(Source::Caddy, &doc.to_string());
        has(&got, "/up", Some(100));
        has(&got, "/", Some(9000));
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
        assert!(report.contains("needs a listener for HTTPS"), "{report}");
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

    /// What a source has for HTTPS only is not there without it.
    #[test]
    fn what_nginx_serves_by_https_only_is_not_served_plainly() {
        let app = "location / { proxy_pass http://10.0.0.1:80; }";
        let away = "return 301 https://$host$request_uri;";
        let of = |text: &str, sent: &[(&str, &str)]| {
            ["http", "https"]
                .map(|s| answer_to(&planned_for(s, Source::Nginx, text), "s.test", "/x", sent))
        };
        for (lines, http, https) in [
            ("listen 80; listen 443 ssl;", "open", "open"),
            ("listen 443 ssl;", "away", "open"),
            ("listen 443 quic reuseport; listen 443 ssl;", "away", "open"),
            ("listen 443; ssl on;", "away", "open"),
            ("listen 443 ssl; ssl off;", "away", "open"),
            ("ssl on;", "away", "open"),
            ("", "open", "none"),
            ("listen 80; listen 443; ssl off;", "open", "none"),
            // Another server makes it speak TLS.
            (
                "listen 443; } server { listen *:443 ssl; server_name t.test;",
                "away",
                "open",
            ),
            (
                "listen 0.0.0.0:443; } server { listen 443; ssl on; server_name t.test;",
                "away",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; if ($scheme = http) { AWAY }",
                "away",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; if ($https = \"\") { AWAY }",
                "away",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; if ($server_port != 443) { AWAY }",
                "away",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; if ($ssl_protocol = \"\") { AWAY }",
                "away",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; if ($scheme != https) { return 403; }",
                "403",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; if ($unknown) { AWAY }",
                "away",
                "open",
            ),
            (
                "listen 80; listen 443 ssl; ssl_reject_handshake on;",
                "open",
                "403",
            ),
        ] {
            let text =
                format!("server {{ server_name s.test; {app} {lines} }}").replace("AWAY", away);
            assert_eq!(of(&text, &[]), [http, https], "{text}");
        }
        for (level, server, both) in [
            ("ssl on;", "listen 443;", ["away", "open"]),
            ("ssl on;", "listen 80; ssl off;", ["open", "none"]),
            (
                "ssl_reject_handshake on;",
                "listen 443 ssl;",
                ["away", "403"],
            ),
            (
                "ssl_reject_handshake on;",
                "listen 443 ssl; ssl_reject_handshake off;",
                ["away", "open"],
            ),
        ] {
            let text =
                format!("http {{ {level} server {{ server_name s.test; {server} {app} }} }}");
            assert_eq!(of(&text, &[]), both, "{text}");
        }
        // On the machine itself by HTTP, from everywhere by HTTPS.
        let text =
            format!("server {{ server_name s.test; listen 127.0.0.1:80; listen 443 ssl; {app} }}");
        let lists = ["http", "https"].map(|s| {
            let routes = planned_for(s, Source::Nginx, &text);
            routes[0]["middlewares"]["ip_allowlist"].is_array()
        });
        assert_eq!(lists, [true, false]);
        // As certbot writes it.
        let text = format!(
            "server {{ server_name s.test www.s.test; {app} listen 443 ssl; }}
             server {{ if ($host = www.s.test) {{ {away} }} if ($host = s.test) {{ {away} }}
               listen 80; server_name s.test www.s.test; return 404; }}"
        );
        assert_eq!(of(&text, &[]), ["away", "open"]);
        // HTTPS ends at a proxy in front.
        let https: &[_] = &[("x-forwarded-proto", "https")];
        let http: &[_] = &[("x-forwarded-proto", "http")];
        for (condition, direct, by_https, by_http) in [
            ("!= https) { AWAY }", "away", "open", "away"),
            ("= http) { AWAY }", "open", "open", "away"),
            // Longer paths are no way around it.
            (
                "= https) { return 403; } location /x { APP }",
                "open",
                "403",
                "open",
            ),
            (
                "= \"\") { return 403; } location /x { APP }",
                "403",
                "open",
                "open",
            ),
        ] {
            let text = format!(
                "server {{ server_name s.test; listen 80; if ($http_x_forwarded_proto {condition} {app} }}"
            )
            .replace("AWAY", away)
            .replace("APP", "proxy_pass http://10.0.0.1:80;");
            let got = [&[], https, http].map(|h| of(&text, h)[0].clone());
            assert_eq!(got, [direct, by_https, by_http], "{text}");
        }
    }

    /// What an NGINX server with `lines` and an application does with a
    /// request that has the header lines `sent`: by HTTP, and by HTTPS.
    fn by_each(top: &str, lines: &str, sent: &[(&str, &str)]) -> [String; 2] {
        let lines = lines.replace("AWAY", "return 301 https://$host$request_uri;");
        let text = format!(
            "{top} server {{ server_name s.test; listen 80; listen 443 ssl; {lines}
               location / {{ proxy_pass http://10.0.0.1:80; }} }}"
        );
        ["http", "https"]
            .map(|s| answer_to(&planned_for(s, Source::Nginx, &text), "s.test", "/x", sent))
    }

    /// A proxy in front may speak HTTPS to NGINX whatever its visitors
    /// speak: what it says of them counts there too.
    #[test]
    fn what_a_proxy_says_of_its_visitors_counts_by_https_too() {
        let same = |of: [&'static str; 4]| [of, of];
        for (condition, each) in [
            ("= http) { AWAY }", same(["open", "open", "away", "open"])),
            (
                "= http) { return 403; }",
                same(["open", "open", "403", "open"]),
            ),
            (
                "!= https) { return 403; }",
                same(["403", "open", "403", "403"]),
            ),
            // By HTTPS without a proxy it would never end.
            (
                "!= https) { AWAY }",
                [
                    ["away", "open", "away", "away"],
                    ["open", "open", "away", "open"],
                ],
            ),
        ] {
            let lines = format!("if ($http_x_forwarded_proto {condition}");
            let got = ["", "https", "http", "ws"].map(|v| {
                let sent = [("x-forwarded-proto", v)];
                by_each("", &lines, if v.is_empty() { &[] } else { &sent })
            });
            for (n, scheme) in ["http", "https"].iter().enumerate() {
                let got = [0, 1, 2, 3].map(|v| got[v][n].as_str());
                assert_eq!(got, each[n], "{lines} by {scheme}");
            }
        }
        let port = "if ($http_x_forwarded_port = 80) { return 403; }";
        for (sent, wanted) in [("80", "403"), ("443", "open"), ("8443", "open")] {
            let got = by_each("", port, &[("x-forwarded-port", sent)]);
            assert_eq!(got, [wanted, wanted], "{sent}");
        }
    }

    /// The usual way to leave out the health checks of a load balancer: who
    /// comes to it by HTTPS has nothing of it.
    #[test]
    fn an_exception_for_health_checks_closes_nothing() {
        let lines = "set $go 0; if ($http_x_forwarded_proto != 'https') { set $go 1; }
                     if ($request_uri = '/health') { set $go 0; }
                     if ($http_user_agent ~* 'ELB-HealthChecker') { set $go 0; }
                     if ($go = 1) { rewrite ^ https://$host$request_uri? permanent; }";
        let proto = |v| [("x-forwarded-proto", v)];
        assert_eq!(by_each("", lines, &proto("https")), ["open", "open"]);
        assert_eq!(by_each("", lines, &proto("http"))[0], "away");
        assert_eq!(by_each("", lines, &[])[0], "away");
        // One that adds a letter to the variable instead.
        let lines = "set $go ''; if ($scheme = http) { set $go H; }
                     if ($request_uri = /test) { set $go \"${go}T\"; }
                     if ($http_x_forwarded_proto = https) { set $go \"${go}S\"; }
                     if ($go = H) { rewrite ^ https://$host$request_uri? permanent; }";
        assert_eq!(by_each("", lines, &proto("https")), ["open", "open"]);
        assert_eq!(by_each("", lines, &proto("http")), ["away", "open"]);
        assert_eq!(by_each("", lines, &[]), ["away", "open"]);
    }

    /// Of a header the source asks about, every value has the answer it has
    /// there, or is refused.
    #[test]
    fn other_words_of_a_proxy_are_not_served_what_the_source_refuses() {
        let port = "x-forwarded-port";
        let proto = "x-forwarded-proto";
        let map = "map $http_x_forwarded_proto $go { default 0; https 1; '' 1; }";
        for (top, lines, header, each) in [
            (
                "",
                "if ($http_x_forwarded_port = 8443) { return 403; }",
                port,
                [("8443", "403"), ("443", "open"), ("8080", "open")],
            ),
            (
                "",
                "if ($http_x_forwarded_proto ~ ws) { return 403; }",
                proto,
                [("ws", "403"), ("wss", "403"), ("https", "open")],
            ),
            (
                map,
                "if ($go = 0) { return 403; }",
                proto,
                [("HTTP", "403"), ("ws", "403"), ("https", "open")],
            ),
            (
                map,
                "if ($go = 0) { AWAY }",
                proto,
                [("http", "away"), ("ws", "away"), ("https", "open")],
            ),
        ] {
            assert_eq!(by_each(top, lines, &[]), ["open", "open"], "{lines}");
            for (value, wanted) in each {
                let [http, https] = by_each(top, lines, &[(header, value)]);
                assert_eq!(http, wanted, "{lines}: {value}");
                // Who has HTTPS already is sent there for plain HTTP only.
                let wanted = if value == "ws" && wanted == "away" {
                    "open"
                } else {
                    wanted
                };
                assert_eq!(https, wanted, "{lines}: {value} by HTTPS");
            }
        }
    }

    /// What a header says that is not known here cannot be followed: the
    /// report names what is left out for it.
    #[test]
    fn a_header_that_is_not_known_is_named_where_a_redirect_is_left_out() {
        let map = "map $http_x_edge_tls $plain { default 1; yes 0; }";
        for (top, lines, named) in [
            ("", "if ($http_fastly_ssl != 1) { AWAY }", true),
            (map, "if ($plain) { AWAY }", true),
            (
                "",
                "set $go 0; if ($http_fastly_ssl = '') { set $go 1; } if ($go = 1) { AWAY }",
                true,
            ),
            (
                "",
                "set $go 0; if ($scheme = http) { set $go 1; } if ($request_uri ~ ^/x) { set $go 0; }
                 if ($http_user_agent ~ x) { gzip on; } if ($go = 1) { AWAY }",
                false,
            ),
        ] {
            assert_eq!(by_each(top, lines, &[]), ["away", "open"], "{lines}");
            let away = "return 301 https://$host$request_uri;";
            let text = format!(
                "{top} server {{ server_name s.test; listen 443 ssl; {}
                   location / {{ proxy_pass http://10.0.0.1:80; }} }}",
                lines.replace("AWAY", away)
            );
            let said = imported(&with_https(), &text).report["not_converted"].to_string();
            assert_eq!(said.contains("let that proxy send them"), named, "{lines}: {said}");
        }
    }

    /// Two headers of a proxy count together.
    #[test]
    fn headers_that_contradict_each_other_are_read_together() {
        let lines = "if ($http_x_forwarded_proto != https) { return 403; }
                     if ($http_x_forwarded_port = 80) { return 403; }";
        let (proto, port) = ("x-forwarded-proto", "x-forwarded-port");
        for (sent, wanted) in [
            (vec![], "403"),
            (vec![(proto, "https")], "open"),
            (vec![(proto, "https"), (port, "443")], "open"),
            (vec![(proto, "https"), (port, "8443")], "open"),
            (vec![(proto, "https"), (port, "80")], "403"),
            (vec![(proto, "http"), (port, "443")], "403"),
            (vec![(port, "443")], "403"),
        ] {
            assert_eq!(by_each("", lines, &sent), [wanted, wanted], "{sent:?}");
        }
    }

    /// NGINX reads several lines of a header as one value. A proxy that adds
    /// its own to what the visitor sent does not make that one count.
    #[test]
    fn several_lines_of_a_header_are_one_value() {
        let proto = |v| ("x-forwarded-proto", v);
        let refused = "if ($http_x_forwarded_proto != https) { return 403; }";
        let sent_away = "if ($http_x_forwarded_proto != https) { AWAY }";
        let only_plain = "if ($http_x_forwarded_proto = http) { return 403; }";
        for (lines, sent, wanted) in [
            (refused, vec![proto("https")], "open"),
            (refused, vec![proto("https"), proto("http")], "403"),
            (refused, vec![proto("http"), proto("https")], "403"),
            (sent_away, vec![proto("https")], "open"),
            (sent_away, vec![proto("https"), proto("http")], "away"),
            (only_plain, vec![proto("http")], "403"),
            (only_plain, vec![proto("http"), proto("http")], "open"),
        ] {
            assert_eq!(by_each("", lines, &sent)[0], wanted, "{lines}: {sent:?}");
        }
    }

    /// What a condition looks for by an expression is found or not in each
    /// value, also in one that no condition spells out.
    #[test]
    fn expressions_are_looked_for_in_what_a_proxy_says() {
        let proto = |v| ("x-forwarded-proto", v);
        let (http, https) = (proto("http"), proto("https"));
        let port = ("x-forwarded-port", "443");
        let visitor = |v| [("cf-visitor", v)];
        let plain = "if ($http_x_forwarded_proto ~ \"^http(,|$)\") { AWAY }";
        let several = "if ($http_x_forwarded_proto ~ ^http,) { AWAY }";
        let any_case = "if ($http_x_forwarded_proto ~* ^http$) { AWAY }";
        let not_https = "if ($http_x_forwarded_proto !~ https) { AWAY }";
        let refused = "if ($http_x_forwarded_proto !~ https) { return 403; }";
        let scheme = "if ($http_cf_visitor ~ '\"scheme\":\"http\"') { AWAY }";
        let two = "if ($http_x_forwarded_proto ~ ^http,) { AWAY }
                   if ($http_x_forwarded_proto ~* ^ws) { return 403; }";
        let none = "if ($http_x_forwarded_proto ~ ^$) { AWAY }
                    if ($http_x_forwarded_port = 1) { return 403; }";
        let handed_on = "set $p $http_x_forwarded_proto; if ($p ~ ^http,) { return 403; }";
        for (lines, sent, wanted) in [
            (plain, &[proto("http,https")][..], "away"),
            (plain, &[http, https], "away"),
            (plain, &[proto("https,http")], "open"),
            (plain, &[https, http], "open"),
            (several, &[proto("http,https")], "away"),
            (several, &[http, https], "away"),
            (several, &[http], "open"),
            (any_case, &[proto("HTTP")], "away"),
            (any_case, &[proto("HTTPS")], "open"),
            (scheme, &visitor(r#"{"scheme":"http","x":1}"#), "away"),
            (scheme, &visitor(r#"{"scheme":"https","x":1}"#), "open"),
            // Whoever has HTTPS is not sent there again.
            (not_https, &[proto("https,http")], "open"),
            (not_https, &[proto("https,https")], "open"),
            (not_https, &[https, https], "open"),
            (not_https, &[http], "away"),
            (refused, &[proto("https,http")], "open"),
            (refused, &[http, https], "open"),
            (refused, &[proto("ws")], "403"),
            (refused, &[], "403"),
            // Of two expressions the first may be found with the second.
            (two, &[proto("http,ws")], "away"),
            (two, &[proto("WSS")], "403"),
            (two, &[proto("https,http")], "open"),
            (none, &[proto("ws"), port], "open"),
            (handed_on, &[proto("http,https")], "403"),
            (handed_on, &[proto("https,http")], "open"),
        ] {
            let got = by_each("", lines, sent);
            assert_eq!(got, [wanted, wanted], "{lines}: {sent:?}");
        }
        // Texts of a map are found in letters of either case, and before any
        // expression.
        let map = "map $http_x_forwarded_proto $go { default 0; ~^http 2; http 1; ~*^ws 1; }";
        for (sent, wanted) in [
            ("HTTP", "403"),
            ("http", "403"),
            ("Wss", "403"),
            ("http,ws", "open"),
            ("https", "open"),
        ] {
            let got = by_each(map, "if ($go = 1) { return 403; }", &[proto(sent)]);
            assert_eq!(got, [wanted, wanted], "{sent}");
        }
    }

    /// NGINX looks for no expression of a `map` in an empty text, but an
    /// `if` does.
    #[test]
    fn a_map_finds_no_expression_in_nothing() {
        let map = |line: &str| format!("map $http_x_forwarded_proto $ok {{ {line} default 0; }}");
        let refused = "if ($ok = 0) { return 403; }";
        let found = "if ($http_x_forwarded_proto !~ \"^(https)?$\") { return 403; }";
        let bare = "if ($http_x_forwarded_proto !~ \"^(https)?$\") { return 403; }
                    if ($http_x_forwarded_proto = '') { return 404; }";
        for (top, lines, [none, empty, https, http]) in [
            ("~^(https)?$ 1;", refused, ["403", "403", "open", "403"]),
            ("~^$ 1;", refused, ["403", "403", "403", "403"]),
            ("'' 1;", refused, ["open", "open", "403", "403"]),
            ("", found, ["open", "open", "open", "403"]),
            ("", bare, ["404", "404", "open", "403"]),
        ] {
            let top = map(top);
            for (sent, wanted) in [
                (None, none),
                (Some(""), empty),
                (Some("https"), https),
                (Some("http"), http),
            ] {
                let sent: Vec<_> = sent.map(|v| ("x-forwarded-proto", v)).into_iter().collect();
                let got = by_each(&top, lines, &sent);
                assert_eq!(got, [wanted, wanted], "{top} {lines}: {sent:?}");
            }
        }
    }

    /// Of an expression that cannot be looked for, or of one behind others,
    /// it is not known who is meant: the report says what is done instead,
    /// also where that is what others get.
    #[test]
    fn what_is_not_known_of_a_header_is_named() {
        let sent_there = "all of them are sent there but those of whom a proxy in front says that they came by HTTPS";
        let closed = "conditions are not converted and this one may refuse clients";
        for (lines, at, named, reason) in [
            (
                "if ($http_x_forwarded_proto !~ \"^https(?!x)\") { AWAY }",
                "line 1",
                "$http_x_forwarded_proto !~",
                sent_there,
            ),
            (
                "if ($http_x_forwarded_port !~ ^8?443$) { AWAY }
                 if ($http_x_forwarded_port !~ 443) { AWAY }",
                "line 2",
                "$http_x_forwarded_port !~",
                sent_there,
            ),
            (
                "if ($http_x_forwarded_proto ~ a) { set $a 1; }
                 if ($http_x_forwarded_proto ~ b) { return 403; }",
                "line 2",
                "$http_x_forwarded_proto ~",
                closed,
            ),
        ] {
            let text = format!(
                "server {{ server_name s.test; listen 80; {}
                   location / {{ proxy_pass http://10.0.0.1:80; }} }}",
                lines.replace("AWAY", "return 301 https://$host$request_uri;")
            );
            let report = imported(&base(), &text).report["not_converted"].clone();
            let says = |n: &Value| {
                let has = |key: &str, text: &str| n[key].as_str().is_some_and(|t| t.contains(text));
                has("at", at) && has("what", named) && has("reason", reason)
            };
            let all = report.as_array().expect("a list");
            assert!(all.iter().any(says), "{lines}: {report}");
        }
        // One whose proxy says https would be sent there without end.
        let unknown = "if ($http_x_forwarded_proto !~ \"^https(?!x)\") { AWAY }";
        let of = |v| by_each("", unknown, &[("x-forwarded-proto", v)]);
        assert_eq!(of("https"), ["open", "open"]);
        assert_eq!(of("http"), ["away", "away"]);
        assert_eq!(by_each("", unknown, &[]), ["away", "open"]);
    }

    /// Without the header of a proxy a variable may fall back to how the
    /// visitor came to this server: whoever comes by HTTPS is served.
    #[test]
    fn a_variable_that_falls_back_to_the_scheme_closes_nothing() {
        let map = "map $http_x_forwarded_proto $proto {
                       default $http_x_forwarded_proto; '' $scheme; }";
        for (top, lines) in [
            (
                "",
                "set $proto $scheme;
                 if ($http_x_forwarded_proto) { set $proto $http_x_forwarded_proto; }",
            ),
            (
                "",
                "set $proto $http_x_forwarded_proto; if ($proto = '') { set $proto $scheme; }",
            ),
            (map, ""),
        ] {
            for (does, plain) in [("return 403;", "403"), ("AWAY", "away")] {
                let lines = format!("{lines} if ($proto != https) {{ {does} }}");
                let of = |v| by_each(top, &lines, &[("x-forwarded-proto", v)]);
                assert_eq!(by_each(top, &lines, &[]), [plain, "open"], "{lines}");
                assert_eq!(of("https"), ["open", "open"], "{lines}");
                assert_eq!(of("http"), [plain, plain], "{lines}");
            }
        }
    }

    /// The report says who is not sent to HTTPS where it is not known who
    /// is meant.
    #[test]
    fn whom_a_proxy_says_to_have_https_is_not_sent_there() {
        let unknown = "if ($http_fastly_ssl = '') { AWAY }";
        let both = format!("{unknown} if ($http_x_forwarded_proto = http) {{ return 403; }}");
        let proto = |v| [("x-forwarded-proto", v)];
        for (lines, https, but) in [(unknown, "away", false), (&both, "open", true)] {
            assert_eq!(by_each("", lines, &[])[0], "away", "{lines}");
            assert_eq!(by_each("", lines, &proto("http"))[0], "away", "{lines}");
            assert_eq!(by_each("", lines, &proto("https"))[0], https, "{lines}");
            let text = format!(
                "server {{ server_name s.test; listen 80; {}
                   location / {{ proxy_pass http://10.0.0.1:80; }} }}",
                lines.replace("AWAY", "return 301 https://$host$request_uri;")
            );
            let said = imported(&base(), &text).report["not_converted"].to_string();
            assert!(said.contains("all of them are sent there"), "{said}");
            let exception = "but those of whom a proxy in front says that they came by HTTPS";
            assert_eq!(said.contains(exception), but, "{said}");
        }
    }

    /// What a location sets is for its own requests, and for those that a
    /// `rewrite` takes from there to another.
    #[test]
    fn what_a_location_sets_counts_where_its_requests_go() {
        let answers = |lines: &str, path: &str| {
            let lines = (lines.replace("APP", "proxy_pass http://10.0.0.1:80;"))
                .replace("REFUSED", "if ($deny) { return 403; }");
            let text = format!("server {{ listen 80; server_name s.test; {lines} }}");
            answer(Source::Nginx, &text, "s.test", path)
        };
        for (lines, path, wanted) in [
            // They stay, or are sent away: nobody else has it.
            ("location /a { set $deny 0; APP }", "/a", "open"),
            ("location /a { set $deny 1; REFUSED APP }", "/a", "403"),
            (
                "location /a { set $deny 1; rewrite ^ /b break; APP }",
                "/a",
                "open",
            ),
            (
                "location /a { set $deny 1; rewrite ^ /b permanent; }",
                "/a",
                "503",
            ),
            (
                "location /a { set $deny 1; try_files /none /b; }",
                "/a",
                "404",
            ),
            ("location ~ ^/(?<deny>a) { APP }", "/a", "open"),
            // Its own expression sets it before its lines are run.
            ("location ~ ^/(?<deny>a) { REFUSED APP }", "/a", "403"),
        ] {
            let lines = format!("set $deny 0; {lines} location / {{ REFUSED APP }}");
            assert_eq!(answers(&lines, "/x"), "open", "{lines}");
            assert_eq!(answers(&lines, path), wanted, "{lines}");
        }
        for handed_on in [
            "location /a { set $deny 1; rewrite ^ /b last; APP }",
            "location /a { set $deny 1; rewrite ^ /b; APP }",
            "location /a { set $deny 1; if ($http_x_a) { rewrite ^ /b last; } APP }",
            "location /a { location /a/ { set $deny 1; rewrite ^ /b last; } }",
            "location ~ ^/(?<deny>a) { rewrite ^ /b last; }",
        ] {
            let lines = format!("set $deny 0; {handed_on} location / {{ REFUSED APP }}");
            assert_eq!(answers(&lines, "/a/"), "403", "{lines}");
        }
    }

    /// NGINX leaves a backslash where it stands, but before a quote mark and
    /// before another one. With one lost, `\d{2}` in quotes is `dd`: whoever
    /// asked for what it refuses was served.
    #[test]
    fn backslashes_stay_where_nginx_leaves_them() {
        let each = |top: &str, lines: &str, host: &str, path: &str| {
            let text = format!(
                "{top} server {{ listen 80; server_name s.test shop1.test; {lines}
                   location / {{ proxy_pass http://127.0.0.1:9000; }} }}"
            );
            answer(Source::Nginx, &text, host, path)
        };
        for (path, refused, open) in [
            (r#""^/\d{2}/private""#, "/12/private", "/dd/private"),
            (r"'^/u/\w+/secret'", "/u/bob/secret", "/u/-/secret"),
            (r#""^/api/v\d{1,2}/x""#, "/api/v2/x", "/api/vd/x"),
            (r#""^/\$meta""#, "/$meta", "/meta"),
            (r#""\.(env|git)$""#, "/x.git", "/digit"),
            // Without quotes it is the same.
            (r"^/a\\.env", "/a.env", "/axenv"),
            (r"^/my\ files/", "/my files/a", "/my"),
            (r"^/a\{2\}/", "/a{2}/", "/aa/"),
            ("^/a}b", "/a}b", "/a"),
        ] {
            let lines = format!("location ~ {path} {{ deny all; }}");
            assert_eq!(each("", &lines, "s.test", refused), "403", "{lines}");
            assert_eq!(each("", &lines, "s.test", open), "open", "{lines}");
        }
        let moved = r#"rewrite "^/(\d{2})/old$" /secret last; location /secret { deny all; }"#;
        assert_eq!(each("", moved, "s.test", "/12/old"), "403");
        assert_eq!(each("", moved, "s.test", "/dd/old"), "open");
        let password = r#"location ~ "^/id-\d+$" { auth_basic x; proxy_pass http://127.0.0.1:9; }"#;
        assert_eq!(each("", password, "s.test", "/id-12"), "403");
        let closed = r#"map $host $closed { default 0; "~^shop\d+\." 1; }"#;
        for (top, asks) in [("", r#"$host ~ "^shop\d+\.""#), (closed, "$closed")] {
            let lines = format!("if ({asks}) {{ return 403; }}");
            assert_eq!(each(top, &lines, "shop1.test", "/"), "403", "{lines}");
            assert_eq!(each(top, &lines, "s.test", "/"), "open", "{lines}");
        }
    }

    /// NGINX has no variables in the path of a location: a `$` is part of it
    /// there, and the letters behind it count as they are.
    #[test]
    fn a_dollar_in_the_path_of_a_location_is_no_variable() {
        let app = "proxy_pass http://127.0.0.1:9000;";
        let text = format!(
            "server {{ listen 80; server_name s.test; location / {{ {app} }}
               location /$Recycle.Bin/ {{ deny all; }} location = /odata/$Batch {{ return 403; }}
               location ^~ /admin/$Metadata {{ deny all; }} }}
             server {{ listen 80; server_name o.test; location / {{ return 403; }}
               location /$Export/ {{ {app} }} }}"
        );
        let routes = planned(Source::Nginx, &text);
        for (host, path, wanted) in [
            ("s.test", "/$Recycle.Bin/a", "403"),
            ("s.test", "/$recycle.bin/a", "open"),
            ("s.test", "/odata/$Batch", "403"),
            ("s.test", "/odata/$batch", "open"),
            ("s.test", "/admin/$Metadata/x", "403"),
            ("s.test", "/admin/$metadata/x", "open"),
            ("o.test", "/$Export/x", "open"),
            ("o.test", "/$export/x", "403"),
        ] {
            assert_eq!(answer_to(&routes, host, path, &[]), wanted, "{path}");
        }
    }

    /// `if ($deny)` counts whatever wrote the variable: with none of these
    /// can the first `set` be believed.
    #[test]
    fn a_variable_that_something_else_writes_is_not_known() {
        let wrong = |wanted: &str, all: &[(&str, &str)]| -> Vec<String> {
            let text = |(top, lines): &(&str, &str)| {
                let lines = (lines.replace("APP", "proxy_pass http://10.0.0.1:80;"))
                    .replace("REFUSED", "if ($deny) { return 403; }");
                format!("{top} server {{ listen 80; server_name s.test; {lines} }}")
            };
            (all.iter().map(text))
                .filter(|t| answer(Source::Nginx, t, "s.test", "/x") != wanted)
                .collect()
        };
        let refused = [
            // Letter case does not count in names.
            (
                "",
                "set $deny 0; if ($http_x_test) { set $Deny 1; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $DENY 0; set $deny 1; if ($Deny) { return 403; } location / { APP }",
            ),
            // The groups of an expression are variables.
            ("", "set $deny 0; location ~ ^/(?<deny>x) { REFUSED APP }"),
            ("", "set $deny 0; location ~ ^/(?P<Deny>x) { REFUSED APP }"),
            (
                "",
                "set $deny 0; if ($uri ~ ^/(?<deny>x)) { gzip on; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; if ($uri !~ \"^/(?'deny'x)\") { gzip on; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; if ($host !~ ^(?<deny>s)) { gzip on; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; if ($host ~ ^(?<a>s)(?<deny>.*)) { gzip on; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; rewrite ^/(?<deny>x) /y; REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; if ($http_user_agent ~ a) { rewrite ^/(?<deny>x) /y; } REFUSED location / { APP }",
            ),
            (
                "map $uri $is { default 0; ~^/(?<deny>x) 1; }",
                "set $deny 0; if ($is) { gzip on; } REFUSED location / { APP }",
            ),
            // So are those that another location set before it handed on.
            (
                "",
                "set $deny 0; location = /x { set $deny 1; rewrite ^ /app last; }
                 location / { REFUSED APP }",
            ),
            (
                "",
                "set $deny 0; location / { REFUSED set $deny 1; rewrite ^ /x/y last; APP }",
            ),
            (
                "map $scheme $deny { default 0; }",
                "location /y { set $deny 1; rewrite ^ /x last; } location / { REFUSED APP }",
            ),
            // One that may not have been reached.
            (
                "",
                "rewrite ^/x /y last; set $ok 1;
                 location / { if ($ok != 1) { return 403; } APP }",
            ),
            (
                "",
                "set $deny 1; if ($http_x_test) { break; } set $deny 0;
                 location / { REFUSED APP }",
            ),
            // And what others than `set` write.
            (
                "map $scheme $deny { default 0; } geo $deny { default 1; }",
                "REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; location /in { auth_request_set $deny $upstream_http_x; APP }
                 location / { REFUSED APP }",
            ),
            // A script may write any, when it is run.
            (
                "",
                "set $deny 0; set_by_lua $x 'ngx.var.deny = 1'; REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; location = /x { set_by_lua $x 'ngx.var.deny = 1'; rewrite ^ /app last; }
                 location / { REFUSED APP }",
            ),
            (
                "js_set $is main.is;",
                "set $deny 0; if ($is) { gzip on; } REFUSED location / { APP }",
            ),
            (
                "map $uri $then { default $that; } map $is $that { default 0; } perl_set $is main::is;",
                "set $deny 0; set $a $then; REFUSED location / { APP }",
            ),
        ];
        assert_eq!(wrong("403", &refused), [""; 0]);
        // What nobody else writes is known as before.
        let open = [
            (
                "",
                "set $Deny 0; if ($scheme = https) { set $deny 1; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; if ($uri ~ ^/(?<other>x)) { gzip on; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; if ($host ~ ^(?<deny>x)) { gzip on; } REFUSED location / { APP }",
            ),
            (
                "",
                "set $deny 0; location / { if ($scheme = https) { set $deny 1; } REFUSED APP }",
            ),
            (
                "",
                "set $deny 0; location /y { REFUSED APP } location / { REFUSED APP }",
            ),
            (
                "",
                "set $deny 0; rewrite ^/old /new permanent; set $deny 0; REFUSED location / { APP }",
            ),
            (
                "",
                "location /y { set $deny 1; APP } location / { set $deny 0; REFUSED APP }",
            ),
            // Scripts that are run later, or for others.
            (
                "",
                "set $deny 0; REFUSED location / { REFUSED APP } location /s { content_by_lua_file a.lua; }",
            ),
            (
                "",
                "set_by_lua $x 'return 1'; set $deny 0; REFUSED location / { APP }",
            ),
            (
                "js_set $is main.is;",
                "set $deny 0; if ($uri = /y) { gzip on; } REFUSED location / { proxy_set_header X-Is $is; APP }",
            ),
            (
                "keyval $host $limited zone=a; split_clients $host $half { 50% 1; * 0; }",
                "if ($host = x.test) { return 403; } location / { APP }",
            ),
        ];
        assert_eq!(wrong("open", &open), [""; 0]);
    }

    /// A port is known where all visitors come by it.
    #[test]
    fn a_port_that_only_some_visitors_use_is_not_known() {
        let app = "location / { proxy_pass http://10.0.0.1:80; }";
        let away = "return 301 https://$host$request_uri;";
        let mut wrong = Vec::new();
        for (lines, http, https) in [
            (
                "listen 10.0.0.5:80; listen 8080; if ($server_port = 8080) { return 403; }",
                "403",
                "none",
            ),
            (
                "listen 127.0.0.1:80; listen 8080; if ($server_port = 8080) { return 403; }",
                "403",
                "none",
            ),
            (
                "listen [::]:80; listen 8080; if ($server_port != 80) { return 403; }",
                "403",
                "none",
            ),
            (
                "listen 10.0.0.5:443 ssl; listen 8443 ssl; if ($server_port = 8443) { return 403; }",
                "away",
                "403",
            ),
            // Nobody is served plainly who may have been sent to HTTPS.
            (
                "listen 10.0.0.5:80; listen 8080; if ($server_port = 8080) { AWAY }",
                "away",
                "none",
            ),
            // Without such a condition, and where all may come by the usual
            // one, nothing changes.
            ("listen 10.0.0.5:80; listen 8080;", "open", "none"),
            (
                "listen 80; listen 8080; if ($server_port = 8080) { return 403; }",
                "open",
                "none",
            ),
            (
                "listen 80; listen [::]:80; if ($server_port = 8080) { return 403; }",
                "open",
                "none",
            ),
            (
                "listen 80; listen 443 ssl; if ($server_port = 80) { AWAY }",
                "away",
                "open",
            ),
        ] {
            let text =
                format!("server {{ server_name s.test; {lines} {app} }}").replace("AWAY", away);
            let got = ["http", "https"]
                .map(|s| answer_to(&planned_for(s, Source::Nginx, &text), "s.test", "/x", &[]));
            if got != [http, https] {
                wrong.push(format!("{lines} {got:?}"));
            }
        }
        assert_eq!(wrong, [""; 0]);
    }

    /// `[::]` alone is for IPv6: beside a server for IPv4, which most
    /// visitors reach, it does not count.
    #[test]
    fn a_server_for_ipv6_only_is_not_the_one_for_everybody() {
        let of = |first: &str, second: &str| {
            let text = format!(
                "server {{ server_name s.test; {first} location / {{ proxy_pass http://10.0.0.1:80; }} }}
                 server {{ server_name s.test; {second} return 403; }}"
            );
            let https = if first.contains("ssl") {
                "https"
            } else {
                "http"
            };
            answer_to(
                &planned_for(https, Source::Nginx, &text),
                "s.test",
                "/x",
                &[],
            )
        };
        for (first, second, wanted) in [
            ("listen [::]:80;", "listen 80;", "403"),
            ("listen [::]:443 ssl;", "listen 443 ssl;", "403"),
            ("listen [::];", "listen 80; listen [::]:80;", "403"),
            ("listen 80; listen [::]:80;", "listen 80;", "open"),
            ("listen [::]:80;", "listen 10.0.0.5:80;", "open"),
        ] {
            assert_eq!(of(first, second), wanted, "{first} before {second}");
        }
        // Unless this server or another says that it is for IPv4 too: then
        // all may come by it.
        let by_port = |here: &str, there: &str| {
            let text = format!(
                "server {{ server_name s.test; listen [::]:80{here}; listen 8080;
                           if ($server_port != 80) {{ return 403; }}
                           location / {{ proxy_pass http://10.0.0.1:80; }} }}
                 server {{ server_name t.test; listen [::]:80{there}; return 204; }}"
            );
            answer(Source::Nginx, &text, "s.test", "/x")
        };
        let off = " ipv6only=off";
        let got = [by_port("", ""), by_port(off, ""), by_port("", off)];
        assert_eq!(got, ["403", "open", "open"]);
        // Alone it has all visitors, as before.
        let alone = "server { server_name s.test; listen [::]:80;
            location / { proxy_pass http://10.0.0.1:80; } }";
        assert_eq!(answer(Source::Nginx, alone, "s.test", "/x"), "open");
    }

    /// Beside routes of the operator's own a header counts as it does
    /// without them, and theirs serve what they served.
    #[test]
    fn beside_your_own_routes_a_header_counts_as_without_them() {
        let mut doc = with_https();
        doc["upstreams"] =
            json!([{"id": "own", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}]);
        doc["routes"] = json!([{"id": "status", "tenant": "t", "listeners": ["web", "tls"],
            "hosts": ["s.test"], "path_prefix": "/status",
            "action": {"type": "forward", "upstream": "own"}}]);
        let (web, tls) = (["web"].as_slice(), ["web", "tls"].as_slice());
        // What comes with the header, and what is answered.
        let none: &[&str] = &[];
        type Wanted<'a> = (&'a [&'a str], &'a [&'a str], &'a str);
        let let_in = |x: &str| format!("if ($http_x_forwarded_proto {x}) {{ set $ok 1; }}");
        let many = [
            "= \"\"", "= https", "= http", "= a", "= b", "= c", "= d", "~ ^f", "~ ^g", "~ ^j",
            "~ ^i",
        ];
        let many = format!(
            "set $ok 0; {} if ($ok = 0) {{ return 403; }}",
            many.map(let_in).join(" ")
        );
        let cases: [(&str, &str, &[Wanted<'_>]); 9] = [
            (
                "",
                "if ($http_x_forwarded_proto = http) { return 403; }",
                &[
                    (tls, none, "open"),
                    (tls, &["http"], "403"),
                    (tls, &["https"], "open"),
                    (tls, &["ws"], "open"),
                ],
            ),
            (
                "",
                "if ($http_x_forwarded_proto != https) { return 403; }",
                &[
                    (tls, none, "403"),
                    (tls, &["http"], "403"),
                    (tls, &["https"], "open"),
                    (tls, &["https", "http"], "403"),
                ],
            ),
            (
                "",
                "if ($http_x_forwarded_proto = http) { AWAY }",
                &[
                    (tls, none, "open"),
                    (tls, &["http"], "away"),
                    (tls, &["https"], "open"),
                ],
            ),
            (
                "",
                "if ($http_x_forwarded_proto != https) { AWAY }",
                &[
                    (web, none, "away"),
                    (tls, &["http"], "away"),
                    (tls, &["https"], "open"),
                ],
            ),
            (
                "",
                "if ($http_x_forwarded_proto ~ ^http,) { AWAY }",
                &[
                    (tls, none, "open"),
                    (tls, &["http"], "open"),
                    (tls, &["http", "https"], "away"),
                    (tls, &["http,https"], "away"),
                ],
            ),
            // No value is another one than those an expression finds.
            (
                "",
                "if ($http_x_forwarded_proto = \"\") { AWAY }
                 if ($http_x_forwarded_proto ~ .) { return 403; }",
                &[(web, none, "away"), (tls, &["http"], "403")],
            ),
            // Two headers say more than one of them.
            (
                "",
                "set $a \"\"; if ($http_x_forwarded_proto = http) { set $a A; }
                 if ($http_x_forwarded_ssl = off) { set $a \"${a}B\"; }
                 if ($a = AB) { return 403; }",
                &[(tls, none, "open"), (tls, &["http"], "open")],
            ),
            // One answer for some words, one for the others, and one for
            // those with neither.
            (
                "map $http_x_forwarded_proto $go { default 0; \"\" 1; ~^https 1; }",
                "if ($go = 0) { return 403; }",
                &[
                    (tls, none, "open"),
                    (tls, &["http"], "403"),
                    (tls, &["https,http"], "open"),
                    (tls, &["ws"], "403"),
                ],
            ),
            // More of them than one digit counts.
            (
                "",
                &many,
                &[
                    (tls, none, "open"),
                    (tls, &["a"], "open"),
                    (tls, &["d"], "open"),
                    (tls, &["x"], "403"),
                    (tls, &["f1"], "open"),
                    (tls, &["g1"], "open"),
                    (tls, &["j1"], "open"),
                    (tls, &["i1"], "open"),
                ],
            ),
        ];
        for (top, lines, wanted) in cases {
            let lines = lines.replace("AWAY", "return 301 https://$host$request_uri;");
            let text = format!(
                "{top} server {{ server_name s.test free.test; listen 80; listen 443 ssl; {lines}
                   location / {{ proxy_pass http://10.0.0.1:80; }}
                   location = /one {{ proxy_pass http://10.0.0.1:80; }}
                   location /adm/ {{ deny all; proxy_pass http://10.0.0.1:80; }} }}"
            );
            let p = imported(&doc, &text);
            let of = |on: &str, host: &str, path: &str, sent: &[&str]| {
                let mut routes = p.document["routes"].as_array().unwrap().clone();
                routes.retain(|r| r["listeners"].as_array().unwrap().contains(&json!(on)));
                let sent: Vec<_> = sent.iter().map(|v| ("x-forwarded-proto", *v)).collect();
                answer_to(&routes, host, path, &sent)
            };
            for (listeners, sent, wanted) in wanted {
                for on in *listeners {
                    let case = format!("{lines} {on} {sent:?}");
                    for path in ["/x", "/one"] {
                        assert_eq!(of(on, "s.test", path, sent), *wanted, "{case} {path}");
                        assert_eq!(of(on, "free.test", path, sent), *wanted, "{case} {path}");
                    }
                    assert_ne!(of(on, "s.test", "/adm/x", sent), "open", "{case}");
                    assert_eq!(of(on, "s.test", "/status", sent), "open", "{case}");
                }
            }
            let said = p.report["not_converted"].to_string();
            assert!(!said.contains("routes of your own"), "{lines}: {said}");
        }
    }

    /// A route of the operator's own keeps its path, whatever comes with a
    /// request.
    #[test]
    fn what_your_own_route_serves_is_not_taken_by_a_header() {
        let text = "server { server_name taken.test free.test; listen 80;
            if ($http_x_forwarded_proto = http) { return 403; }
            location / { proxy_pass http://10.0.0.1:80; }
            location /app/ { proxy_pass http://10.0.0.1:80; } }";
        let request = Request {
            source: Source::Nginx,
            text: text.into(),
            tenant: None,
            acme: None,
        };
        let plan = plan(&base(), &request).expect("plan");
        let routes = plan.document["routes"].as_array().expect("routes");
        let with: Vec<_> = (routes.iter())
            .filter(|r| r["headers"].is_array())
            .map(|r| {
                let path = r["path_prefix"].as_str().unwrap_or("/");
                (r["hosts"][0].as_str(), path, r["priority"].as_i64())
            })
            .collect();
        let (free, taken) = (Some("free.test"), Some("taken.test"));
        assert_eq!(with, [(free, "/", Some(1)), (taken, "/app", None)]);
        let sent: [&[(&str, &str)]; 2] = [&[], &[("x-forwarded-proto", "http")]];
        let of = |host: &str, path: &str| sent.map(|sent| answer_to(routes, host, path, sent));
        assert_eq!(of("free.test", "/x"), ["open", "403"]);
        assert_eq!(of("taken.test", "/app/x"), ["open", "403"]);
        assert_eq!(of("taken.test", "/x"), ["open", "open"]);
        let said = plan.report["not_converted"].to_string();
        let what = "taken.test / (with x-forwarded-proto: http)";
        assert!(said.contains(what), "{said}");
        assert!(said.contains("already served by route mine"), "{said}");
        assert!(said.contains("trusted_proxies"), "{said}");
        assert!(
            (plan.notes.iter()).any(|n| n.contains("(with x-forwarded-proto: http)")),
            "{:?}",
            plan.notes
        );
    }

    /// A route of the operator's own that asks for something else at the same
    /// path keeps its requests, but not those that the source refuses.
    #[test]
    fn a_header_takes_no_request_from_your_own_conditions() {
        let answers = |own: Value, condition: &str| {
            let mut doc = base();
            let mut route = json!({"id": "trial", "tenant": "t", "listeners": ["web"],
                "hosts": ["s.test"], "action": {"type": "respond", "status": 299}});
            for (key, value) in own.as_object().unwrap() {
                route[key] = value.clone();
            }
            doc["routes"] = json!([route]);
            let text = format!(
                "server {{ server_name s.test; listen 80; if ($http_x_forwarded_proto {condition}
                   location / {{ proxy_pass http://10.0.0.1:80; }}
                   location /app/ {{ proxy_pass http://10.0.0.1:80; }} }}"
            );
            let p = imported(&doc, &text);
            let routes = p.document["routes"].as_array().unwrap().clone();
            let sent = [("x-forwarded-proto", "https"), ("x-trial", "1")];
            let of = |path: &str| {
                let with = |sent: &[(&str, &str)]| answer_to(&routes, "s.test", path, sent);
                [with(&sent), with(&sent[..1])]
            };
            let said = p.report["not_converted"].to_string();
            (
                of("/x"),
                of("/app/x"),
                said.contains("route trial of your own"),
            )
        };
        let away = "!= https) { return 301 https://$host$request_uri; }";
        let shut = "= https) { return 403; }";
        let one = json!({"headers": [{"name": "x-trial", "value": "1"}]});
        for own in [
            one.clone(),
            json!({"headers": [{"name": "x-trial", "regex": "1"}]}),
        ] {
            // The others are sent away until the route is there, as those
            // without the header are.
            let (here, below, named) = answers(own.clone(), away);
            assert_eq!(here, ["299", "away"], "{own}");
            assert_eq!(below, ["open", "open"], "{own}");
            assert!(named, "{own}");
            let (here, below, named) = answers(own.clone(), shut);
            assert_eq!(here, ["403", "403"], "{own}");
            assert_eq!(below, ["403", "403"], "{own}");
            assert!(!named, "{own}");
        }
        // One that comes first by itself is in nobody's way.
        for more in [
            json!({"priority": 1}),
            json!({"methods": ["GET"]}),
            json!({"path_regex": "^/x"}),
            json!({"headers": [{"name": "x-trial", "value": "1"},
                {"name": "x-forwarded-proto", "value": "https"}]}),
        ] {
            let mut own = one.clone();
            for (key, value) in more.as_object().unwrap() {
                own[key] = value.clone();
            }
            let (here, _, named) = answers(own, away);
            assert_eq!(here, ["299", "open"], "{more}");
            assert!(!named, "{more}");
        }
    }

    /// Where some requests get one answer for all paths and others have
    /// several, each has what its nearest path says.
    #[test]
    fn beside_your_own_routes_each_kind_of_request_has_every_path() {
        let said = |value: &str, rank: i32| conditions::Said {
            headers: vec![conditions::Header::of("x-forwarded-proto", value)],
            rank,
        };
        let mut imp = Import::default();
        let at = imp.group_for(vec![("10.0.0.1:80".into(), 1)]);
        let to = |path: &str, exact: bool, with: Option<&str>| Location {
            prefix: path.into(),
            exact,
            ..Location::whole(
                "line 2".into(),
                Action::Proxy {
                    group: at.clone(),
                    rewrite: with.map(|w| Rewrite::Matched(w.into())),
                },
            )
        };
        let shut = |status: u16| Location::whole("line 3".into(), Action::Respond(status));
        for (forwarded, locations) in [
            (Some(said("a", 1)), vec![shut(403)]),
            (
                Some(said("b", 1)),
                vec![to("/", false, Some("/v1")), to("/c", false, Some("/"))],
            ),
            (None, vec![to("/", false, None), to("/c/d", true, None)]),
        ] {
            imp.sites.push(Site {
                at: "line 1".into(),
                hosts: vec!["taken.test".into()],
                tls: false,
                forwarded,
                locations,
            });
        }
        let mut doc = base();
        doc["routes"][0]["path_prefix"] = json!("/own");
        let plan = build(&doc, imp, None).expect("plan");
        let routes = plan.document["routes"].as_array().expect("routes");
        let of = |path: &str, value: &str| {
            let r = routes.iter().find(|r| {
                r["path_prefix"].as_str().unwrap_or("/") == path
                    && r["headers"][0]["value"] == value
            });
            let r = r.unwrap_or_else(|| panic!("{path} {value}: {routes:?}"));
            (
                r["action"]["status"].as_u64(),
                r["action"]["rewrite"].clone(),
            )
        };
        for path in ["/", "/c", "/c/d"] {
            assert_eq!(of(path, "a").0, Some(403), "{path}");
        }
        let whole = |to: &str| json!({"type": "replace", "path": to});
        let rest = |to: &str| json!({"type": "replace_prefix", "with": to});
        assert_eq!(of("/", "b").1, rest("/v1"));
        assert_eq!(of("/c", "b").1, rest("/"));
        assert_eq!(of("/c/d", "b").1, whole("/d"));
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
                "away",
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

    /// The report ends up in the logs of a script and in a browser. It names
    /// a header or a condition, and leaves out what is in it.
    #[test]
    fn a_report_repeats_no_secret() {
        let nginx = r#"server { listen 80; server_name a.test;
            set $key "s3cret 1";
            if ($http_x_key != "s3cret 2") { return 403; }
            proxy_set_header Authorization "$scheme s3cret";
            proxy_set_header Forwarded $proxy_add_x_forwarded_for;
            add_header X-Key s3cret$scheme;
            fastcgi_param DB_PASSWORD s3cret;
            secure_link_secret s3cret;
            some_ldap_password s3cret;
            location /a { return 301 https://me:s3cret@new.test/; }
            location /b { proxy_pass http://me:s3cret@app; }
            location /c { proxy_pass https://me:s3cret@app; } }"#;
        let rule = "Host(`a.test`) && Header (`X-Key`, `s3cret, \"it\"`) && Query(`t=s3cret`)";
        let service = |url: &str| json!({"loadBalancer": {"servers": [{"url": url}]}});
        let traefik = json!({"http": {
            "routers": {
                "a": {"rule": rule, "service": "a"},
                "b": {"rule": "Host(`b.test`)", "service": "b"},
                "c": {"rule": "Host(`c.test`)", "service": "c"}},
            "services": {
                "a": service("http://app"),
                "b": service("http://me:s3cret@app:80"),
                "c": service("me:s3cret@app:80")}}});
        let caddy = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
            {"match": [{"host": ["a.test"]}], "handle": [
                {"handler": "reverse_proxy", "upstreams": [{"dial": "me:s3cret@app:80"}]}]},
            {"match": [{"host": ["b.test"]}], "handle": [
                {"handler": "static_response", "status_code": 302,
                 "headers": {"Location": ["https://me:s3cret@new.test/x"]}}]}]}}}}});
        for (source, text, named) in [
            (
                Source::Nginx,
                nginx.to_owned(),
                &[
                    "set $key …",
                    "if ($http_x_key != …)",
                    "proxy_set_header Authorization …",
                    // What is made of variables only holds none.
                    "proxy_set_header Forwarded $proxy_add_x_forwarded_for",
                    "add_header X-Key …",
                    "fastcgi_param DB_PASSWORD …",
                    "secure_link_secret …",
                    "some_ldap_password …",
                    "return 301 https://***@new.test/",
                    "proxy_pass https://***@app",
                ][..],
            ),
            (
                Source::Traefik,
                traefik.to_string(),
                &[
                    "Host(`a.test`) && Header (`X-Key`, …) && Query(`t=…`)",
                    "***@app:80",
                ],
            ),
            (
                Source::Caddy,
                caddy.to_string(),
                &["redir https://***@new.test/x"],
            ),
        ] {
            let request = Request {
                acme: None,
                source,
                text,
                tenant: Some("t".into()),
            };
            let p = plan(&base(), &request).expect("plan");
            let left = p.report["not_converted"].as_array().expect("list");
            let left: Vec<_> = left.iter().filter_map(|s| s["what"].as_str()).collect();
            for name in named {
                assert!(left.contains(name), "{name}: {left:#?}");
            }
            let said = format!("{} {:?}", p.report, p.notes).to_ascii_lowercase();
            assert!(!said.contains("s3cret"), "{said}");
        }
        // Nor does the answer where nothing is left, nor a line that is cut
        // within a password.
        let mut imp = Import::default();
        let long = format!("{} http://me:s3cret{}@app", "a".repeat(180), "0".repeat(50));
        imp.skip("line 3", "proxy_pass http://me:s3cret@app", "not converted");
        imp.skip("line 4", long, "not converted");
        assert!(imp.skipped[1].what.ends_with(" http://***@app"));
        let e = build(&base(), imp, None).expect_err("empty");
        assert!(e.contains(": proxy_pass http://***@app"), "{e}");
    }

    /// A gateway with HTTPS and automatic certificates.
    fn with_https() -> Value {
        json!({"version": 1, "acme": {"directory_url": "https://ca.test/dir",
                "agree_to_terms": true, "storage_dir": "/var/lib/x"},
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}]})
    }

    /// `text` imported into `doc`, which it leaves valid.
    fn imported(doc: &Value, text: &str) -> Plan {
        let request = Request {
            source: Source::Nginx,
            text: text.into(),
            tenant: None,
            acme: None,
        };
        let p = plan(doc, &request).expect("plan");
        let bytes = serde_json::to_vec(&p.document).expect("json");
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
        p
    }

    /// What is as it was is not named, also where beta.1 wrote it another
    /// way; and of what is not, the report says what the source has, with
    /// what keeps visitors out first.
    #[test]
    fn a_second_import_says_what_an_earlier_one_has_not() {
        let text = "server { server_name a.test; listen 80;
              location / { proxy_pass http://10.0.0.1:80; }
              location /static/ { root /srv; }
              location /old/ { return 301 https://new.test$request_uri; }
              location /office/ { allow 10.0.0.0/8; deny all; proxy_pass http://10.0.0.1:80; }
              location /admin/ { deny all; } }
            server { server_name b.test; listen 80;
              location / { proxy_pass http://10.0.0.2:80; } }";
        let mut doc = imported(&base(), text).document;
        for u in doc["upstreams"].as_array_mut().expect("upstreams") {
            u["passive_health"] = json!({});
        }
        let again = |doc: &Value| imported(doc, text).report["not_converted"].to_string();
        assert!(
            !again(&doc).contains("an earlier import"),
            "{}",
            again(&doc)
        );

        let routes = doc["routes"].as_array_mut().expect("routes");
        let is_first = |r: &Value| r["hosts"] == json!(["a.test"]) && r["path_prefix"].is_null();
        let first = routes.iter().position(is_first).expect("a route for /");
        let left = routes.remove(first);
        routes.retain(|r| r["hosts"] != json!(["a.test"]));
        routes.push(left);
        let said = again(&doc);
        let has = "The source has: /admin by plain HTTP -> answer 403; \
                   /office by plain HTTP -> upstream import-10-0-0-1-80 (ip_allowlist); \
                   /old by plain HTTP -> redirect to https://new.test";
        assert!(said.contains(has), "{said}");
        assert!(
            said.contains("; and 1 more") && !said.contains("b.test"),
            "{said}"
        );
    }

    fn certificates(p: &Plan) -> Vec<(String, String)> {
        let all = p.document["acme"]["certificates"].as_array();
        (all.into_iter().flatten())
            .map(|c| {
                let hosts: Vec<&str> = (c["hosts"].as_array().unwrap().iter())
                    .map(|h| h.as_str().unwrap())
                    .collect();
                (c["name"].as_str().unwrap().into(), hosts.join(" "))
            })
            .collect()
    }

    #[test]
    fn each_name_has_a_certificate_and_a_wildcard_holds_those_under_it() {
        let text = "server { listen 443 ssl; server_name s.test *.s.test a.s.test a.b.s.test; return 204; }
            server { listen 443 ssl; server_name t.test s.test www.t.test; return 204; }";
        // Without DNS validation nobody gives one for a wildcard: it is left
        // out, and the names have theirs. Those sites are known by come first.
        let mut doc = with_https();
        let p = imported(&doc, text);
        let names = |p: &Plan| -> Vec<String> {
            certificates(p)
                .into_iter()
                .map(|(_, hosts)| hosts)
                .collect()
        };
        assert_eq!(
            names(&p),
            ["s.test", "t.test", "a.s.test", "www.t.test", "a.b.s.test"]
        );
        assert_eq!(certificates(&p)[0].0, "import-s-test");
        let said = p.report["not_converted"].to_string();
        assert!(said.contains("HTTPS for *.s.test"), "{said}");
        assert!(said.contains("needs DNS validation"), "{said}");
        assert!(!p.document["routes"].to_string().contains("*.s.test"));

        doc["acme"]["dns_provider"] = json!({"provider": "cloudflare", "api_token_file": "/etc/t"});
        let p = imported(&doc, text);
        assert_eq!(
            names(&p),
            ["*.s.test", "s.test", "t.test", "a.b.s.test", "www.t.test"]
        );
        assert_eq!(p.document["acme"]["certificates"][0]["challenge"], "dns-01");
        assert!(p.document["routes"].to_string().contains("*.s.test"));

        // One's own certificate needs neither an authority nor an agreement.
        doc.as_object_mut().unwrap().remove("acme");
        doc["certificates"] = json!([{"name": "own", "hosts": ["*.s.test", "s.test"],
                                      "cert_path": "/etc/c", "key_path": "/etc/k"}]);
        let p = imported(&doc, text);
        assert!(p.document.get("acme").is_none());
        let hosts: BTreeSet<&str> = (p.document["routes"].as_array().unwrap().iter())
            .flat_map(|r| r["hosts"].as_array().unwrap())
            .map(|h| h.as_str().unwrap())
            .collect();
        assert_eq!(hosts, BTreeSet::from(["*.s.test", "a.s.test", "s.test"]));
        let said = p.report["not_converted"].to_string();
        assert!(said.contains("HTTPS for a.b.s.test"), "{said}");
        assert!(said.contains("agree to Let's Encrypt's terms"), "{said}");
    }

    #[test]
    fn many_names_share_certificates_as_in_the_source() {
        let sites = |domains: usize, below: usize| -> String {
            (0..domains)
                .flat_map(|d| (0..below).map(move |n| (d, n)))
                .map(|(d, n)| format!(
                    "server {{ listen 443 ssl; server_name a{n}.d{d}.test b{n}.d{d}.test; return 204; }}"
                ))
                .collect()
        };
        let of = |text: &str| certificates(&imported(&with_https(), text));
        // An authority gives 50 a week for one domain.
        assert_eq!(of(&sites(1, 10)).len(), 20);
        let shared = of(&sites(1, 11));
        assert_eq!(shared.len(), 11);
        assert_eq!(shared[0].1, "a0.d0.test b0.d0.test");
        assert_eq!(of(&sites(10, 5)).len(), 100);
        assert_eq!(of(&sites(17, 3)).len(), 51);
        // None has more names than one may have.
        let names: Vec<String> = (0..230).map(|n| format!("n{n}.test")).collect();
        let one = of(&format!(
            "server {{ listen 443 ssl; server_name {}; return 204; }}",
            names.join(" ")
        ));
        let sizes: Vec<usize> = one.iter().map(|(_, h)| h.split(' ').count()).collect();
        assert_eq!(sizes, [100, 100, 30]);
    }

    const TWO_SITES: &str = "
        server { listen 443 ssl; server_name a.test www.a.test;
                 location / { proxy_pass http://10.0.0.5:80; }
                 location /admin/ { allow 10.0.0.0/8; deny all; proxy_pass http://10.0.0.5:80; } }
        server { listen 80; server_name a.test www.a.test; return 301 https://$host$request_uri; }
        server { listen 80; server_name b.test; location / { proxy_pass http://10.0.0.6:80; } }";

    fn change<'a>(doc: &'a mut Value, section: &str, id: &str) -> &'a mut Value {
        let all = doc[section].as_array_mut().unwrap();
        (all.iter_mut().find(|x| x["id"] == id)).unwrap_or_else(|| panic!("{id}"))
    }

    #[test]
    fn an_import_that_was_changed_since_stays_as_it_is() {
        let first = imported(&with_https(), TWO_SITES).document;
        // The same source again: nothing to do.
        let p = imported(&first, TWO_SITES);
        assert_eq!(p.document, first);
        assert_eq!(
            p.report,
            json!({"routes": 0, "upstreams": 0, "not_converted": []})
        );
        assert_eq!(
            p.notes,
            ["already there from an earlier import: a.test, b.test, www.a.test"]
        );

        // Rules that were added by hand, and one that was taken away.
        let mut changed = first.clone();
        change(&mut changed, "routes", "import-a-test")["middlewares"] =
            json!({"ip_allowlist": ["10.1.0.0/16"]});
        let p = imported(&changed, TWO_SITES);
        assert_eq!(p.document, changed);
        let said = &p.report["not_converted"][0];
        assert_eq!(said["what"], "a.test, www.a.test");
        assert_eq!(
            said["at"],
            "route(s) import-a-test, import-a-test-admin, import-a-test-http"
        );
        assert!(said["reason"].as_str().unwrap().contains("they stay"));

        // What the source has besides is not put beside them: for `/` closed
        // by hand, `/shop` would be open. Other sites are added.
        let more = TWO_SITES.replace(
            "location /admin/",
            "location /shop/ { proxy_pass http://10.0.0.5:80; } location /admin/",
        ) + "server { listen 80; server_name c.test; location / { proxy_pass http://10.0.0.6:80; } }";
        for before in [&first, &changed] {
            let p = imported(before, &more);
            let mut expected = before.clone();
            let new = change(&mut p.document.clone(), "routes", "import-c-test-http").clone();
            assert_eq!(new["hosts"], json!(["c.test"]));
            assert_eq!(new["action"]["upstream"], "import-10-0-0-6-80");
            expected["routes"].as_array_mut().unwrap().push(new);
            assert_eq!(p.document, expected);
            assert_eq!(p.report["routes"], 1);
        }

        // Nor by the other scheme: a site that has a password over HTTPS is
        // not served without it by plain HTTP.
        let plain = TWO_SITES.replace(
            "return 301 https://$host$request_uri;",
            "location / { proxy_pass http://10.0.0.5:80; }",
        );
        let mut by_hand = changed.clone();
        (by_hand["routes"].as_array_mut().unwrap()).retain(|r| r["id"] != "import-a-test-http");
        assert_eq!(imported(&by_hand, &plain).document, by_hand);
        // What was deleted stays away, and what is there of the host is
        // named.
        let mut by_hand = first.clone();
        (by_hand["routes"].as_array_mut().unwrap()).retain(|r| r["id"] != "import-a-test-http");
        for text in [TWO_SITES, &plain] {
            let p = imported(&by_hand, text);
            assert_eq!(p.document, by_hand);
            let said = &p.report["not_converted"][0];
            assert_eq!(said["at"], "route(s) import-a-test, import-a-test-admin");
            assert_eq!(said["what"], "a.test, www.a.test");
            // These did not change: it is said what is missing.
            let why = said["reason"].as_str().unwrap();
            assert!(why.contains("none for plain HTTP"), "{why}");
        }
    }

    /// A route for plain HTTP may be missing though nobody deleted it: one of
    /// the operator's own was in its place. The document does not say which
    /// it was, so the report says how to have it.
    #[test]
    fn a_missing_route_for_plain_http_is_named() {
        let site = "location / { proxy_pass http://10.0.0.5:80; }";
        let both = format!("server {{ listen 80; listen 443 ssl; server_name a.test; {site} }}");
        let https = format!("server {{ listen 443 ssl; server_name a.test; {site} }}");
        for (text, own, wanted) in [
            (&both, "a.test", "forward"),
            (&https, "*", "redirect_https"),
        ] {
            let mut before = with_https();
            before["routes"] = json!([{"id": "mine", "tenant": "t", "listeners": ["web"],
                "hosts": [own], "action": {"type": "respond", "status": 200}}]);
            let without = |doc: &Value, begin: &str| {
                let mut doc = doc.clone();
                (doc["routes"].as_array_mut().unwrap())
                    .retain(|r| !r["id"].as_str().unwrap().starts_with(begin));
                doc
            };
            let after = without(&imported(&before, text).document, "mine");
            let p = imported(&after, text);
            assert_eq!(p.document, after);
            let said = &p.report["not_converted"][0];
            assert_eq!(said["at"], "route(s) import-a-test");
            assert_eq!(said["what"], "a.test");
            let why = said["reason"].as_str().unwrap();
            assert!(why.contains("none for plain HTTP"), "{why}");
            assert!(
                why.contains("delete these routes and import again"),
                "{why}"
            );
            let mut p = imported(&without(&after, "import-"), text);
            let route = change(&mut p.document, "routes", "import-a-test-http");
            assert_eq!(route["action"]["type"], wanted);
        }
    }

    #[test]
    fn an_upstream_of_an_earlier_import_is_not_changed() {
        let first = imported(&with_https(), TWO_SITES).document;
        let mut changed = first.clone();
        change(&mut changed, "upstreams", "import-10-0-0-6-80")["health_check"] =
            json!({"path": "/up"});
        let more = format!(
            "{TWO_SITES} server {{ listen 80; server_name c.test; location / {{ proxy_pass http://10.0.0.6:80; }} }}"
        );
        let p = imported(&changed, &more);
        let route = change(&mut p.document.clone(), "routes", "import-c-test-http").clone();
        // The new site gets what the source says; the other keeps its own.
        assert_eq!(route["action"]["upstream"], "import-10-0-0-6-80-2");
        assert_eq!(p.report["not_converted"][0]["what"], "b.test");
        let old = (p.document["upstreams"].as_array().unwrap()).len();
        assert_eq!(old, 3);
        for id in ["import-10-0-0-5-80", "import-10-0-0-6-80"] {
            assert_eq!(
                change(&mut p.document.clone(), "upstreams", id),
                change(&mut changed.clone(), "upstreams", id)
            );
        }
        // Both are found again.
        assert_eq!(imported(&p.document, &more).document, p.document);
    }

    #[test]
    fn a_site_that_leaves_a_wildcards_rules_is_named() {
        let mut d = with_https();
        d["listeners"].as_array_mut().unwrap().pop();
        d["upstreams"] = json!([{"id": "app", "tenant": "t",
                                 "targets": [{"address": "10.0.0.9:80"}]}]);
        d["routes"] = json!([{"id": "inside", "tenant": "t", "listeners": ["web"],
            "hosts": ["*.corp.test"], "middlewares": {"ip_allowlist": ["10.0.0.0/8"]},
            "action": {"type": "forward", "upstream": "app"}}]);
        let site = |host: &str| {
            format!(
                "server {{ listen 80; server_name {host}; location / {{ proxy_pass http://10.0.0.5:80; }} }}"
            )
        };
        let said = |p: &Plan| p.notes.last().unwrap().clone();
        let p = imported(&d, &(site("wiki.corp.test") + &site("shop.test")));
        assert_eq!(
            said(&p),
            "not under the rules of route inside any more (ip_allowlist): wiki.corp.test. Set them on the new routes too if they need them"
        );
        // Only when it leaves them.
        let again = imported(&p.document, &site("wiki.corp.test"));
        assert_eq!(
            said(&again),
            "already there from an earlier import: wiki.corp.test"
        );
        assert!(!said(&imported(&d, &site("shop.test"))).contains("rules"));

        assert_eq!(a_few(&["a", "b"], 2), "a, b");
        assert_eq!(a_few(&["a"], 3), "a and 2 more");
        assert_eq!(
            a_few(&["a", "b", "c", "d", "e", "f"], 6),
            "a, b, c, d, e and 1 more"
        );
        assert_eq!(a_few(&[], 2), "2");
    }

    #[test]
    fn two_imports_do_not_take_each_others_names() {
        let site = |host: &str, port: u16| {
            format!(
                "server {{ listen 443 ssl; server_name {host}; location / {{ proxy_pass http://10.0.0.5:{port}; }} }}"
            )
        };
        let one = imported(&with_https(), &site("a-b.test", 80)).document;
        let two = imported(&one, &site("a.b.test", 81));
        let ids: Vec<&str> = (two.document["routes"].as_array().unwrap().iter())
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                "import-a-b-test",
                "import-a-b-test-http",
                "import-a-b-test-2",
                "import-a-b-test-http-2"
            ]
        );
        assert_eq!(
            certificates(&two),
            [
                ("import-a-b-test", "a-b.test"),
                ("import-a-b-test-2", "a.b.test")
            ]
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
        );
        assert_eq!(two.document["routes"][0], one["routes"][0]);
    }

    /// Who types a name comes by plain HTTP.
    #[test]
    fn a_name_that_is_served_by_https_alone_leads_there() {
        let tls = |names: &str| {
            format!(
                "server {{ listen 443 ssl; server_name {names}; location / {{ proxy_pass http://10.0.0.5:80; }}
                 location /b/ {{ proxy_pass http://10.0.0.6:80; }} }}"
            )
        };
        let by_http = |p: &Plan| -> Vec<(String, String, Value)> {
            (p.document["routes"].as_array().unwrap().iter())
                .filter(|r| r["listeners"] == json!(["web"]))
                .map(|r| {
                    let id = r["id"].as_str().unwrap().to_owned();
                    let hosts: Vec<&str> = (r["hosts"].as_array().unwrap().iter())
                        .map(|h| h.as_str().unwrap())
                        .collect();
                    (id, hosts.join(" "), r["action"].clone())
                })
                .collect()
        };
        let away = json!({"type": "redirect_https", "status": 308});
        // For all names of a server at once, however many paths it has.
        let p = imported(&with_https(), &tls("a.test b.test"));
        let one = (
            "import-a-test-http".into(),
            "a.test b.test".into(),
            away.clone(),
        );
        assert_eq!(by_http(&p), [one]);
        assert!(
            (p.notes.iter()).any(|n| n == "http://a.test | b.test/ → redirect to HTTPS (308)"),
            "{:?}",
            p.notes
        );
        // Again, it is there.
        let again = imported(&p.document, &tls("a.test b.test"));
        assert_eq!(again.document, p.document);

        // Not where plain HTTP has something for the name, in the source or
        // of one's own, also for all names of a domain or all there are.
        let plain = |name: &str| {
            format!("server {{ listen 80; server_name {name}; location /x/ {{ return 204; }} }}")
        };
        for name in ["a.s.test", "*.s.test"] {
            let p = imported(
                &with_https(),
                &format!("{} {}", plain(name), tls("a.s.test")),
            );
            let of: Vec<Value> = by_http(&p).into_iter().map(|r| r.2).collect();
            assert!(!of.is_empty() && !of.contains(&away), "{name}: {of:?}");
        }
        for name in ["a.s.test", "*.s.test", "*"] {
            let mut doc = with_https();
            doc["routes"] = json!([{"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": [name],
                                    "path_prefix": "/x", "action": {"type": "respond", "status": 204}}]);
            let p = imported(&doc, &tls("a.s.test b.test"));
            let ids: Vec<String> = by_http(&p).into_iter().map(|r| r.0).collect();
            let left: &[&str] = if name == "*" {
                &["mine"]
            } else {
                &["mine", "import-b-test-http"]
            };
            assert_eq!(ids, left, "{name}");
        }
    }

    #[test]
    fn a_server_for_all_other_names_is_not_missed_where_the_gateway_does_the_same() {
        let site = "server { listen 443 ssl; server_name a.test; return 204; }";
        for (server, needs_a_hand) in [
            // The usual one.
            (
                "listen 80 default_server; listen [::]:80 default_server; server_name _; return 301 https://$host$request_uri;",
                false,
            ),
            (
                "listen 80; location / { return 301 https://$host$request_uri; } location ^~ /.well-known/acme-challenge/ { root /var/www/certbot; }",
                false,
            ),
            (
                "listen 80 default_server; server_name \"\"; return 444;",
                false,
            ),
            (
                "listen 443 ssl default_server; server_name _; ssl_reject_handshake on;",
                false,
            ),
            (
                "listen 443 ssl default_server; server_name _; ssl_certificate /c; ssl_certificate_key /k; access_log off; return 404;",
                false,
            ),
            (
                "listen 80 default_server; server_name _; root /var/www/html;",
                true,
            ),
            (
                "listen 80 default_server; server_name _; return 301 https://a.test$request_uri;",
                true,
            ),
            ("listen 80 default_server; server_name _; return 200;", true),
            (
                "listen 443 ssl default_server; server_name _; return 301 https://$host$request_uri;",
                true,
            ),
            (
                "listen 80; location / { return 301 https://$host$request_uri; } location /api/ { proxy_pass http://10.0.0.5:80; }",
                true,
            ),
            ("listen 80; if ($http_x) { return 403; } return 444;", true),
            ("listen 80; server_name b.test _; return 444;", true),
        ] {
            let p = imported(&with_https(), &format!("server {{ {server} }} {site}"));
            let said = p.report["not_converted"].as_array().unwrap().clone();
            let open = said
                .iter()
                .any(|s| s["harmless"] == false && s.to_string().contains("catch-all"));
            assert_eq!(open, needs_a_hand, "{server}: {said:?}");
        }
    }

    #[test]
    fn a_new_installation_gets_what_the_https_sites_need() {
        let new = json!({"version": 1, "listeners": [
            {"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]});
        let ask = |text: &str, agree: bool| {
            let request = Request {
                source: Source::Nginx,
                text: text.into(),
                tenant: None,
                acme: Some(crate::domains::NewAcme {
                    agree_to_terms: agree,
                    ..Default::default()
                }),
            };
            plan(&new, &request).expect("plan")
        };
        let valid = |p: &Plan| {
            let bytes = serde_json::to_vec(&p.document).expect("json");
            ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
        };
        let both = "server { listen 80; server_name a.test; return 301 https://$host$request_uri; }
            server { listen 443 ssl; server_name a.test; location / { proxy_pass http://10.0.0.5:8080; } }";
        let p = ask(both, true);
        valid(&p);
        assert_eq!(p.document["listeners"][1]["address"], "0.0.0.0:443");
        assert_eq!(
            p.document["acme"]["certificates"][0]["hosts"],
            json!(["a.test"])
        );
        assert_eq!(p.document["upstreams"][0]["tenant"], "default");
        assert_eq!(p.report["routes"], 2);
        for said in ["a listener for HTTPS", "Let's Encrypt"] {
            assert!(p.notes.iter().any(|n| n.contains(said)), "{:?}", p.notes);
        }

        // Nobody agreed: what needs no certificate is taken, and the rest
        // is said. Neither the listener nor the section is left behind.
        let p = ask(both, false);
        valid(&p);
        assert_eq!(p.document["listeners"], new["listeners"]);
        assert!(p.document.get("acme").is_none());
        let report = p.report["not_converted"].to_string();
        assert!(
            report.contains("agree to Let's Encrypt's terms"),
            "{report}"
        );
        // Whoever agrees later imports the same again, and has the same.
        let request = Request {
            source: Source::Nginx,
            text: both.into(),
            tenant: None,
            acme: Some(crate::domains::NewAcme {
                agree_to_terms: true,
                ..Default::default()
            }),
        };
        let later = plan(&p.document, &request).expect("plan");
        valid(&later);
        assert_eq!(later.report["routes"], 1);
        assert_eq!(later.document["acme"], ask(both, true).document["acme"]);

        // Nothing with HTTPS in it: nothing is brought for it.
        let p = ask(
            "server { listen 80; server_name a.test; return 204; }",
            true,
        );
        valid(&p);
        assert_eq!(p.document["listeners"], new["listeners"]);
        assert!(p.document.get("acme").is_none());
        assert_eq!(p.notes.len(), 1, "{:?}", p.notes);
    }
}
