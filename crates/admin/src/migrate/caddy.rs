//! Caddy: the JSON configuration (`caddy adapt --config Caddyfile`, or the
//! admin API's `/config/`). Servers on port 443 get Caddy's automatic HTTPS:
//! an ACME certificate per site and an HTTP → HTTPS redirect.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

use base64::Engine as _;
use serde_json::Value;

use super::spelling::{Inside, Spelling, folded};
use super::{Action, Group, Import, Listener, Location, Mw, Site, plain_host, prefix_of, quoted};
use ployrix_gateway_config::HashBy;

const MAX_DEPTH: usize = 16;

/// Caddy's settings are in small letters, all of them. The names of its
/// modules (`path`, `not`) are too, and are taken in no other letter case.
pub(super) const SPELLING: Spelling = Spelling {
    // What else the `vars` handler has are names of variables.
    known: |handler, key| (handler != Some("vars")).then(|| folded(key)),
    inside: |_, handler, key| match key {
        "servers" | "named_routes" | "header" | "header_regexp" | "vars" | "vars_regexp"
        | "set" | "add" | "delete" | "replace" | "env" | "logger_names" => Inside::Names,
        "headers" if handler != Some("reverse_proxy") => Inside::Names,
        "query" if handler != Some("rewrite") => Inside::Names,
        _ => Inside::Settings,
    },
};

pub fn read(text: &str) -> Result<Import, String> {
    let mut v: Value = serde_json::from_str(text).map_err(|e| {
        format!(
            "Caddy's configuration is read as JSON ({e}): run caddy adapt --config Caddyfile \
             and paste its output"
        )
    })?;
    if let Some(http) = v.pointer_mut("/apps/http") {
        SPELLING.respell(http)?;
    }
    let servers = v
        .pointer("/apps/http/servers")
        .and_then(Value::as_object)
        .ok_or("no apps.http.servers found")?;
    let mut imp = Import::default();
    for k in v.as_object().into_iter().flatten().map(|(k, _)| k) {
        if !matches!(k.as_str(), "apps" | "admin" | "logging" | "storage") {
            imp.skip(k.clone(), k.clone(), "not converted");
        }
    }
    let port = |key: &str, usual: u64| {
        let told = v.pointer(&format!("/apps/http/{key}"));
        told.and_then(Value::as_u64).unwrap_or(usual).to_string()
    };
    let ports = (port("http_port", 80), port("https_port", 443));
    let mut sites = Vec::new();
    let mut redirected = Vec::new();
    for (number, (name, s)) in servers.iter().enumerate() {
        let at = format!("server {name}");
        // Every host, and each the server's routes name.
        let names = names(&s["routes"], &mut imp);
        let listen: Vec<&str> = strings(s, "listen").collect();
        for l in &listen {
            if !matches!(port_of(l), "80" | "443") {
                imp.skip(
                    at.clone(),
                    *l,
                    "port other than 80/443: served on the gateway's HTTP(S) listeners",
                );
            }
        }
        let mut ways = Vec::new();
        let mut redirects = false;
        if speaks_tls(s, &listen, &names, &ports) {
            let (plain, tls) = listen.iter().partition(|l| port_of(l) == ports.0);
            ways.push((true, tls));
            redirects = s["automatic_https"]["disable_redirects"] != true;
            if !redirects && !Vec::is_empty(&plain) {
                ways.push((false, plain));
            }
        } else {
            ways.push((false, listen));
        }
        for (tls, listen) in ways {
            let own = server(&at, s, &names, &listen, tls, &mut imp);
            if tls && !redirects {
                let hosts = own.iter().flat_map(|s| &s.hosts).map(|h| plain_host(h));
                imp.https_alone.extend(hosts);
            }
            let mut seen = HashSet::new();
            let hosts: Vec<String> = (own.iter().flat_map(|s| &s.hosts))
                .filter(|h| redirects && seen.insert(*h))
                .cloned()
                .collect();
            if !hosts.is_empty() {
                let said = format!("{at} (automatic HTTPS redirect)");
                redirected.push(Site {
                    hosts,
                    tls: false,
                    forwarded: None,
                    locations: vec![Location::whole(at.clone(), Action::RedirectHttps(308))],
                    at: said,
                });
            }
            let usual = |l: &&str| [&ports.0, &ports.1].iter().any(|p| port_of(l) == **p);
            let on = Listener {
                other_port: !listen.iter().any(usual),
                some_addresses: !listen.is_empty()
                    && listen.iter().all(|l| listen_host(l).is_some()),
                // Its `[::]` is for IPv4 too.
                ipv6_only: false,
            };
            sites.extend(own.into_iter().map(|s| (number, on, s)));
        }
    }
    imp.add_servers(sites, false);
    // Of what no server of their own answers.
    redirected.into_iter().for_each(|s| imp.add_site(s));
    Ok(imp)
}

/// The texts of a list.
fn strings<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    list(v, key).iter().filter_map(Value::as_str)
}

/// The port of a `listen` address.
fn port_of(l: &str) -> &str {
    l.rsplit(':').next().unwrap_or_default()
}

/// Whether a server speaks TLS on what it listens on, as Caddy decides it:
/// not on the port for HTTP, and elsewhere when it says so or has a name to
/// get a certificate for. `ports`: the ones for HTTP and HTTPS.
fn speaks_tls(
    s: &Value,
    listen: &[&str],
    names: &BTreeSet<String>,
    ports: &(String, String),
) -> bool {
    let on = |p: &str| listen.iter().filter(|l| port_of(l) == p).count();
    if on(&ports.0) == listen.len() {
        return false;
    }
    let auto = &s["automatic_https"];
    let named = || (names.iter()).any(|n| strings(auto, "skip").all(|skip| skip != n));
    !list(s, "tls_connection_policies").is_empty()
        || auto["disable"] != true && (on(&ports.1) == listen.len() || named())
}

/// What the server `s` has for those who come by one scheme, and so by one
/// of `listen`.
fn server(
    at: &str,
    s: &Value,
    names: &BTreeSet<String>,
    listen: &[&str],
    tls: bool,
    imp: &mut Import,
) -> Vec<Site> {
    // A server bound to some addresses only was reached by fewer clients;
    // the gateway serves every address.
    let hosts: Vec<Option<&str>> = listen.iter().map(|l| listen_host(l)).collect();
    let mut mw = Mw::default();
    let mut closed = None;
    if !hosts.is_empty() && hosts.iter().all(Option::is_some) {
        if hosts.iter().flatten().all(|h| is_loopback(h)) {
            mw.allow = vec!["127.0.0.0/8".into(), "::1".into()];
        } else {
            imp.skip(
                at,
                listen.join(", "),
                "the server listens on these addresses only; the gateway serves every address, so it answers 403 until you add an allow list for the clients that reached it",
            );
            closed = Some(403);
        }
    }
    let policies = list(s, "tls_connection_policies");
    if (policies.iter()).any(|p| p.get("client_authentication").is_some_and(|c| !c.is_null())) {
        imp.skip(
            at,
            "client_authentication",
            "client certificates are not converted: the server's routes answer 403 until you add client_certificate to them",
        );
        closed = Some(403);
    }
    let ctx = Ctx {
        at: at.to_owned(),
        hosts: std::iter::once(EVERY.to_owned())
            .chain(names.iter().cloned())
            .collect(),
        added: names.iter().cloned().collect(),
        gone: Rc::default(),
        paths: Paths::all(),
        mw,
        strip: None,
        root: None,
        closed,
        lost: false,
        vague: false,
        unread: 0,
        scopes: Vec::new(),
    };
    routes(list(s, "routes"), &ctx, Vec::new(), tls, imp, 0);
    let mut own = std::mem::take(&mut imp.sites);
    own.extend(silent(names, &own, at.to_owned(), tls, imp));
    if tls && !policies.is_empty() {
        refuse_unmet(policies, &mut own, at, imp);
    }
    // Caddy asks its routes in their order; the gateway does where a path
    // expression needs it (`in_source_order`).
    let mut left = i32::try_from(own.len()).unwrap_or(i32::MAX);
    for l in own.iter_mut().flat_map(|s| &mut s.locations) {
        l.priority = left;
        left = left.saturating_sub(1).max(1);
    }
    own
}

/// Closes the hosts whose visitors get no TLS connection: the first policy
/// that is for them drops it, or there is none.
fn refuse_unmet(policies: &[Value], own: &mut Vec<Site>, at: &str, imp: &mut Import) {
    let mut met: BTreeMap<String, bool> = BTreeMap::new();
    for h in own.iter().flat_map(|s| &s.hosts) {
        if !met.contains_key(h) {
            imp.charge(policies.len() / 4);
            met.insert(h.clone(), is_met(policies, h, imp));
        }
    }
    let refused: Vec<String> = (met.into_iter())
        .filter_map(|(h, met)| (!met).then_some(h))
        .collect();
    if refused.is_empty() {
        return;
    }
    imp.skip(
        at,
        format!("tls_connection_policies for {}", refused.join(", ")),
        "Caddy refuses the TLS connection of some or all visitors of these hosts: they answer 403 until you add that rule by hand",
    );
    for s in own.iter_mut() {
        s.hosts.retain(|h| refused.binary_search(h).is_err());
    }
    own.retain(|s| !s.hosts.is_empty());
    own.push(Site {
        at: at.to_owned(),
        hosts: refused,
        tls: true,
        forwarded: None,
        locations: vec![Location::whole(at.to_owned(), Action::Respond(403))],
    });
}

/// Whether everybody who asks for `host` gets a TLS connection.
fn is_met(policies: &[Value], host: &str, imp: &mut Import) -> bool {
    let host = host.to_ascii_lowercase();
    for p in policies {
        let conditions = p["match"].as_object().into_iter().flatten();
        let (mut theirs, mut some) = (true, false);
        for (kind, told) in conditions {
            theirs &= match kind.as_str() {
                "sni" => (told.as_array().into_iter().flatten())
                    .filter_map(Value::as_str)
                    .any(|n| covers(&n.to_ascii_lowercase(), &host)),
                "sni_regexp" => (told["pattern"].as_str())
                    .and_then(|x| imp.value_regex(x).ok())
                    .is_some_and(|x| x.is_value(host.as_bytes())),
                // By address: for some of them.
                _ => {
                    some = true;
                    true
                }
            };
        }
        if theirs && (!some || p["drop"] == true) {
            return p["drop"] != true;
        }
    }
    false
}

/// The paths of a route. Caddy's patterns do not look at letter case and
/// may have a `*` anywhere; the gateway's prefixes do and have none.
#[derive(Debug, Clone, PartialEq)]
struct Paths {
    prefix: String,
    exact: bool,
    /// The prefix goes on inside a name: `/adm*` is about `/admin` too.
    open: bool,
    /// What else the path has to match.
    also: Option<Also>,
}

#[derive(Debug, Clone, PartialEq)]
enum Also {
    /// The text, anywhere in the path or at its `end`.
    Part { text: String, end: bool },
    /// An expression for all of it.
    Whole(String),
}

/// As often as a text may begin in a prefix it goes on after.
const MAX_OVERLAPS: usize = 8;

/// The ways `start` can end with the beginning of `text`, as what of `text`
/// is left then; `None` for too many.
fn overlaps<'a>(start: &str, text: &'a str) -> Option<Vec<&'a str>> {
    let lower = start.to_ascii_lowercase();
    let mut out = Vec::new();
    for (i, _) in text.char_indices().skip(1).chain([(text.len(), ' ')]) {
        if lower.ends_with(&text[..i].to_ascii_lowercase()) {
            if out.len() == MAX_OVERLAPS {
                return None;
            }
            out.push(&text[i..]);
        }
    }
    Some(out)
}

/// A `path` pattern of Caddy's.
#[derive(Debug, PartialEq)]
enum Pattern {
    All,
    Exact(String),
    /// `/x/*`, as `/x`.
    Under(String),
    /// `/x*`
    Begins(String),
    /// `*.sql` (the `end`), `*/x/*`.
    Part {
        text: String,
        end: bool,
    },
    /// `/a/*/b`: an expression for what follows the `^`.
    Glob(String),
}

impl Pattern {
    fn new(p: &str) -> Result<Self, &'static str> {
        if p.contains(['{', '%', '[', '\\', ';']) {
            return Err("placeholders, escapes and sets of characters in a path are not converted");
        }
        let stars = p.matches('*').count();
        let (first, last) = (p.strip_prefix('*'), p.strip_suffix('*'));
        if matches!(p, "*" | "/*") {
            return Ok(Self::All);
        }
        if let (2, Some(rest), Some(_)) = (stars, first, last) {
            let part = rest.strip_suffix('*').unwrap_or(rest);
            return Ok(Self::Part {
                text: part.to_owned(),
                end: false,
            });
        }
        if let (1, Some(end)) = (stars, first) {
            return Ok(Self::Part {
                text: end.to_owned(),
                end: true,
            });
        }
        if !p.starts_with('/') {
            return Err("a path begins with a slash");
        }
        if let (1, Some(start)) = (stars, last) {
            return Ok(match start.strip_suffix('/') {
                Some(folder) => Self::Under(folder.to_owned()),
                None => Self::Begins(start.to_owned()),
            });
        }
        if !p.contains(['*', '?']) {
            return Ok(Self::Exact(p.to_owned()));
        }
        let glob: String = p
            .split_inclusive(['*', '?'])
            .map(|part| match part.strip_suffix(['*', '?']) {
                Some(text) if part.ends_with('*') => format!("{}[^/]*", quoted(text)),
                Some(text) => format!("{}[^/]", quoted(text)),
                None => quoted(part),
            })
            .collect();
        Ok(Self::Glob(glob))
    }
}

impl Paths {
    fn all() -> Self {
        Self {
            prefix: "/".into(),
            exact: false,
            open: false,
            also: None,
        }
    }

    /// What `p` matches, on the paths left once `strip` is taken off.
    fn of(p: Pattern, strip: &str, imp: &mut Import) -> Result<Self, String> {
        let all = Self::all();
        let new = match p {
            Pattern::All => all,
            Pattern::Exact(x) => Self {
                prefix: format!("{strip}{x}"),
                exact: true,
                ..all
            },
            Pattern::Under(x) => Self {
                prefix: prefix_of(&format!("{strip}{x}")),
                ..all
            },
            Pattern::Begins(x) => Self {
                prefix: format!("{strip}{x}"),
                open: true,
                ..all
            },
            Pattern::Part { text, end } => Self {
                also: Some(Also::Part { text, end }),
                ..all
            },
            Pattern::Glob(x) => Self {
                also: Some(Also::Whole(format!("(?i)^{}{x}$", quoted(strip)))),
                ..all
            },
        };
        for x in [new.regex(), new.any_case()].iter().flatten() {
            imp.path_regex(x)?;
        }
        Ok(new)
    }

    /// The prefix or path of a location for these.
    fn location(&self) -> String {
        if self.exact {
            self.prefix.clone()
        } else {
            prefix_of(&self.prefix)
        }
    }

    /// Whether `l` is one for these.
    fn are_of(&self, l: &Location) -> bool {
        l.exact == self.exact && l.prefix == self.location() && l.taken == self.any_case()
    }

    /// The expression that goes with the prefix.
    fn regex(&self) -> Option<String> {
        Some(match self.also.as_ref()? {
            Also::Part { text, end } => {
                format!("(?i){}{}", quoted(text), if *end { "$" } else { "" })
            }
            Also::Whole(x) => x.clone(),
        })
    }

    /// One expression for all of it, in any letter case; none when the
    /// prefix says the same.
    fn any_case(&self) -> Option<String> {
        let letters = self.prefix.contains(|c: char| c.is_alphabetic());
        if !(self.open || self.also.is_some() || letters) {
            return None;
        }
        let start = quoted(&self.prefix);
        Some(match &self.also {
            Some(Also::Whole(x)) => x.clone(),
            Some(Also::Part { .. }) if self.prefix == "/" && !self.open => self.regex()?,
            _ if self.exact => format!("(?i)^{start}$"),
            Some(Also::Part { text, end }) => {
                let x = quoted(text);
                // It comes after the prefix, or begins in it.
                let mut ways = vec![match self.open {
                    true => format!(".*{x}"),
                    false if text.starts_with('/') => format!("(?:/.*)?{x}"),
                    false => format!("/.*{x}"),
                }];
                for rest in overlaps(&self.prefix, text).unwrap_or_default() {
                    if self.open || rest.is_empty() || rest.starts_with('/') {
                        ways.push(quoted(rest));
                    }
                }
                let (ways, end) = (ways.join("|"), if *end { "$" } else { "" });
                format!("(?i)^{start}(?:{ways}){end}")
            }
            None if self.open => format!("(?i)^{start}"),
            None => format!("(?i)^{start}(?:/|$)"),
        })
    }

    /// Whether every path of `other` is one of these.
    fn cover(&self, other: &Self) -> bool {
        self.start_covers(other) && (self.also.is_none() || self.also == other.also)
    }

    fn start_covers(&self, other: &Self) -> bool {
        let (a, b) = (
            self.prefix.to_ascii_lowercase(),
            other.prefix.to_ascii_lowercase(),
        );
        if self.exact {
            other.exact && a == b
        } else if self.open {
            b.starts_with(&a)
        } else if a == "/" {
            true
        } else {
            (a == b && !other.open) || b.strip_prefix(&a).is_some_and(|r| r.starts_with('/'))
        }
    }

    fn both(&self, other: &Self, imp: &mut Import) -> Both {
        let start = if self.start_covers(other) {
            other
        } else if other.start_covers(self) {
            self
        } else {
            return Both::None;
        };
        if start.exact {
            // One path: it matches the expressions or it does not.
            let mut is_matched = |p: &Self| {
                p.regex()
                    .is_none_or(|x| imp.compiled(&x).is_ok_and(|x| x.is_match(&start.prefix)))
            };
            if !(is_matched(self) && is_matched(other)) {
                return Both::None;
            }
            return Both::Paths(Self {
                also: None,
                ..start.clone()
            });
        }
        let also = match (&self.also, &other.also) {
            (Some(a), Some(b)) if a != b => return Both::Unknown,
            (a, b) => a.clone().or_else(|| b.clone()),
        };
        let also = match also {
            Some(Also::Part { text, end }) => {
                let inside = |t: &str| start.prefix.to_ascii_lowercase().contains(t);
                if !end && inside(&text.to_ascii_lowercase()) {
                    None
                } else if overlaps(&start.prefix, &text).is_none() {
                    return Both::Unknown;
                } else {
                    Some(Also::Part { text, end })
                }
            }
            also => also,
        };
        Both::Paths(Self {
            also,
            ..start.clone()
        })
    }
}

/// The paths two patterns have in common.
enum Both {
    None,
    Paths(Paths),
    /// Two expressions: what matches both cannot be written as one.
    Unknown,
}

/// The host part of a Caddy listen address (`tcp/127.0.0.1:80`,
/// `[::1]:443`, `unix//run/x.sock`); `None` for every address.
fn listen_host(l: &str) -> Option<&str> {
    // Drop the network (`tcp/`, `udp/`, `unix/`).
    let l = l.split_once('/').map_or(l, |(_, rest)| rest);
    if l.starts_with('/') {
        return Some(l);
    }
    let host = match l.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(h, _)| h),
        None => l.rsplit_once(':').map_or("", |(h, _)| h),
    };
    match host {
        "" | "0.0.0.0" | "::" | "*" => None,
        h => Some(h),
    }
}

fn is_loopback(h: &str) -> bool {
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

/// A route that answers 404 for the names that no route of `own` answers:
/// for the gateway, those of a wildcard would.
fn silent(
    names: &BTreeSet<String>,
    own: &[Site],
    at: String,
    tls: bool,
    imp: &mut Import,
) -> Option<Site> {
    let served: HashSet<&String> = own.iter().flat_map(|s| &s.hosts).collect();
    let wild: Vec<&String> = (served.iter().copied())
        .filter(|h| h.contains('*'))
        .collect();
    if !imp.charge(names.len().saturating_mul(wild.len()) / 64) {
        return None;
    }
    let hosts: Vec<String> = (names.iter())
        .filter(|n| !served.contains(n) && wild.iter().any(|w| covers(w, n)))
        .cloned()
        .collect();
    if hosts.is_empty() {
        return None;
    }
    imp.skip(
        at.clone(),
        hosts.join(", "),
        "nothing in the source answers for these names, though a wildcard matches them: they answer 404",
    );
    Some(Site {
        locations: vec![Location {
            at: at.clone(),
            prefix: "/".into(),
            exact: false,
            regex: None,
            taken: None,
            begins: None,
            priority: 0,
            methods: Vec::new(),
            action: Action::Respond(404),
            mw: Mw::default(),
        }],
        at,
        hosts,
        tls,
        forwarded: None,
    })
}

/// Stands for every host among those of a route.
const EVERY: &str = "";

/// What the matchers of these routes call hosts, and those two of them with
/// a `*` have in common.
fn names(routes: &Value, imp: &mut Import) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut left = vec![routes];
    while let Some(routes) = left.pop() {
        for r in routes.as_array().into_iter().flatten() {
            for m in list(r, "match") {
                out.extend(hosts_of(m).into_iter().flatten());
            }
            for h in list(r, "handle") {
                left.push(&h["routes"]);
                left.extend(list(h, "handle_response").iter().map(|e| &e["routes"]));
            }
        }
    }
    let wild: Vec<String> = out.iter().filter(|h| h.contains('*')).cloned().collect();
    if imp.charge(wild.len() * wild.len() / 64) {
        for (i, a) in wild.iter().enumerate() {
            for h in wild[i + 1..].iter().filter_map(|b| meet(a, b)) {
                // Two short lists of patterns can cross in very many.
                if !imp.charge(1) {
                    return out;
                }
                out.insert(h);
            }
        }
    }
    out
}

/// The hosts a matcher set asks for, if it does.
fn hosts_of(m: &Value) -> Option<Vec<String>> {
    let hosts = m.get("host")?.as_array()?.iter().filter_map(Value::as_str);
    Some(
        hosts
            .filter(|h| !h.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
    )
}

/// The names two patterns have in common: a `*` is one label.
fn meet(a: &str, b: &str) -> Option<String> {
    if a == b || b == EVERY {
        return Some(a.to_owned());
    }
    if a == EVERY {
        return Some(b.to_owned());
    }
    if !(a.contains('*') || b.contains('*')) {
        return None;
    }
    let (mut a, mut b, mut out) = (a.split('.'), b.split('.'), Vec::new());
    loop {
        out.push(match (a.next(), b.next()) {
            (None, None) => return Some(out.join(".")),
            (Some(a), Some(b)) if a == b || b == "*" => a,
            (Some("*"), Some(b)) => b,
            _ => return None,
        });
    }
}

/// Whether a request for `host` always matches `pattern`.
fn covers(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern == EVERY
        || (pattern.contains('*') && host != EVERY && {
            let (mut p, mut h) = (pattern.split('.'), host.split('.'));
            loop {
                match (p.next(), h.next()) {
                    (None, None) => break true,
                    (Some(p), Some(h)) if p == h || p == "*" => {}
                    _ => break false,
                }
            }
        })
}

#[derive(Debug, Clone)]
struct Ctx {
    at: String,
    /// The gateway looks at a name's own routes before those of a wildcard,
    /// so what Caddy's order has for both is there once for each: with a
    /// pattern come the names of other routes that it covers.
    hosts: Vec<String>,
    /// Those of `hosts` that only came with a pattern.
    added: HashSet<String>,
    /// Names an earlier route has answered for: a pattern among `hosts` no
    /// longer stands for them.
    gone: Rc<HashSet<String>>,
    paths: Paths,
    mw: Mw,
    /// `handle_path`: this prefix is removed before proxying, and matchers
    /// from here on look at what is left.
    strip: Option<String>,
    root: Option<String>,
    /// Something protective here was not converted: the route answers
    /// this status instead of serving (fails closed).
    closed: Option<u16>,
    /// Its own path pattern is not converted; `paths` are the ones around.
    lost: bool,
    /// It has a second path expression, and `paths` only that one.
    vague: bool,
    /// How many matchers on the way here are not converted: these requests
    /// are only some of those for its hosts and paths.
    unread: usize,
    /// Earlier routes with a matcher whose handlers only adjust the request
    /// (`basic_auth /admin/*`, `header /api/* …`): they apply to the
    /// requests they match on the way to the routes after them. Shared: each
    /// path of a later route has them all.
    scopes: Vec<Rc<Scope>>,
}

/// What a matched, adjusting-only route adds to the requests it matches.
#[derive(Debug, Clone)]
struct Scope {
    at: String,
    hosts: Vec<String>,
    paths: Paths,
    mw: Mw,
    closed: Option<u16>,
}

impl Scope {
    /// It turns somebody away.
    fn protects(&self) -> bool {
        self.closed.is_some() || !self.mw.basic_auth.is_empty()
    }
}

/// Keeps `s` for the routes after it. What only sets headers on some kinds
/// of files is left to the operator.
fn keep(s: Scope, base: &mut Ctx, imp: &mut Import) {
    if s.paths.also.is_none() || s.protects() {
        base.scopes.push(Rc::new(s));
    } else {
        imp.skip(
            s.at,
            s.paths.regex().unwrap_or_default(),
            "headers and compression for a path pattern with * inside are not converted",
        );
    }
}

impl Ctx {
    /// The same with other hosts and paths.
    fn on(&self, hosts: Vec<String>, added: HashSet<String>, paths: Paths) -> Self {
        Self {
            at: self.at.clone(),
            hosts,
            added,
            gone: self.gone.clone(),
            paths,
            mw: self.mw.clone(),
            strip: self.strip.clone(),
            root: self.root.clone(),
            closed: self.closed,
            lost: self.lost,
            vague: self.vague,
            unread: self.unread,
            scopes: self.scopes.clone(),
        }
    }

    /// Counts what a copy takes.
    fn charge(&self, imp: &mut Import) -> bool {
        imp.charge((self.hosts.len() + self.scopes.len()) / 64) && imp.charge_lists(&self.mw)
    }
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

/// Converts a list of routes. `answered` is what handlers before the list
/// answer for good; what its routes do is added.
fn routes(
    list_of: &[Value],
    parent: &Ctx,
    mut answered: Vec<Answered>,
    tls: bool,
    imp: &mut Import,
    depth: usize,
) -> Vec<Answered> {
    if depth > MAX_DEPTH {
        imp.skip(parent.at.clone(), "subroute", "nested too deeply");
        return answered;
    }
    // A route without matchers whose handlers only adjust the request
    // (encode, headers, vars, strip a prefix) applies to the routes after it.
    let mut base = parent.clone();
    // What earlier routes of this list answer: Caddy runs routes in order
    // and stops at the first that responds, so a later route for the same
    // requests is never reached (the gateway would prefer it when its path
    // is longer).
    for (i, r) in list_of.iter().enumerate() {
        if !(imp.spend() && base.charge(imp)) {
            return answered;
        }
        let at = format!("{} route {}", parent.at, i + 1);
        let parent = &base;
        let (sets, handlers) = (list(r, "match"), list(r, "handle"));
        let group = r["group"].as_str();
        let ends = ends(r, 0);
        let adjusts = !handlers.is_empty() && handlers.iter().all(is_middleware);
        // A request it takes and does not answer gets an empty page in
        // Caddy: it is not for the routes after this one.
        let last = ends && !terminal(handlers, 0);
        if sets.is_empty() && adjusts && !last {
            let mut next = base.clone();
            for h in handlers {
                if !middleware(h, &mut next, imp) {
                    next.closed = Some(403);
                }
            }
            base = next;
            if group.is_some() {
                answered.push(Answered::by(&base, group, false));
            }
            continue;
        }
        // Nor is it for the others of its group. After one that answers
        // nothing by itself, those that do count.
        let others = if ends || terminal(handlers, 0) {
            Vec::new()
        } else {
            others_of(group, &list_of[i + 1..], adjusts, parent, imp)
        };
        let mut ctxs = Vec::new();
        if sets.is_empty() {
            ctxs.push(Ctx {
                at: at.clone(),
                ..parent.clone()
            });
        }
        for m in sets {
            ctxs.extend(matched(m, parent, &at, imp));
        }
        // With a matcher and only adjusting handlers (`basic_auth
        // /admin/*`), the route serves nothing itself: what it adds goes to
        // the later routes for the requests it matches. Dropping it would
        // leave those paths open.
        if adjusts {
            if ends || group.is_some() {
                for c in ctxs.iter().filter(|c| !c.lost) {
                    if last || reach(&others, &c.paths, imp) {
                        let around = parent.unread;
                        let live =
                            imp.unsaid(|imp| unshadowed(c.clone(), around, group, &answered, imp));
                        live.iter().for_each(|c| unanswered(c, 0, tls, imp));
                    }
                    answered.push(Answered::by(c, group, ends));
                }
            }
            for c in ctxs {
                let (lost, s) = (c.lost, scope_of(handlers, c, imp));
                // Which paths it is about is not known.
                if !lost {
                    keep(s, &mut base, imp);
                } else if s.protects() || !others.is_empty() {
                    base.scopes.push(Rc::new(Scope {
                        closed: Some(403),
                        ..s
                    }));
                }
            }
            continue;
        }
        // Which requests one with a pattern that is not converted keeps from
        // those routes is not known either.
        let refuses = last || !others.is_empty() || protects(handlers, 0);
        ctxs.retain(|c| refuses || !(c.lost || c.vague));
        for c in ctxs.iter_mut().filter(|c| c.lost || c.vague) {
            c.closed = Some(403);
        }
        let mut live = Vec::new();
        for ctx in &ctxs {
            live.extend(unshadowed(
                ctx.clone(),
                parent.unread,
                group,
                &answered,
                imp,
            ));
        }
        if ends || group.is_some() {
            for c in &ctxs {
                answered.push(Answered::by(c, group, ends || c.lost));
            }
        }
        for ctx in live {
            let whole = (last || reach(&others, &ctx.paths, imp)).then(|| ctx.clone());
            let before = imp.sites.len();
            answered.extend(handle(handlers, ctx, tls, imp, depth));
            if let Some(c) = whole {
                unanswered(&c, before, tls, imp);
            }
        }
        if !ends {
            for c in &ctxs {
                for s in left_behind(handlers, c, imp, 0) {
                    keep(s, &mut base, imp);
                }
            }
        }
    }
    answered.retain(|a| a.ends);
    answered
}

/// The paths the other routes of `group` among those `after` one ask for;
/// with `answer`, only of those that answer something.
fn others_of(
    group: Option<&str>,
    after: &[Value],
    answer: bool,
    parent: &Ctx,
    imp: &mut Import,
) -> Vec<Paths> {
    let mut out = Vec::new();
    for r in after {
        if group.is_none()
            || r["group"].as_str() != group
            || answer && list(r, "handle").iter().all(is_middleware)
        {
            continue;
        }
        let sets = list(r, "match");
        if sets.is_empty() || !imp.spend() {
            out.push(Paths::all());
        }
        for m in sets {
            let theirs = imp.unsaid(|imp| matched(m, parent, "", imp));
            out.extend(theirs.into_iter().map(|c| c.paths));
        }
    }
    out
}

/// Whether one of `others` matches some of the same paths.
fn reach(others: &[Paths], paths: &Paths, imp: &mut Import) -> bool {
    // Without the means to tell, it does.
    !imp.charge(others.len() / 16)
        || (others.iter()).any(|o| !matches!(o.both(paths, imp), Both::None))
}

/// Closes what is left of the requests `c` takes once the locations from
/// number `before` on have theirs: a broader route would serve them.
fn unanswered(c: &Ctx, before: usize, tls: bool, imp: &mut Import) {
    // Nothing is broader than all paths (a wildcard's site does not take
    // over from a name's own). Where a pattern is not converted, which paths
    // it is about is not known.
    if c.lost || c.paths == Paths::all() || !c.charge(imp) {
        return;
    }
    let hosts: Vec<String> = c.hosts.iter().filter(|h| *h != EVERY).cloned().collect();
    let same = |s: &Site| s.hosts == hosts && s.locations.iter().all(|l| c.paths.are_of(l));
    if hosts.is_empty() || imp.sites.iter().skip(before).any(same) {
        return;
    }
    let status = c.closed.unwrap_or(404);
    imp.skip(
        c.at.clone(),
        c.paths.prefix.clone(),
        "what nothing in this block answers is not for the blocks after it: it answers 404 until you add a route by hand",
    );
    let c = Ctx {
        mw: Mw::default(),
        scopes: Vec::new(),
        strip: None,
        ..c.on(hosts, HashSet::new(), c.paths.clone())
    };
    place(&c, Action::Respond(status), tls, imp);
}

/// Whether handlers turn somebody away, or may: a sign-in, an answer that
/// is an error, one that is not known here.
fn protects(handlers: &[Value], depth: usize) -> bool {
    depth > MAX_DEPTH
        || handlers
            .iter()
            .any(|h| match h["handler"].as_str().unwrap_or_default() {
                "authentication" => true,
                "static_response" => status(h) >= 400 || sent_elsewhere(h),
                "subroute" => {
                    (list(h, "routes").iter()).any(|r| protects(list(r, "handle"), depth + 1))
                }
                "reverse_proxy" => decides(h),
                "file_server" => false,
                _ => !is_middleware(h),
            })
}

/// What handlers that need not answer leave to the routes after them: a
/// sign-in inside a subroute holds for whatever comes next in Caddy.
fn left_behind(handlers: &[Value], c: &Ctx, imp: &mut Import, depth: usize) -> Vec<Scope> {
    let mut out = Vec::new();
    if depth > MAX_DEPTH {
        return out;
    }
    for h in handlers {
        if !(imp.spend() && c.charge(imp)) {
            return out;
        }
        match h["handler"].as_str().unwrap_or_default() {
            "subroute" => {
                for r in list(h, "routes").iter().filter(|r| !ends(r, 0)) {
                    let (sets, inner) = (list(r, "match"), list(r, "handle"));
                    let mut ctxs = Vec::new();
                    if sets.is_empty() {
                        ctxs.push(c.clone());
                    }
                    for m in sets {
                        // Its own turn has reported everything.
                        ctxs.extend(imp.unsaid(|imp| matched(m, c, &c.at, imp)));
                    }
                    for mut c in ctxs {
                        if c.lost || c.vague {
                            if !protects(inner, 0) {
                                continue;
                            }
                            c.closed = Some(403);
                        }
                        out.extend(left_behind(inner, &c, imp, depth + 1));
                    }
                }
            }
            _ if is_middleware(h) => {
                let h = std::slice::from_ref(h);
                out.push(imp.unsaid(|imp| scope_of(h, c.clone(), imp)));
            }
            "static_response" | "file_server" => return out,
            "reverse_proxy" if !decides(h) => return out,
            _ => out.push(Scope {
                at: c.at.clone(),
                hosts: c.hosts.clone(),
                paths: c.paths.clone(),
                mw: Mw::default(),
                closed: Some(403),
            }),
        }
    }
    out
}

/// The requests an earlier route takes: always when it responds, and from
/// the later routes of its group (Caddyfile `handle` blocks) in any case.
#[derive(Debug)]
struct Answered {
    hosts: Vec<String>,
    paths: Paths,
    group: Option<String>,
    ends: bool,
    /// As in its [`Ctx`].
    unread: usize,
}

impl Answered {
    fn by(c: &Ctx, group: Option<&str>, ends: bool) -> Self {
        Self {
            hosts: c.hosts.clone(),
            paths: c.paths.clone(),
            group: group.map(str::to_owned),
            ends,
            unread: c.unread,
        }
    }
}

/// Whether these handlers always respond (a proxy, a static answer, files,
/// or a subroute with a route for every request that does).
fn terminal(handlers: &[Value], depth: usize) -> bool {
    depth <= MAX_DEPTH
        && handlers
            .iter()
            .any(|h| match h["handler"].as_str().unwrap_or_default() {
                "static_response" | "file_server" => true,
                "reverse_proxy" => !decides(h),
                "subroute" => !goes_on(list(h, "routes"), depth + 1),
                _ => false,
            })
}

/// Whether a request may come out of these routes without an answer.
fn goes_on(routes: &[Value], depth: usize) -> bool {
    // Groups a request may be past without one.
    let mut past = HashSet::new();
    depth > MAX_DEPTH
        || !routes.iter().any(|r| {
            let group = r["group"].as_str();
            let ends = ends(r, depth);
            let all = !conditional(r) && group.is_none_or(|g| !past.contains(g));
            if !ends {
                past.extend(group);
            }
            all && ends
        })
}

/// Whether nothing comes after a route a request matched: it answers, or
/// says it is the last one.
fn ends(r: &Value, depth: usize) -> bool {
    r["terminal"] == true || terminal(list(r, "handle"), depth)
}

fn conditional(r: &Value) -> bool {
    !list(r, "match").is_empty()
}

/// Whether a proxy asks a backend first who may go on to what comes next,
/// as Caddy's `forward_auth` does, and not only for an answer.
fn decides(h: &Value) -> bool {
    fn proxies(routes: &[Value], depth: usize) -> bool {
        depth > MAX_DEPTH
            || routes
                .iter()
                .flat_map(|r| list(r, "handle"))
                .any(|h| h["handler"] == "reverse_proxy" || proxies(list(h, "routes"), depth + 1))
    }
    list(h, "handle_response").iter().any(|e| {
        let routes = list(e, "routes");
        // An entry with a status only changes the backend's.
        e["status_code"].is_null() && (goes_on(routes, 0) || proxies(routes, 0))
    })
}

/// A redirect that is not for good: to a sign-in page, perhaps.
fn sent_elsewhere(h: &Value) -> bool {
    matches!(status(h), 302 | 303 | 307) && h.pointer("/headers/Location/0").is_some()
}

/// `c` without the hosts and paths an earlier route answers; what is left
/// out is reported (the earlier route's answer is what Caddy gives). Around
/// both are `around` matchers that are not converted.
fn unshadowed(
    c: Ctx,
    around: usize,
    group: Option<&str>,
    answered: &[Answered],
    imp: &mut Import,
) -> Vec<Ctx> {
    let steps: usize = answered.iter().map(|a| a.hosts.len()).sum();
    if !imp.charge(steps.saturating_mul(c.hosts.len()) / 256) {
        return Vec::new();
    }
    let mut pieces = vec![c];
    // First those that take all of these requests: nothing gets past them.
    let all = |a: &&Answered| a.unread <= around;
    let some = answered.iter().filter(|a| !all(a));
    for a in answered.iter().filter(all).chain(some) {
        if !(a.ends || (a.group.is_some() && a.group.as_deref() == group)) {
            continue;
        }
        let mut next = Vec::new();
        for c in pieces {
            // Nearly all are about other hosts.
            let apart = |a: &[String], c: &[String]| match (a, c) {
                ([a], [c]) => !covers(a, c),
                _ => false,
            };
            if apart(&a.hosts, &c.hosts) || !a.paths.cover(&c.paths) {
                next.push(c);
                continue;
            }
            let (inside, outside): (Vec<&String>, Vec<&String>) =
                (c.hosts.iter()).partition(|h| a.hosts.iter().any(|p| covers(p, h)));
            if inside.is_empty() {
                next.push(c);
                continue;
            }
            // Names that only came with a pattern are not worth a word.
            let said: Vec<&str> = (inside.iter().filter(|h| !c.added.contains(**h)))
                .map(|h| if *h == EVERY { "every host" } else { h })
                .collect();
            if !said.is_empty() {
                imp.skip(
                    c.at.clone(),
                    format!("{} {}", said.join(", "), c.paths.prefix),
                    if all(&a) {
                        "never reached in Caddy (an earlier route answers these requests first): not converted, so the earlier route's answer stays"
                    } else {
                        "Caddy comes here for what an earlier route does not match. That one's matcher is not converted, so it refuses all of these requests until you convert both by hand"
                    },
                );
            }
            if !outside.is_empty() {
                let mut gone = c.gone.clone();
                Rc::make_mut(&mut gone).extend(inside.into_iter().cloned());
                let hosts = outside.into_iter().cloned().collect();
                next.push(Ctx { hosts, gone, ..c });
            }
        }
        pieces = next;
    }
    pieces
}

/// The contexts one matcher set gives (one per path).
fn matched(m: &Value, parent: &Ctx, at: &str, imp: &mut Import) -> Vec<Ctx> {
    let mut out = Vec::new();
    let Some(obj) = m.as_object() else {
        return out;
    };
    // A matcher the gateway cannot express (client address, header,
    // `not`…) may be what refuses clients: the hosts and paths it names
    // answer 403 rather than being served by a broader route.
    let expression = obj.get("path_regexp").filter(|_| !obj.contains_key("path"));
    let unread = obj.keys().find(|k| {
        !matches!(k.as_str(), "host" | "path") && !(*k == "path_regexp" && expression.is_some())
    });
    let closed = match unread {
        Some(k) => {
            imp.skip(
                at,
                format!("{k} matcher"),
                "only host and path matchers are converted: what this route covers answers 403 until you convert it by hand",
            );
            Some(403)
        }
        None => parent.closed,
    };
    let (hosts, added) = match hosts_of(m) {
        None => (parent.hosts.clone(), parent.added.clone()),
        Some(asked) => {
            if !imp.charge(asked.len().saturating_mul(parent.hosts.len()) / 256) {
                return out;
            }
            let mut named = Vec::new();
            let mut added = Vec::new();
            let mut seen = HashSet::new();
            let written: HashSet<&String> = asked
                .iter()
                .chain(parent.hosts.iter().filter(|h| !parent.added.contains(*h)))
                .collect();
            for h in &parent.hosts {
                for h in asked.iter().filter_map(|a| meet(a, h)) {
                    if !parent.gone.contains(&h) && seen.insert(h.clone()) {
                        let list = if written.contains(&h) {
                            &mut named
                        } else {
                            &mut added
                        };
                        list.push(h);
                    }
                }
            }
            let only = added.iter().cloned().collect();
            named.append(&mut added);
            (named, only)
        }
    };
    // No host is one of the parent's and one of these.
    if hosts.is_empty() {
        return out;
    }
    let strip = parent.strip.as_deref().unwrap_or_default();
    let mut paths: Vec<(&str, Result<Paths, String>)> = obj
        .get("path")
        .and_then(Value::as_array)
        .map(|p| p.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let read = Pattern::new(p).map_err(str::to_owned);
            (p, read.and_then(|p| Paths::of(p, strip, imp)))
        })
        .collect();
    if let Some(x) = expression {
        let pattern = x["pattern"].as_str().unwrap_or_default();
        let read = if pattern.contains('{') && pattern.contains("{http.") {
            Err("placeholders are not converted".to_owned())
        } else if strip.is_empty() {
            imp.path_regex(pattern)
        } else {
            Err("it is about the path without the prefix taken off before".to_owned())
        };
        let read = read.map(|x| Paths {
            also: Some(Also::Whole(x)),
            ..Paths::all()
        });
        paths.push((pattern, read));
    }
    let new = |paths: &Paths, lost: bool, vague: bool| Ctx {
        at: at.to_owned(),
        closed,
        lost: parent.lost || lost,
        vague: parent.vague || vague,
        unread: parent.unread + usize::from(unread.is_some() || lost || vague),
        ..parent.on(hosts.clone(), added.clone(), paths.clone())
    };
    if paths.is_empty() {
        out.push(new(&parent.paths, false, false));
    }
    for (text, p) in paths {
        if !(imp.charge(hosts.len() / 64) && parent.charge(imp)) {
            return Vec::new();
        }
        out.push(match p.as_ref().map(|p| (p, parent.paths.both(p, imp))) {
            Ok((_, Both::Paths(p))) => new(&p, false, false),
            // No path matches both.
            Ok((_, Both::None)) => continue,
            Ok((p, Both::Unknown)) => {
                imp.skip(
                    at,
                    text,
                    "a second path pattern with * inside: not converted, and where it refuses clients every path it matches answers 403",
                );
                new(p, false, true)
            }
            Err(why) => {
                imp.skip(
                    at,
                    text,
                    &format!("not converted ({why}): where it refuses clients, the paths around it answer 403 until you add the route by hand"),
                );
                new(&parent.paths, true, false)
            }
        });
    }
    out
}

/// What adjusting-only handlers add for the requests `c` matches.
fn scope_of(handlers: &[Value], c: Ctx, imp: &mut Import) -> Scope {
    let mut delta = Ctx {
        mw: Mw::default(),
        root: None,
        scopes: Vec::new(),
        ..c
    };
    let strip = delta.strip.clone();
    for h in handlers {
        if !middleware(h, &mut delta, imp) {
            delta.closed = Some(403);
        }
    }
    if delta.strip != strip || delta.root.is_some() {
        imp.skip(
            delta.at.clone(),
            "a path rewrite or root for some requests only",
            "not converted: what it covers answers 403 until you convert it by hand",
        );
        delta.closed = Some(403);
    }
    Scope {
        at: delta.at,
        hosts: delta.hosts,
        paths: delta.paths,
        mw: delta.mw,
        closed: delta.closed,
    }
}

/// A location still being built: its hosts and paths, and the rest.
#[derive(Debug, Clone)]
struct Piece {
    hosts: Vec<String>,
    paths: Paths,
    loc: Location,
}

/// The pieces of a location once a scope before it applies: covered paths
/// take the scope's additions; a broader location gets a narrower copy for
/// the scope's paths ahead of it, so they are not served without them.
fn apply_scope(pieces: Vec<Piece>, s: &Scope, imp: &mut Import) -> Vec<Piece> {
    let mut out = Vec::new();
    for mut p in pieces {
        let (inside, outside): (Vec<String>, Vec<String>) = std::mem::take(&mut p.hosts)
            .into_iter()
            .partition(|h| s.hosts.iter().any(|o| covers(o, h)));
        if !outside.is_empty() {
            out.push(Piece {
                hosts: outside,
                ..p.clone()
            });
        }
        if inside.is_empty() {
            continue;
        }
        p.hosts = inside;
        let narrow = if s.paths.cover(&p.paths) {
            None
        } else {
            match p.paths.both(&s.paths, imp) {
                Both::None => {
                    out.push(p);
                    continue;
                }
                Both::Paths(paths) => Some(paths),
                Both::Unknown if !s.protects() => {
                    out.push(p);
                    continue;
                }
                // More than the scope asks for, never less.
                Both::Unknown => {
                    let why = "two path patterns cannot be one here: what this route asks for or refuses holds for all paths of a later one's pattern";
                    imp.skip(s.at.clone(), "a route before another pattern", why);
                    None
                }
            }
        };
        match narrow {
            None => out.push(Piece {
                loc: scoped(p.loc, s, imp),
                ..p
            }),
            Some(paths) => {
                out.push(Piece {
                    paths,
                    hosts: p.hosts.clone(),
                    loc: scoped(p.loc.clone(), s, imp),
                });
                out.push(p);
            }
        }
    }
    out
}

/// `loc` with what the scope adds; the location's own headers win, as its
/// handlers run after the scope's.
fn scoped(mut loc: Location, s: &Scope, imp: &mut Import) -> Location {
    if let Some(status) = s.closed {
        loc.action = Action::Respond(status);
    }
    for (own, outer) in [
        (&mut loc.mw.request_headers, &s.mw.request_headers),
        (&mut loc.mw.response_headers, &s.mw.response_headers),
    ] {
        for (k, v) in outer {
            if !own.keys().any(|o| o.eq_ignore_ascii_case(k)) {
                own.insert(k.clone(), v.clone());
            }
        }
    }
    loc.mw.compress |= s.mw.compress;
    s.mw.max_body.into_iter().for_each(|n| loc.mw.limit_body(n));
    if !s.mw.basic_auth.is_empty() {
        if loc.mw.basic_auth.is_empty() || loc.mw.basic_auth == s.mw.basic_auth {
            loc.mw.basic_auth.clone_from(&s.mw.basic_auth);
        } else {
            // A client had to pass both; joining the accounts would let
            // either list in.
            imp.skip(
                s.at.clone(),
                "two basic_auth layers on the same paths",
                "a client had to pass both: the route answers 403 until you convert it by hand",
            );
            loc.action = Action::Respond(403);
        }
    }
    loc
}

fn handle(
    handlers: &[Value],
    mut ctx: Ctx,
    tls: bool,
    imp: &mut Import,
    depth: usize,
) -> Vec<Answered> {
    let mut action = None;
    let mut answered = Vec::new();
    for h in handlers {
        if !imp.spend() {
            return answered;
        }
        let kind = h["handler"].as_str().unwrap_or_default();
        let a = match kind {
            "subroute" => {
                let inner = list(h, "routes");
                answered = routes(inner, &ctx, answered, tls, imp, depth + 1);
                if !goes_on(inner, depth + 1) {
                    return answered;
                }
                // The next handler gets what none of them answers, with
                // what they add on the way.
                for s in left_behind(std::slice::from_ref(h), &ctx, imp, 0) {
                    keep(s, &mut ctx, imp);
                }
                continue;
            }
            _ if is_middleware(h) => {
                if !middleware(h, &mut ctx, imp) {
                    ctx.closed = Some(403);
                }
                continue;
            }
            "reverse_proxy" if decides(h) => {
                imp.skip(
                    ctx.at.clone(),
                    "forward_auth (a reverse_proxy that goes on after a good answer)",
                    "not converted: the route answers 403 until you add forward_auth to it by hand",
                );
                ctx.closed = Some(403);
                continue;
            }
            // A handler that is not converted answers 503 rather than
            // leaving its paths to a broader route.
            "reverse_proxy" => proxy(h, &mut ctx, imp).unwrap_or(Action::Respond(503)),
            "static_response" => static_response(h, &ctx, imp),
            "file_server" => {
                let root = h["root"]
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| ctx.root.clone());
                match root {
                    _ if ctx.strip.is_some() => {
                        imp.skip(
                            ctx.at.clone(),
                            "file_server under a removed prefix",
                            "the gateway looks for files by the whole path: the route answers 503 until you set one up by hand",
                        );
                        Action::Respond(503)
                    }
                    Some(root) if !root.contains('{') => Action::Static {
                        root,
                        index: Vec::new(),
                        fallback: None,
                    },
                    _ => {
                        imp.skip(
                            ctx.at.clone(),
                            "file_server",
                            "needs a fixed root folder: the route answers 503 until you set one by hand",
                        );
                        Action::Respond(503)
                    }
                }
            }
            other => {
                // Plugins such as rate limits or forward authentication
                // may be what protects the route.
                imp.skip(
                    ctx.at.clone(),
                    format!("{other} handler"),
                    "not converted: the route answers 403 until you add it by hand",
                );
                ctx.closed = Some(403);
                continue;
            }
        };
        action = Some(a);
        break;
    }
    let action = match (ctx.closed, action) {
        (Some(status), _) => Action::Respond(status),
        (None, Some(a)) => a,
        (None, None) => return answered,
    };
    if ctx.hosts.iter().any(|h| h == EVERY) {
        imp.skip(
            ctx.at.clone(),
            "route without host",
            "it is for every host: converted for the names of this server's other routes only, so add a catch-all route by hand if there are more",
        );
        ctx.hosts.retain(|h| h != EVERY);
    }
    let around = ctx.unread;
    for ctx in unshadowed(ctx, around, None, &answered, imp) {
        if !ctx.hosts.is_empty() {
            place(&ctx, action.clone(), tls, imp);
        }
    }
    answered
}

/// Adds the location of `ctx`, with what earlier routes add to it.
fn place(ctx: &Ctx, action: Action, tls: bool, imp: &mut Import) {
    let mut pieces = vec![Piece {
        hosts: ctx.hosts.clone(),
        paths: ctx.paths.clone(),
        loc: Location {
            at: ctx.at.clone(),
            prefix: "/".into(),
            exact: false,
            regex: None,
            taken: None,
            begins: None,
            priority: 0,
            methods: Vec::new(),
            action,
            mw: ctx.mw.clone(),
        },
    }];
    for s in &ctx.scopes {
        for p in &pieces {
            let hosts = p.hosts.len().saturating_mul(1 + s.hosts.len());
            if !(imp.charge(1 + hosts / 256)
                && imp.charge_lists(&s.mw)
                && imp.charge_route(&p.loc.mw, &p.loc.action))
            {
                return;
            }
        }
        pieces = apply_scope(pieces, s, imp);
    }
    for Piece {
        hosts,
        paths,
        mut loc,
    } in pieces
    {
        if let (Action::Proxy { rewrite, .. }, Some(gone)) = (&mut loc.action, &ctx.strip) {
            let left = paths.prefix.get(gone.len()..).unwrap_or_default();
            let left = if left.is_empty() { "/" } else { left };
            *rewrite = Some(super::Rewrite::Matched(left.to_owned()));
        }
        if paths.prefix.contains(|c: char| c.is_ascii_uppercase()) && !loc.restricts() {
            imp.skip(
                ctx.at.clone(),
                format!("other letter cases of {}", paths.prefix),
                "Caddy does not look at letter case in paths; the gateway serves this one as it is written",
            );
        }
        loc.regex = paths.regex();
        loc.taken = paths.any_case();
        loc.exact = paths.exact;
        loc.prefix = paths.location();
        imp.add_site(Site {
            at: ctx.at.clone(),
            hosts,
            tls,
            forwarded: None,
            locations: vec![loc],
        });
    }
}

/// What a `static_response` answers. One that hangs up refuses.
fn status(h: &Value) -> u16 {
    if h["abort"] == true {
        return 403;
    }
    h["status_code"]
        .as_u64()
        .or_else(|| h["status_code"].as_str().and_then(|s| s.parse().ok()))
        .and_then(|s| u16::try_from(s).ok())
        .unwrap_or(200)
}

fn static_response(h: &Value, ctx: &Ctx, imp: &mut Import) -> Action {
    let code = status(h);
    match h.pointer("/headers/Location/0").and_then(Value::as_str) {
        Some(loc) => {
            let same = loc.strip_suffix("{http.request.uri}");
            match same {
                Some("https://{http.request.host}") => Action::RedirectHttps(code),
                Some(origin)
                    if (origin.starts_with("https://") || origin.starts_with("http://"))
                        && !origin.contains('{')
                        && origin.splitn(4, '/').nth(3).is_none() =>
                {
                    Action::Redirect {
                        to: origin.trim_end_matches('/').to_owned(),
                        status: code,
                    }
                }
                _ => {
                    // One to a sign-in page keeps visitors out.
                    let status = if sent_elsewhere(h) { 403 } else { 503 };
                    imp.skip(
                        ctx.at.clone(),
                        format!("redir {loc}"),
                        &format!("only redirects to another origin with the same path are converted: the route answers {status} until you add it by hand"),
                    );
                    Action::Respond(status)
                }
            }
        }
        None => {
            if h.get("body").is_some() {
                imp.skip(
                    ctx.at.clone(),
                    "respond body",
                    "the answer's text is not kept: only the status is",
                );
            }
            Action::Respond(code)
        }
    }
}

fn is_middleware(h: &Value) -> bool {
    match h["handler"].as_str().unwrap_or_default() {
        "vars" | "encode" | "headers" | "authentication" | "log" => true,
        "request_body" => h.get("set").is_none(),
        "rewrite" => h.get("strip_path_prefix").is_some(),
        _ => false,
    }
}

/// Applies a handler that adjusts the request; false when its protection
/// was not converted (the route then answers 403).
fn middleware(h: &Value, ctx: &mut Ctx, imp: &mut Import) -> bool {
    match h["handler"].as_str().unwrap_or_default() {
        "vars" => {
            if let Some(root) = h["root"].as_str() {
                ctx.root = Some(root.to_owned());
            }
        }
        "rewrite" => {
            let gone = h["strip_path_prefix"].as_str().unwrap_or_default();
            let gone = gone.trim_end_matches('/');
            // Elsewhere, matchers after it would mean other paths than here.
            if ctx.strip.is_some()
                || ctx.paths.exact
                || !ctx.paths.prefix.eq_ignore_ascii_case(gone)
            {
                imp.skip(
                    ctx.at.clone(),
                    format!("strip_path_prefix {gone}"),
                    "only removing the prefix the route matches is converted: the route answers 403 until you add it by hand",
                );
                return false;
            }
            ctx.strip = Some(gone.to_owned());
        }
        "encode" => ctx.mw.compress = true,
        "request_body" => {
            if let Some(n) = h["max_size"].as_u64().filter(|n| *n > 0) {
                ctx.mw.limit_body(n);
            }
            if h.get("read_timeout").or(h.get("write_timeout")).is_some() {
                imp.skip(
                    ctx.at.clone(),
                    "request_body timeouts",
                    "the gateway's own limits on slow bodies apply",
                );
            }
        }
        "headers" => headers(h, None, true, ctx, imp),
        "log" => imp.default_applies(ctx.at.clone(), "log"),
        "authentication" => {
            let accounts = h
                .pointer("/providers/http_basic/accounts")
                .and_then(Value::as_array);
            // No account at all would leave the route open.
            let mut ok = accounts.is_some_and(|a| !a.is_empty());
            let before = std::mem::take(&mut ctx.mw.basic_auth);
            for a in accounts.into_iter().flatten() {
                let user = a["username"].as_str().unwrap_or_default();
                // `caddy adapt` writes the hash as it is (Caddy 2.6 and
                // later); older configurations hold it in base64.
                let hash = a["password"].as_str().and_then(|p| {
                    if is_bcrypt(p) {
                        Some(p.to_owned())
                    } else {
                        base64::engine::general_purpose::STANDARD
                            .decode(p)
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                    }
                });
                match hash {
                    Some(hash) if is_bcrypt(&hash) => {
                        ctx.mw.basic_auth.push((user.to_owned(), hash));
                    }
                    _ => {
                        imp.skip(
                            ctx.at.clone(),
                            format!("basic_auth user {user}"),
                            "only bcrypt hashes are converted",
                        );
                        ok = false;
                    }
                }
            }
            if !before.is_empty() && before != ctx.mw.basic_auth {
                imp.skip(
                    ctx.at.clone(),
                    "two basic_auth layers on the same paths",
                    "a client had to pass both, and one list here would let either in",
                );
                ok = false;
            }
            if !ok {
                imp.skip(
                    ctx.at.clone(),
                    "authentication",
                    "its users were not converted: the route answers 403 until you add them by hand",
                );
                return false;
            }
        }
        _ => {}
    }
    true
}

fn is_bcrypt(h: &str) -> bool {
    ["$2a$", "$2b$", "$2y$"].iter().any(|p| h.starts_with(p))
}

/// The header rules of `h`. `upstream`: what the placeholders for the
/// backend's address stand for, where there is one backend. `early`: they
/// are carried out before the application answers.
fn headers(h: &Value, upstream: Option<&str>, early: bool, ctx: &mut Ctx, imp: &mut Import) {
    let at = ctx.at.clone();
    for (side, target) in [
        ("request", &mut ctx.mw.request_headers),
        ("response", &mut ctx.mw.response_headers),
    ] {
        let Some(ops) = h[side].as_object() else {
            continue;
        };
        // Set before the application answers: its own values join it.
        let deferred = ops.get("deferred") == Some(&Value::Bool(true));
        let joined = side == "response" && early && !deferred;
        for (op, v) in ops {
            match op.as_str() {
                "set" | "add" => {
                    for (k, vals) in v.as_object().into_iter().flatten() {
                        let vals = vals.as_array().map(Vec::as_slice).unwrap_or_default();
                        let what = format!("header {k}");
                        let val = match vals.first().and_then(Value::as_str) {
                            Some(
                                "{http.reverse_proxy.upstream.hostport}"
                                | "{http.reverse_proxy.upstream.host}",
                            ) => upstream,
                            val => val.filter(|v| !v.contains('{')),
                        };
                        let Some(val) = val else {
                            let mut why = "headers built from placeholders are not converted";
                            let of = k.to_ascii_lowercase();
                            let own = format!("{{http.request.header.{of}}}");
                            let theirs = vals.iter().filter_map(Value::as_str);
                            if side == "request"
                                && op == "set"
                                && !super::OWN_HEADERS.contains(&of.as_str())
                                && !theirs
                                    .into_iter()
                                    .any(|v| v.to_ascii_lowercase().contains(&own))
                                && super::put_header(target, k, "", true).is_ok()
                            {
                                // Nobody would replace a visitor's now.
                                why = "headers built from placeholders are not converted: the application does not get this one, nor what a visitor sends in its place";
                            }
                            imp.skip(at.clone(), what, why);
                            continue;
                        };
                        let mut val = val.to_owned();
                        for more in vals.iter().skip(1) {
                            let more = more.as_str().filter(|m| !m.contains('{'));
                            match more.and_then(|m| super::both_values(k, &val, m)) {
                                Some(both) => val = both,
                                None => {
                                    let why = "only its first value is converted";
                                    imp.skip(at.clone(), what.clone(), why);
                                }
                            }
                        }
                        let adds = op == "add" || (joined && super::has_many_values(k));
                        let how = if adds { "+" } else { "" };
                        let name = format!("{how}{k}");
                        if op == "set" {
                            // It takes the place of an earlier one.
                            target.retain(|n, _| !n.eq_ignore_ascii_case(&name));
                        }
                        let val = val.as_str();
                        if let Err(why) = super::put_header(target, &name, val, side == "request") {
                            imp.skip(at.clone(), what, why);
                        }
                    }
                }
                "delete" => {
                    for k in v.as_array().into_iter().flatten().filter_map(Value::as_str) {
                        let what = format!("header -{k}");
                        if k.contains('*') {
                            let why = "patterns of names are not converted";
                            imp.skip(at.clone(), what, why);
                        } else if let Err(why) = super::put_header(target, k, "", false) {
                            imp.skip(at.clone(), what, why);
                        }
                    }
                }
                "deferred" => {}
                "require" => imp.skip(
                    at.clone(),
                    "header rules for some answers",
                    "they apply to every answer here",
                ),
                other => imp.skip(
                    at.clone(),
                    format!("header {other}"),
                    "only set, add and delete are converted",
                ),
            }
        }
    }
}

/// How `transport.tls` recognizes the backends. What cannot be taken over
/// is reported: their certificates are then checked by the usual rules.
fn backend_tls(t: &Value, at: &str, imp: &mut Import) -> ployrix_gateway_config::UpstreamTls {
    let mut out = ployrix_gateway_config::UpstreamTls::default();
    match t["server_name"].as_str() {
        Some(n) if n.contains('{') => imp.skip(
            at,
            "tls server_name",
            "names built from placeholders are not converted",
        ),
        Some(n) if !n.is_empty() => out.server_name = Some(n.to_owned()),
        _ => {}
    }
    // Authorities written into the configuration: DER in base64.
    let inline = t["root_ca_pool"]
        .as_array()
        .or_else(|| t.pointer("/ca/trusted_ca_certs").and_then(Value::as_array));
    if let Some(certs) = inline {
        let pem: String = certs
            .iter()
            .filter_map(Value::as_str)
            .map(super::pem_certificate)
            .collect();
        out.ca = (!pem.is_empty()).then_some(pem);
    }
    if t["insecure_skip_verify"] == true {
        imp.skip(
            at,
            "tls_insecure_skip_verify",
            "not converted: the gateway always checks the certificate; for a private or self-signed one set tls.ca or tls.pins on the upstream, or its requests fail",
        );
    }
    for k in t.as_object().into_iter().flatten().map(|(k, _)| k.as_str()) {
        let known = matches!(k, "server_name" | "root_ca_pool" | "insecure_skip_verify")
            || (k == "ca" && out.ca.is_some());
        if !known {
            let trusts = k == "ca" || k.starts_with("root_ca");
            imp.skip(
                at,
                format!("transport tls {k}"),
                if trusts {
                    "not converted: paste the authority's certificate into the upstream's tls.ca. Until then every authority this system knows is trusted instead of that one, and a certificate that only it signed fails"
                } else {
                    "set the upstream's tls block by hand (client_certificate)"
                },
            );
        }
    }
    out
}

fn proxy(h: &Value, ctx: &mut Ctx, imp: &mut Import) -> Option<Action> {
    if h.get("handle_response").is_some() {
        imp.skip(
            ctx.at.clone(),
            "handle_response",
            "not converted: the backend's own answers are passed on, error pages too",
        );
    }
    let tls = h
        .pointer("/transport/tls")
        .map(|t| backend_tls(t, &ctx.at, imp));
    if h.get("dynamic_upstreams").is_some() {
        imp.skip(
            ctx.at.clone(),
            "dynamic upstreams",
            "not converted: list the backends",
        );
        return None;
    }
    let mut targets = Vec::new();
    for u in h["upstreams"].as_array().into_iter().flatten() {
        let dial = u["dial"].as_str().unwrap_or_default();
        if dial.contains('{') {
            imp.skip(
                ctx.at.clone(),
                dial,
                "addresses built from placeholders are not converted",
            );
            return None;
        }
        let dial = match dial.strip_prefix("unix/") {
            Some(_) if tls.is_some() => {
                imp.skip(
                    ctx.at.clone(),
                    dial,
                    "TLS over a Unix socket is not converted",
                );
                return None;
            }
            Some(p) => format!("unix:{p}"),
            None if tls.is_some() => format!("https://{dial}"),
            None => dial.to_owned(),
        };
        targets.push((dial, 1));
    }
    let health_check = h
        .pointer("/health_checks/active")
        .and_then(|c| health_check(c, ctx, imp));
    if h.pointer("/health_checks/passive").is_some() {
        imp.default_applies(ctx.at.clone(), "health_checks.passive");
    }
    let mut hash_by = HashBy::Client;
    let selection = h.pointer("/load_balancing/selection_policy");
    let named = |k: &str| {
        let n = selection.and_then(|p| p[k].as_str()).unwrap_or_default();
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
        ((1..=64).contains(&n.len()) && n.bytes().all(plain)).then(|| n.to_owned())
    };
    let policy = selection.and_then(|p| p["policy"].as_str());
    let balancing = match policy {
        Some("least_conn") => Some("least_connections"),
        Some("ip_hash" | "client_ip_hash") => Some("consistent_hash"),
        Some(p @ ("uri_hash" | "header" | "query")) => {
            let by = match p {
                "uri_hash" => Some(HashBy::Uri),
                "header" => named("field").map(HashBy::Header),
                _ => named("key").map(HashBy::Query),
            };
            match by {
                Some(by) => hash_by = by,
                None => imp.skip(
                    ctx.at.clone(),
                    format!("lb_policy {p}"),
                    "hashing uses the client address, not this key",
                ),
            }
            Some("consistent_hash")
        }
        Some("weighted_round_robin") => {
            let weights = selection.and_then(|p| p["weights"].as_array());
            for (t, w) in targets.iter_mut().zip(weights.into_iter().flatten()) {
                match w.as_u64().and_then(|w| u32::try_from(w).ok()) {
                    Some(w) => t.1 = w,
                    None => imp.skip(
                        ctx.at.clone(),
                        "lb_policy weighted_round_robin",
                        "a weight that is no number is 1",
                    ),
                }
            }
            // Caddy sends nothing to a target of weight 0.
            if targets.iter().any(|t| t.1 > 0) {
                targets.retain(|t| t.1 > 0);
            } else {
                for t in &mut targets {
                    t.1 = 1;
                }
                imp.skip(
                    ctx.at.clone(),
                    "lb_policy weighted_round_robin",
                    "every target has weight 0: they get weight 1",
                );
            }
            None
        }
        Some("round_robin" | "random" | "cookie") | None => None,
        Some(p) => {
            imp.skip(
                ctx.at.clone(),
                format!("lb_policy {p}"),
                "round robin is used",
            );
            None
        }
    };
    // The cookie policy's `max_age` is in nanoseconds.
    let sticky = selection.filter(|p| p["policy"] == "cookie").map(|p| {
        let age = p["max_age"].as_u64().map(|n| n / 1_000_000_000);
        super::sticky(p["name"].as_str(), age)
    });
    let tls = tls.filter(|t| *t != ployrix_gateway_config::UpstreamTls::default());
    let group = imp.group_with(Group {
        targets: targets.clone(),
        balancing,
        sticky,
        tls,
        hash_by,
        health_check,
        ..Group::default()
    });
    let only = Some(&targets).filter(|t| t.len() == 1 && !t[0].0.starts_with("unix:"));
    let only = only.map(|t| super::host_of(&t[0].0));
    headers(&h["headers"], only.as_deref(), false, ctx, imp);
    Some(Action::Proxy {
        group,
        rewrite: None,
    })
}

/// An active health check. What cannot be taken over is reported.
fn health_check(
    c: &Value,
    ctx: &Ctx,
    imp: &mut Import,
) -> Option<ployrix_gateway_config::HealthCheck> {
    // Durations are in nanoseconds.
    let ms = |k: &str| c[k].as_u64().map(|n| n / 1_000_000);
    let path = c["uri"].as_str().or_else(|| c["path"].as_str());
    let own_way = c.get("upstream").is_some() || c["method"].as_str().is_some_and(|m| m != "GET");
    let check = path.filter(|_| !own_way).and_then(|p| {
        let (interval, timeout) = (ms("interval"), ms("timeout"));
        super::health_check(
            p,
            Some(interval.unwrap_or(30_000)),
            Some(timeout.unwrap_or(5_000)),
        )
    });
    let Some(mut check) = check else {
        imp.skip(
            ctx.at.clone(),
            "health_checks",
            "set this on the upstream by hand",
        );
        return None;
    };
    check.port = c["port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0);
    let count = |k: &str| c[k].as_u64().filter(|n| *n > 0).map(|n| n.min(100) as u32);
    check.healthy_threshold = count("passes").unwrap_or(check.healthy_threshold);
    check.unhealthy_threshold = count("fails").unwrap_or(check.unhealthy_threshold);
    // One digit is a class: 2 is every 2xx.
    check.expect_status = match c["expect_status"].as_u64() {
        None | Some(0) => None,
        Some(n @ 1..=5) => format!("{n}xx").parse().ok(),
        Some(n) => n.to_string().parse().ok(),
    };
    if check.expect_status.is_none() && c["expect_status"].as_u64().is_some_and(|n| n > 0) {
        imp.skip(ctx.at.clone(), "health_status", super::NO_SUCH_STATUS);
    }
    if let Some(text) = c["expect_body"].as_str().filter(|t| !t.is_empty()) {
        let plain = !text.contains(|x| "\\.+*?()|[]{}^$".contains(x));
        if plain && text.len() <= ployrix_gateway_config::MAX_EXPECT_BODY {
            check.expect_body = Some(text.to_owned());
        } else {
            imp.skip(
                ctx.at.clone(),
                "health_body",
                "a pattern: set a text the page has as expect_body by hand",
            );
        }
    }
    for (k, v) in c["headers"].as_object().into_iter().flatten() {
        match v.as_array().and_then(|a| a.first()).and_then(Value::as_str) {
            Some(host) if k.eq_ignore_ascii_case("host") => {
                check.host = super::check_host(host);
                if check.host.is_none() {
                    imp.skip(ctx.at.clone(), "health_headers Host", super::NO_CHECK_HOST);
                }
            }
            _ => imp.skip(
                ctx.at.clone(),
                format!("health_headers {k}"),
                "checks send no headers of their own",
            ),
        }
    }
    Some(check)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// What `caddy adapt` makes of:
    /// ```text
    /// example.com {
    ///     encode gzip
    ///     handle_path /api/* { reverse_proxy 10.0.0.1:9000 }
    ///     handle { reverse_proxy app:8080 app2:8080 { lb_policy least_conn } }
    /// }
    /// www.example.com { redir https://example.com{uri} permanent }
    /// files.example.com { root * /srv/files; file_server }
    /// ```
    const ADAPTED: &str = r#"{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[
      {"match":[{"host":["www.example.com"]}],"handle":[{"handler":"subroute","routes":[{"handle":[
        {"handler":"static_response","headers":{"Location":["https://example.com{http.request.uri}"]},"status_code":301}]}]}],"terminal":true},
      {"match":[{"host":["files.example.com"]}],"handle":[{"handler":"subroute","routes":[
        {"handle":[{"handler":"vars","root":"/srv/files"}]},
        {"handle":[{"handler":"file_server","hide":["./Caddyfile"]}]}]}],"terminal":true},
      {"match":[{"host":["example.com"]}],"handle":[{"handler":"subroute","routes":[
        {"handle":[{"encodings":{"gzip":{}},"handler":"encode","prefer":["gzip"]}]},
        {"group":"group2","handle":[{"handler":"subroute","routes":[{"handle":[
          {"handler":"rewrite","strip_path_prefix":"/api"}]},{"handle":[
          {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.1:9000"}]}]}]}],"match":[{"path":["/api/*"]}]},
        {"group":"group2","handle":[{"handler":"subroute","routes":[{"handle":[
          {"handler":"reverse_proxy","load_balancing":{"selection_policy":{"policy":"least_conn"}},
           "upstreams":[{"dial":"app:8080"},{"dial":"app2:8080"}]}]}]}]},
        {"match":[{"remote_ip":{"ranges":["10.0.0.0/8"]}}],"handle":[{"handler":"static_response","status_code":403}]}
      ]}],"terminal":true}
    ]}}}}}"#;

    #[test]
    fn backends_over_tls_keep_their_name_and_authority() {
        let proxy = |tls: Value| {
            let mut imp = Import::default();
            let mut ctx = Ctx {
                at: "route 1".into(),
                hosts: Vec::new(),
                gone: Rc::default(),
                added: HashSet::new(),
                paths: Paths::all(),
                mw: Mw::default(),
                strip: None,
                root: None,
                closed: None,
                lost: false,
                vague: false,
                unread: 0,
                scopes: Vec::new(),
            };
            let h = serde_json::json!({"upstreams": [{"dial": "10.0.0.1:8443"}],
                "transport": {"protocol": "http", "tls": tls}});
            let done = super::proxy(&h, &mut ctx, &mut imp);
            assert!(matches!(done, Some(Action::Proxy { .. })));
            imp
        };
        let imp = proxy(serde_json::json!({}));
        assert_eq!(imp.groups[0].targets[0].0, "https://10.0.0.1:8443");
        assert_eq!(imp.groups[0].tls, None);
        assert!(imp.skipped.is_empty(), "{:?}", imp.skipped);

        let der = "QUJD".repeat(20);
        for tls in [
            serde_json::json!({"server_name": "app.internal", "root_ca_pool": [der]}),
            serde_json::json!({"server_name": "app.internal",
                "ca": {"provider": "inline", "trusted_ca_certs": [der]}}),
        ] {
            let imp = proxy(tls);
            let tls = imp.groups[0].tls.clone().expect("tls");
            assert_eq!(tls.server_name.as_deref(), Some("app.internal"));
            let ca = tls.ca.expect("authority");
            assert!(ca.starts_with("-----BEGIN CERTIFICATE-----\nQUJD"));
            assert!(ca.lines().all(|l| l.len() <= 64), "{ca}");
            assert!(imp.skipped.is_empty(), "{:?}", imp.skipped);
        }

        let imp = proxy(serde_json::json!({"insecure_skip_verify": true,
            "server_name": "{http.request.host}", "root_ca_pem_files": ["/ca.pem"]}));
        assert_eq!(imp.groups[0].tls, None);
        assert_eq!(imp.skipped.len(), 3, "{:?}", imp.skipped);
    }

    #[test]
    fn reads_adapted_caddyfile() {
        let imp = read(ADAPTED).expect("read");
        let find = |host: &str, prefix: &str| {
            imp.sites
                .iter()
                .find(|s| s.tls && s.hosts == [host] && s.locations[0].prefix == prefix)
                .unwrap_or_else(|| panic!("{host}{prefix} in {:#?}", imp.sites))
        };
        assert_eq!(
            find("www.example.com", "/").locations[0].action,
            Action::Redirect {
                to: "https://example.com".into(),
                status: 301
            }
        );
        assert!(
            matches!(&find("files.example.com", "/").locations[0].action, Action::Static { root, .. } if root == "/srv/files")
        );
        let api = &find("example.com", "/api").locations[0];
        assert!(
            matches!(&api.action, Action::Proxy { rewrite: Some(w), .. } if w.to_string() == "/")
        );
        assert!(api.mw.compress);
        let root = &find("example.com", "/").locations[0];
        let Action::Proxy { group, .. } = &root.action else {
            panic!("{root:?}")
        };
        let g = imp.groups.iter().find(|g| &g.name == group).expect("group");
        assert_eq!(
            (g.targets.len(), g.balancing),
            (2, Some("least_connections"))
        );
        let redirect = imp.sites.iter().find(|s| !s.tls).expect("automatic https");
        assert_eq!(redirect.locations[0].action, Action::RedirectHttps(308));
        assert_eq!(redirect.hosts.len(), 3);
        assert!(
            imp.skipped.iter().any(|s| s.what == "remote_ip matcher"),
            "{:?}",
            imp.skipped
        );
        assert!(
            read("example.com {\n}")
                .expect_err("caddyfile")
                .contains("caddy adapt")
        );
    }

    #[test]
    fn header_rules_do_here_what_they_do_there() {
        let of = |handlers: serde_json::Value| {
            let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {"listen": [":80"],
                "routes": [{"match": [{"host": ["a.test"]}], "handle": handlers}]}}}}});
            let imp = read(&doc.to_string()).expect("reads");
            let mw = imp.sites[0].locations[0].mw.clone();
            let said = imp.skipped.iter().filter(|s| !s.harmless).count();
            (json!(mw.request_headers), json!(mw.response_headers), said)
        };
        let proxy = |headers: serde_json::Value, dial: &[&str], tls: bool| {
            let up: Vec<_> = dial.iter().map(|d| json!({"dial": d})).collect();
            let mut h = json!({"handler": "reverse_proxy", "upstreams": up, "headers": headers});
            if tls {
                h["transport"] = json!({"protocol": "http", "tls": {}});
            }
            h
        };
        let host =
            json!({"request": {"set": {"Host": ["{http.reverse_proxy.upstream.hostport}"]}}});
        let (req, _, said) = of(json!([proxy(host.clone(), &["app.test:443"], true)]));
        assert_eq!((req, said), (json!({"Host": "app.test"}), 0));
        let (req, _, said) = of(json!([proxy(host, &["a:1", "b:1"], false)]));
        assert_eq!((req, said), (json!({}), 1), "which of the two is not known");
        let rules = json!({"request": {"add": {"X-A": ["1"]}, "delete": ["X-B", "X-C*"]},
            "response": {"set": {"Set-Cookie": ["a=b"], "X-D": ["1", "2"]}, "delete": ["Server"]}});
        let outer = json!({"handler": "headers", "request": {"set": {"x-b": ["1"], "X-E": ["1"]}}});
        let (req, res, said) = of(json!([outer, proxy(rules, &["a:1"], false)]));
        assert_eq!(req, json!({"+X-A": "1", "X-B": "", "X-E": "1"}));
        // What the proxy sets takes the place of the application's.
        assert_eq!(
            res,
            json!({"Set-Cookie": "a=b", "X-D": "1, 2", "Server": ""})
        );
        assert_eq!(said, 1, "the pattern");
        let set = |of: &str, rules: serde_json::Value| json!([{"handler": "headers", of: {"set": rules}}, proxy(json!({}), &["a:1"], false)]);
        let before = json!({"Set-Cookie": ["a=b", "c=d"], "Vary": ["A", "B"]});
        let (_, res, said) = of(set("response", before));
        assert_eq!(res, json!({"+Set-Cookie": "a=b", "+Vary": "A, B"}));
        assert_eq!(said, 1, "the second cookie");
        // Written from what the import cannot know: not left to the visitor,
        // unless it is the visitor's own.
        for (name, value, sent, said) in [
            ("X-User", "{http.auth.user.id}", json!({"X-User": ""}), 1),
            ("X-Id", "{http.request.header.X-Id}", json!({}), 1),
            ("X-Real-IP", "{http.request.remote.host}", json!({}), 1),
        ] {
            let (req, _, n) = of(set("request", json!({name: [value]})));
            assert_eq!((req, n), (sent, said), "{name}");
        }
    }

    #[test]
    fn subroutes_that_fan_out_are_refused_quickly() {
        let mut inner =
            serde_json::json!([{"handle": [{"handler": "static_response", "status_code": 204}]}]);
        for _ in 0..16 {
            inner = serde_json::json!([{"match": [{"path": vec!["/*"; 100]}],
                                         "handle": [{"handler": "subroute", "routes": inner}]}]);
        }
        let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
            {"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": inner}]}
        ]}}}}});
        let t = super::super::worked();
        let r = super::super::plan(
            &serde_json::json!({}),
            &super::super::Request {
                acme: None,
                source: super::super::Source::Caddy,
                text: doc.to_string(),
                tenant: None,
            },
        );
        assert!(r.err().unwrap_or_default().contains("conversion steps"));
        assert!(
            (super::super::worked() - t) < std::time::Duration::from_secs(5),
            "{:?}",
            (super::super::worked() - t)
        );
    }

    /// The first route's action for one server with these routes.
    fn first(routes: serde_json::Value) -> Vec<(String, Action)> {
        let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {
            "listen": [":80"], "routes": routes
        }}}}});
        read(&doc.to_string())
            .expect("read")
            .sites
            .iter()
            .flat_map(|s| {
                s.locations
                    .iter()
                    .map(|l| (l.prefix.clone(), l.action.clone()))
            })
            .collect()
    }

    #[test]
    fn a_server_that_wants_client_certificates_is_closed() {
        for (policy, closed) in [
            (
                serde_json::json!({"client_authentication": {"mode": "require_and_verify"}}),
                true,
            ),
            (serde_json::json!({"match": {"sni": ["a.test"]}}), false),
        ] {
            let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {
                "listen": [":443"], "tls_connection_policies": [policy],
                "routes": [{"match": [{"host": ["a.test"]}], "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]}]}]
            }}}}});
            let imp = read(&doc.to_string()).expect("read");
            let site = imp.sites.iter().find(|s| s.tls).expect("site");
            assert_eq!(site.locations[0].action == Action::Respond(403), closed);
        }
    }

    fn sign_in(user: &str) -> Value {
        serde_json::json!({"handler": "authentication", "providers": {"http_basic": {
            "accounts": [{"username": user, "password": HASH}]}}})
    }

    fn deny() -> Value {
        serde_json::json!({"handler": "static_response", "status_code": 403})
    }

    fn app() -> Value {
        serde_json::json!({"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]})
    }

    fn sub(routes: Value) -> Value {
        serde_json::json!({"handler": "subroute", "routes": routes})
    }

    /// What the gateway does with `path` once these routes of a.test are
    /// imported: `open`, `ask` (for a password) or the status.
    fn asked(routes: &Value, path: &str) -> String {
        let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {"listen": [":80"],
            "routes": [{"match": [{"host": ["a.test"]}], "handle": [sub(routes.clone())]}]}}}}});
        super::super::answer(
            super::super::Source::Caddy,
            &doc.to_string(),
            "a.test",
            path,
        )
    }

    /// Of `*.php` with a sign-in and `*/ok/*` without, all of the second
    /// asks, and the report says so.
    #[test]
    fn a_sign_in_that_reaches_further_than_in_the_source_is_reported() {
        use serde_json::json;
        let routes = json!([{"match": [{"path": ["*.php"]}], "handle": [sign_in("a")]},
                            {"match": [{"path": ["*/ok/*"]}], "handle": [app()]},
                            {"handle": [app()]}]);
        assert_eq!(asked(&routes, "/x/ok/y"), "ask");
        assert_eq!(asked(&routes, "/x/y"), "open");
        let doc = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"],
            "routes": [{"match": [{"host": ["a.test"]}], "handle": [sub(routes)]}]}}}}});
        let imp = read(&doc.to_string()).expect("read");
        let said = |k: &&super::super::Skip| k.reason.contains("holds for all paths");
        assert_eq!(
            imp.skipped.iter().filter(said).count(),
            1,
            "{:?}",
            imp.skipped
        );
    }

    #[test]
    fn path_patterns_keep_what_they_refuse() {
        let refused = [
            ("*.sql", vec!["/d.sql", "/a/D.SQL"], vec!["/", "/d.sqlx"]),
            (
                "*/admin/*",
                vec!["/x/admin/y", "/admin/", "/Admin/x"],
                vec!["/", "/administrator"],
            ),
            (
                "/adm*",
                vec!["/adm", "/admin", "/ADMIN/x", "/adm.php"],
                vec!["/", "/x/adm"],
            ),
            (
                "/admin/*",
                vec!["/admin/x", "/ADMIN/x", "/Admin/"],
                vec!["/", "/administrator"],
            ),
            (
                "/a/*/b",
                vec!["/a/x/b", "/A/x/B"],
                vec!["/", "/a/x/y/b", "/a/b"],
            ),
            ("/x?z", vec!["/xyz"], vec!["/xz", "/x/z"]),
            ("/secret", vec!["/secret", "/SECRET"], vec!["/", "/secrets"]),
            ("*backup*", vec!["/a.backup/x", "/backup"], vec!["/back"]),
        ];
        for (pattern, closed, open) in refused {
            for (first, want) in [(deny(), "403"), (sign_in("u"), "ask")] {
                let routes = serde_json::json!([
                    {"match": [{"path": [pattern]}], "handle": [first]},
                    {"handle": [app()]}
                ]);
                for p in &closed {
                    assert_eq!(asked(&routes, p), want, "{pattern} {p}");
                }
                for p in &open {
                    assert_eq!(asked(&routes, p), "open", "{pattern} {p}");
                }
                // As the caddyfile's handle blocks: the route itself.
                let mut own = vec![first];
                own.push(app());
                let routes = serde_json::json!([
                    {"group": "g", "match": [{"path": [pattern]}], "handle": [sub(serde_json::json!([{"handle": own}]))]},
                    {"group": "g", "handle": [app()]}
                ]);
                for p in &closed {
                    assert_eq!(asked(&routes, p), want, "handle {pattern} {p}");
                }
                for p in &open {
                    assert_eq!(asked(&routes, p), "open", "handle {pattern} {p}");
                }
            }
        }
        let abort = serde_json::json!({"handler": "static_response", "abort": true});
        let routes = serde_json::json!([
            {"match": [{"path": ["/x/*"]}], "handle": [abort]}, {"handle": [app()]}]);
        assert_eq!(asked(&routes, "/x/y"), "403");
        // An expression of the source's own.
        let routes = serde_json::json!([
            {"match": [{"path_regexp": {"name": "x", "pattern": "^/v[0-9]+/admin"}}], "handle": [deny()]},
            {"handle": [app()]}
        ]);
        assert_eq!(asked(&routes, "/v2/admin/x"), "403");
        assert_eq!(asked(&routes, "/v/admin/x"), "open");
        // One that cannot be converted closes what may be behind it.
        for m in [
            serde_json::json!({"path": ["/{http.vars.x}/*"]}),
            serde_json::json!({"path": ["/a%2Fb"]}),
            serde_json::json!({"path_regexp": {"pattern": "^/(?!pub)"}}),
        ] {
            for first in [deny(), sign_in("u")] {
                let routes = serde_json::json!([
                    {"match": [{"path": ["/public/*"]}], "handle": [app()]},
                    {"match": [m], "handle": [first]},
                    {"handle": [app()]}
                ]);
                assert_eq!(asked(&routes, "/x"), "403", "{m}");
                assert_eq!(asked(&routes, "/public/x"), "open", "{m}");
            }
            let routes = serde_json::json!([
                {"match": [m], "handle": [app()]}, {"handle": [app()]}]);
            assert_eq!(asked(&routes, "/x"), "open", "{m}");
        }
    }

    #[test]
    fn the_first_route_that_matches_answers_as_in_caddy() {
        let routes = serde_json::json!([
            {"match": [{"path": ["/admin/public/*"]}], "handle": [app()]},
            {"match": [{"path": ["/admin/*"]}], "handle": [deny()]},
            {"match": [{"path": ["*.css"]}], "handle": [app()]},
            {"match": [{"path": ["/private/*"]}], "handle": [sign_in("u")]},
            {"handle": [app()]}
        ]);
        for (path, want) in [
            ("/admin/public/x", "open"),
            ("/admin/x", "403"),
            ("/admin/x.css", "403"),
            ("/private/x.css", "open"),
            ("/private/x", "ask"),
            ("/PRIVATE/x", "ask"),
            ("/x", "open"),
        ] {
            assert_eq!(asked(&routes, path), want, "{path}");
        }
        // A rule for some names, and one path that has such a name or not.
        let routes = serde_json::json!([
            {"match": [{"path": ["*.sql"]}], "handle": [sign_in("u")]},
            {"match": [{"path": ["/x", "/d.sql"]}], "handle": [app()]},
            {"handle": [deny()]}
        ]);
        for (path, want) in [("/x", "open"), ("/d.sql", "ask"), ("/y.sql", "403")] {
            assert_eq!(asked(&routes, path), want, "{path}");
        }
        // Two scopes on the same paths, one of them an expression.
        let routes = serde_json::json!([
            {"match": [{"path": ["/private/*"]}], "handle": [sign_in("u")]},
            {"match": [{"path": ["*.sql"]}], "handle": [serde_json::json!({"handler": "forward_check"})]},
            {"match": [{"path": ["/api/*"]}], "handle": [app()]},
            {"handle": [app()]}
        ]);
        for (path, want) in [
            ("/private/x", "ask"),
            ("/PRIVATE/x", "ask"),
            ("/private/x.sql", "403"),
            ("/PRIVATE/x.SQL", "403"),
            ("/api/x.sql", "403"),
            ("/API/x.sql", "403"),
            ("/api/x", "open"),
            ("/x", "open"),
        ] {
            assert_eq!(asked(&routes, path), want, "{path}");
        }
    }

    #[test]
    fn a_sign_in_inside_a_subroute_holds_for_what_follows() {
        let alone = serde_json::json!([{"handle": [sign_in("u")]}]);
        let some =
            serde_json::json!([{"match": [{"path": ["/admin/*"]}], "handle": [sign_in("u")]}]);
        let plugin = serde_json::json!({"handler": "crowdsec"});
        for (first, admin, other) in [
            (
                serde_json::json!({"handle": [sub(alone.clone())]}),
                "ask",
                "ask",
            ),
            (serde_json::json!({"handle": [sub(some)]}), "ask", "open"),
            (
                serde_json::json!({"handle": [sub(serde_json::json!([{"handle": [sub(alone)]}]))]}),
                "ask",
                "ask",
            ),
            (serde_json::json!({"handle": [plugin]}), "403", "403"),
            (
                serde_json::json!({"match": [{"path": ["/admin/*"]}], "handle": [plugin]}),
                "403",
                "open",
            ),
        ] {
            let routes = serde_json::json!([first,
                {"match": [{"path": ["/admin/x/*", "/api/*"]}], "handle": [app()]}, {"handle": [app()]}]);
            for (path, want) in [
                ("/admin/a", admin),
                ("/admin/x/a", admin),
                ("/api/a", other),
                ("/", other),
            ] {
                assert_eq!(asked(&routes, path), want, "{path} {routes}");
            }
        }
        // Both had to be passed: their accounts are not joined.
        let routes = serde_json::json!([
            {"handle": [sign_in("staff")]},
            {"match": [{"path": ["/admin/*"]}], "handle": [sign_in("admin"), app()]},
            {"handle": [app()]}
        ]);
        assert_eq!(asked(&routes, "/admin/x"), "403");
        assert_eq!(asked(&routes, "/x"), "ask");
    }

    #[test]
    fn paths_after_a_removed_prefix_are_read_with_it() {
        let gone = serde_json::json!({"handler": "rewrite", "strip_path_prefix": "/api"});
        let routes = serde_json::json!([
            {"group": "g", "match": [{"path": ["/api/*"]}], "handle": [sub(serde_json::json!([
                {"handle": [gone]},
                {"match": [{"path": ["/admin/*"]}], "handle": [deny()]},
                {"match": [{"path": ["/staff/*"]}], "handle": [sign_in("u")]},
                {"handle": [app()]}
            ]))]},
            {"group": "g", "handle": [app()]}
        ]);
        for (path, want) in [
            ("/api/admin/x", "403"),
            ("/api/staff/x", "ask"),
            ("/API/staff/x", "403"),
            ("/api/x", "open"),
            ("/admin/x", "open"),
        ] {
            assert_eq!(asked(&routes, path), want, "{path}");
        }
        // What the application is asked for is the rest of the path.
        let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {"listen": [":80"],
            "routes": [{"match": [{"host": ["a.test"]}], "handle": [sub(routes)]}]}}}}});
        let imp = read(&doc.to_string()).expect("read");
        let rewrites: Vec<(&str, Option<String>)> = imp
            .sites
            .iter()
            .flat_map(|s| &s.locations)
            .filter_map(|l| match &l.action {
                Action::Proxy { rewrite, .. } => {
                    Some((l.prefix.as_str(), rewrite.as_ref().map(ToString::to_string)))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            rewrites,
            [
                ("/api/staff", Some("/staff".into())),
                ("/api", Some("/".into())),
                ("/", None)
            ]
        );
        // Any other removal is not known to mean the same here.
        let routes = serde_json::json!([{"handle": [gone]}, {"handle": [app()]}]);
        assert_eq!(asked(&routes, "/x"), "403");
    }

    #[test]
    fn a_host_that_needs_no_expression_gets_none() {
        let paths = |routes: Value| -> Vec<Value> {
            let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {"listen": [":80"],
                "routes": [{"match": [{"host": ["a.test"]}], "handle": [sub(routes)]}]}}}}});
            super::super::planned(super::super::Source::Caddy, &doc.to_string())
        };
        // One password for the whole site.
        for r in paths(serde_json::json!([
            {"handle": [sign_in("u")]},
            {"match": [{"path": ["/api*", "/Shop/*"]}], "handle": [app()]},
            {"handle": [app()]}
        ])) {
            assert!(r["path_regex"].is_null() && r["priority"].is_null(), "{r}");
        }
    }

    #[test]
    fn one_server_of_a_host_is_converted() {
        let server = |listen: &str, handlers: Value| {
            serde_json::json!({"listen": [listen], "routes": [
                {"match": [{"host": ["a.test"]}], "handle": handlers}]})
        };
        let open = serde_json::json!([app()]);
        let closed = serde_json::json!([sign_in("u"), app()]);
        for servers in [
            serde_json::json!({"a": server(":8080", open.clone()), "b": server(":80", closed.clone())}),
            serde_json::json!({"b": server(":8080", open), "a": server(":80", closed)}),
        ] {
            let doc = serde_json::json!({"apps": {"http": {"servers": servers}}}).to_string();
            let got = super::super::answer(super::super::Source::Caddy, &doc, "a.test", "/x");
            assert_eq!(got, "ask");
        }
    }

    #[test]
    fn unconverted_matchers_auth_and_handlers_fail_closed() {
        let proxy = serde_json::json!({"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]});
        // `not remote_ip` refused clients: the path answers 403 rather than
        // being served by the broader route.
        let r = first(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"match": [{"path": ["/admin/*"], "not": [{"remote_ip": {"ranges": ["10.0.0.0/8"]}}]}],
                 "handle": [{"handler": "static_response", "status_code": 403}]},
                {"handle": [proxy.clone()]}
            ]}]}]),
        );
        assert!(
            r.contains(&("/admin".into(), Action::Respond(403))),
            "{r:?}"
        );
        // No account: the route would be open.
        let r = first(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [
                {"handler": "authentication", "providers": {"http_basic": {"accounts": []}}}, proxy.clone()
            ]}]),
        );
        assert_eq!(r, vec![("/".into(), Action::Respond(403))]);
        // A plugin (rate limit, forward auth) may be what protects it.
        let r = first(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [
                {"handler": "rate_limit"}, proxy
            ]}]),
        );
        assert_eq!(r, vec![("/".into(), Action::Respond(403))]);
        // A file server without a fixed root answers 503.
        let r = first(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [
                {"handler": "file_server", "root": "{http.vars.root}"}
            ]}]),
        );
        assert_eq!(r, vec![("/".into(), Action::Respond(503))]);
    }

    /// Every location for one server with these routes: host, path and
    /// the location.
    fn all(routes: serde_json::Value) -> Vec<(Vec<String>, Location)> {
        let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {
            "listen": [":80"], "routes": routes
        }}}}});
        read(&doc.to_string())
            .expect("read")
            .sites
            .iter()
            .flat_map(|s| s.locations.iter().map(|l| (s.hosts.clone(), l.clone())))
            .collect()
    }

    const HASH: &str = "$2a$14$CjXFunwXN/SspD8f9./7Wu4ZkZtJiXC.dCZUr9gWCmwIikkYh0iYq";

    fn auth(hash: &str) -> serde_json::Value {
        serde_json::json!({"handler": "authentication", "providers": {"http_basic": {
            "accounts": [{"username": "u", "password": hash}], "hash": {"algorithm": "bcrypt"}}}})
    }

    #[test]
    fn bcrypt_hashes_are_read_as_caddy_adapt_writes_them_or_in_base64() {
        let proxy = serde_json::json!({"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]});
        let b64 = base64::engine::general_purpose::STANDARD.encode(HASH);
        for hash in [HASH, b64.as_str()] {
            let r = all(
                serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [
                auth(hash), proxy.clone()]}]),
            );
            assert_eq!(r.len(), 1, "{r:?}");
            assert!(matches!(r[0].1.action, Action::Proxy { .. }), "{r:?}");
            assert_eq!(
                r[0].1.mw.basic_auth,
                vec![("u".to_owned(), HASH.to_owned())]
            );
        }
    }

    #[test]
    fn basic_auth_for_some_paths_protects_them_on_the_routes_after_it() {
        let proxy = |port: u16| {
            serde_json::json!({"handler": "reverse_proxy",
                                                  "upstreams": [{"dial": format!("127.0.0.1:{port}")}]})
        };
        // What `caddy adapt` makes of `basic_auth /admin/* {…}` followed by
        // `handle /admin/* {…}` and a catch-all `reverse_proxy`.
        let r = all(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"match": [{"path": ["/admin/*"]}], "handle": [auth(HASH)]},
                {"group": "g", "match": [{"path": ["/admin/*"]}], "handle": [{"handler": "subroute", "routes": [
                    {"handle": [proxy(9001)]}]}]},
                {"handle": [proxy(9000)]}
            ]}]}]),
        );
        let at = |p: &str| -> Vec<&Location> {
            r.iter()
                .filter(|(_, l)| l.prefix == p)
                .map(|(_, l)| l)
                .collect()
        };
        let root = at("/");
        assert_eq!(root.len(), 1, "{r:#?}");
        assert!(root[0].mw.basic_auth.is_empty(), "only /admin is protected");
        // Both routes that can serve /admin ask for the password; the
        // explicit one comes first and wins.
        let admin = at("/admin");
        assert_eq!(admin.len(), 2, "{r:#?}");
        assert!(
            admin.iter().all(|l| l.mw.basic_auth.len() == 1),
            "{admin:#?}"
        );
        assert!(
            matches!(&admin[0].action, Action::Proxy { group, .. } if group == "127.0.0.1:9001")
        );

        // Without the explicit handle, the catch-all gets a narrower copy.
        let r = all(
            serde_json::json!([{"match": [{"host": ["a.test", "b.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"match": [{"host": ["a.test"], "path": ["/admin/*"]}], "handle": [auth(HASH)]},
                {"handle": [proxy(9000)]}
            ]}]}]),
        );
        let admin: Vec<_> = r.iter().filter(|(_, l)| l.prefix == "/admin").collect();
        assert_eq!(admin.len(), 1, "{r:#?}");
        assert_eq!(admin[0].0, ["a.test"]);
        assert_eq!(admin[0].1.mw.basic_auth.len(), 1);
        assert!(
            r.iter()
                .filter(|(_, l)| l.prefix == "/")
                .all(|(_, l)| l.mw.basic_auth.is_empty())
        );

        // A scope that matched paths elsewhere changes nothing.
        let r = all(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"match": [{"path": ["/admin/*"]}], "handle": [auth(HASH)]},
                {"match": [{"path": ["/shop/*"]}], "handle": [proxy(9000)]}
            ]}]}]),
        );
        assert_eq!(r.len(), 1, "{r:#?}");
        assert!(r[0].1.mw.basic_auth.is_empty());
    }

    #[test]
    fn scoped_protection_that_is_not_converted_closes_what_it_covers() {
        let proxy = serde_json::json!({"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]});
        // Authentication for clients outside a range: the matcher is not
        // converted, so the paths answer 403 instead of being open.
        let r = all(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"match": [{"path": ["/admin/*"], "not": [{"remote_ip": {"ranges": ["10.0.0.0/8"]}}]}], "handle": [auth(HASH)]},
                {"handle": [proxy.clone()]}
            ]}]}]),
        );
        let admin: Vec<_> = r.iter().filter(|(_, l)| l.prefix == "/admin").collect();
        assert_eq!(admin.len(), 1, "{r:#?}");
        assert_eq!(admin[0].1.action, Action::Respond(403));
        // Two layers with different accounts: a client had to pass both.
        let other = base64::engine::general_purpose::STANDARD
            .encode("$2b$10$abcdefghijklmnopqrstuuJ9vS1wqf2bJ3Nq0r4bmlCiw6S3qBfGa");
        let r = all(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"match": [{"path": ["/admin/*"]}], "handle": [auth(HASH)]},
                {"match": [{"path": ["/admin/*"]}], "handle": [auth(&other), proxy]}
            ]}]}]),
        );
        assert_eq!(r.len(), 1, "{r:#?}");
        assert_eq!(r[0].1.action, Action::Respond(403));
    }

    #[test]
    fn routes_an_earlier_route_always_answers_are_not_converted() {
        let proxy = serde_json::json!({"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]});
        let deny = serde_json::json!({"handler": "static_response", "status_code": 403});
        // `handle /admin/* { respond 403 }` before `handle /admin/public/*
        // { reverse_proxy … }`: Caddy never reaches the second; the gateway
        // would prefer its longer path and serve what Caddy refused.
        let r = all(
            serde_json::json!([{"match": [{"host": ["a.test"]}], "handle": [{"handler": "subroute", "routes": [
                {"group": "g", "match": [{"path": ["/admin/*"]}], "handle": [{"handler": "subroute", "routes": [{"handle": [deny]}]}]},
                {"group": "g", "match": [{"path": ["/admin/public/*"]}], "handle": [{"handler": "subroute", "routes": [{"handle": [proxy.clone()]}]}]},
                {"group": "g", "handle": [{"handler": "subroute", "routes": [{"handle": [proxy.clone()]}]}]},
                // After a catch-all, nothing is reached (`respond /robots.txt`
                // sorted after `handle`).
                {"match": [{"path": ["/robots.txt"]}], "handle": [{"handler": "static_response", "status_code": 200}]}
            ]}]}]),
        );
        let paths: Vec<(&str, &Action)> = r
            .iter()
            .map(|(_, l)| (l.prefix.as_str(), &l.action))
            .collect();
        assert_eq!(paths.len(), 2, "{paths:#?}");
        assert!(paths.contains(&("/admin", &Action::Respond(403))));
        assert!(
            paths
                .iter()
                .any(|(p, a)| *p == "/" && matches!(a, Action::Proxy { .. }))
        );
        // An earlier route for another host or path changes nothing.
        let r = all(serde_json::json!([
            {"match": [{"host": ["a.test"]}], "handle": [proxy.clone()]},
            {"match": [{"host": ["a.test", "b.test"], "path": ["/x/*"]}], "handle": [proxy.clone()]},
            {"match": [{"host": ["c.test"]}], "handle": [proxy]}
        ]));
        let hosts: Vec<(Vec<String>, String)> = r
            .iter()
            .map(|(h, l)| (h.clone(), l.prefix.clone()))
            .collect();
        assert_eq!(
            hosts,
            vec![
                (vec!["a.test".to_owned()], "/".to_owned()),
                (vec!["b.test".to_owned()], "/x".to_owned()),
                (vec!["c.test".to_owned()], "/".to_owned())
            ]
        );
    }

    #[test]
    fn wildcard_hosts_and_segments_are_matched_as_the_gateway_matches_them() {
        use super::super::within;
        assert!(within(("/", false), ("/x", true)));
        assert!(within(("/admin", false), ("/admin/x", false)));
        assert!(within(("/admin", false), ("/admin", true)));
        assert!(!within(("/admin", false), ("/administrator", false)));
        assert!(!within(("/admin", true), ("/admin", false)));
        for (a, b, both) in [
            ("a.test", "a.test", Some("a.test")),
            ("a.x.test", "*.x.test", Some("a.x.test")),
            ("*.x.test", "*.x.test", Some("*.x.test")),
            ("a.*.test", "*.x.test", Some("a.x.test")),
            ("a.b.x.test", "*.x.test", None),
            ("x.test", "*.x.test", None),
            ("a.test", "b.test", None),
            (EVERY, "*.x.test", Some("*.x.test")),
            (EVERY, EVERY, Some(EVERY)),
        ] {
            for (a, b) in [(a, b), (b, a)] {
                assert_eq!(meet(a, b).as_deref(), both, "{a} {b}");
                // One covers the other when that is all they share.
                assert_eq!(covers(a, b), both == Some(b), "{a} {b}");
            }
        }
    }

    #[test]
    fn keys_weights_and_health_checks_are_taken_over_or_reported() {
        use serde_json::json;
        let one = |extra: Value| {
            let mut proxy = json!({"handler": "reverse_proxy",
                "upstreams": [{"dial": "a:80"}, {"dial": "b:80"}]});
            for (k, v) in extra.as_object().expect("an object") {
                proxy[k] = v.clone();
            }
            let doc = json!({"apps": {"http": {"servers": {"s": {
                "listen": [":80"], "routes": [{"match": [{"host": ["a.test"]}], "handle": [proxy]}]
            }}}}});
            let imp = read(&doc.to_string()).expect("read");
            let report: Vec<_> = imp.skipped.iter().map(|s| s.what.clone()).collect();
            (imp.groups[0].clone(), report)
        };
        let policy = |p: Value| one(json!({"load_balancing": {"selection_policy": p}}));
        for (p, by) in [
            (json!({"policy": "ip_hash"}), HashBy::Client),
            (json!({"policy": "uri_hash"}), HashBy::Uri),
            (
                json!({"policy": "header", "field": "X-User"}),
                HashBy::Header("X-User".into()),
            ),
            (
                json!({"policy": "query", "key": "id"}),
                HashBy::Query("id".into()),
            ),
        ] {
            let (g, report) = policy(p);
            assert_eq!((g.balancing, g.hash_by), (Some("consistent_hash"), by));
            assert!(report.is_empty(), "{report:?}");
        }
        let (g, _) = policy(json!({"policy": "weighted_round_robin", "weights": [3, 1]}));
        assert_eq!(g.targets, [("a:80".to_owned(), 3), ("b:80".to_owned(), 1)]);
        // A target of weight 0 gets nothing there, so nothing here.
        let (g, report) = policy(json!({"policy": "weighted_round_robin", "weights": [0, 2]}));
        assert_eq!(g.targets, [("b:80".to_owned(), 2)]);
        assert!(report.is_empty(), "{report:?}");
        let (g, report) = policy(json!({"policy": "weighted_round_robin", "weights": [0, 0]}));
        assert_eq!(g.targets, [("a:80".to_owned(), 1), ("b:80".to_owned(), 1)]);
        assert_eq!(report, ["lb_policy weighted_round_robin"]);
        assert_eq!(policy(json!({"policy": "first"})).1, ["lb_policy first"]);

        let check = |c: Value| one(json!({"health_checks": {"active": c}}));
        let (g, report) = check(
            json!({"uri": "/up", "port": 9000, "interval": 10_000_000_000u64,
            "timeout": 500_000_000, "passes": 2, "fails": 3, "expect_status": 2,
            "expect_body": "all well", "headers": {"Host": ["app.test"]}}),
        );
        assert!(report.is_empty(), "{report:?}");
        assert_eq!(
            serde_json::to_value(g.health_check.expect("converted")).expect("json"),
            json!({"path": "/up", "host": "app.test", "port": 9000, "interval_ms": 10_000,
                   "timeout_ms": 500, "healthy_threshold": 2, "unhealthy_threshold": 3,
                   "expect_status": "2xx", "expect_body": "all well"})
        );
        let (g, report) = check(
            json!({"uri": "/up", "expect_status": 200, "expect_body": "^ok$",
            "headers": {"X-A": ["b"]}}),
        );
        let c = g.health_check.expect("converted");
        assert!(c.expect_body.is_none() && c.expect_status.is_some());
        assert_eq!(report, ["health_body", "health_headers X-A"]);
        let (g, report) = check(json!({"uri": "/up", "expect_status": 101,
            "headers": {"Host": ["App.test:8080"]}}));
        let c = g.health_check.expect("converted");
        assert!(c.host.is_none() && c.expect_status.is_none());
        assert_eq!(report, ["health_status", "health_headers Host"]);
        let (g, _) = check(json!({"uri": "/up", "headers": {"Host": ["App.Test"]}}));
        let host = g.health_check.expect("converted").host;
        assert_eq!(host.as_deref(), Some("app.test"));
        for by_hand in [
            json!({"port": 1}),
            json!({"uri": "/a?b"}),
            json!({"uri": "/", "method": "HEAD"}),
        ] {
            let (g, report) = check(by_hand);
            assert!(g.health_check.is_none());
            assert_eq!(report, ["health_checks"]);
        }
    }

    /// Caddy speaks TLS on every port but the one for HTTP.
    #[test]
    fn what_is_served_by_https_only_is_not_served_plainly() {
        let of = |app: Value, server: Value, host: &str| {
            let mut s = json!({
                "routes": [{"match": [{"host": ["s.test", "t.test"]}],
                            "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "10.0.0.1:80"}]}]}]
            });
            for (k, v) in server.as_object().expect("an object") {
                s[k] = v.clone();
            }
            let mut http = app;
            http["servers"] = json!({"srv0": s});
            let text = json!({"apps": {"http": http}}).to_string();
            ["http", "https"].map(|scheme| {
                let routes = super::super::planned_for(scheme, super::super::Source::Caddy, &text);
                super::super::answer_to(&routes, host, "/x", &[])
            })
        };
        let policies = json!([{}]);
        for (app, server, both) in [
            (json!({}), json!({"listen": [":443"]}), ["away", "open"]),
            (json!({}), json!({"listen": [":80"]}), ["open", "none"]),
            (json!({}), json!({"listen": [":8443"]}), ["away", "open"]),
            (
                json!({}),
                json!({"listen": [":8443"], "automatic_https": {"skip": ["s.test", "t.test"]}}),
                ["open", "none"],
            ),
            (
                json!({}),
                json!({"listen": [":443"], "automatic_https": {"disable": true}}),
                ["open", "none"],
            ),
            (
                json!({}),
                json!({"listen": [":443"], "automatic_https": {"disable": true},
                       "tls_connection_policies": policies}),
                ["away", "open"],
            ),
            (
                json!({}),
                json!({"listen": [":443"], "automatic_https": {"disable_redirects": true}}),
                ["none", "open"],
            ),
            (
                json!({}),
                json!({"listen": [":80", ":443"], "automatic_https": {"disable_redirects": true}}),
                ["open", "open"],
            ),
            (
                json!({"http_port": 8080, "https_port": 8443}),
                json!({"listen": [":8080"]}),
                ["open", "none"],
            ),
            (
                json!({"http_port": 8080, "https_port": 8443}),
                json!({"listen": [":80"]}),
                ["away", "open"],
            ),
        ] {
            let got = of(app.clone(), server.clone(), "s.test");
            assert_eq!(got, both, "{app} {server}");
        }
        // Who gets no TLS connection.
        for (policies, s, t) in [
            (json!([{"match": {"sni": ["S.test"]}}]), "open", "403"),
            (json!([{"match": {"sni": ["*.test"]}}]), "open", "open"),
            (json!([{"match": {"sni": ["s.test"]}}, {}]), "open", "open"),
            (
                json!([{"match": {"sni": ["s.test"]}, "drop": true}, {}]),
                "403",
                "open",
            ),
            (json!([{"drop": true}]), "403", "403"),
            (
                json!([{"match": {"sni_regexp": {"pattern": "^t\\."}}, "drop": true}, {}]),
                "open",
                "403",
            ),
            // By address, for some of them.
            (
                json!([{"match": {"remote_ip": {"ranges": ["10.0.0.0/8"]}}, "drop": true}, {}]),
                "403",
                "403",
            ),
            (
                json!([{"match": {"remote_ip": {"ranges": ["10.0.0.0/8"]}}}]),
                "403",
                "403",
            ),
            (
                json!([{"match": {"local_ip": {"ranges": ["10.0.0.0/8"]}}}, {}]),
                "open",
                "open",
            ),
        ] {
            let server = json!({"listen": [":443"], "tls_connection_policies": policies});
            let got = ["s.test", "t.test"].map(|h| of(json!({}), server.clone(), h)[1].clone());
            assert_eq!(got, [s, t], "{server}");
        }
    }

    #[test]
    fn a_listen_on_some_addresses_limits_or_closes() {
        let one = |listen: &str| {
            let doc = serde_json::json!({"apps": {"http": {"servers": {"s": {
                "listen": [listen], "routes": [{"match": [{"host": ["a.test"]}],
                "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9000"}]}]}]
            }}}}});
            let imp = read(&doc.to_string()).expect("read");
            imp.sites[0].locations[0].clone()
        };
        let l = one("127.0.0.1:80");
        assert_eq!(l.mw.allow, ["127.0.0.0/8", "::1"]);
        assert!(matches!(l.action, Action::Proxy { .. }));
        assert_eq!(one("tcp/10.0.0.5:80").action, Action::Respond(403));
        assert!(one(":80").mw.allow.is_empty());
    }

    /// What the gateway answers for a host and path once these routes of a
    /// server are imported.
    fn served(routes: &Value, host: &str, path: &str) -> String {
        let doc = serde_json::json!({"apps": {"http": {"servers": {
            "s": {"listen": [":80"], "routes": routes}}}}});
        super::super::answer(super::super::Source::Caddy, &doc.to_string(), host, path)
    }

    /// `forward_auth` as `caddy adapt` writes it.
    fn asks_first() -> Value {
        serde_json::json!({"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:9091"}],
            "rewrite": {"method": "GET", "uri": "/api/verify"},
            "handle_response": [{"match": {"status_code": [2]}, "routes": [
                {"handle": [{"handler": "headers", "request": {"set": {"Remote-User": ["x"]}}}]}]}]})
    }

    #[test]
    fn a_backend_that_is_asked_first_protects_what_follows() {
        use serde_json::json;
        let ask = asks_first();
        for (routes, path) in [
            // On a folder, on all of the site, inside a block, and with a
            // pattern that is not converted.
            (
                json!([{"match": [{"path": ["/adm/*"]}], "handle": [ask]}, {"handle": [app()]}]),
                "/adm/x",
            ),
            (
                json!([{"match": [{"path": ["/adm/*"]}], "handle": [ask]}, {"handle": [app()]}]),
                "/ADM/x",
            ),
            (json!([{"handle": [ask, app()]}]), "/x"),
            (json!([{"handle": [ask]}, {"handle": [app()]}]), "/x"),
            (
                json!([{"handle": [sub(json!([{"handle": [ask]}]))]}, {"handle": [app()]}]),
                "/x",
            ),
            (
                json!([{"match": [{"path": ["/adm/[a-z]*"]}], "handle": [ask]}, {"handle": [app()]}]),
                "/adm/x",
            ),
        ] {
            assert_eq!(asked(&routes, path), "403", "{routes}");
        }
        let routes =
            json!([{"match": [{"path": ["/adm/*"]}], "handle": [ask]}, {"handle": [app()]}]);
        assert_eq!(asked(&routes, "/x"), "open");
        // The answer decides which of two branches is taken.
        let mut branches = asks_first();
        branches["handle_response"] = json!([{"routes": [
            {"match": [{"expression": "{rp.status_code} == 200"}], "handle": [sub(json!([]))], "group": "g"},
            {"handle": [deny()], "group": "g"}]}]);
        for path in ["/adm/x", "/ADM/x"] {
            let routes = json!([{"match": [{"path": ["/adm/*"]}], "handle": [branches]}, {"handle": [app()]}]);
            assert_eq!(asked(&routes, path), "403");
        }
        // A good answer handed to another backend.
        let mut to_app = asks_first();
        to_app["handle_response"][0]["routes"] = json!([{"handle": [app()]}]);
        assert_eq!(asked(&json!([{"handle": [to_app]}]), "/x"), "403");
        // Pages for errors, and other statuses, are about the answer only.
        for entry in [
            json!({"match": {"status_code": [5]}, "routes": [{"handle": [
                {"handler": "vars", "root": "/srv/errors"}, {"handler": "file_server"}]}]}),
            json!({"match": {"status_code": [404]}, "status_code": 200}),
        ] {
            let mut h = app();
            h["handle_response"] = json!([entry]);
            assert_eq!(asked(&json!([{"handle": [h]}]), "/x"), "open", "{entry}");
        }
    }

    #[test]
    fn what_a_block_leaves_unanswered_is_not_for_the_ones_after_it() {
        use serde_json::json;
        let on = |path: &str| json!([{"path": [path]}]);
        let app_on = |path: &str| json!({"match": on(path), "handle": [app()]});
        let block = |path: &str, routes: Value| json!({"match": on(path), "handle": [sub(routes)], "group": "g"});
        let rest = json!({"handle": [sub(json!([{"handle": [app()]}]))], "group": "g"});
        let part = block("/adm/*", json!([app_on("/adm/ok/*")]));
        for (routes, path, is) in [
            // `handle /adm/* { reverse_proxy /adm/ok/* app }`
            (json!([part, rest]), "/adm/x", "404"),
            (json!([part, rest]), "/ADM/x", "404"),
            (json!([part, rest]), "/adm/ok/x", "open"),
            (json!([part, rest]), "/x", "open"),
            // `handle /metrics {}`
            (
                json!([{"match": on("/metrics"), "group": "g"}, rest]),
                "/metrics",
                "404",
            ),
            (
                json!([block("/metrics", json!([])), rest]),
                "/metrics",
                "404",
            ),
            // The blocks after it are about something else: what comes
            // next answers.
            (
                json!([part, block("/x/*", json!([{"handle": [app()]}])), {"handle": [app()]}]),
                "/adm/x",
                "open",
            ),
            // The last route for some paths, with a sign-in.
            (
                json!([{"match": on("/adm/*"), "handle": [sign_in("a")], "terminal": true}, {"handle": [app()]}]),
                "/adm/x",
                "404",
            ),
            (
                json!([{"match": on("/adm/*"), "handle": [sign_in("a"), sub(json!([app_on("/adm/b/*")]))],
                    "terminal": true}, {"handle": [app()]}]),
                "/adm/x",
                "404",
            ),
            (
                json!([{"match": on("/adm/*"), "handle": [sign_in("a"), sub(json!([app_on("/adm/b/*")]))],
                    "terminal": true}, {"handle": [app()]}]),
                "/adm/b/x",
                "ask",
            ),
        ] {
            assert_eq!(asked(&routes, path), is, "{path} {routes}");
        }
        // `root` directives are a group too, and answer nothing.
        let root = |on: Value, dir: &str| json!({"match": on, "handle": [{"handler": "vars", "root": dir}], "group": "r"});
        let mut every = root(json!([]), "/srv");
        every.as_object_mut().unwrap().remove("match");
        let roots = json!([root(on("/adm/*"), "/srv/adm"), every, {"handle": [app()]}]);
        assert_eq!(asked(&roots, "/x"), "open");
        assert_ne!(asked(&roots, "/adm/x"), "404");
        // A name's own site is not a wildcard's, even where it says
        // nothing.
        let site = |host: &str, routes: Value| json!({"match": [{"host": [host]}], "handle": [sub(routes)], "terminal": true});
        let sites = json!([
            site("a.s.test", json!([app_on("/ok/*")])),
            site("*.s.test", json!([{"handle": [app()]}]))
        ]);
        assert_eq!(served(&sites, "a.s.test", "/ok/x"), "open");
        assert_eq!(served(&sites, "a.s.test", "/x"), "404");
        assert_eq!(served(&sites, "b.s.test", "/x"), "open");
        // One name of a block has a route for all of it, the other none.
        let two = json!([
            {"match": [{"host": ["a.test", "b.test"], "path": ["/adm/*"]}], "terminal": true, "handle": [sub(json!([
                {"match": [{"host": ["a.test"]}], "handle": [app()]}]))]},
            {"match": [{"host": ["a.test", "b.test"]}], "handle": [app()]}]);
        assert_eq!(served(&two, "a.test", "/adm/x"), "open");
        assert_eq!(served(&two, "b.test", "/adm/x"), "404");
        assert_eq!(served(&two, "b.test", "/x"), "open");
    }

    /// Caddy comes to a route for what the matchers before it leave. Where
    /// one of them is not converted, the report does not say it never does.
    #[test]
    fn what_a_matcher_leaves_is_not_said_to_be_never_reached() {
        use serde_json::json;
        // What the report says of the app behind `routes`.
        let said = |routes: Value| {
            let doc = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"],
                "routes": [{"match": [{"host": ["a.test"]}], "handle": [sub(routes.clone())]}]}}}}});
            let all = read(&doc.to_string()).expect("read").skipped;
            let of = |text: &str| all.iter().any(|s| s.reason.contains(text));
            assert_eq!(asked(&routes, "/x"), "403", "{routes}");
            (of("never reached in Caddy"), of("Caddy comes here for"))
        };
        let away = json!({"handler": "static_response", "status_code": 301,
            "headers": {"Location": ["https://{http.request.host}{http.request.uri}"]}});
        for m in [
            json!({"header": {"X-Forwarded-Proto": ["http"]}}),
            json!({"method": ["POST"]}),
            json!({"protocol": "http"}),
            json!({"not": [{"path": ["/x/*"]}]}),
            json!({"path": ["/*"], "remote_ip": {"ranges": ["10.0.0.0/8"]}}),
            json!({"path": ["/x/{http.vars.a}"]}),
        ] {
            let first = json!({"match": [m], "handle": [deny()]});
            let next = json!({"handle": [app()]});
            assert_eq!(said(json!([first, next])), (false, true), "{m}");
            // What is behind it in a block, and after the block.
            let block = json!({"match": [m], "handle": [sub(json!([{"handle": [deny()]}]))]});
            assert_eq!(said(json!([block, next])), (false, true), "{m}");
            let inside =
                json!({"match": [m], "handle": [sub(json!([{"handle": [deny()]}, next]))]});
            assert!(!said(json!([inside])).1, "{m}");
            // One that takes all of them, before or after it.
            let all = json!({"handle": [deny()]});
            assert_eq!(said(json!([first, all, next])), (true, true), "{m}");
            // Blocks of one group.
            let one = json!({"match": [m], "handle": [sub(json!([]))], "group": "g"});
            let other = json!({"handle": [sub(json!([next]))], "group": "g"});
            assert_eq!(said(json!([one, other])), (false, true), "{m}");
        }
        let header = json!([{"header": {"X-Forwarded-Proto": ["http"]}}]);
        assert_eq!(
            said(json!([{"match": header, "handle": [away]}, {"handle": [app()]}])),
            (false, true)
        );
        let all = json!([{"handle": [deny()]}, {"handle": [app()]}]);
        assert_eq!(said(all), (true, false));
        let path = json!([{"path": ["/x"]}]);
        let same = json!([{"match": path, "handle": [deny()]}, {"match": path, "handle": [app()]}]);
        assert_eq!(said(same), (true, false));
    }

    #[test]
    fn handlers_after_a_subroute_get_what_it_leaves() {
        use serde_json::json;
        let on = |path: &str| json!([{"path": [path]}]);
        let all = |h: Value| json!([{"handle": [h]}]);
        let header = || json!({"handler": "headers", "response": {"set": {"X-A": ["1"]}}});
        // `caddy adapt` writes neighbours with one matcher as one route.
        let folder = |h: Value| json!([{"match": on("/adm/*"), "handle": h}, {"handle": [app()]}]);
        let refuses_part = json!([{"match": on("/adm/k/*"), "handle": [deny()]}]);
        for (routes, path, is) in [
            (
                folder(json!([sub(all(sign_in("a"))), app()])),
                "/adm/x",
                "ask",
            ),
            (
                folder(json!([sub(all(sign_in("a"))), app()])),
                "/ADM/x",
                "ask",
            ),
            (folder(json!([sub(all(sign_in("a"))), app()])), "/x", "open"),
            (
                folder(json!([sub(all(sign_in("a"))), sub(all(app()))])),
                "/adm/x",
                "ask",
            ),
            (
                folder(json!([sub(all(asks_first())), app()])),
                "/adm/x",
                "403",
            ),
            (
                folder(json!([sub(refuses_part.clone()), app()])),
                "/adm/k/x",
                "403",
            ),
            (
                folder(json!([sub(refuses_part.clone()), app()])),
                "/adm/x",
                "open",
            ),
            (all(app()), "/x", "open"),
            (
                json!([{"handle": [sub(all(header())), app()]}]),
                "/x",
                "open",
            ),
            (
                json!([{"handle": [sub(refuses_part), sub(all(app()))]}]),
                "/adm/k/x",
                "403",
            ),
            // What the first answers is not for the second.
            (
                json!([{"handle": [sub(json!([{"match": on("/adm/*"), "handle": [deny()]}])),
                    sub(json!([{"match": on("/adm/ok/*"), "handle": [app()]}, {"handle": [app()]}]))]}]),
                "/adm/ok/x",
                "403",
            ),
        ] {
            assert_eq!(asked(&routes, path), is, "{path} {routes}");
        }
        // A pattern that is not converted, in a block that answers nothing:
        // the last block is not for its paths, and what comes next refuses.
        let blocks = json!([
            {"match": on("/adm/[a-z]*"), "handle": [sub(all(header()))], "group": "g"},
            {"handle": [app()], "group": "g"}]);
        let routes =
            json!([{"handle": [sub(blocks)]}, {"match": on("/adm/*"), "handle": [deny()]}]);
        assert_eq!(asked(&routes, "/adm/x"), "403");
        // A name with a site of its own does not come back in a block of the
        // wildcard's.
        let sites = json!([
            {"match": [{"host": ["a.s.test"]}], "handle": [sub(json!([]))], "terminal": true},
            {"match": [{"host": ["*.s.test"]}], "handle": [sub(json!([
                {"match": [{"host": ["a.s.test", "b.s.test"], "path": ["/adm/*"]}], "handle": [app()]}]))],
                "terminal": true}]);
        assert_ne!(served(&sites, "a.s.test", "/adm/x"), "open");
        assert_eq!(served(&sites, "b.s.test", "/adm/x"), "open");
        // The first route of a group is its only one, also when all it does
        // is to set a header.
        let only = |first: Value| {
            json!([{"match": on("/other"), "handle": [app()]},
                {"match": first, "handle": [header()], "group": "g"},
                {"handle": [app()], "group": "g"}])
        };
        assert_ne!(asked(&only(json!([])), "/x"), "open");
        assert_eq!(asked(&only(on("/adm/*")), "/adm/x"), "404");
        assert_eq!(asked(&only(on("/adm/*")), "/x"), "open");
        // A pattern may begin inside a prefix: `/adm/ok/x` has both.
        for (inner, path) in [
            ("*/ok/*", "/adm/ok/x"),
            ("*k/x*", "/adm/ok/xy"),
            ("*.ok", "/adm/a.ok"),
        ] {
            let refused = sub(
                json!([{"match": on("/adm/ok/*"), "handle": [{"handler": "static_response", "status_code": 403}]},
                {"match": on("/adm/a.ok/*"), "handle": [{"handler": "static_response", "status_code": 403}]}, {"handle": [app()]}]),
            );
            let routes = json!([{"match": on(inner), "handle": [refused]}, {"handle": [app()]}]);
            assert_eq!(asked(&routes, path), "403", "{inner}");
        }
        // Redirects to a sign-in page, however the path is written.
        for to in ["https://l.test/", "https://l.test{http.request.uri}"] {
            let login = json!({"handler": "static_response", "status_code": 302, "headers": {"Location": [to]}});
            let routes = json!([{"match": on("/ADM*"), "handle": [login]}, {"handle": [app()]}]);
            for path in ["/ADM/x", "/adm/x", "/admin"] {
                assert_ne!(asked(&routes, path), "open", "{to} {path}");
            }
            assert_eq!(asked(&routes, "/x"), "open");
        }
        // A name that serves nothing, and one with a sign-in only.
        for nothing in [json!([]), json!([sign_in("a")])] {
            let sites = json!([
                {"match": [{"host": ["a.s.test"]}], "handle": nothing, "terminal": true},
                {"match": [{"host": ["*.s.test"]}], "handle": [app()], "terminal": true}]);
            assert_eq!(served(&sites, "a.s.test", "/x"), "404", "{sites}");
            assert_eq!(served(&sites, "b.s.test", "/x"), "open", "{sites}");
        }
    }

    #[test]
    fn a_wildcard_and_the_names_it_covers_keep_their_order() {
        use serde_json::json;
        let on = |host: &str| json!([{"host": [host]}]);
        let site = |host: &str, routes: Value| json!({"match": on(host), "handle": [sub(routes)], "terminal": true});
        let no = json!({"match": [{"path": ["/adm/*"]}], "handle": [deny()]});
        // The wildcard's restriction comes first for the name too.
        let first = json!([
            {"match": [{"host": ["*.s.test"], "path": ["/adm/*"]}], "handle": [deny()]},
            {"match": on("a.s.test"), "handle": [app()]}]);
        assert_eq!(served(&first, "a.s.test", "/adm/x"), "403");
        assert_eq!(served(&first, "a.s.test", "/x"), "open");
        assert_eq!(served(&first, "b.s.test", "/adm/x"), "403");
        // So does one for every host.
        let every = json!([no, {"match": on("a.test"), "handle": [app()]}]);
        assert_eq!(served(&every, "a.test", "/adm/x"), "403");
        assert_eq!(served(&every, "a.test", "/x"), "open");
        // A site is the last word for its name, whatever it leaves out.
        for routes in [
            json!([no]),
            json!([{"handle": [{"handler": "encode"}]}, no]),
        ] {
            let sites = json!([
                site("a.s.test", routes),
                site("*.s.test", json!([{"handle": [app()]}]))
            ]);
            assert_eq!(served(&sites, "a.s.test", "/adm/x"), "403");
            assert_ne!(served(&sites, "a.s.test", "/ADM/x"), "open");
            assert_ne!(served(&sites, "a.s.test", "/x"), "open");
            assert_eq!(served(&sites, "b.s.test", "/adm/x"), "open");
        }
        // Without that, what follows is reached.
        let mut sites =
            json!([site("a.s.test", json!([no])), {"match": on("*.s.test"), "handle": [app()]}]);
        sites[0]["terminal"] = json!(false);
        assert_eq!(served(&sites, "a.s.test", "/adm/x"), "403");
        assert_eq!(served(&sites, "a.s.test", "/x"), "open");
        // A name inside a site is one of the site's.
        let inner = json!([site(
            "*.s.test",
            json!([
            {"match": on("a.s.test"), "handle": [deny()]},
            {"match": on("other.test"), "handle": [app()]},
            {"handle": [app()]}])
        )]);
        assert_eq!(served(&inner, "a.s.test", "/x"), "403");
        assert_eq!(served(&inner, "b.s.test", "/x"), "open");
        assert_eq!(served(&inner, "other.test", "/x"), "none");
        // Nothing is said about names that only came with the wildcard.
        let sites = json!([
            site("a.s.test", json!([{"handle": [app()]}])),
            site("*.s.test", json!([{"handle": [app()]}]))
        ]);
        let doc =
            json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": sites}}}}});
        let imp = read(&doc.to_string()).expect("read");
        assert_eq!(imp.skipped, Vec::new());
    }

    #[test]
    fn a_pattern_that_is_lost_closes_what_a_redirect_may_protect() {
        use serde_json::json;
        let to = |code: u16| {
            json!([
                {"match": [{"path": ["/adm/[a-z]*"]}], "handle": [{"handler": "static_response",
                    "status_code": code, "headers": {"Location": ["https://login.test/"]}}]},
                {"handle": [app()]}])
        };
        for (code, want) in [
            (302, "403"),
            (303, "403"),
            (307, "403"),
            (301, "open"),
            (308, "open"),
        ] {
            assert_eq!(asked(&to(code), "/adm/x"), want, "{code}");
        }
    }

    #[test]
    fn many_expressions_and_sites_are_converted_or_refused_quickly() {
        use serde_json::json;
        let started = super::super::worked();
        let mut routes = Vec::new();
        for i in 0..100 {
            routes.push(
                json!({"match": [{"path_regexp": {"pattern": format!("^/a{i}")}}],
                "handle": [sign_in("a")]}),
            );
        }
        for i in 0..100 {
            routes.push(json!({"match": [{"path": [format!("/x{i}")]}], "handle": [app()]}));
        }
        assert_eq!(asked(&json!(routes), "/x7"), "open");
        // A thousand sites, one with a wildcard over them.
        let mut sites: Vec<Value> = (0..1_000)
            .map(|i| json!({"match": [{"host": [format!("h{i}.s.test")]}], "handle": [app()], "terminal": true}))
            .collect();
        sites
            .push(json!({"match": [{"host": ["*.s.test"]}], "handle": [deny()], "terminal": true}));
        assert_eq!(served(&json!(sites), "h7.s.test", "/"), "open");
        assert_eq!(served(&json!(sites), "x.s.test", "/"), "403");
        // Two routes with many paths: a long header for the one, blocks of
        // one group.
        let paths = |start: &str, n: usize| -> Value {
            json!([{"path": (0..n).map(|i| format!("/{start}{i}/*")).collect::<Vec<_>>()}])
        };
        let long =
            json!({"handler": "headers", "response": {"set": {"X-A": ["v".repeat(60_000)]}}});
        let headers = json!([{"match": paths("a", 400), "handle": [long]},
            {"match": paths("b", 400), "handle": [app()]}]);
        let blocks = json!([{"match": paths("a", 1_600), "handle": [sub(json!([]))], "group": "g"},
            {"match": paths("b", 1_600), "handle": [app()], "group": "g"}]);
        for routes in [headers, blocks] {
            let doc = json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": [
                {"match": [{"host": ["s.test"]}], "handle": [sub(routes)]}]}}}}});
            assert!(read(&doc.to_string()).is_ok_and(|i| i.exhausted()));
        }
        // Patterns that cross each other in very many names.
        let crossing: Vec<Value> = (0..1_200)
            .flat_map(|i| [format!("a{i}.*.test"), format!("*.b{i}.test")])
            .map(|h| json!({"match": [{"host": [h]}], "handle": [app()], "terminal": true}))
            .collect();
        let doc =
            json!({"apps": {"http": {"servers": {"s": {"listen": [":80"], "routes": crossing}}}}});
        assert!(
            read(&doc.to_string()).is_err() || read(&doc.to_string()).is_ok_and(|i| i.exhausted())
        );
        let took = super::super::worked() - started;
        assert!(took < std::time::Duration::from_secs(8), "{took:?}");
    }
}
