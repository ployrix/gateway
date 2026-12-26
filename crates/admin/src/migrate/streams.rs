//! TCP and UDP forwarding of other proxies: NGINX's `stream` block and
//! Traefik's TCP and UDP routers.
//!
//! What may turn a client away there and is not converted leaves out all
//! that it is about: an open port is worse than a missing one.

use super::nginx::{self, Directive};
use super::traefik::{self, Expr, Refs};
use super::{Import, again, slug, valid_host};
use crate::domains::{Certified, numbered};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

/// Where a [`Stream`] listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum On {
    Address(SocketAddr),
    /// The gateway's listener of this name (Traefik's entry point, whose
    /// address is in a part of its configuration that is not given here).
    Listener(String),
}

/// One TCP or UDP route to add.
#[derive(Debug, Clone)]
pub struct Stream {
    pub at: String,
    pub on: On,
    pub udp: bool,
    /// TLS server names; none: every connection.
    pub names: Vec<String>,
    /// TLS ends at the proxy.
    pub tls: bool,
    /// The [`super::Group`] it leads to.
    pub group: String,
    pub proxy: Option<&'static str>,
    pub idle: Option<u64>,
}

/// What [`add`] did.
#[derive(Debug, Default)]
pub struct Added {
    pub routes: usize,
    /// Those that an earlier import added already.
    pub there: usize,
    /// Those of an earlier import that are not as the source has them now.
    pub kept: usize,
    /// The upstreams its routes lead to.
    pub used: BTreeSet<String>,
    pub notes: Vec<String>,
    /// Names that need a certificate, each list for one.
    pub certificates: Vec<Vec<String>>,
}

fn list<'a>(doc: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    doc[key].as_array().into_iter().flatten()
}

fn strings<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    list(v, key).filter_map(Value::as_str)
}

/// A part of a source that was left out and may have been for `names`:
/// what is for more than these would get their connections.
#[derive(Debug, Clone)]
pub struct Gap {
    /// Everywhere, when not known.
    pub on: Option<On>,
    pub udp: bool,
    /// None: they are not known.
    pub names: Vec<String>,
}

/// Why a stream is not added.
struct Not {
    why: String,
    /// Another route has its connections.
    taken: bool,
}

impl<T: Into<String>> From<T> for Not {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            taken: false,
        }
    }
}

impl Not {
    fn taken(why: String) -> Self {
        Self { why, taken: true }
    }
}

/// What the document has, to be found without going through it for each
/// stream.
#[derive(Default)]
struct There {
    /// The route of a listener that has a server name ("": the others).
    taken: HashMap<(String, String), String>,
    /// Where a TCP or UDP route is in its list.
    at: HashMap<(&'static str, String), usize>,
    /// Names of other tenants.
    foreign: HashSet<String>,
}

/// Steps for each stream: as many as a document has room for are within
/// what an import may take.
const STREAM: usize = super::MAX_WORK / ployrix_gateway_config::bounds::MAX_TCP_ROUTES;

const SECTIONS: [&str; 2] = ["tcp_routes", "udp_routes"];

impl There {
    fn of(doc: &Value, tenant: &str) -> Self {
        let mut out = Self::default();
        for section in SECTIONS {
            for (i, r) in list(doc, section).enumerate() {
                let id = r["id"].as_str().unwrap_or("?").to_owned();
                for place in places(r) {
                    out.taken.insert(place, id.clone());
                }
                out.at.insert((section, id), i);
            }
        }
        out.foreign = (list(doc, "routes").map(|r| (r, "hosts")))
            .chain(list(doc, "tcp_routes").map(|r| (r, "sni")))
            .filter(|(r, _)| r["tenant"] != tenant)
            .flat_map(|(r, key)| strings(r, key))
            .map(str::to_owned)
            .collect();
        out
    }

    fn route<'a>(&self, doc: &'a Value, section: &'static str, id: &str) -> Option<&'a Value> {
        doc[section].get(*self.at.get(&(section, id.to_owned()))?)
    }

    /// Adds a route with an id of its own.
    fn put(&mut self, doc: &mut Value, section: &'static str, id: String, route: Value) {
        if !doc[section].is_array() {
            doc[section] = json!([]);
        }
        let Some(all) = doc[section].as_array_mut() else {
            return;
        };
        for place in places(&route) {
            self.taken.insert(place, id.clone());
        }
        self.at.insert((section, id), all.len());
        all.push(route);
    }
}

/// The listeners of a route, with each of its names.
fn places(r: &Value) -> impl Iterator<Item = (String, String)> {
    let mut names: Vec<&str> = strings(r, "sni").collect();
    if names.is_empty() {
        names.push("");
    }
    strings(r, "listeners").flat_map(move |l| {
        let of = |n: &&str| (l.to_owned(), (*n).to_owned());
        names.iter().map(of).collect::<Vec<_>>()
    })
}

/// The name of the wildcard that covers `name`.
fn wild(name: &str) -> Option<String> {
    let (first, parent) = name.split_once('.')?;
    (first != "*").then(|| format!("*.{parent}"))
}

impl On {
    /// The same for all addresses, whichever way they are written.
    fn key(&self) -> Self {
        match self {
            Self::Address(a) if a.ip().is_unspecified() => {
                Self::Address(SocketAddr::from(([0, 0, 0, 0], a.port())))
            }
            other => other.clone(),
        }
    }
}

/// The names that were left out, by where they are.
struct Gaps(Vec<Gap>);

impl Gaps {
    /// What of these `s` would get the connections of.
    fn reached_by(&self, s: &Stream) -> Option<String> {
        let on = s.on.key();
        let here = self
            .0
            .iter()
            .filter(|g| g.udp == s.udp && g.on.as_ref().is_none_or(|o| *o == on));
        let every = s.names.is_empty();
        let wide = || s.names.iter().filter(|n| n.starts_with("*."));
        if !every && wide().next().is_none() {
            return None;
        }
        for g in here {
            if g.names.is_empty() {
                return Some("another one there, whose server names are not known,".into());
            }
            let covered =
                |n: &&String| every || wild(n).is_some_and(|w| wide().any(|have| *have == w));
            if let Some(n) = g.names.iter().find(covered) {
                return Some(n.clone());
            }
        }
        None
    }
}

/// Adds the streams of `imp` to `doc`, with listeners for them.
/// `upstreams`: by group, the id and the item that will be added.
/// `certified`: the names that have certificates.
pub(crate) fn add(
    doc: &mut Value,
    imp: &mut Import,
    tenant: &str,
    upstreams: &BTreeMap<&str, (&str, &Value)>,
    certified: &Certified,
) -> Added {
    let mut out = Added::default();
    let mut ids = BTreeSet::new();
    let mut there = There::of(doc, tenant);
    let mut gaps = Gaps(std::mem::take(&mut imp.stream_gaps));
    for g in &mut gaps.0 {
        g.on = g.on.as_ref().map(On::key);
    }
    let mut streams = std::mem::take(&mut imp.streams);
    // One for a single address after those for all, whose listener it would
    // be on otherwise. What takes the names of others when these are left
    // out comes after them.
    streams.sort_by_key(|s| {
        let one = matches!(&s.on, On::Address(a) if !a.ip().is_unspecified());
        let wide = s.names.iter().any(|n| n.starts_with("*."));
        (one, s.names.is_empty(), wide)
    });
    for s in streams {
        let what = match &s.on {
            On::Address(a) => format!("{} {a}", if s.udp { "udp" } else { "tcp" }),
            On::Listener(l) => l.clone(),
        };
        let added = match gaps.reached_by(&s) {
            Some(name) => Err(Not::from(format!(
                "{name} was left out, and its connections would come here: add both by hand"
            ))),
            None => add_one(
                doc,
                &s,
                (tenant, upstreams, certified),
                &mut ids,
                &mut there,
                &mut out,
            ),
        };
        if let Err(not) = added {
            imp.skip(s.at, what, &not.why);
            if !not.taken && !s.names.is_empty() {
                gaps.0.push(Gap {
                    on: Some(s.on.key()),
                    udp: s.udp,
                    names: s.names,
                });
            }
        }
    }
    out
}

fn add_one(
    doc: &mut Value,
    s: &Stream,
    (tenant, upstreams, certified): (&str, &BTreeMap<&str, (&str, &Value)>, &Certified),
    ids: &mut BTreeSet<String>,
    there: &mut There,
    out: &mut Added,
) -> Result<(), Not> {
    let kind = if s.udp { "udp" } else { "tcp" };
    let section = SECTIONS[usize::from(s.udp)];
    if let Some(bad) = s.names.iter().find(|n| !valid_host(n)) {
        return Err(format!("'{bad}' is not a server name the gateway takes").into());
    }
    let (up, item) = upstreams
        .get(s.group.as_str())
        .ok_or("where it leads was not converted")?;
    let targets = || list(item, "targets").filter_map(|t| t["address"].as_str());
    if targets().any(|t| t.starts_with("unix:")) {
        return Err("unix sockets serve HTTP routes only".into());
    }
    if !s.tls && targets().any(|t| t.starts_with("https://")) {
        return Err("TLS toward the application needs a route that ends TLS (tls)".into());
    }
    let (listener, new) = listener_for(doc, s, kind)?;
    let name = listener["name"].as_str().unwrap_or_default().to_owned();

    let mut id = format!("import-{kind}-{}", slug(&name.replace("import-", "")));
    id = id.replace(&format!("{kind}-{kind}-"), &format!("{kind}-"));
    if let Some(n) = s.names.first() {
        id = format!("{id}-{}", slug(&n.replace("*.", "any-")));
    }
    let every = [String::new()];
    let names = if s.names.is_empty() {
        &every[..]
    } else {
        &s.names[..]
    };
    let others: BTreeSet<&String> = (names.iter())
        .filter_map(|n| there.taken.get(&(name.clone(), n.clone())))
        .collect();
    if others.iter().any(|other| ids.contains(*other)) {
        return Err(Not::taken(
            "an earlier one takes the same connections".into(),
        ));
    }
    let other = others.first().map(|other| (*other).clone());
    if let Some(other) = other.as_ref().filter(|id| !id.starts_with(again::OURS)) {
        return Err(Not::taken(format!(
            "already served by {kind} route {other}"
        )));
    }
    if let Some(h) = s.names.iter().find(|n| there.foreign.contains(*n)) {
        return Err(format!("the name {h} is another tenant's").into());
    }

    let mut missing = Vec::new();
    let mut route = json!({"tenant": tenant, "listeners": [name], "upstream": up});
    if !s.names.is_empty() {
        route["sni"] = json!(s.names);
    }
    if s.tls {
        missing.extend(
            s.names
                .iter()
                .filter(|n| certified.covering(n).is_none())
                .cloned(),
        );
        let none = s.names.is_empty() && certified.is_empty();
        if none || !missing.iter().all(|n| Certified::can_be_had(doc, n)) {
            return Err(if missing.iter().any(|n| n.starts_with("*.")) {
                "ends TLS: add its certificate first, or set up ACME with DNS validation"
            } else {
                "ends TLS: add its certificate first, or set up ACME"
            }
            .into());
        }
        route["tls"] = json!({});
    }
    if let Some(v) = s.proxy {
        route["send_proxy_protocol"] = json!(v);
    }
    if let Some(t) = s.idle {
        route["idle_timeout_seconds"] = json!(t.clamp(1, 86_400));
    }
    if let Some(other) = other {
        let have = there.route(doc, section, &other);
        if have.is_some_and(|r| again::stream(r, s.udp) == again::stream(&route, s.udp)) {
            out.there += 1;
            ids.insert(other);
            return Ok(());
        }
        out.kept += 1;
        return Err(Not::taken(format!(
            "{kind} route {other}, of an earlier import, has these connections and is not as the source has it now: it stays. To take the source's, delete it and import again"
        )));
    }
    if !missing.is_empty() {
        out.certificates.push(missing);
    }
    let id = numbered(&id)
        .find(|id| !there.at.contains_key(&(section, id.clone())))
        .unwrap_or(id);
    route["id"] = json!(id);
    let names = match s.names.is_empty() {
        true => String::new(),
        false => format!(" for {}", s.names.join(", ")),
    };
    let at = listener["address"].as_str().unwrap_or_default();
    out.notes
        .push(format!("{kind} {at}{names} → upstream {up}"));
    if new {
        out.notes.push(format!("listener {name}: {kind} {at}"));
        if !doc["listeners"].is_array() {
            doc["listeners"] = json!([]);
        }
        doc["listeners"]
            .as_array_mut()
            .into_iter()
            .for_each(|l| l.push(listener.clone()));
    }
    ids.insert(id.clone());
    there.put(doc, section, id, route);
    out.used.insert((*up).to_owned());
    out.routes += 1;
    Ok(())
}

/// The listener for `s`, and whether it is a new one.
fn listener_for(doc: &Value, s: &Stream, kind: &str) -> Result<(Value, bool), String> {
    let a = match &s.on {
        On::Listener(name) => {
            let there = list(doc, "listeners").find(|l| l["name"] == name.as_str());
            return match there {
                Some(l) if l["protocol"] == kind => Ok((l.clone(), false)),
                Some(l) => Err(format!(
                    "listener {name} is an {} one here, and a port has one protocol: give the entry point a {kind} listener of its own",
                    l["protocol"].as_str().unwrap_or("other")
                )),
                None => Err(format!(
                    "add a {kind} listener named {name} with the entry point's port (it is in Traefik's static configuration), then import again"
                )),
            };
        }
        On::Address(a) => *a,
    };
    let address = |l: &Value| -> Option<SocketAddr> { l["address"].as_str()?.parse().ok() };
    let same = |l: &Value| address(l).is_some_and(|t| t.port() == a.port() && (t.ip() == a.ip()));
    let meets = |l: &Value| {
        let one = |ip: IpAddr| !ip.is_unspecified();
        address(l).is_some_and(|t| {
            t.port() == a.port() && (t.ip() == a.ip() || !(one(t.ip()) && one(a.ip())))
        })
    };
    // UDP and TCP ports are apart; HTTP/3 has the UDP one of its listener.
    let same_kind = |l: &&Value| match l["protocol"] == "udp" {
        true => s.udp,
        false => !s.udp || l["http3"].is_object(),
    };
    let on_port = || list(doc, "listeners").filter(same_kind);
    if let Some(l) = on_port()
        .find(|l| same(l))
        .or_else(|| on_port().find(|l| meets(l)))
    {
        let name = l["name"].as_str().unwrap_or("?");
        let protocol = l["protocol"].as_str().unwrap_or("other");
        if protocol != kind {
            return Err(format!(
                "port {} is that of listener {name} ({protocol}), and a port has one protocol",
                a.port()
            ));
        }
        // On that listener it would be open to more than it was.
        if !a.ip().is_unspecified() && !same(l) {
            return Err(format!(
                "it listens on {} only, and listener {name} takes port {} on all addresses: give that one an address of its own, then import again",
                a.ip(),
                a.port()
            ));
        }
        return Ok((l.clone(), false));
    }
    let base = format!("import-{kind}-{}", a.port());
    let free = |n: &String| !list(doc, "listeners").any(|l| l["name"] == n.as_str());
    let name = std::iter::once(base.clone())
        .chain((2..).map(|n| format!("{base}-{n}")))
        .find(free)
        .unwrap_or(base);
    Ok((
        json!({"name": name, "address": a.to_string(), "protocol": kind}),
        true,
    ))
}

// ---- NGINX ----

/// Directives of `stream` that turn nobody away and need no conversion.
const HARMLESS: &[&str] = &[
    "access_log",
    "error_log",
    "log_format",
    "map_hash_bucket_size",
    "map_hash_max_size",
    "open_log_file_cache",
    "preread_buffer_size",
    "preread_timeout",
    "proxy_buffer_size",
    "proxy_connect_timeout",
    "proxy_download_rate",
    "proxy_half_close",
    "proxy_next_upstream",
    "proxy_next_upstream_timeout",
    "proxy_next_upstream_tries",
    "proxy_requests",
    "proxy_responses",
    "proxy_socket_keepalive",
    "proxy_upload_rate",
    "resolver",
    "resolver_timeout",
    "tcp_nodelay",
    "variables_hash_bucket_size",
    "variables_hash_max_size",
];

/// Names and where they lead: a `map` of `$ssl_preread_server_name`.
type Names = Result<Vec<(Vec<String>, String)>, String>;

/// What a level says; a server has what its `stream` block says too.
#[derive(Clone, Default)]
struct Level {
    /// Why nothing here can be converted.
    refuses: Option<String>,
    preread: bool,
    proxy: bool,
    idle: Option<u64>,
}

impl Level {
    fn read(&mut self, d: &Directive, imp: &mut Import) {
        let on = d.args.first().is_some_and(|a| a == "on");
        match d.name.as_str() {
            "ssl_preread" => self.preread = on,
            "proxy_protocol" => self.proxy = on,
            "proxy_timeout" => {
                self.idle = d.args.first().and_then(|t| nginx::seconds(t));
            }
            n if HARMLESS.contains(&n) => imp.default_applies(nginx::at(d), nginx::text(d)),
            _ => {
                let why = format!(
                    "'{}' is not converted and may decide who is let in: add the route by hand",
                    nginx::text(d)
                );
                self.refuses.get_or_insert(why);
            }
        }
    }
}

/// Reads a `stream` block.
pub fn nginx(body: &[Directive], imp: &mut Import) {
    let mut level = Level::default();
    let mut maps: HashMap<&str, Names> = HashMap::new();
    let mut named = BTreeSet::new();
    for d in body {
        match (d.name.as_str(), &d.block) {
            ("server", Some(_)) => {}
            ("upstream", Some(b)) => {
                let Some(name) = d.args.first() else { continue };
                named.insert(name.as_str());
                // The `http` block may have another of this name.
                let mut own = d.clone();
                own.args[0] = group_name(name);
                nginx::upstream(&own, b, imp);
            }
            ("map", Some(b)) => {
                if let [from, to] = d.args.as_slice() {
                    let names = match from == "$ssl_preread_server_name" {
                        true => names_of(b, imp),
                        false => Err(format!("a map of {from} is not converted")),
                    };
                    maps.insert(to, names);
                }
            }
            _ => level.read(d, imp),
        }
    }
    for d in body.iter().filter(|d| d.name == "server") {
        if let Err(why) = server(d, level.clone(), &maps, &named, imp) {
            imp.skip(nginx::at(d), "stream server", &why);
            // Others on its port may take what was for its server_name.
            let listens = d.block.iter().flatten().filter(|s| s.name == "listen");
            for l in listens.filter(|l| !socket_file(l)) {
                imp.stream_gaps.push(Gap {
                    on: listen_address(l).ok().map(On::Address),
                    udp: l.args.iter().any(|a| a == "udp"),
                    names: Vec::new(),
                });
            }
        }
    }
}

fn group_name(upstream: &str) -> String {
    format!("stream {upstream}")
}

fn names_of(body: &[Directive], imp: &mut Import) -> Names {
    let mut out: Vec<(Vec<String>, String)> = Vec::new();
    // Where the names of a backend are in `out`.
    let mut of: HashMap<&str, usize> = HashMap::new();
    for d in body {
        if !imp.spend() {
            break;
        }
        let name = d.name.to_ascii_lowercase();
        let Some(to) = d.args.first() else {
            if matches!(name.as_str(), "hostnames" | "volatile") {
                continue;
            }
            return Err(format!("the map's '{name}' is not converted"));
        };
        let names = match name.as_str() {
            "default" => Vec::new(),
            "include" => return Err("the map's include is not read".into()),
            n if n.starts_with('~') => {
                return Err("the map has a regular expression: add the routes by hand".into());
            }
            n => match n.strip_prefix('.') {
                Some(rest) => vec![rest.to_owned(), format!("*.{rest}")],
                None => vec![n.to_owned()],
            },
        };
        if names.iter().any(|n| n.starts_with("*.")) {
            imp.skip(
                nginx::at(d),
                d.name.clone(),
                "converted, but a wildcard covers one level here: a.b.example.com is not in *.example.com",
            );
        }
        // One route for all names of a backend.
        match of.get(to.as_str()) {
            Some(i) if !names.is_empty() => out[*i].0.extend(names),
            _ => {
                if !names.is_empty() {
                    of.insert(to, out.len());
                }
                out.push((names, to.clone()));
            }
        }
    }
    Ok(out)
}

fn server(
    d: &Directive,
    mut level: Level,
    maps: &HashMap<&str, Names>,
    named: &BTreeSet<&str>,
    imp: &mut Import,
) -> Result<(), String> {
    let mut listens = Vec::new();
    let mut pass = None;
    for s in d.block.iter().flatten() {
        match s.name.as_str() {
            "listen" => listens.push(listen(s)?),
            "proxy_pass" => pass = s.args.first(),
            _ => level.read(s, imp),
        }
    }
    if let Some(why) = level.refuses {
        return Err(why);
    }
    let pass = pass.ok_or("has no proxy_pass")?;
    let routes = match pass.strip_prefix('$') {
        None => vec![(Vec::new(), pass.clone())],
        Some(_) if !level.preread => return Err("its map needs ssl_preread on".into()),
        Some(_) => match maps.get(pass.as_str()) {
            Some(r) => r.clone()?,
            None => return Err(format!("{pass} is not a map of $ssl_preread_server_name")),
        },
    };
    // The gateway's `[::]` takes IPv4 too: one listener for both.
    let on = |a: &Listen, ip: IpAddr| a.address.ip() == ip;
    let v4 = |port| {
        let every = IpAddr::from([0, 0, 0, 0]);
        (listens.iter()).any(|l| on(l, every) && l.address.port() == port)
    };
    let v6 = |port| {
        let every = IpAddr::from([0_u16; 8]);
        (listens.iter()).any(|l| on(l, every) && l.address.port() == port)
    };
    let only_v6 = |l: &&Listen| {
        l.address.ip() == IpAddr::from([0_u16; 8]) && !l.both && !v4(l.address.port())
    };
    if let Some(l) = listens.iter().find(only_v6) {
        return Err(format!(
            "it listens on {} for IPv6 only, and the gateway's listeners there take IPv4 too: add the listener and the route by hand",
            l.address
        ));
    }
    let twice = |l: &Listen| l.address.ip() == IpAddr::from([0, 0, 0, 0]) && v6(l.address.port());
    for Listen { address, udp, .. } in listens.iter().filter(|l| !twice(l)) {
        if *udp && pass.starts_with('$') {
            return Err("server names are read on TCP only".into());
        }
        for (names, to) in &routes {
            if !imp.charge(STREAM + names.len() / 8) {
                return Ok(());
            }
            let group = match named.contains(to.as_str()) {
                true => group_name(to),
                false => imp.group_for(vec![(to.clone(), 1)]),
            };
            imp.streams.push(Stream {
                at: nginx::at(d),
                on: On::Address(*address),
                udp: *udp,
                names: names.clone(),
                tls: false,
                group,
                proxy: (level.proxy && !*udp).then_some("v1"),
                // NGINX's own default.
                idle: level.idle.or((!*udp).then_some(600)),
            });
        }
    }
    if level.proxy && listens.iter().any(|l| l.udp) {
        imp.skip(
            nginx::at(d),
            "proxy_protocol",
            "UDP routes send no PROXY header: the application sees the gateway's address",
        );
    }
    Ok(())
}

struct Listen {
    address: SocketAddr,
    udp: bool,
    /// IPv4 and IPv6 (`ipv6only=off`).
    both: bool,
}

/// Whether a `listen` line is for a Unix socket: no port of this machine.
fn socket_file(d: &Directive) -> bool {
    d.args.first().is_some_and(|a| a.starts_with("unix:"))
}

fn listen_address(d: &Directive) -> Result<SocketAddr, String> {
    let what = d.args.first().map_or("", String::as_str);
    let address = match what.strip_prefix("*:").unwrap_or(what) {
        a if a.bytes().all(|b| b.is_ascii_digit()) => format!("0.0.0.0:{a}"),
        a => a.to_owned(),
    };
    (address.parse()).map_err(|_| format!("listen {what}: not one address and port"))
}

fn listen(d: &Directive) -> Result<Listen, String> {
    const FINE: [&str; 2] = ["reuseport", "bind"];
    const TUNING: [&str; 7] = [
        "backlog=",
        "rcvbuf=",
        "sndbuf=",
        "fastopen=",
        "ipv6only=",
        "so_keepalive=",
        "deferred",
    ];
    let what = d.args.first().map_or("", String::as_str);
    let address = listen_address(d)?;
    let (mut udp, mut both) = (false, false);
    for o in d.args.iter().skip(1) {
        match o.as_str() {
            "udp" => udp = true,
            "ipv6only=off" => both = true,
            "ssl" => {
                return Err("ends TLS with certificate files of its own: add them in Certificates and the route (tls) by hand".into());
            }
            o if FINE.contains(&o) || TUNING.iter().any(|t| o.starts_with(t)) => {}
            o => return Err(format!("listen {what}: '{o}' is not converted")),
        }
    }
    Ok(Listen { address, udp, both })
}

// ---- Traefik ----

/// Reads Traefik's TCP and UDP routers.
pub fn traefik(
    tcp: &Value,
    tcp_services: &Value,
    udp: &Value,
    udp_services: &Value,
    tls_options: &Value,
    imp: &mut Import,
) {
    let none = Map::new();
    let map = |v: &'_ Value| v.as_object().cloned().unwrap_or_default();
    for (routers, services, is_udp) in [(tcp, tcp_services, false), (udp, udp_services, true)] {
        let services = map(services);
        let refs = Refs {
            services: &services,
            middlewares: &none,
            transports: &none,
            tls_options,
        };
        for (name, mut r) in map(routers) {
            traefik::names_as_lists(&mut r);
            if let Err(why) = router(&name, &r, is_udp, &refs, imp) {
                let kind = if is_udp { "udp" } else { "tcp" };
                imp.skip(format!("{kind} router {name}"), name, &why);
                left_out(&r, is_udp, imp);
            }
        }
    }
}

fn router(
    name: &str,
    r: &Value,
    udp: bool,
    refs: &Refs<'_>,
    imp: &mut Import,
) -> Result<(), String> {
    if list(r, "middlewares").next().is_some() {
        return Err("its middlewares decide who is let in and are not converted: the route is left out, add it by hand".into());
    }
    if let Some(key) = traefik::unknown_setting(r) {
        return Err(format!(
            "its setting '{key}' is not converted and may decide who is let in: the route is left out, add it by hand"
        ));
    }
    let ends = !udp && !r["tls"].is_null() && r["tls"]["passthrough"] != true;
    if let Some(why) = traefik::client_certificates(r, ends, refs) {
        return Err(why.replace(
            "the router answers 403 until",
            "the route is left out until",
        ));
    }
    let names = match r["rule"].as_str() {
        _ if udp => Vec::new(),
        Some(rule) => names_in(&traefik::parse_rule(rule)?)?,
        None => return Err("has no rule".into()),
    };
    if !udp && names.is_empty() {
        return Err("its rule names no server".into());
    }
    let every = names.iter().any(|n| n == "*");
    let names = if every { Vec::new() } else { names };
    if !names.is_empty() && r["tls"].is_null() {
        return Err("a server name is known with TLS only".into());
    }
    let mut on = traefik::entry_points(r).peekable();
    if on.peek().is_none() {
        return Err("listens on every entry point: name them (entryPoints), so that the gateway's listeners can be found".into());
    }
    let service = r["service"].as_str().ok_or("has no service")?;
    let (key, def) = traefik::lookup(refs.services, service, name)
        .ok_or_else(|| format!("service {service} is not in the configuration"))?;
    let lb = def["loadBalancer"]
        .as_object()
        .ok_or("only loadBalancer services are converted (not weighted ones)")?;
    let servers = || {
        lb.get("servers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    let over_tls = servers().any(|s| s["tls"] == true);
    if over_tls && servers().any(|s| s["tls"] != true) {
        return Err("some servers of its service have TLS and some not".into());
    }
    let targets = servers().filter_map(|s| s["address"].as_str());
    let targets = targets.map(|a| match over_tls {
        true => (format!("https://{a}"), 1),
        false => (a.to_owned(), 1),
    });
    let targets: Vec<_> = targets.collect();
    if targets.is_empty() {
        return Err(format!("service {service} has no servers"));
    }
    if over_tls {
        imp.skip(
            format!("service {key}"),
            key.clone(),
            "converted, and the gateway checks the application's certificate: for a private or self-signed one, set tls.ca, tls.pins or tls.server_name on the upstream, or its connections fail",
        );
    }
    let proxy = lb.get("proxyProtocol").filter(|p| p.is_object());
    let proxy = proxy.map(|p| if p["version"] == 1 { "v1" } else { "v2" });
    let group = imp.group_for(targets);
    for listener in on {
        if !imp.charge(STREAM + names.len() / 8) {
            return Ok(());
        }
        imp.streams.push(Stream {
            at: format!("{} router {name}", if udp { "udp" } else { "tcp" }),
            on: On::Listener(listener.to_owned()),
            udp,
            names: names.clone(),
            tls: ends,
            group: group.clone(),
            proxy,
            idle: None,
        });
    }
    Ok(())
}

/// Notes what a router that is not converted was for: those with a wider
/// rule on its entry points would get it.
fn left_out(r: &Value, udp: bool, imp: &mut Import) {
    let rule = r["rule"].as_str().unwrap_or_default();
    let names = traefik::parse_rule(rule).map(|e| some_names(&e));
    let names = names.ok().flatten().unwrap_or_default();
    // What is for all has nothing wider beside it.
    if names.iter().any(|n| n == "*") {
        return;
    }
    let on = traefik::entry_points(r).map(|e| Some(On::Listener(e.to_owned())));
    let mut on: Vec<Option<On>> = on.collect();
    if on.is_empty() {
        on.push(None);
    }
    for on in on {
        let names = names.clone();
        imp.stream_gaps.push(Gap { on, udp, names });
    }
}

/// The server names a rule is limited to; `None` when it may be for others.
fn some_names(e: &Expr) -> Option<Vec<String>> {
    match e {
        Expr::Call(..) => names_in(e).ok(),
        Expr::Or(a, b) => {
            let mut names = some_names(a)?;
            names.extend(some_names(b)?);
            Some(names)
        }
        // `*` with a condition is for some of all.
        Expr::And(a, b) => (some_names(a).into_iter())
            .chain(some_names(b))
            .find(|names| names.iter().all(|n| n != "*")),
        Expr::Not(_) => None,
    }
}

/// The server names of a rule that says nothing else.
fn names_in(e: &Expr) -> Result<Vec<String>, String> {
    match e {
        Expr::Call(n, args) if n == "HostSNI" => {
            Ok(args.iter().map(|h| h.to_ascii_lowercase()).collect())
        }
        Expr::Or(a, b) => {
            let mut names = names_in(a)?;
            names.extend(names_in(b)?);
            Ok(names)
        }
        Expr::Call(n, _) => Err(format!("{n} is not converted: add the route by hand")),
        Expr::And(a, b) => Err(names_in(a)
            .and(names_in(b))
            .err()
            .unwrap_or_else(|| "server names joined with && match nothing".into())),
        Expr::Not(_) => Err("a rule with ! is not converted: add the route by hand".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Request, Source, plan};
    use super::*;

    fn document() -> Value {
        json!({"version": 1,
               "listeners": [
                   {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                   {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"},
                   {"name": "postgres", "address": "0.0.0.0:5432", "protocol": "tcp"},
                   {"name": "dns", "address": "0.0.0.0:53", "protocol": "udp"}],
               "certificates": [{"name": "c", "hosts": ["*.example.com"],
                                 "cert_path": "/c.pem", "key_path": "/k.pem"}],
               "upstreams": [{"id": "own", "tenant": "other",
                              "targets": [{"address": "127.0.0.1:9"}]}],
               "routes": [{"id": "theirs", "tenant": "other", "listeners": ["web"],
                           "hosts": ["theirs.test"],
                           "action": {"type": "forward", "upstream": "own"}}]})
    }

    fn import(source: Source, text: &str) -> (Value, Vec<String>) {
        let r = Request {
            acme: None,
            source,
            text: text.to_owned(),
            tenant: Some("t".into()),
        };
        let p = plan(&document(), &r).unwrap_or_else(|e| panic!("{e}"));
        let bytes = serde_json::to_vec(&p.document).unwrap();
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
        let said = p.report["not_converted"].as_array().unwrap().iter();
        let said = said
            .filter(|s| s["harmless"] == false)
            .map(|s| format!("{}: {}", s["what"], s["reason"]).replace('"', ""));
        (p.document, said.collect())
    }

    fn routes(doc: &Value, section: &str) -> Vec<String> {
        let one = |r: &Value| {
            let l = r["listeners"][0].as_str().unwrap();
            let at = list(doc, "listeners").find(|x| x["name"] == l).unwrap();
            let up = list(doc, "upstreams")
                .find(|u| u["id"] == r["upstream"])
                .unwrap();
            let to: Vec<&str> = list(up, "targets")
                .filter_map(|t| t["address"].as_str())
                .collect();
            let names: Vec<&str> = strings(r, "sni").collect();
            format!(
                "{} {} -> {}",
                at["address"].as_str().unwrap(),
                names.join(","),
                to.join(",")
            )
        };
        list(doc, section).map(one).collect()
    }

    #[test]
    fn an_nginx_stream_block_becomes_tcp_and_udp_routes() {
        let (doc, said) = import(
            Source::Nginx,
            r"
http { upstream db { server 10.9.9.9:80; } }
stream {
    log_format basic '$remote_addr';
    upstream db { least_conn; server 10.0.0.1:5432 weight=2; server 10.0.0.2:5432; }
    upstream dns { server 10.0.0.3:53; }
    map $ssl_preread_server_name $to {
        hostnames;
        git.example.com  10.0.0.4:443;
        .mail.example.com 10.0.0.5:993;
        imap.example.com 10.0.0.5:993;
        default          10.0.0.6:443;
    }
    server { listen 5432; listen [::]:5432; proxy_pass db; proxy_timeout 1h; proxy_protocol on; }
    server { listen 53 udp reuseport; proxy_pass dns; proxy_responses 1; }
    server { listen 127.0.0.1:8443; ssl_preread on; proxy_pass $to; }
}",
        );
        assert_eq!(
            routes(&doc, "tcp_routes"),
            [
                "0.0.0.0:5432  -> 10.0.0.1:5432,10.0.0.2:5432",
                "127.0.0.1:8443 git.example.com -> 10.0.0.4:443",
                "127.0.0.1:8443 mail.example.com,*.mail.example.com,imap.example.com -> 10.0.0.5:993",
                "127.0.0.1:8443  -> 10.0.0.6:443",
            ]
        );
        assert_eq!(routes(&doc, "udp_routes"), ["0.0.0.0:53  -> 10.0.0.3:53"]);
        let db = &doc["tcp_routes"][0];
        assert_eq!(db["id"], "import-tcp-postgres");
        assert_eq!(db["idle_timeout_seconds"], 3600);
        assert_eq!(db["send_proxy_protocol"], "v1");
        assert_eq!(doc["listeners"].as_array().unwrap().len(), 5);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("one level"), "{said:?}");
        // The same again changes nothing.
        let r = Request {
            acme: None,
            source: Source::Nginx,
            text: "stream { server { listen 7000; proxy_pass 10.0.0.1:7000; } }".into(),
            tenant: Some("t".into()),
        };
        let once = plan(&doc, &r).unwrap().document;
        assert_eq!(plan(&once, &r).unwrap().document, once);

        // Nor does it change what was set on the route since.
        let mut changed = once.clone();
        let own = changed["tcp_routes"].as_array_mut().unwrap();
        let own = own
            .iter_mut()
            .find(|r| r["id"] == "import-tcp-7000")
            .unwrap();
        own["ip_allowlist"] = json!(["10.0.0.0/8"]);
        let p = plan(&changed, &r).unwrap();
        assert_eq!(p.document, changed);
        let said = p.report["not_converted"].to_string();
        assert!(
            said.contains("import-tcp-7000, of an earlier import"),
            "{said}"
        );
        // One of the same name for other connections has a name of its own.
        let own = changed["tcp_routes"].as_array_mut().unwrap();
        let own = own
            .iter_mut()
            .find(|r| r["id"] == "import-tcp-7000")
            .unwrap();
        own["listeners"] = json!(["import-tcp-5432"]);
        own["sni"] = json!(["other.example.com"]);
        let doc = plan(&changed, &r).unwrap().document;
        let ids: Vec<&str> = list(&doc, "tcp_routes")
            .filter_map(|r| r["id"].as_str())
            .filter(|id| id.starts_with("import-tcp-7000"))
            .collect();
        assert_eq!(ids, ["import-tcp-7000", "import-tcp-7000-2"]);
    }

    /// Rules for who may connect are not lost: such a port stays closed.
    #[test]
    fn a_stream_with_more_to_say_is_left_out() {
        for (level, server, why) in [
            ("", "allow 10.0.0.0/8; deny all;", "allow 10.0.0.0/8"),
            ("deny 192.0.2.1;", "", "deny 192.0.2.1"),
            ("", "ssl_verify_client on;", "ssl_verify_client"),
            ("limit_conn zone 1;", "", "limit_conn"),
            ("include /etc/nginx/deny.conf;", "", "include"),
            ("", "js_access main.check;", "js_access"),
            ("", "proxy_ssl on;", "proxy_ssl"),
        ] {
            let text = format!(
                "stream {{ {level} server {{ listen 7000; {server} proxy_pass 10.0.0.1:7000; }} }}"
            );
            let r = Request {
                acme: None,
                source: Source::Nginx,
                text,
                tenant: Some("t".into()),
            };
            let Err(e) = plan(&document(), &r) else {
                panic!("converted: {}", r.text);
            };
            assert!(e.contains(why), "{e}");
        }
        for (listen, why) in [
            ("443", "port 443 is that of listener websecure"),
            ("7000 ssl", "ends TLS"),
            ("7000 proxy_protocol", "proxy_protocol"),
            ("7000-7010", "not one address"),
            ("unix:/run/x.sock", "not one address"),
        ] {
            let r = Request {
                acme: None,
                source: Source::Nginx,
                text: format!("stream {{ server {{ listen {listen}; proxy_pass 10.0.0.1:1; }} }}"),
                tenant: Some("t".into()),
            };
            let Err(e) = plan(&document(), &r) else {
                panic!("converted: {}", r.text);
            };
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn traefiks_tcp_and_udp_routers_are_converted() {
        let config = json!({
            "tcp": {
                "routers": {
                    "db": {"rule": "HostSNI(`db.example.com`) || HostSNI(`pg.example.com`)",
                           "entryPoints": ["postgres"], "service": "db", "tls": {}},
                    "through": {"rule": "HostSNI(`x.example.com`)", "entryPoints": ["postgres"],
                                "service": "db", "tls": {"passthrough": true}},
                    "secure": {"rule": "HostSNI(`s.example.com`)", "entryPoints": ["postgres"],
                               "service": "secure", "tls": {}},
                    "some": {"rule": "HostSNI(`y.example.com`) && ClientIP(`10.0.0.0/8`)",
                             "entryPoints": ["postgres"], "service": "db", "tls": {}},
                    "listed": {"rule": "HostSNI(`z.example.com`)", "entryPoints": ["postgres"],
                               "service": "db", "tls": {}, "middlewares": ["office"]},
                    "web": {"rule": "HostSNI(`w.example.com`)", "entryPoints": ["websecure"],
                            "service": "db", "tls": {}},
                    "redis": {"rule": "HostSNI(`*`)", "entryPoints": ["redis"], "service": "db"},
                    "foreign": {"rule": "HostSNI(`theirs.test`)", "entryPoints": ["postgres"],
                                "service": "db", "tls": {"passthrough": true}},
                    "mtls": {"rule": "HostSNI(`m.example.com`)", "entryPoints": ["postgres"],
                             "service": "db", "tls": {"options": "clients"}}
                },
                "middlewares": {"office": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}},
                "services": {
                    "db": {"loadBalancer": {"proxyProtocol": {"version": 1},
                        "servers": [{"address": "10.0.0.1:5432"}, {"address": "10.0.0.2:5432"}]}},
                    "secure": {"loadBalancer": {"servers": [{"address": "10.0.0.3:5432", "tls": true}]}}
                }
            },
            "udp": {
                "routers": {"dns": {"entryPoints": ["dns"], "service": "dns"}},
                "services": {"dns": {"loadBalancer": {"servers": [{"address": "10.0.0.4:53"}]}}}
            },
            "tls": {"options": {"default": {},
                                "clients": {"clientAuth": {"clientAuthType": "RequireAndVerifyClientCert"}}}}
        });
        let (doc, said) = import(Source::Traefik, &config.to_string());
        assert_eq!(
            routes(&doc, "tcp_routes"),
            [
                "0.0.0.0:5432 db.example.com,pg.example.com -> 10.0.0.1:5432,10.0.0.2:5432",
                "0.0.0.0:5432 s.example.com -> https://10.0.0.3:5432",
                "0.0.0.0:5432 x.example.com -> 10.0.0.1:5432,10.0.0.2:5432",
            ]
        );
        let tls: Vec<bool> = list(&doc, "tcp_routes")
            .map(|r| r["tls"].is_object())
            .collect();
        assert_eq!(tls, [true, true, false]);
        assert_eq!(doc["tcp_routes"][0]["send_proxy_protocol"], "v1");
        assert_eq!(routes(&doc, "udp_routes"), ["0.0.0.0:53  -> 10.0.0.4:53"]);
        for why in [
            "ClientIP",
            "middlewares",
            "websecure is an https one here",
            "add a tcp listener named redis",
            "theirs.test is another tenant's",
            "client certificates",
        ] {
            assert!(said.iter().any(|s| s.contains(why)), "{why}: {said:#?}");
        }
    }

    fn nginx_streams(body: &str) -> (Vec<String>, Vec<String>) {
        let text = format!("stream {{ {body} }}");
        let r = Request {
            acme: None,
            source: Source::Nginx,
            text: text.clone(),
            tenant: Some("t".into()),
        };
        match plan(&document(), &r) {
            Err(e) => (Vec::new(), vec![e]),
            Ok(_) => {
                let (doc, said) = import(Source::Nginx, &text);
                (routes(&doc, "tcp_routes"), said)
            }
        }
    }

    /// What listens on one address only is not put on a listener for all.
    #[test]
    fn a_private_port_is_not_made_public() {
        let (found, said) =
            nginx_streams("server { listen 127.0.0.1:5432; proxy_pass 10.0.0.1:5432; }");
        assert!(found.is_empty(), "{found:?}");
        assert!(said[0].contains("127.0.0.1 only"), "{said:?}");
        // In one file, whichever comes first.
        let public = "server { listen 7443; proxy_pass 10.0.0.1:443; }";
        let private = "server { listen 127.0.0.1:7443; proxy_pass 10.0.0.2:443; }";
        for body in [[public, private].concat(), [private, public].concat()] {
            let (found, said) = nginx_streams(&body);
            assert_eq!(found, ["0.0.0.0:7443  -> 10.0.0.1:443"]);
            assert!(said[0].contains("127.0.0.1 only"), "{said:?}");
        }
        // IPv6 only is not IPv4 too.
        let (found, said) = nginx_streams("server { listen [::]:7000; proxy_pass 10.0.0.1:1; }");
        assert!(found.is_empty(), "{found:?}");
        assert!(said[0].contains("IPv6 only"), "{said:?}");
        for both in [
            "listen [::]:7000 ipv6only=off;",
            "listen 7000; listen [::]:7000;",
        ] {
            let (found, _) = nginx_streams(&format!("server {{ {both} proxy_pass 10.0.0.1:1; }}"));
            assert_eq!(found, ["[::]:7000  -> 10.0.0.1:1"]);
        }
    }

    /// A name that is left out is not served by what is for all names.
    #[test]
    fn names_that_are_left_out_do_not_fall_to_the_others() {
        let of = |map: &str| {
            nginx_streams(&format!(
                "map $ssl_preread_server_name $to {{ {map} }} server {{ listen 7443; ssl_preread on; proxy_pass $to; }}"
            ))
        };
        let rest =
            "www.example.com 10.0.0.1:443; *.example.com 10.0.0.2:443; default 10.0.0.3:443;";
        let (found, _) = of(rest);
        assert_eq!(found.len(), 3, "{found:?}");
        for closed in [
            "admin.example.com \"\";",
            "admin.example.com unix:/run/a.sock;",
        ] {
            let (found, said) = of(&format!("{closed} {rest}"));
            assert_eq!(
                found,
                ["0.0.0.0:7443 www.example.com -> 10.0.0.1:443"],
                "{closed}"
            );
            let why = said
                .iter()
                .filter(|s| s.contains("admin.example.com was left out"));
            // For the wildcard and the default alike.
            assert_eq!(why.count(), 1, "{said:?}");
        }
        // A name elsewhere leaves the wildcard.
        let (found, _) = of(&format!("a.b.test \"\"; {rest}"));
        assert_eq!(found.len(), 2, "{found:?}");

        // A server of its own, whose names are not known here.
        let named = "server { listen 7443; server_name a.test; ssl_preread on; allow 10.0.0.0/8; deny all; proxy_pass 10.0.0.2:443; }";
        let (found, _) = nginx_streams(&format!(
            "{named} server {{ listen 7443; proxy_pass 10.0.0.6:443; }} server {{ listen 7444; proxy_pass 10.0.0.6:443; }}"
        ));
        assert_eq!(found, ["0.0.0.0:7444  -> 10.0.0.6:443"]);
        // Also when it is the port's own line that is not converted.
        let other = "server { listen 7443; proxy_pass 10.0.0.6:443; }";
        let named = "ssl_preread on; proxy_pass 10.0.0.2:443;";
        for (listen, open) in [
            ("7443 ssl", false),
            ("7443 proxy_protocol", false),
            ("0.0.0.0:7443 setfib=1", false),
            ("localhost:7443", false),
            ("7440-7450", false),
            ("7444 ssl", true),
            ("7443 udp ssl", true),
            ("unix:/run/a.sock ssl", true),
        ] {
            let (found, said) =
                nginx_streams(&format!("server {{ listen {listen}; {named} }} {other}"));
            assert_eq!(
                found.len(),
                usize::from(open),
                "{listen}: {found:?} {said:?}"
            );
        }
    }

    fn traefik_tcp(routers: Value) -> (Vec<String>, Vec<String>) {
        let config = json!({"tcp": {
            "routers": routers,
            "middlewares": {"office": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}},
            "services": {"db": {"loadBalancer": {"servers": [{"address": "10.0.0.1:5432"}]}}}}});
        let r = Request {
            acme: None,
            source: Source::Traefik,
            text: config.to_string(),
            tenant: Some("t".into()),
        };
        match plan(&document(), &r) {
            Err(e) => (Vec::new(), vec![e]),
            Ok(_) => {
                let (doc, said) = import(Source::Traefik, &config.to_string());
                (routes(&doc, "tcp_routes"), said)
            }
        }
    }

    #[test]
    fn a_traefik_router_that_is_left_out_leaves_nothing_wider() {
        let all = json!({"rule": "HostSNI(`*`)", "entryPoints": ["postgres"], "service": "db"});
        let one = |more: Value| {
            let mut r = json!({"rule": "HostSNI(`a.example.com`)", "entryPoints": ["postgres"],
                               "service": "db", "tls": {"passthrough": true}});
            for (k, v) in more.as_object().unwrap() {
                r[k] = v.clone();
            }
            r
        };
        let (found, _) = traefik_tcp(json!({"all": all, "one": one(json!({}))}));
        assert_eq!(found.len(), 2, "{found:?}");
        for more in [
            json!({"middlewares": ["office"]}),
            json!({"rule": "HostSNI(`a.example.com`) && ClientIP(`10.0.0.0/8`)"}),
            json!({"rule": "HostSNI(`*`) && ClientIP(`10.0.0.0/8`)"}),
            json!({"rule": "HostSNIRegexp(`^a`)"}),
            json!({"entryPoints": []}),
            json!({"service": "gone"}),
            json!({"rule": "HostSNI()"}),
            json!({"Middlewares": "office"}),
            json!({"gate": true}),
            json!({"tls": {"passthrough": true, "clients": "ours"}}),
        ] {
            let (found, _) = traefik_tcp(json!({"all": all, "one": one(more.clone())}));
            assert!(found.is_empty(), "{more}: {found:?}");
        }
        // On another entry point it has no part in it.
        let (found, _) = traefik_tcp(json!({"all": all,
            "one": one(json!({"middlewares": ["office"], "entryPoints": ["other"]}))}));
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// Traefik takes one text for a list of names.
    #[test]
    fn names_written_as_one_text_count() {
        let of = |middlewares: Value, on: Value| {
            traefik_tcp(json!({"db": {"rule": "HostSNI(`*`)", "entryPoints": on,
                                      "service": "db", "middlewares": middlewares}}))
        };
        for none in [json!(null), json!([]), json!("")] {
            assert_eq!(of(none, json!("postgres")).0.len(), 1);
        }
        for some in [
            json!("office"),
            json!("a, office"),
            json!({"x": 1}),
            json!(7),
            json!([7]),
        ] {
            let (found, said) = of(some.clone(), json!(["postgres"]));
            assert!(found.is_empty(), "{some}: {found:?}");
            assert!(said[0].contains("middlewares"), "{said:?}");
        }
    }

    #[test]
    fn default_tls_options_that_are_not_shown_are_named_for_tcp_too() {
        let raw = json!({
            "tcpRouters": {"db@docker": {"rule": "HostSNI(`db.example.com`)",
                "entryPoints": ["postgres"], "service": "db", "tls": {}}},
            "tcpServices": {"db@docker": {"loadBalancer": {"servers": [{"address": "10.0.0.1:5432"}]}}}});
        let (doc, said) = import(Source::Traefik, &raw.to_string());
        assert_eq!(routes(&doc, "tcp_routes").len(), 1);
        assert!(
            said.iter().any(|s| s.contains("options of TCP routers")),
            "{said:?}"
        );
    }

    /// Ports times names is what a short text can ask for.
    #[test]
    fn many_ports_with_many_names_are_refused_soon() {
        for (ports, names) in [(400, 400), (2_000, 2_000)] {
            let names: String = (0..names)
                .map(|i| format!("a{i}.x 10.0.0.1:{};", i + 1))
                .collect();
            let listens: String = (0..ports)
                .map(|i| format!("listen {};", 10_000 + i))
                .collect();
            let body = format!(
                "map $ssl_preread_server_name $t {{ {names} }} server {{ {listens} ssl_preread on; proxy_pass $t; }}"
            );
            let started = super::super::worked();
            let (found, said) = nginx_streams(&body);
            assert!(found.is_empty());
            assert!(said[0].contains("import it in parts"), "{said:?}");
            assert!(
                (super::super::worked() - started).as_secs() < 10,
                "{:?}",
                (super::super::worked() - started)
            );
        }
    }
}
