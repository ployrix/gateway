//! Gateway API objects → one gateway configuration document, plus the
//! status conditions to write back. Pure: no I/O, deterministic for the
//! same input, and the document it returns always passes validation
//! (anything that would not is left out and reported on its object).
//!
//! Deliberate differences from the Gateway API specification, each
//! reported in status messages and in the gateway's COMPATIBILITY.md:
//! - a host name belongs to one namespace (the one whose route claimed it
//!   first); routes of other namespaces for that host are not attached;
//! - `*.example.com` matches one label (`a.example.com`), not several;
//! - unsupported matches and filters (regular expressions, extensions)
//!   refuse the whole route rather than being ignored, so matching is never
//!   broader than asked;
//! - a Service whose BackendTLSPolicy cannot be followed is not reached at
//!   all, never without TLS.

use crate::backend::{self, BackendTls, Mirror, PolicyStatus, Times, Used};
use crate::model::*;
use ployrix_gateway_config as gc;
use ployrix_gateway_config::path_regex::{PathRegex, Size};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};

pub const GROUP: &str = "gateway.networking.k8s.io";

/// How the translator places what it builds.
#[derive(Debug, Clone)]
pub struct Options {
    /// GatewayClasses whose `controllerName` is this are served.
    pub controller_name: String,
    /// Address the data-plane listeners bind (ports come from Gateways).
    pub bind: IpAddr,
    /// Limits, resolver, cache and ACME settings copied into the document.
    pub template: gc::GatewayConfig,
    /// Ports Gateways may not use (the admin API's, for one).
    pub reserved_ports: BTreeSet<u16>,
    /// The gateway's own addresses: never upstream targets (a loop).
    pub own_ips: Vec<IpAddr>,
}

/// Ports one gateway serves for all Gateways together.
pub const MAX_PORTS: usize = 32;
/// Memory for the path expressions of one namespace: its part of what the
/// document may hold (`path_regex::MAX_TABLES`), so none uses up what the
/// others need.
const NAMESPACE_TABLES: usize = gc::path_regex::MAX_TABLES / 8;
/// The most steps spent on the expressions of one namespace (see
/// `path_regex::Size`), those of routes that do not fit included: every
/// change of any object in the cluster waits for them.
const LOOKED_AT: usize = gc::path_regex::MAX_STEPS / 4;
/// What an expression that is refused counts there.
const REFUSED: usize = LOOKED_AT / 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub kind: &'static str,
    pub status: bool,
    pub reason: &'static str,
    pub message: String,
}

pub(crate) fn cond(
    kind: &'static str,
    status: bool,
    reason: &'static str,
    message: impl Into<String>,
) -> Condition {
    Condition {
        kind,
        status,
        reason,
        message: message.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerStatus {
    pub name: String,
    pub attached_routes: u32,
    pub supported_kinds: Vec<&'static str>,
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayStatus {
    pub conditions: Vec<Condition>,
    pub listeners: Vec<ListenerStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteParentStatus {
    pub parent: ParentRef,
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteKind {
    Http,
    Grpc,
    Tls,
    Tcp,
}

impl RouteKind {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Http => "HTTPRoute",
            Self::Grpc => "GRPCRoute",
            Self::Tls => "TLSRoute",
            Self::Tcp => "TCPRoute",
        }
    }

    fn short(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Grpc => "grpc",
            Self::Tls => "tls",
            Self::Tcp => "tcp",
        }
    }
}

/// (namespace, name)
pub type Key = (String, String);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Accepted condition per GatewayClass of this controller.
    pub classes: BTreeMap<String, Condition>,
    pub gateways: BTreeMap<Key, GatewayStatus>,
    /// Only parents that are Gateways of this controller.
    pub routes: BTreeMap<(RouteKind, String, String), Vec<RouteParentStatus>>,
    /// BackendTLSPolicies of Services that routes here use.
    pub policies: BTreeMap<Key, PolicyStatus>,
}

#[derive(Debug, Clone)]
pub struct Translation {
    pub config: gc::GatewayConfig,
    pub status: Status,
    /// The Secret behind each certificate name in `config`, so a
    /// certificate the gateway cannot load can be excluded with
    /// [`translate_without`].
    pub cert_secrets: BTreeMap<String, Key>,
    /// Host names given to certificates of other listeners than one of that
    /// name. One that is not valid for it goes into [`LeftOut::hosts`].
    pub told: Vec<(Key, String)>,
}

/// Translates the cluster. Certificates that fail to load later can be
/// excluded with [`translate_without`].
pub fn translate(c: &Cluster, o: &Options) -> Translation {
    translate_without(c, o, &LeftOut::default())
}

/// What the gateway would not take. Only the listeners that ask for it are
/// refused: one of them never keeps the document from being applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// Secrets without a usable certificate and key.
    pub secrets: BTreeSet<Key>,
    /// Host names the certificate of a Secret is not valid for.
    pub hosts: BTreeSet<(Key, String)>,
    /// Ports the gateway cannot listen on.
    pub ports: BTreeSet<u16>,
}

/// Like [`translate`], without what is in `left_out`.
pub fn translate_without(c: &Cluster, o: &Options, left_out: &LeftOut) -> Translation {
    let mut t = Translator::new(c, o, left_out);
    t.classes();
    t.gateways();
    t.routes();
    t.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LKind {
    Http,
    Https,
    Passthrough,
    Tcp,
}

impl LKind {
    fn data_plane(self) -> gc::ListenerProtocol {
        match self {
            Self::Http => gc::ListenerProtocol::Http,
            Self::Https => gc::ListenerProtocol::Https,
            Self::Passthrough | Self::Tcp => gc::ListenerProtocol::Tcp,
        }
    }

    fn route_kinds(self) -> &'static [RouteKind] {
        match self {
            Self::Http | Self::Https => &[RouteKind::Http, RouteKind::Grpc],
            Self::Passthrough => &[RouteKind::Tls],
            Self::Tcp => &[RouteKind::Tcp],
        }
    }
}

#[derive(Debug)]
struct GwListener {
    name: String,
    port: u16,
    hostname: Option<String>,
    kind: LKind,
    /// The data-plane listener it maps to (`p<port>`).
    dp: String,
    /// The Secret with its certificate, once it is in the document.
    secret: Option<Key>,
    programmed: bool,
    allowed_from: AllowedFrom,
    kinds: Vec<RouteKind>,
    status: ListenerStatus,
}

#[derive(Debug, Clone)]
enum AllowedFrom {
    Same,
    All,
    Selector(LabelSelector),
}

#[derive(Debug)]
struct Gw {
    key: Key,
    listeners: Vec<GwListener>,
    status: GatewayStatus,
}

/// How visitors reach a host name over HTTPS.
#[derive(Default)]
struct Secured {
    /// The namespaces of its routes and of the Gateways they are attached to.
    of: BTreeSet<String>,
    /// The Secrets of the listeners it is served on: first that of the one
    /// with the very name (0), then a wildcard (1), then without a name (2).
    certs: BTreeSet<(u8, Key)>,
}

/// Host names and the namespaces that own them.
#[derive(Default)]
struct Owners {
    of: BTreeMap<String, String>,
    /// A name without its first label → the owners of such names, those of
    /// wildcards left out: whom a wildcard would take requests from.
    below: BTreeMap<String, BTreeSet<String>>,
}

impl Owners {
    fn insert(&mut self, host: String, ns: String) {
        if let Some((first, parent)) = host.split_once('.')
            && first != "*"
        {
            let below = self.below.entry(parent.to_owned()).or_default();
            below.insert(ns.clone());
        }
        self.of.insert(host, ns);
    }

    /// Who keeps `ns` from having `host`.
    fn against(&self, host: &str, ns: &str) -> Option<&str> {
        if let Some(owner) = self.of.get(host) {
            return (owner != ns).then_some(owner);
        }
        let (first, parent) = host.split_once('.')?;
        if first == "*" {
            let mut owners = self.below.get(parent)?.iter();
            return owners.find(|o| *o != ns).map(String::as_str);
        }
        let owner = self.of.get(&format!("*.{parent}"))?;
        (owner != ns).then_some(owner)
    }
}

/// Port → protocol and host names.
type Ports = BTreeMap<u16, (LKind, BTreeSet<String>)>;

/// Objects of a kind by namespace and name.
type ByName<'a, S> = HashMap<(&'a str, &'a str), &'a S>;

/// The routes of a cluster, to look them up.
struct Specs<'a> {
    http: ByName<'a, HttpRouteSpec>,
    grpc: ByName<'a, GrpcRouteSpec>,
    tls: ByName<'a, StreamRouteSpec>,
    tcp: ByName<'a, StreamRouteSpec>,
}

impl<'a> Specs<'a> {
    fn of(c: &'a Cluster) -> Self {
        fn by_name<S>(all: &[Object<S>]) -> ByName<'_, S> {
            all.iter()
                .map(|o| ((o.meta.namespace.as_str(), o.meta.name.as_str()), &o.spec))
                .collect()
        }
        Self {
            http: by_name(&c.http_routes),
            grpc: by_name(&c.grpc_routes),
            tls: by_name(&c.tls_routes),
            tcp: by_name(&c.tcp_routes),
        }
    }
}

struct Translator<'a> {
    c: &'a Cluster,
    o: &'a Options,
    left_out: &'a LeftOut,
    /// Its ports that listeners have asked for so far.
    no_listeners: BTreeSet<u16>,
    classes: BTreeSet<String>,
    gateways: Vec<Gw>,
    /// Where each is in the list.
    gateway_at: BTreeMap<Key, usize>,
    specs: Specs<'a>,
    dp_listeners: Ports,
    /// The same for listeners that were served and cannot be now: theirs
    /// stays theirs until they stop asking for it.
    kept_ports: Ports,
    /// Host name ("" for every name) → Secret that a listener which has a
    /// certificate for it asks for now, whether it is there or not.
    kept_certs: BTreeMap<String, Key>,
    certs: Vec<gc::Certificate>,
    cert_names: BTreeMap<String, Key>,
    cert_by_secret: BTreeMap<Key, usize>,
    cert_hosts: BTreeMap<String, Key>,
    default_cert: Option<Key>,
    /// Host name ("" for every name) → namespaces of the Gateways with the
    /// listeners these certificates are of.
    cert_givers: BTreeMap<String, BTreeSet<String>>,
    /// Host names of routes on HTTPS listeners.
    secured: BTreeMap<String, Secured>,
    upstreams: Vec<gc::Upstream>,
    routes: Vec<gc::Route>,
    tcp_routes: Vec<gc::TcpRoute>,
    /// Host name → namespace that owns it.
    host_owner: Owners,
    /// The same for names served already, whose routes may come later.
    reserved: Owners,
    /// The same for places without a host name: a whole port, or a match
    /// on it. They have a route each, not a namespace.
    places: BTreeSet<String>,
    /// These names and places by route.
    kept: BTreeMap<(&'static str, String, String), BTreeSet<String>>,
    /// (listener, host, path, exact, headers): first route wins.
    match_keys: BTreeSet<MatchKey>,
    /// (listener, server name or "") of TCP routes.
    tcp_taken: BTreeSet<(String, String)>,
    policies: BTreeMap<Key, Used>,
    tables: Tables,
    room: Room,
    status: Status,
}

/// How much of the document each namespace fills. What does not fit is
/// refused route by route, the oldest having been placed first: a document
/// over its bounds would be refused whole, with everybody's changes.
#[derive(Default)]
struct Room {
    total: Filled,
    by_namespace: BTreeMap<String, Filled>,
}

#[derive(Default, Clone, Copy)]
struct Filled {
    routes: usize,
    upstreams: usize,
    tcp_routes: usize,
    /// Hosts of routes, for each listener ([`gc::bounds::MAX_PLACES`]).
    places: usize,
}

/// The part of the document's bounds one namespace may fill.
const NAMESPACE_SHARE: usize = 4;
/// The same for the places of its hosts: half, as one namespace may well
/// have the domains of all customers.
const PLACES_SHARE: usize = 2;

impl Room {
    /// Takes the room for `new` of `ns`, all of it or none.
    fn take(&mut self, ns: &str, new: Filled) -> Result<(), String> {
        use gc::bounds::{MAX_PLACES, MAX_ROUTES, MAX_TCP_ROUTES, MAX_UPSTREAMS};
        let own = (self.by_namespace.get(ns).copied().unwrap_or_default()).plus(new);
        let all = self.total.plus(new);
        let share = NAMESPACE_SHARE;
        for (what, own, all, max, share) in [
            ("routes", own.routes, all.routes, MAX_ROUTES, share),
            (
                "upstreams",
                own.upstreams,
                all.upstreams,
                MAX_UPSTREAMS,
                share,
            ),
            (
                "TCP and TLS routes",
                own.tcp_routes,
                all.tcp_routes,
                MAX_TCP_ROUTES,
                share,
            ),
            (
                "hosts of routes",
                own.places,
                all.places,
                MAX_PLACES,
                PLACES_SHARE,
            ),
        ] {
            if own > max / share {
                return Err(format!(
                    "namespace '{ns}' needs more than {} gateway {what}",
                    max / share
                ));
            }
            if all > max {
                return Err(format!(
                    "the gateway has no room for more than {max} {what}"
                ));
            }
        }
        self.total = all;
        self.by_namespace.insert(ns.to_owned(), own);
        Ok(())
    }
}

impl Filled {
    fn plus(self, o: Self) -> Self {
        Self {
            routes: self.routes + o.routes,
            upstreams: self.upstreams + o.upstreams,
            tcp_routes: self.tcp_routes + o.tcp_routes,
            places: self.places + o.places,
        }
    }
}

/// The memory of the path expressions placed so far.
#[derive(Default)]
struct Tables {
    total: usize,
    by_namespace: BTreeMap<String, usize>,
    /// Steps spent for a namespace, whether its routes were taken or not,
    /// and for all whose routes were.
    looked_at: BTreeMap<String, usize>,
    steps: usize,
    /// By expression.
    sizes: BTreeMap<String, Size>,
    /// Those of routes that were taken.
    placed: BTreeSet<String>,
}

impl Tables {
    /// Finds out the sizes of `rules`' expressions, and stops where they
    /// cannot fit any more.
    fn look(&mut self, ns: &str, rules: &[Rule]) -> Result<(), String> {
        let used = self.by_namespace.get(ns).copied().unwrap_or(0);
        let looked_at = self.looked_at.entry(ns.to_owned()).or_default();
        let mut need = 0usize;
        for (i, r) in rules.iter().enumerate() {
            let expressions = r.matches.iter().flat_map(|m| {
                let of_headers = m.headers.iter().filter_map(|h| h.regex.as_deref());
                m.regex.as_deref().into_iter().chain(of_headers)
            });
            for x in expressions {
                let size = match self.sizes.get(x) {
                    Some(s) => *s,
                    None if *looked_at > LOOKED_AT => {
                        return Err(format!(
                            "namespace '{ns}' has too many expressions that are refused or do not fit: this route's are not looked at"
                        ));
                    }
                    None => {
                        let size = PathRegex::value_size(x);
                        *looked_at += size.as_ref().map_or(REFUSED, |s| s.steps);
                        let size =
                            size.map_err(|e| format!("rules[{i}]: expression {x:?}: {e}"))?;
                        self.sizes.insert(x.to_owned(), size);
                        size
                    }
                };
                need = need.saturating_add(size.memory);
                if used.saturating_add(need) > NAMESPACE_TABLES {
                    return Err(over_namespace(ns));
                }
            }
        }
        Ok(())
    }

    /// Takes the memory for `routes`' expressions, all of it or none.
    fn take(&mut self, ns: &str, routes: &[gc::Route]) -> Result<(), String> {
        let (mut need, mut steps, mut new) = (0usize, 0usize, BTreeSet::new());
        let expressions = (routes.iter()).flat_map(|r| {
            let of_headers = r.headers.iter().filter_map(|h| h.regex.as_deref());
            r.path_regex.as_deref().into_iter().chain(of_headers)
        });
        for x in expressions {
            let size = match self.sizes.get(x) {
                Some(s) => *s,
                None => {
                    let s = PathRegex::value_size(x)?;
                    self.sizes.insert(x.to_owned(), s);
                    s
                }
            };
            need = need.saturating_add(size.memory);
            if !self.placed.contains(x) && new.insert(x) {
                steps = steps.saturating_add(size.steps);
            }
        }
        if need == 0 {
            return Ok(());
        }
        let used = self.by_namespace.get(ns).copied().unwrap_or(0);
        if used.saturating_add(need) > NAMESPACE_TABLES {
            return Err(over_namespace(ns));
        }
        if self.total.saturating_add(need) > gc::path_regex::MAX_TABLES {
            return Err(format!(
                "the expressions of all routes together need more than {} MiB",
                gc::path_regex::MAX_TABLES >> 20
            ));
        }
        if self.steps.saturating_add(steps) > gc::path_regex::MAX_STEPS {
            return Err(
                "the expressions of all routes together take too long to prepare".to_owned(),
            );
        }
        self.total += need;
        self.steps += steps;
        self.placed.extend(new.into_iter().map(str::to_owned));
        self.by_namespace.insert(ns.to_owned(), used + need);
        Ok(())
    }
}

fn over_namespace(ns: &str) -> String {
    format!(
        "the expressions of namespace '{ns}' together need more than {} MiB",
        NAMESPACE_TABLES >> 20
    )
}

/// What a route rule turns into before it is attached anywhere.
enum Target {
    Upstream(Box<gc::Upstream>),
    /// A fixed answer: 500 when backends do not resolve, 503 when they
    /// have no ready endpoints.
    Respond(u16),
}

struct Problems {
    unsupported: Vec<String>,
    refs: Vec<(&'static str, String)>,
    /// BackendTLSPolicies looked at, and whether each was the one chosen.
    policies: Vec<(Key, bool)>,
}

impl Problems {
    fn new() -> Self {
        Self {
            unsupported: Vec::new(),
            refs: Vec::new(),
            policies: Vec::new(),
        }
    }
}

impl<'a> Translator<'a> {
    fn new(c: &'a Cluster, o: &'a Options, left_out: &'a LeftOut) -> Self {
        Self {
            c,
            o,
            left_out,
            no_listeners: BTreeSet::new(),
            classes: BTreeSet::new(),
            gateways: Vec::new(),
            gateway_at: BTreeMap::new(),
            specs: Specs::of(c),
            dp_listeners: BTreeMap::new(),
            kept_ports: BTreeMap::new(),
            kept_certs: BTreeMap::new(),
            cert_names: BTreeMap::new(),
            certs: Vec::new(),
            cert_by_secret: BTreeMap::new(),
            cert_hosts: BTreeMap::new(),
            default_cert: None,
            cert_givers: BTreeMap::new(),
            secured: BTreeMap::new(),
            upstreams: Vec::new(),
            routes: Vec::new(),
            tcp_routes: Vec::new(),
            host_owner: Owners::default(),
            reserved: Owners::default(),
            places: BTreeSet::new(),
            kept: BTreeMap::new(),
            match_keys: BTreeSet::new(),
            tcp_taken: BTreeSet::new(),
            policies: BTreeMap::new(),
            tables: Tables::default(),
            room: Room::default(),
            status: Status::default(),
        }
    }

    fn classes(&mut self) {
        for class in &self.c.classes {
            if class.spec.controller_name == self.o.controller_name {
                self.classes.insert(class.meta.name.clone());
                self.status.classes.insert(
                    class.meta.name.clone(),
                    cond("Accepted", true, "Accepted", "handled by Ployrix Gateway"),
                );
            }
        }
    }

    fn gateways(&mut self) {
        let mut gws: Vec<&Object<GatewaySpec>> = self
            .c
            .gateways
            .iter()
            .filter(|g| self.classes.contains(&g.spec.gateway_class_name))
            .collect();
        gws.sort_by(|a, b| age(&a.meta).cmp(&age(&b.meta)));
        // What is served already keeps its port, host name and certificate:
        // an older Gateway that is changed does not take them, nor while
        // the listener cannot be served (its Secret is missing, say).
        let mut holders = Vec::new();
        for g in &gws {
            let key = (g.meta.namespace.clone(), g.meta.name.clone());
            for (i, l) in g.spec.listeners.iter().enumerate() {
                if holds(self.c, &key, l) {
                    holders.push((*g, key.clone(), i, l));
                }
            }
        }
        // Of several with one Secret for a name, those that still ask for it
        // come first.
        let certs = holders.iter().filter_map(|(_, key, _, l)| {
            let last = last_secret(self.c, key, l)?;
            let asks = secret_of(&key.0, l)?;
            Some((asks != last, l.hostname.clone().unwrap_or_default(), asks))
        });
        let (changed, same): (Vec<_>, Vec<_>) = certs.partition(|c| c.0);
        for (_, host, secret) in same.into_iter().chain(changed) {
            self.kept_certs.entry(host).or_insert(secret);
        }
        let (mut held, mut broken) = (BTreeMap::new(), Vec::new());
        for (g, key, i, l) in holders {
            let gl = self.listener(g, l);
            if gl.programmed {
                held.insert((key, i), gl);
            } else {
                broken.push((key, i, l, gl));
            }
        }
        for (key, i, l, mut gl) in broken {
            self.keep(&key, l, &mut gl);
            held.insert((key, i), gl);
        }
        for g in gws {
            let key = (g.meta.namespace.clone(), g.meta.name.clone());
            let mut gw = Gw {
                key: key.clone(),
                listeners: Vec::new(),
                status: GatewayStatus {
                    conditions: Vec::new(),
                    listeners: Vec::new(),
                },
            };
            let mut names = BTreeSet::new();
            for (i, l) in g.spec.listeners.iter().enumerate() {
                let mut gl =
                    (held.remove(&(gw.key.clone(), i))).unwrap_or_else(|| self.listener(g, l));
                if !names.insert(l.name.clone()) {
                    gl.programmed = false;
                    gl.status.conditions = listener_conditions(
                        false,
                        Some(("HostnameConflict", "listener name used twice")),
                        None,
                    );
                }
                gw.listeners.push(gl);
            }
            let any = gw.listeners.iter().any(|l| l.programmed);
            let refused = refused(&g.spec);
            gw.status.conditions = match refused {
                Some((reason, message)) => vec![
                    cond("Accepted", false, reason, message),
                    cond("Programmed", false, "Invalid", NOT_ACCEPTED),
                ],
                None if any => vec![
                    cond("Accepted", true, "Accepted", ""),
                    cond("Programmed", true, "Programmed", ""),
                ],
                None => vec![
                    cond("Accepted", true, "Accepted", ""),
                    cond(
                        "Programmed",
                        false,
                        "Invalid",
                        "no listener could be programmed",
                    ),
                ],
            };
            if self.c.backend_tls_unread && refused.is_none() {
                gw.status.conditions.push(cond(
                    "ployrix.dev/BackendTLSPolicy",
                    false,
                    "Forbidden",
                    "BackendTLSPolicies may not be read and have no effect: Services are reached without TLS; apply the current manifest's ClusterRole",
                ));
            }
            self.gateway_at.insert(gw.key.clone(), self.gateways.len());
            self.gateways.push(gw);
        }
    }

    /// Keeps what a listener had, for when it can be served again.
    fn keep(&mut self, gateway: &Key, l: &Listener, gl: &mut GwListener) {
        let host = gl.hostname.clone().unwrap_or_default();
        let taken = self.port_conflict(gl.port, gl.kind, &host);
        if kind_of(l).is_none() || taken.is_some() {
            return;
        }
        // Of its certificate the last Secret, unless the name has another's:
        // then it waits for that one to go.
        let asks = secret_of(&gateway.0, l);
        let kept = self.kept_certs.get(&host);
        let secret = last_secret(self.c, gateway, l).filter(|_| kept == asks.as_ref());
        let of_port = self.kept_ports.entry(gl.port);
        let of_port = of_port.or_insert_with(|| (gl.kind, BTreeSet::new()));
        of_port.1.insert(host);
        gl.status
            .conditions
            .push(self.claim(with(l, secret), false));
    }

    /// What the status says a listener has, now or kept for it.
    fn claim(&self, what: String, served: bool) -> Condition {
        let what = format!("{what} ({})", self.o.controller_name);
        cond(SERVES, served, if served { "Served" } else { "Kept" }, what)
    }

    /// One data-plane listener per port, one protocol, distinct host names.
    fn port_conflict(
        &self,
        port: u16,
        kind: LKind,
        host: &str,
    ) -> Option<(&'static str, &'static str)> {
        let there = [&self.dp_listeners, &self.kept_ports];
        there.into_iter().find_map(|ports| {
            let (k, hosts) = ports.get(&port)?;
            if *k != kind {
                Some((
                    "ProtocolConflict",
                    "another listener uses this port with another protocol",
                ))
            } else if hosts.contains(host) {
                Some((
                    "HostnameConflict",
                    "another listener on this port has the same host name",
                ))
            } else {
                None
            }
        })
    }

    fn listener(&mut self, g: &Object<GatewaySpec>, l: &Listener) -> GwListener {
        let ns = g.meta.namespace.as_str();
        let mut gl = asks(l);
        let refuse = |gl: &mut GwListener, reason: &'static str, msg: String| {
            gl.status.conditions = vec![
                cond("Accepted", false, reason, msg),
                cond("Conflicted", false, "NoConflicts", ""),
                cond("ResolvedRefs", true, "ResolvedRefs", ""),
                cond(
                    "Programmed",
                    false,
                    "Invalid",
                    "the listener is not accepted",
                ),
            ];
        };
        if refused(&g.spec).is_some() {
            refuse(&mut gl, "Invalid", NOT_ACCEPTED.into());
            return gl;
        }
        let Some(kind) = kind_of(l) else {
            let p = l.protocol.as_str();
            let msg = if matches!(p, "HTTP" | "HTTPS" | "TLS" | "TCP") {
                format!(
                    "protocol {p} with TLS mode {} is not supported",
                    tls_mode(l)
                )
            } else {
                format!(
                    "{p} listeners are not supported; use HTTP, HTTPS (TLS mode Terminate), TLS (TLS mode Passthrough) or TCP"
                )
            };
            refuse(&mut gl, "UnsupportedProtocol", msg);
            return gl;
        };
        if l.tls
            .as_ref()
            .is_some_and(|t| t.frontend_validation.is_some())
        {
            let msg = "tls.frontendValidation is not supported: client certificates would not be asked for";
            refuse(&mut gl, "UnsupportedValue", msg.into());
            return gl;
        }
        if l.tls
            .as_ref()
            .and_then(|t| t.options.as_ref()?.as_object())
            .is_some_and(|o| !o.is_empty())
        {
            let msg = "tls.options are another gateway's settings and are not known here: leave them out, or what they ask for (client certificates, TLS versions) would be missing";
            refuse(&mut gl, "UnsupportedValue", msg.into());
            return gl;
        }
        let Ok(port) = u16::try_from(l.port) else {
            refuse(
                &mut gl,
                "PortUnavailable",
                format!("port {} is out of range", l.port),
            );
            return gl;
        };
        if port == 0 {
            refuse(&mut gl, "PortUnavailable", "port 0".into());
            return gl;
        }
        if self.o.reserved_ports.contains(&port) {
            refuse(
                &mut gl,
                "PortUnavailable",
                format!("port {port} is used by the gateway itself"),
            );
            return gl;
        }
        // One it cannot listen on has a place too: each is one more attempt.
        let used = |p: &u16| self.dp_listeners.contains_key(p) || self.no_listeners.contains(p);
        let kept = self.kept_ports.keys().filter(|p| !used(p)).count();
        let ports = self.dp_listeners.len() + self.no_listeners.len() + kept;
        let known = used(&port) || self.kept_ports.contains_key(&port);
        if !known && ports >= MAX_PORTS {
            refuse(
                &mut gl,
                "PortUnavailable",
                format!("the gateway serves at most {MAX_PORTS} ports"),
            );
            return gl;
        }
        if self.left_out.ports.contains(&port) {
            self.no_listeners.insert(port);
            refuse(
                &mut gl,
                "PortUnavailable",
                format!(
                    "the gateway cannot listen on port {port}: something else has it, or it may not"
                ),
            );
            return gl;
        }
        gl.dp = format!("p{port}");
        if let Some(h) = gl.hostname.clone() {
            if kind == LKind::Tcp {
                refuse(
                    &mut gl,
                    "UnsupportedValue",
                    "TCP listeners have no host name".into(),
                );
                return gl;
            }
            if gc::check_host_pattern(&h).is_err() || h.parse::<IpAddr>().is_ok() {
                refuse(
                    &mut gl,
                    "UnsupportedValue",
                    format!("host name '{h}' is not supported"),
                );
                return gl;
            }
        }
        gl.status.supported_kinds = gl.kinds.iter().map(|k| k.kind()).collect();
        let named = l.allowed_routes.as_ref().map_or(0, |a| a.kinds.len());
        let invalid_kinds = named > gl.kinds.len();
        // Checked first, recorded only once the listener is known to be
        // programmable.
        let host = gl.hostname.clone().unwrap_or_default();
        if let Some(conflict) = self.port_conflict(port, kind, &host) {
            gl.status.conditions = listener_conditions(false, Some(conflict), None);
            return gl;
        }
        let mut refs_problem = invalid_kinds.then(|| {
            (
                "InvalidRouteKinds",
                "allowedRoutes.kinds names a kind this listener cannot serve".to_owned(),
            )
        });
        if gl.kinds.is_empty() && refs_problem.is_none() {
            refs_problem = Some(("InvalidRouteKinds", "no route kind is allowed".to_owned()));
        }
        if gl.kinds.is_empty() {
            gl.status.conditions = listener_conditions(false, None, refs_problem);
            return gl;
        }
        if kind == LKind::Https {
            match self.certificate(&g.meta.namespace, l, gl.hostname.as_deref()) {
                Ok(secret) => gl.secret = Some(secret),
                Err(p) => {
                    gl.status.conditions = listener_conditions(false, None, Some(p));
                    return gl;
                }
            }
        }
        self.dp_listeners
            .entry(port)
            .or_insert_with(|| (kind, BTreeSet::new()))
            .1
            .insert(host);
        gl.programmed = true;
        gl.status.conditions = listener_conditions(true, None, refs_problem);
        let what = serves_with(ns, l);
        gl.status.conditions.push(self.claim(what, true));
        gl
    }

    /// Loads the listener's certificate into the document. Returns the
    /// Secret it is in.
    fn certificate(
        &mut self,
        ns: &str,
        l: &Listener,
        hostname: Option<&str>,
    ) -> Result<Key, (&'static str, String)> {
        let refs = l
            .tls
            .as_ref()
            .map(|t| t.certificate_refs.as_slice())
            .unwrap_or_default();
        let Some(r) = refs.first() else {
            return Err((
                "InvalidCertificateRef",
                "an HTTPS listener needs a certificateRef".into(),
            ));
        };
        if r.group.as_deref().is_some_and(|g| !g.is_empty())
            || r.kind.as_deref().is_some_and(|k| k != "Secret")
        {
            return Err(("InvalidCertificateRef", "only Secrets are supported".into()));
        }
        let secret_ns = r.namespace.clone().unwrap_or_else(|| ns.to_owned());
        let key = (secret_ns, r.name.clone());
        if key.0 != ns && !self.granted(ns, "Gateway", "", "Secret", &key.0, &key.1) {
            return Err((
                "RefNotPermitted",
                format!(
                    "no ReferenceGrant in '{}' lets Gateways in '{ns}' use Secret '{}'",
                    key.0, key.1
                ),
            ));
        }
        let Some(files) = self
            .c
            .secrets
            .get(&key)
            .filter(|_| !self.left_out.secrets.contains(&key))
        else {
            return Err((
                "InvalidCertificateRef",
                format!(
                    "Secret {}/{} is missing, too large or not a valid kubernetes.io/tls Secret",
                    key.0, key.1
                ),
            ));
        };
        match hostname {
            Some(h) => {
                if self.left_out.hosts.contains(&(key.clone(), h.to_owned())) {
                    return Err((
                        "InvalidCertificateRef",
                        format!(
                            "the certificate in Secret {}/{} is not valid for '{h}'",
                            key.0, key.1
                        ),
                    ));
                }
                if !self.cert_by_secret.contains_key(&key)
                    && self.certs.len() >= gc::bounds::MAX_CERTIFICATES
                {
                    return Err((
                        "InvalidCertificateRef",
                        "the gateway has no room for more certificates".to_owned(),
                    ));
                }
                let has = |m: &BTreeMap<String, Key>| m.get(h).is_some_and(|k| *k != key);
                if has(&self.cert_hosts) || has(&self.kept_certs) {
                    return Err((
                        "InvalidCertificateRef",
                        format!("host '{h}' already has a certificate from another listener"),
                    ));
                }
                let full = self.cert_by_secret.get(&key).is_some_and(|i| {
                    self.certs[*i].hosts.len() >= gc::bounds::MAX_HOSTS_PER_CERTIFICATE
                });
                if full && !self.cert_hosts.contains_key(h) {
                    return Err((
                        "InvalidCertificateRef",
                        format!(
                            "Secret {}/{} serves {} host names already",
                            key.0,
                            key.1,
                            gc::bounds::MAX_HOSTS_PER_CERTIFICATE
                        ),
                    ));
                }
                self.cert_hosts.insert(h.to_owned(), key.clone());
                let i = self.cert_index(&key, files);
                if !self.certs[i].hosts.iter().any(|x| x == h) {
                    self.certs[i].hosts.push(h.to_owned());
                }
            }
            None => {
                let default = self.default_cert.as_ref();
                if default
                    .or(self.kept_certs.get(""))
                    .is_some_and(|k| *k != key)
                {
                    return Err((
                        "InvalidCertificateRef",
                        "another listener without a host name already provides the default certificate".to_owned(),
                    ));
                }
                self.default_cert = Some(key.clone());
                let i = self.cert_index(&key, files);
                self.certs[i].default = true;
            }
        }
        let host = hostname.unwrap_or_default().to_owned();
        let givers = self.cert_givers.entry(host).or_default();
        givers.insert(ns.to_owned());
        Ok(key)
    }

    fn cert_index(&mut self, key: &Key, files: &CertFiles) -> usize {
        if let Some(i) = self.cert_by_secret.get(key) {
            return *i;
        }
        let name = ident(&["secret", &key.0, &key.1]);
        self.cert_names.insert(name.clone(), key.clone());
        self.certs.push(gc::Certificate {
            name,
            hosts: Vec::new(),
            cert_path: files.cert_path.clone(),
            key_path: files.key_path.clone(),
            default: false,
        });
        self.cert_by_secret
            .insert(key.clone(), self.certs.len() - 1);
        self.certs.len() - 1
    }

    /// Notes how visitors reach the names a route got.
    fn secure(&mut self, ns: &str, built: &Built, attach: &[(usize, usize, Vec<String>)]) {
        for (gi, li, hosts) in attach {
            let g = &self.gateways[*gi];
            let l = &g.listeners[*li];
            let Some(secret) = &l.secret else { continue };
            let rank = match l.hostname.as_deref() {
                Some(h) if !h.starts_with("*.") => 0,
                Some(_) => 1,
                None => 2,
            };
            for h in hosts.iter().filter(|h| built.hosts.contains(*h)) {
                let s = self.secured.entry(h.clone()).or_default();
                s.of.extend([ns.to_owned(), g.key.0.clone()]);
                s.certs.insert((rank, secret.clone()));
            }
        }
    }

    /// Whether the certificate with `key`, in the document for `host`, is
    /// one the visitors of `s` may see: that of a listener they arrive at,
    /// or one from the same namespaces.
    fn own(&self, s: &Secured, host: &str, key: &Key) -> bool {
        let givers = self.cert_givers.get(host);
        s.certs.iter().any(|(_, k)| k == key) || givers.is_some_and(|g| !g.is_disjoint(&s.of))
    }

    /// The gateway picks a certificate by name alone, for all ports: a
    /// listener with a closer host name, whosever it is, would have its
    /// certificate shown to the visitors of others. Each host name with a
    /// route gets that of its own listener. Returns what the document had
    /// to be told for it; the certificates must be valid for these names.
    fn own_certificates(&mut self) -> Vec<(Key, String)> {
        let secured = std::mem::take(&mut self.secured);
        let mut strange = BTreeMap::new();
        for (h, key) in &self.cert_hosts {
            let s = secured
                .get(h)
                .or_else(|| wildcard_of(h).and_then(|w| secured.get(&w)));
            if s.is_some_and(|s| !self.own(s, h, key)) {
                strange.insert(h.clone(), key.clone());
            }
        }
        if !strange.is_empty() {
            self.cert_hosts.retain(|h, _| !strange.contains_key(h));
            self.cert_givers.retain(|h, _| !strange.contains_key(h));
            for c in &mut self.certs {
                c.hosts.retain(|h| !strange.contains_key(h));
            }
            for l in self.gateways.iter_mut().flat_map(|g| &mut g.listeners) {
                let (Some(h), Some(_)) = (&l.hostname, &l.secret) else {
                    continue;
                };
                if strange.get(h) != l.secret.as_ref() {
                    continue;
                }
                let conditions = l.status.conditions.iter_mut();
                for c in conditions.filter(|c| c.kind == "Programmed") {
                    c.message = format!(
                        "'{h}' is the host name of a route in another namespace: its visitors see the certificate of the listener they arrive at"
                    );
                }
            }
        }
        let mut told = Vec::new();
        // Wildcards come first, what they show counts for the names below.
        for (h, s) in &secured {
            let wild = wildcard_of(h).unwrap_or_default();
            let now = [h, &wild]
                .into_iter()
                .find_map(|h| Some((h.as_str(), self.cert_hosts.get(h)?)))
                .or_else(|| Some(("", self.default_cert.as_ref()?)));
            if now.is_some_and(|(of, key)| self.own(s, of, key)) {
                continue;
            }
            // One that is not valid for the name helps nobody.
            let fits = |k: &&(u8, Key)| !self.left_out.hosts.contains(&(k.1.clone(), h.clone()));
            let Some((_, key)) = s.certs.iter().find(fits) else {
                continue;
            };
            let mut i = self.cert_by_secret[key];
            if self.certs[i].hosts.len() >= gc::bounds::MAX_HOSTS_PER_CERTIFICATE {
                if self.certs.len() >= gc::bounds::MAX_CERTIFICATES {
                    continue;
                }
                // `_`: not the name of another Secret.
                let more = format!("_{}", self.certs.len());
                let more = gc::Certificate {
                    name: ident(&["secret", &key.0, &key.1, &more]),
                    hosts: Vec::new(),
                    default: false,
                    ..self.certs[i].clone()
                };
                self.cert_names.insert(more.name.clone(), key.clone());
                i = self.certs.len();
                self.certs.push(more);
                self.cert_by_secret.insert(key.clone(), i);
            }
            self.certs[i].hosts.push(h.clone());
            self.cert_hosts.insert(h.clone(), key.clone());
            told.push((key.clone(), h.clone()));
        }
        self.certs.retain(|c| c.default || !c.hosts.is_empty());
        told
    }

    /// Whether a ReferenceGrant in `to_ns` lets `from_kind` objects in
    /// `from_ns` refer to the `to_kind` object `name`.
    fn granted(
        &self,
        from_ns: &str,
        from_kind: &str,
        to_group: &str,
        to_kind: &str,
        to_ns: &str,
        name: &str,
    ) -> bool {
        granted(self.c, from_ns, from_kind, to_group, to_kind, to_ns, name)
    }

    fn routes(&mut self) {
        let c = self.c;
        let mut all: Vec<(RouteKind, &Meta, &[ParentRef], &[String])> = Vec::new();
        for r in &c.http_routes {
            all.push((
                RouteKind::Http,
                &r.meta,
                &r.spec.parent_refs,
                &r.spec.hostnames,
            ));
        }
        for r in &c.grpc_routes {
            all.push((
                RouteKind::Grpc,
                &r.meta,
                &r.spec.parent_refs,
                &r.spec.hostnames,
            ));
        }
        for r in &c.tls_routes {
            all.push((
                RouteKind::Tls,
                &r.meta,
                &r.spec.parent_refs,
                &r.spec.hostnames,
            ));
        }
        for r in &c.tcp_routes {
            all.push((RouteKind::Tcp, &r.meta, &r.spec.parent_refs, &[]));
        }
        // Oldest first: it wins host names and identical matches.
        all.sort_by(|a, b| age(a.1).cmp(&age(b.1)).then(a.0.cmp(&b.0)));
        // But not the host names routes of another namespace have already,
        // served or not for the moment.
        for (kind, meta, parents, hostnames) in &all {
            let ns = meta.namespace.as_str();
            let of = (kind.kind(), meta.namespace.clone(), meta.name.clone());
            let Some(had) = c.serving.routes.get(&of) else {
                continue;
            };
            let mut asked = self.asked(*kind, ns, parents, hostnames);
            if had.iter().any(|h| h.starts_with("*:")) {
                let had = had.iter().map(String::as_str);
                asked.extend(self.asked_matches(*kind, meta, &asked, had));
            }
            let mut kept = BTreeSet::new();
            for h in had.iter().filter(|h| asked.contains(*h)) {
                if h.starts_with("*:") {
                    if self.places.insert(h.clone()) {
                        kept.insert(h.clone());
                    }
                } else if self.owner_conflict(h, ns).is_none()
                    // Whoever may write a status can say `*.com` there.
                    && gc::check_host_pattern(h).is_ok()
                {
                    self.reserved.insert(h.clone(), ns.to_owned());
                    kept.insert(h.clone());
                }
            }
            self.kept.insert(of, kept);
        }
        for (rank, (kind, meta, parents, hostnames)) in all.into_iter().enumerate() {
            self.route(kind, rank, meta, parents, hostnames);
        }
    }

    /// The Gateway a route names as a parent, if it is one of ours.
    fn parent(&self, p: &ParentRef, ns: &str) -> Option<usize> {
        let of = parent_of(p, ns)?;
        self.gateway_at.get(&of).copied()
    }

    /// The matches of a route on ports without a host name (`asked`), as
    /// far as it can be read; all it had there if not.
    fn asked_matches<'h>(
        &self,
        kind: RouteKind,
        meta: &Meta,
        asked: &BTreeSet<String>,
        had: impl Iterator<Item = &'h str>,
    ) -> BTreeSet<String> {
        let ports: Vec<&str> = (asked.iter())
            .filter_map(|p| p.strip_prefix("*:"))
            .collect();
        let name = (meta.namespace.as_str(), meta.name.as_str());
        let rules = match kind {
            RouteKind::Http => {
                let spec = self.specs.http.get(&name);
                spec.map(|s| http_rules(s))
            }
            RouteKind::Grpc => {
                let spec = self.specs.grpc.get(&name);
                spec.map(|s| grpc_rules(s))
            }
            // These have the whole port.
            RouteKind::Tls | RouteKind::Tcp => return BTreeSet::new(),
        };
        match rules {
            Some(Ok(rules)) => {
                let matches = rules.iter().flat_map(|r| &r.matches);
                matches
                    .flat_map(|m| ports.iter().map(|p| place(&m.key(&format!("p{p}"), "*"))))
                    .collect()
            }
            _ => had
                .filter(|h| {
                    let port = h.strip_prefix("*:").and_then(|h| h.split_once('/'));
                    port.is_some_and(|(p, _)| ports.contains(&p))
                })
                .map(str::to_owned)
                .collect(),
        }
    }

    /// The host names a route would have if all it needs were there; a
    /// port (`*:80`) where it has none.
    fn asked(
        &self,
        kind: RouteKind,
        ns: &str,
        parents: &[ParentRef],
        hostnames: &[String],
    ) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (p, g) in
            (parents.iter()).filter_map(|p| Some((p, &self.gateways[self.parent(p, ns)?])))
        {
            for l in g.listeners.iter().filter(|l| names(p, l)) {
                // Not on a listener that was never served.
                let there = l.programmed || l.status.conditions.iter().any(|c| c.kind == SERVES);
                if !there
                    || !l.kinds.contains(&kind)
                    || !self.namespace_allowed(&l.allowed_from, &g.key.0, ns)
                {
                    continue;
                }
                let hosts = intersect(hostnames, l.hostname.as_deref());
                out.extend(
                    hosts
                        .into_iter()
                        .flatten()
                        .map(|h| if h == "*" { format!("*:{}", l.port) } else { h }),
                );
            }
        }
        out
    }

    fn route(
        &mut self,
        kind: RouteKind,
        rank: usize,
        meta: &Meta,
        parents: &[ParentRef],
        hostnames: &[String],
    ) {
        let ns = meta.namespace.as_str();
        let mut statuses = Vec::new();
        // Listeners (gateway index, listener index) with the host names
        // the route gets on each.
        let mut attach: Vec<(usize, usize, Vec<String>)> = Vec::new();
        for p in parents {
            let Some(gi) = self.parent(p, ns) else {
                // Not one of ours: no status from us.
                continue;
            };
            let gw_ns = self.gateways[gi].key.0.clone();
            let mut reason = (
                "NoMatchingParent",
                "no listener matches sectionName and port".to_owned(),
            );
            let mut found = Vec::new();
            for (li, l) in self.gateways[gi].listeners.iter().enumerate() {
                if !names(p, l) {
                    continue;
                }
                if !l.programmed {
                    reason = (
                        "NotAllowedByListeners",
                        format!("listener '{}' is not programmed", l.name),
                    );
                    continue;
                }
                if !l.kinds.contains(&kind) || !self.namespace_allowed(&l.allowed_from, &gw_ns, ns)
                {
                    reason = (
                        "NotAllowedByListeners",
                        format!("listener '{}' does not allow this route", l.name),
                    );
                    continue;
                }
                match intersect(hostnames, l.hostname.as_deref()) {
                    Some(hosts) => found.push((gi, li, hosts)),
                    None => {
                        reason = (
                            "NoMatchingListenerHostname",
                            format!("no host name of the route matches listener '{}'", l.name),
                        );
                    }
                }
            }
            if found.is_empty() {
                statuses.push((p.clone(), Err(reason)));
            } else {
                statuses.push((p.clone(), Ok(found.len())));
                attach.extend(found);
            }
        }
        if statuses.is_empty() {
            return;
        }
        let of = (kind.kind(), meta.namespace.clone(), meta.name.clone());
        let kept = self.kept.remove(&of).unwrap_or_default();
        // From here on `places` are those of other routes.
        self.places.retain(|p| !kept.contains(p));
        let built = self.build(kind, rank, meta, &attach);
        for (policy, chosen) in built.iter().flat_map(|b| &b.policies) {
            let used = self.policies.entry(policy.clone()).or_default();
            used.chosen |= chosen;
            used.gateways.extend(
                attach
                    .iter()
                    .map(|(gi, _, _)| self.gateways[*gi].key.clone()),
            );
        }
        let mut out = Vec::new();
        for (p, s) in statuses {
            let conditions = match (&s, &built) {
                (Err((reason, msg)), _) => vec![
                    cond("Accepted", false, reason, msg.clone()),
                    refs_condition(&built),
                ],
                (Ok(_), Err(msg)) => vec![
                    cond("Accepted", false, "UnsupportedValue", msg.clone()),
                    cond("ResolvedRefs", true, "ResolvedRefs", ""),
                ],
                (Ok(_), Ok(b)) if b.attached == 0 => vec![
                    cond(
                        "Accepted",
                        false,
                        "NotAllowedByListeners",
                        b.notes.join("; "),
                    ),
                    refs_condition(&built),
                ],
                (Ok(_), Ok(_)) => vec![
                    cond("Accepted", true, "Accepted", ""),
                    refs_condition(&built),
                ],
            };
            if s.is_ok()
                && let Ok(b) = &built
                && b.attached > 0
            {
                // Count the route on every listener of this parent it is on.
                let gkey = (
                    p.namespace.clone().unwrap_or_else(|| ns.to_owned()),
                    p.name.clone(),
                );
                if let Some(g) = (self.gateway_at.get(&gkey)).map(|at| &mut self.gateways[*at]) {
                    for l in &mut g.listeners {
                        if b.listeners.contains(&(gkey.clone(), l.name.clone()))
                            && p.section_name.as_ref().is_none_or(|s| *s == l.name)
                            && p.port.is_none_or(|port| port == u32::from(l.port))
                        {
                            l.status.attached_routes += 1;
                        }
                    }
                }
            }
            out.push(RouteParentStatus {
                parent: p,
                conditions,
            });
        }
        // The names it has, now or kept for it, are said once.
        let served = built.map(|b| b.hosts).unwrap_or_default();
        let waiting: Vec<&String> = kept.difference(&served).collect();
        let places = waiting.iter().filter(|p| p.starts_with("*:"));
        self.places.extend(places.map(|p| (*p).clone()));
        let mut all: Vec<&String> = served.iter().chain(waiting).collect();
        // Host names first: there is room for all of them.
        all.sort_by_key(|h| h.starts_with("*:"));
        let list = host_list(all);
        if let (Some(first), false) = (out.first_mut(), list.is_empty()) {
            let (now, reason) = match served.is_empty() {
                false => (true, "Served"),
                true => (false, "Kept"),
            };
            first.conditions.push(cond(SERVES, now, reason, list));
        }
        self.status
            .routes
            .insert((kind, meta.namespace.clone(), meta.name.clone()), out);
    }

    fn namespace_allowed(&self, from: &AllowedFrom, gw_ns: &str, route_ns: &str) -> bool {
        match from {
            AllowedFrom::Same => gw_ns == route_ns,
            AllowedFrom::All => true,
            AllowedFrom::Selector(sel) => {
                let empty = BTreeMap::new();
                let labels = self.c.namespaces.get(route_ns).unwrap_or(&empty);
                selects(sel, labels)
            }
        }
    }

    /// Builds the route's rules on the listeners in `attach`. Err when the
    /// route uses something unsupported (nothing is built then).
    fn build(
        &mut self,
        kind: RouteKind,
        rank: usize,
        meta: &Meta,
        attach: &[(usize, usize, Vec<String>)],
    ) -> Result<Built, String> {
        let mut built = Built::default();
        if attach.is_empty() {
            return Ok(built);
        }
        let ns = meta.namespace.clone();
        let name = (meta.namespace.as_str(), meta.name.as_str());
        let base = format!("k8s.{}.{rank:06}", kind.short());
        // Host names per data-plane listener, without those another
        // namespace owns. Claims are made only once the route is built.
        let mut per_listener: Listeners = BTreeMap::new();
        for (gi, li, hosts) in attach {
            let g = &self.gateways[*gi];
            let l = &g.listeners[*li];
            let entry = per_listener.entry(l.dp.clone()).or_default();
            for h in hosts {
                entry.0.insert(h.clone());
            }
            entry.1.push((g.key.clone(), l.name.clone()));
        }
        for (hosts, _) in per_listener.values_mut() {
            hosts.retain(|h| match self.owner_conflict(h, &ns) {
                None => true,
                Some(_) => {
                    built
                        .notes
                        .push(format!("host '{h}' belongs to routes in another namespace"));
                    false
                }
            });
        }
        match kind {
            RouteKind::Http => {
                let Some(spec) = self.specs.http.get(&name) else {
                    return Ok(built);
                };
                let rules = http_rules(spec)?;
                self.emit_http(&mut built, &base, &ns, &per_listener, rules, false)?;
                self.secure(&ns, &built, attach);
            }
            RouteKind::Grpc => {
                let Some(spec) = self.specs.grpc.get(&name) else {
                    return Ok(built);
                };
                let rules = grpc_rules(spec)?;
                self.emit_http(&mut built, &base, &ns, &per_listener, rules, true)?;
                self.secure(&ns, &built, attach);
            }
            RouteKind::Tls | RouteKind::Tcp => {
                let list = if kind == RouteKind::Tls {
                    &self.specs.tls
                } else {
                    &self.specs.tcp
                };
                let Some(spec) = list.get(&name).copied() else {
                    return Ok(built);
                };
                if spec.rules.len() != 1 {
                    return Err(format!("{} needs exactly one rule", kind.kind()));
                }
                let backends = &spec.rules[0].backend_refs;
                let mut problems = Problems::new();
                let target = self.backends(
                    &mut problems,
                    kind,
                    &ns,
                    backends,
                    &format!("{base}.r0"),
                    false,
                );
                if !problems.unsupported.is_empty() {
                    return Err(problems.unsupported.join("; "));
                }
                built.refs.extend(problems.refs);
                let gc_upstream = match target {
                    Target::Upstream(u) => u,
                    Target::Respond(_) => {
                        // A stream route without backends has nothing to
                        // answer with: it is left out.
                        built.notes.push("no backend resolves".into());
                        return Ok(built);
                    }
                };
                // The names free on a listener may be taken on another, so
                // each has routes of its own.
                let mut routes = Vec::new();
                let mut served = Vec::new();
                for (dp, (hosts, owners)) in &per_listener {
                    let names: Vec<String> = if kind == RouteKind::Tcp || hosts.contains("*") {
                        vec![String::new()]
                    } else {
                        hosts.iter().cloned().collect()
                    };
                    let free: Vec<String> = names
                        .into_iter()
                        .filter(|n| !self.tcp_taken.contains(&(dp.clone(), n.clone())))
                        .filter(|n| !n.is_empty() || !self.places.contains(&port_place(dp)))
                        .collect();
                    if free.is_empty() {
                        built
                            .notes
                            .push(format!("listener {dp} already routes these names"));
                        continue;
                    }
                    for (n, some) in free.chunks(gc::bounds::MAX_HOSTS_PER_ROUTE).enumerate() {
                        let route = gc::TcpRoute {
                            id: format!("{base}.{dp}.{n}"),
                            tenant: ns.clone(),
                            listeners: vec![dp.clone()],
                            sni: some.iter().filter(|n| !n.is_empty()).cloned().collect(),
                            upstream: gc_upstream.id.clone(),
                            send_proxy_protocol: None,
                            idle_timeout_seconds: 3_600,
                        };
                        // As for HTTP routes: one never blocks the others.
                        alone_stream(&route, &gc_upstream, &self.o.template)?;
                        routes.push(route);
                    }
                    served.push((dp, free, owners));
                }
                if routes.is_empty() {
                    return Ok(built);
                }
                let new = Filled {
                    routes: 0,
                    upstreams: 1,
                    tcp_routes: routes.len(),
                    places: routes.iter().map(|r| r.sni.len().max(1)).sum(),
                };
                self.room.take(&ns, new)?;
                for (dp, free, owners) in served {
                    for n in free {
                        if !n.is_empty() {
                            self.host_owner.insert(n.clone(), ns.clone());
                            built.hosts.insert(n.clone());
                        } else {
                            built.hosts.insert(port_place(dp));
                        }
                        self.tcp_taken.insert((dp.clone(), n));
                    }
                    built.listeners.extend(owners.iter().cloned());
                }
                self.tcp_routes.extend(routes);
                self.upstreams.push(*gc_upstream);
                built.attached += 1;
            }
        }
        Ok(built)
    }

    /// The namespace that keeps `ns` from claiming `host`: one that owns
    /// it, or owns a wildcard covering it (or a name the wildcard covers).
    fn owner_conflict(&self, host: &str, ns: &str) -> Option<&str> {
        if host == "*" {
            return None;
        }
        (self.host_owner.against(host, ns)).or_else(|| self.reserved.against(host, ns))
    }

    fn emit_http(
        &mut self,
        built: &mut Built,
        base: &str,
        ns: &str,
        per_listener: &Listeners,
        rules: Vec<Rule>,
        grpc: bool,
    ) -> Result<(), String> {
        self.tables.look(ns, &rules)?;
        // Resolve every rule's target first: an unsupported backend refuses
        // the whole route before anything is added.
        let kind = if grpc {
            RouteKind::Grpc
        } else {
            RouteKind::Http
        };
        let mut targets = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            let mut problems = Problems::new();
            let mut t = if r.redirect.is_some() {
                Target::Respond(500)
            } else {
                let id = format!("{base}.r{i}");
                self.backends(&mut problems, kind, ns, &r.backends, &id, grpc)
            };
            let mut mirror = None;
            if let Target::Upstream(u) = &mut t {
                r.times.apply(&mut u.timeouts);
                // Copies whose Service is not there are left out; the
                // requests themselves go on.
                if let Some(m) = &r.mirror
                    && let Target::Upstream(to) = self.backends(
                        &mut problems,
                        kind,
                        ns,
                        std::slice::from_ref(&m.backend),
                        &format!("{base}.r{i}.mirror"),
                        grpc,
                    )
                {
                    mirror = Some((m.policy(to.id.clone()), to));
                }
            }
            if !problems.unsupported.is_empty() {
                return Err(problems.unsupported.join("; "));
            }
            built.refs.extend(problems.refs);
            built.policies.extend(problems.policies);
            targets.push((t, mirror));
        }
        // Build everything first; commit only if every piece is valid, so a
        // refused route leaves nothing behind.
        let mut routes = Vec::new();
        let mut upstreams = Vec::new();
        let mut keys = BTreeSet::new();
        let mut hosts_used = BTreeSet::new();
        let mut listeners_used = BTreeSet::new();
        let mut attached = 0;
        let mut taken = false;
        for (i, (rule, (target, mirror))) in rules.into_iter().zip(targets).enumerate() {
            let (mirror, mirror_upstream) = mirror.unzip();
            let (action, upstream) = match (&rule.redirect, target) {
                (Some(Redirect::Https(status)), _) => {
                    (gc::RouteAction::RedirectHttps { status: *status }, None)
                }
                (Some(Redirect::Origin { .. }), _) => (
                    gc::RouteAction::Respond {
                        status: 500,
                        body: None,
                    },
                    None,
                ),
                (None, Target::Respond(code)) => (
                    gc::RouteAction::Respond {
                        status: code,
                        body: None,
                    },
                    None,
                ),
                (None, Target::Upstream(u)) => (
                    gc::RouteAction::Forward {
                        upstream: u.id.clone(),
                        rewrite: rule.rewrite.clone(),
                    },
                    Some(u),
                ),
            };
            let mut middlewares = gc::Middlewares {
                request_headers: rule.request_headers.clone(),
                response_headers: rule.response_headers.clone(),
                cors: rule.cors.clone().map(Box::new),
                ..Default::default()
            };
            let mut used = false;
            for (j, m) in rule.matches.iter().enumerate() {
                for (dp, (hosts, owners)) in per_listener {
                    let mut kept = Vec::new();
                    for h in hosts {
                        let key = m.key(dp, h);
                        // Identical matches: the older route (or rule) wins,
                        // but not over one that is served.
                        if self.match_keys.contains(&key)
                            || keys.contains(&key)
                            || h == "*" && self.places.contains(&place(&key))
                        {
                            taken = true;
                            continue;
                        }
                        kept.push((key, h.clone()));
                    }
                    if kept.is_empty() {
                        continue;
                    }
                    if let Some(r) = &rule.redirect {
                        let port = dp.strip_prefix('p').and_then(|p| p.parse().ok());
                        let kind = port.and_then(|p: u16| Some(self.dp_listeners.get(&p)?.0));
                        middlewares.redirect = r.on(dp, kind == Some(LKind::Https));
                    }
                    let route = gc::Route {
                        id: ident(&[base, &format!("r{i}"), &format!("m{j}"), dp]),
                        tenant: ns.to_owned(),
                        listeners: vec![dp.clone()],
                        hosts: kept.iter().map(|(_, h)| h.clone()).collect(),
                        path_prefix: m.path.clone(),
                        path_exact: m.exact,
                        path_regex: m.regex.clone(),
                        priority: 0,
                        headers: m.headers.clone(),
                        query: m.query.clone(),
                        methods: m.method.iter().cloned().collect(),
                        middlewares: middlewares.clone(),
                        action: action.clone(),
                        waf: None,
                        retry: rule.retry.clone().filter(|_| upstream.is_some()),
                        mirror: mirror.clone(),
                        limits: None,
                    };
                    // Anything the gateway would refuse is refused here, so
                    // one route never blocks the others.
                    let ups = [upstream.as_deref(), mirror_upstream.as_deref()];
                    alone(&route, &ups, &self.o.template)?;
                    for (key, h) in kept {
                        keys.insert(key);
                        hosts_used.insert(h);
                    }
                    routes.push(route);
                    used = true;
                    listeners_used.extend(owners.iter().cloned());
                }
            }
            if used {
                attached += 1;
                upstreams.extend(upstream);
                upstreams.extend(mirror_upstream);
            }
        }
        self.tables.take(ns, &routes)?;
        let new = Filled {
            routes: routes.len(),
            upstreams: upstreams.len(),
            tcp_routes: 0,
            places: routes.iter().map(|r| r.hosts.len()).sum(),
        };
        self.room.take(ns, new)?;
        for h in hosts_used {
            if h != "*" {
                built.hosts.insert(h.clone());
                self.host_owner.insert(h, ns.to_owned());
            }
        }
        if taken {
            let note = "another route has an identical match";
            built.notes.push(note.to_owned());
        }
        let nameless = keys.iter().filter(|k| k.1 == "*");
        built.hosts.extend(nameless.map(place));
        self.match_keys.extend(keys);
        self.routes.extend(routes);
        self.upstreams.extend(upstreams.into_iter().map(|u| *u));
        built.listeners.extend(listeners_used);
        built.attached += attached;
        Ok(())
    }

    /// Resolves backendRefs into one upstream (weighted targets), or a
    /// fixed answer when none resolves.
    fn backends(
        &self,
        problems: &mut Problems,
        kind: RouteKind,
        ns: &str,
        refs: &[BackendRef],
        id: &str,
        grpc: bool,
    ) -> Target {
        if refs.is_empty() {
            return Target::Respond(500);
        }
        // (address, weight share) and protocol per backend.
        let mut resolved: Vec<(Vec<SocketAddr>, u32)> = Vec::new();
        let mut h2 = grpc;
        // One upstream has one way of reaching its targets.
        let mut tls: Option<Option<gc::UpstreamTls>> = None;
        let mut any_valid = false;
        for b in refs {
            if !b.filters.is_empty() {
                problems
                    .unsupported
                    .push("backendRefs[].filters are not supported".into());
                continue;
            }
            if b.group.as_deref().is_some_and(|g| !g.is_empty())
                || b.kind.as_deref().is_some_and(|k| k != "Service")
            {
                problems.refs.push((
                    "InvalidKind",
                    format!("backend '{}' is not a Service", b.name),
                ));
                continue;
            }
            let svc_ns = b.namespace.clone().unwrap_or_else(|| ns.to_owned());
            if svc_ns != ns && !self.granted(ns, kind.kind(), "", "Service", &svc_ns, &b.name) {
                problems.refs.push((
                    "RefNotPermitted",
                    format!(
                        "no ReferenceGrant in '{svc_ns}' lets {} in '{ns}' use Service '{}'",
                        kind.kind(),
                        b.name
                    ),
                ));
                continue;
            }
            let Some(port) = b.port.and_then(|p| u16::try_from(p).ok()) else {
                problems.refs.push((
                    "BackendNotFound",
                    format!("backend '{}' needs a port", b.name),
                ));
                continue;
            };
            let Some(svc) = self
                .c
                .services
                .iter()
                .find(|s| s.namespace == svc_ns && s.name == b.name && !s.external_name)
            else {
                problems.refs.push((
                    "BackendNotFound",
                    format!("Service {svc_ns}/{} not found", b.name),
                ));
                continue;
            };
            let Some(sp) = svc.ports.iter().find(|p| p.port == port) else {
                problems.refs.push((
                    "BackendNotFound",
                    format!("Service {svc_ns}/{} has no port {port}", b.name),
                ));
                continue;
            };
            // A TCPRoute hands bytes on as they are: whoever connects speaks
            // the TLS, if any.
            let how = if matches!(kind, RouteKind::Http | RouteKind::Grpc) {
                let (how, say) = backend::tls_for(self.c, &svc_ns, &b.name, &sp.name);
                problems.policies.extend(say);
                how
            } else {
                BackendTls::None
            };
            let how = match how {
                BackendTls::None => None,
                BackendTls::Tls(t) => Some(t),
                BackendTls::Refused(why) => {
                    problems.refs.push(("InvalidBackendTLSPolicy", why));
                    continue;
                }
            };
            any_valid = true;
            let weight = b.weight.unwrap_or(1);
            if weight == 0 {
                continue;
            }
            if tls.as_ref().is_some_and(|t| *t != how) {
                problems.unsupported.push(
                    "backends of one rule that need different TLS settings (BackendTLSPolicy) are not supported"
                        .into(),
                );
                continue;
            }
            tls = Some(how);
            if sp.app_protocol.as_deref() == Some("kubernetes.io/h2c") {
                h2 = true;
            }
            let mut addrs = Vec::new();
            for e in self
                .c
                .endpoints
                .iter()
                .filter(|e| e.namespace == svc_ns && e.service == b.name)
            {
                let Some((_, target_port)) = e.ports.iter().find(|(n, _)| *n == sp.name) else {
                    continue;
                };
                for ip in e
                    .ready
                    .iter()
                    .filter(|ip| routable(**ip) && !self.o.own_ips.contains(ip))
                {
                    let a = SocketAddr::new(*ip, *target_port);
                    if !addrs.contains(&a) {
                        addrs.push(a);
                    }
                }
            }
            addrs.sort();
            resolved.push((addrs, weight));
        }
        // No valid backend, or every weight 0: 500, as the API asks.
        if !any_valid || resolved.is_empty() {
            return Target::Respond(500);
        }
        let with_endpoints: Vec<&(Vec<SocketAddr>, u32)> =
            resolved.iter().filter(|(a, _)| !a.is_empty()).collect();
        if with_endpoints.is_empty() {
            return Target::Respond(503);
        }
        // Each backend gets its weight's share, split over its endpoints.
        let max_share = with_endpoints
            .iter()
            .map(|(a, w)| f64::from(*w) / a.len() as f64)
            .fold(0.0_f64, f64::max);
        let total_weight: u32 = with_endpoints.iter().map(|(_, w)| *w).sum();
        let scale = (f64::from(gc::bounds::MAX_WEIGHT) / max_share)
            .min(60_000.0 / f64::from(total_weight.max(1)));
        let mut targets: BTreeMap<SocketAddr, u32> = BTreeMap::new();
        for (addrs, w) in with_endpoints {
            let each = ((f64::from(*w) / addrs.len() as f64) * scale).round();
            let each = (each as u32).clamp(1, gc::bounds::MAX_WEIGHT);
            for a in addrs {
                let t = targets.entry(*a).or_insert(0);
                *t = (*t + each).min(gc::bounds::MAX_WEIGHT);
            }
        }
        let tls = tls.flatten();
        Target::Upstream(Box::new(gc::Upstream {
            id: id.to_owned(),
            tenant: ns.to_owned(),
            targets: targets
                .into_iter()
                .take(gc::bounds::MAX_TARGETS_PER_UPSTREAM)
                .map(|(a, weight)| gc::Target {
                    address: if tls.is_some() {
                        gc::TargetAddress::Https(gc::HttpsAddress {
                            host: gc::HttpsHost::Ip(a.ip()),
                            port: a.port(),
                        })
                    } else {
                        gc::TargetAddress::Ip(a)
                    },
                    weight,
                })
                .collect(),
            balancing: gc::Balancing::default(),
            hash_by: gc::HashBy::default(),
            sticky: None,
            health_check: None,
            // Built in where there is more than one endpoint.
            passive_health: None,
            timeouts: gc::UpstreamTimeouts::default(),
            protocol: match (h2, tls.is_some()) {
                (true, true) => gc::UpstreamProtocol::H2,
                (true, false) => gc::UpstreamProtocol::H2c,
                (false, _) => gc::UpstreamProtocol::Http1,
            },
            tls,
            fallback: None,
            limits: None,
        }))
    }

    /// Names the hosts that are kept for routes which cannot be served for
    /// the moment, as far as there is room: another namespace's catch-all
    /// route is not to get their visitors, cookies and all, meanwhile. The
    /// routes that name them take one path nobody asks for, so what the
    /// owner's others serve stays as it is.
    fn name_waiting(&mut self) {
        let mut http = (self.dp_listeners.iter())
            .filter(|(_, (kind, _))| matches!(kind, LKind::Http | LKind::Https));
        let Some((port, _)) = http.next() else {
            return;
        };
        let mut waiting: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (h, ns) in &self.reserved.of {
            if !self.host_owner.of.contains_key(h) {
                waiting.entry(ns).or_default().push(h);
            }
        }
        let mut places = gc::bounds::MAX_PLACES.saturating_sub(self.room.total.places);
        let mut named = Vec::new();
        for (owner, hosts) in waiting {
            for (i, hosts) in hosts.chunks(gc::bounds::MAX_HOSTS_PER_ROUTE).enumerate() {
                if self.routes.len() + named.len() >= gc::bounds::MAX_ROUTES || hosts.len() > places
                {
                    break;
                }
                let route = gc::Route {
                    id: ident(&["kept", owner, &i.to_string()]),
                    tenant: owner.to_owned(),
                    listeners: vec![format!("p{port}")],
                    hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
                    path_prefix: "/.well-known/ployrix-kept".into(),
                    path_exact: true,
                    path_regex: None,
                    priority: i32::MIN,
                    headers: Vec::new(),
                    query: Vec::new(),
                    methods: Vec::new(),
                    middlewares: gc::Middlewares::default(),
                    action: gc::RouteAction::Respond {
                        status: 404,
                        body: None,
                    },
                    waf: None,
                    retry: None,
                    mirror: None,
                    limits: None,
                };
                // As for other routes: one never blocks the others.
                if alone(&route, &[], &self.o.template).is_ok() {
                    places -= route.hosts.len();
                    named.push(route);
                }
            }
        }
        self.routes.extend(named);
    }

    fn finish(mut self) -> Translation {
        self.name_waiting();
        let told = self.own_certificates();
        self.status.policies = backend::statuses(self.c, std::mem::take(&mut self.policies));
        for g in self.gateways {
            let mut st = g.status;
            st.listeners = g.listeners.into_iter().map(|l| l.status).collect();
            self.status.gateways.insert(g.key, st);
        }
        let listeners = self
            .dp_listeners
            .iter()
            .map(|(port, (kind, _))| {
                gc::Listener::new(
                    format!("p{port}"),
                    SocketAddr::new(self.o.bind, *port),
                    kind.data_plane(),
                )
            })
            .collect();
        let mut config = self.o.template.clone();
        config.listeners = listeners;
        config.certificates = self.certs;
        config.upstreams = self.upstreams;
        config.routes = self.routes;
        config.tcp_routes = self.tcp_routes;
        // Catch-all routes (no host name) of one namespace stay off the
        // hosts of another: where such a host has no matching route it
        // answers 404. Within a namespace the Gateway API fall-through is
        // kept.
        config.exclusive_hosts = true;
        Translation {
            config,
            status: self.status,
            cert_secrets: self.cert_names,
            told,
        }
    }
}

/// Whether a ReferenceGrant in `to_ns` lets `from_kind` objects in
/// `from_ns` refer to the `to_kind` object `name` (`to_group` "" is core).
pub fn granted(
    c: &Cluster,
    from_ns: &str,
    from_kind: &str,
    to_group: &str,
    to_kind: &str,
    to_ns: &str,
    name: &str,
) -> bool {
    c.grants.iter().any(|g| {
        g.meta.namespace == to_ns
            && g.spec
                .from
                .iter()
                .any(|f| f.group == GROUP && f.kind == from_kind && f.namespace == from_ns)
            && g.spec.to.iter().any(|t| {
                t.group == to_group
                    && t.kind == to_kind
                    && t.name.as_deref().is_none_or(|n| n == name)
            })
    })
}

/// Addresses a backend may have: never loopback, unspecified, link-local
/// (cloud metadata) or multicast, whatever the API server let through.
fn routable(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xffc0) != 0xfe80
                && v6
                    .to_ipv4_mapped()
                    .is_none_or(|v4| routable(IpAddr::V4(v4)))
        }
    }
}

#[derive(Debug, Default)]
struct Built {
    /// Rules attached somewhere.
    attached: u32,
    /// Host names it has now, and places without one.
    hosts: BTreeSet<String>,
    /// (gateway, listener name) the route got onto.
    listeners: BTreeSet<(Key, String)>,
    refs: Vec<(&'static str, String)>,
    notes: Vec<String>,
    policies: Vec<(Key, bool)>,
}

fn refs_condition(built: &Result<Built, String>) -> Condition {
    match built {
        Ok(b) if !b.refs.is_empty() => {
            let (reason, _) = b.refs[0];
            cond(
                "ResolvedRefs",
                false,
                reason,
                b.refs
                    .iter()
                    .map(|(_, m)| m.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
        _ => cond("ResolvedRefs", true, "ResolvedRefs", ""),
    }
}

fn listener_conditions(
    programmed: bool,
    conflict: Option<(&'static str, &str)>,
    refs: Option<(&'static str, String)>,
) -> Vec<Condition> {
    let mut v = Vec::new();
    match conflict {
        Some((reason, msg)) => {
            v.push(cond("Accepted", false, reason, msg));
            v.push(cond("Conflicted", true, reason, msg));
        }
        None => {
            v.push(cond("Accepted", true, "Accepted", ""));
            v.push(cond("Conflicted", false, "NoConflicts", ""));
        }
    }
    match refs {
        Some((reason, msg)) => v.push(cond("ResolvedRefs", false, reason, msg)),
        None => v.push(cond("ResolvedRefs", true, "ResolvedRefs", "")),
    }
    v.push(if programmed {
        cond("Programmed", true, "Programmed", "")
    } else {
        cond(
            "Programmed",
            false,
            "Invalid",
            "the listener cannot be programmed",
        )
    });
    v
}

/// Why a Gateway is not accepted at all.
fn refused(g: &GatewaySpec) -> Option<(&'static str, &'static str)> {
    let tls = g.tls.as_ref();
    if !g.addresses.is_empty() {
        Some((
            "UnsupportedAddress",
            "spec.addresses is not supported: the gateway serves on its pods' addresses",
        ))
    } else if tls.is_some_and(|t| t.frontend.is_some()) {
        Some((
            "Invalid",
            "spec.tls.frontend is not supported: client certificates would not be asked for",
        ))
    } else if tls.is_some_and(|t| t.backend.is_some()) {
        Some((
            "Invalid",
            "spec.tls.backend is not supported: the gateway would show backends no certificate",
        ))
    } else {
        None
    }
}

const NOT_ACCEPTED: &str = "the Gateway is not accepted";

/// The condition that says what a listener or route has. It is read back:
/// nothing else keeps an older object from taking it.
pub(crate) const SERVES: &str = "ployrix.dev/Serves";

fn tls_mode(l: &Listener) -> &str {
    let mode = l.tls.as_ref().and_then(|t| t.mode.as_deref());
    mode.unwrap_or("Terminate")
}

fn kind_of(l: &Listener) -> Option<LKind> {
    match (l.protocol.as_str(), tls_mode(l)) {
        ("HTTP", _) => Some(LKind::Http),
        ("HTTPS", "Terminate") => Some(LKind::Https),
        ("TLS", "Passthrough") => Some(LKind::Passthrough),
        ("TCP", _) => Some(LKind::Tcp),
        _ => None,
    }
}

/// A listener as it is written, whether it can be served or not.
fn asks(l: &Listener) -> GwListener {
    let kind = kind_of(l);
    let defaults = kind.map_or(&[][..], LKind::route_kinds);
    let kinds = match l.allowed_routes.as_ref().map(|a| &a.kinds) {
        Some(kinds) if !kinds.is_empty() => (kinds.iter())
            .filter(|k| k.group.as_deref().unwrap_or(GROUP) == GROUP)
            .filter_map(|k| defaults.iter().find(|d| d.kind() == k.kind).copied())
            .collect(),
        _ => defaults.to_vec(),
    };
    let from = (l.allowed_routes.as_ref()).and_then(|a| a.namespaces.as_ref());
    GwListener {
        name: l.name.clone(),
        port: u16::try_from(l.port).unwrap_or(0),
        hostname: l.hostname.clone().filter(|h| !h.is_empty()),
        kind: kind.unwrap_or(LKind::Http),
        dp: String::new(),
        secret: None,
        programmed: false,
        allowed_from: match from.map(|n| (n, n.from.as_deref().unwrap_or("Same"))) {
            Some((_, "All")) => AllowedFrom::All,
            Some((n, "Selector")) => AllowedFrom::Selector(n.selector.clone().unwrap_or_default()),
            _ => AllowedFrom::Same,
        },
        kinds,
        status: ListenerStatus {
            name: l.name.clone(),
            attached_routes: 0,
            supported_kinds: Vec::new(),
            conditions: Vec::new(),
        },
    }
}

/// The Gateway a route in `ns` names as a parent.
fn parent_of(p: &ParentRef, ns: &str) -> Option<Key> {
    let gateway = p.group.as_deref().unwrap_or(GROUP) == GROUP
        && p.kind.as_deref().unwrap_or("Gateway") == "Gateway";
    let of = p.namespace.as_deref().unwrap_or(ns);
    gateway.then(|| (of.to_owned(), p.name.clone()))
}

/// Whether a route's parent reference means this listener.
fn names(p: &ParentRef, l: &GwListener) -> bool {
    p.section_name.as_ref().is_none_or(|s| *s == l.name)
        && p.port.is_none_or(|port| port == u32::from(l.port))
}

/// The wildcard that covers a host name.
fn wildcard_of(h: &str) -> Option<String> {
    h.split_once('.').map(|(_, parent)| format!("*.{parent}"))
}

/// What a listener serves.
pub(crate) fn serves(l: &Listener) -> String {
    let host = l.hostname.as_deref().filter(|h| !h.is_empty());
    let host = host.map_or(String::new(), |h| format!(" for {h}"));
    format!("{} on port {}{host}", l.protocol, l.port)
}

/// The same with the Secret of its certificate.
pub(crate) fn serves_with(ns: &str, l: &Listener) -> String {
    with(l, secret_of(ns, l))
}

fn with(l: &Listener, secret: Option<Key>) -> String {
    let secret = secret.map(|(ns, name)| format!("{WITH}{ns}/{name}"));
    serves(l) + &secret.unwrap_or_default()
}

const WITH: &str = " with Secret ";

/// The Secret an HTTPS listener names.
fn secret_of(ns: &str, l: &Listener) -> Option<Key> {
    let r = l.tls.as_ref()?.certificate_refs.first()?;
    let ns = r.namespace.as_deref().unwrap_or(ns);
    (kind_of(l) == Some(LKind::Https)).then(|| (ns.to_owned(), r.name.clone()))
}

/// What a listener has since an earlier round, as far as it is what it asks
/// for: what follows port and host name.
fn said<'a>(c: &'a Cluster, gateway: &Key, l: &Listener) -> Option<&'a str> {
    let of = (gateway.clone(), l.name.clone());
    let rest = (c.serving.listeners.get(&of)?).strip_prefix(&serves(l))?;
    (rest.is_empty() || rest.starts_with(WITH)).then_some(rest)
}

/// Whether a listener has the port and host name it asks for since an
/// earlier round.
fn holds(c: &Cluster, gateway: &Key, l: &Listener) -> bool {
    said(c, gateway, l).is_some()
}

/// The Secret it had last.
fn last_secret(c: &Cluster, gateway: &Key, l: &Listener) -> Option<Key> {
    let of = said(c, gateway, l)?.strip_prefix(WITH)?;
    let (ns, name) = of.split_once('/')?;
    Some((ns.to_owned(), name.to_owned()))
}

/// The same if it still asks for it.
#[cfg(feature = "controller")]
pub(crate) fn holds_secret(c: &Cluster, gateway: &Key, l: &Listener) -> Option<Key> {
    let last = last_secret(c, gateway, l);
    secret_of(&gateway.0, l).filter(|s| last.as_ref() == Some(s))
}

/// As many host names as a message has room for.
pub(crate) fn host_list<'a>(hosts: impl IntoIterator<Item = &'a String>) -> String {
    let mut out = String::new();
    for h in hosts {
        // A condition has room for 32,768.
        if out.len() + h.len() > 32_000 {
            break;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(h);
    }
    out
}

/// The host names in such a message.
#[cfg(any(feature = "controller", test))]
pub(crate) fn listed_hosts(message: &str) -> impl Iterator<Item = String> {
    let names = message.split(", ").filter(|n| !n.is_empty());
    names.map(str::to_owned)
}

/// Order of age: creation time, then namespace and name.
pub(crate) fn age(m: &Meta) -> (&str, &str, &str) {
    (&m.created, &m.namespace, &m.name)
}

fn selects(sel: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    sel.match_labels
        .iter()
        .all(|(k, v)| labels.get(k) == Some(v))
        && sel.match_expressions.iter().all(|e| {
            let have = labels.get(&e.key);
            match e.operator.as_str() {
                "In" => have.is_some_and(|v| e.values.contains(v)),
                "NotIn" => have.is_none_or(|v| !e.values.contains(v)),
                "Exists" => have.is_some(),
                "DoesNotExist" => have.is_none(),
                _ => false,
            }
        })
}

/// Host names a route gets on a listener: the intersection of the route's
/// host names and the listener's. `Some(["*"])` when neither names one;
/// `None` when they do not meet.
fn intersect(route: &[String], listener: Option<&str>) -> Option<Vec<String>> {
    let route: Vec<String> = route.iter().map(|h| h.to_ascii_lowercase()).collect();
    match (route.is_empty(), listener) {
        (true, None) => Some(vec!["*".into()]),
        (true, Some(l)) => Some(vec![l.to_owned()]),
        (false, None) => Some(route),
        (false, Some(l)) => {
            let mut out = Vec::new();
            for r in &route {
                if r == l || covers(l, r) {
                    out.push(r.clone());
                } else if covers(r, l) {
                    out.push(l.to_owned());
                }
            }
            out.sort();
            out.dedup();
            (!out.is_empty()).then_some(out)
        }
    }
}

/// Whether wildcard `w` (`*.example.com`) covers `h` (one label more).
fn covers(w: &str, h: &str) -> bool {
    let Some(parent) = w.strip_prefix("*.") else {
        return false;
    };
    match h.strip_prefix("*.") {
        Some(_) => false,
        None => h
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
    }
}

/// Per data-plane listener: host names and the (gateway, listener) pairs
/// behind it.
type Listeners = BTreeMap<String, (BTreeSet<String>, Vec<(Key, String)>)>;

/// One rule ready to emit.
struct Rule {
    matches: Vec<Match>,
    backends: Vec<BackendRef>,
    request_headers: BTreeMap<String, String>,
    response_headers: BTreeMap<String, String>,
    redirect: Option<Redirect>,
    rewrite: Option<gc::PathRewrite>,
    times: Times,
    retry: Option<gc::RetryPolicy>,
    mirror: Option<Mirror>,
    cors: Option<gc::Cors>,
}

impl Rule {
    fn new(matches: Vec<Match>, backends: Vec<BackendRef>) -> Self {
        Self {
            matches,
            backends,
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            redirect: None,
            rewrite: None,
            times: Times::default(),
            retry: None,
            mirror: None,
            cors: None,
        }
    }
}

#[derive(Clone)]
enum Redirect {
    Https(u16),
    Origin {
        /// Those of the listener without them; without `scheme` only is the
        /// listener's port the one to go to.
        scheme: Option<String>,
        port: Option<u32>,
        host: String,
        status: u16,
        path: Option<gc::PathRewrite>,
    },
}

impl Redirect {
    /// What the `redirect` rule of a route on the listener `dp` says.
    fn on(&self, dp: &str, https: bool) -> Option<gc::OriginRedirect> {
        let Self::Origin {
            scheme,
            port,
            host,
            status,
            path,
        } = self
        else {
            return None;
        };
        let own = if https { "https" } else { "http" };
        let arrived = dp.strip_prefix('p').and_then(|p| p.parse().ok());
        let port = port.or(arrived.filter(|_| scheme.is_none()));
        let scheme = scheme.as_deref().unwrap_or(own);
        let usual = if scheme == "https" { 443 } else { 80 };
        let port = port.filter(|p| *p != usual);
        let port = port.map(|p| format!(":{p}")).unwrap_or_default();
        Some(gc::OriginRedirect {
            to: format!("{scheme}://{host}{port}"),
            permanent: matches!(status, 301 | 308),
            status: Some(*status),
            path: path.clone(),
        })
    }
}

/// Listener, host, path, exact path, path expression, conditions and method: two
/// routes with the same key would match the same requests.
type MatchKey = (
    String,
    String,
    String,
    bool,
    Option<String>,
    Vec<gc::HeaderMatch>,
    Vec<gc::QueryMatch>,
    Option<String>,
);

struct Match {
    path: String,
    exact: bool,
    /// Must match the whole path ([`whole`]).
    regex: Option<String>,
    headers: Vec<gc::HeaderMatch>,
    query: Vec<gc::QueryMatch>,
    /// HTTPRoute `method` (Gateway API: one exact method); gRPC: POST is
    /// implied by the protocol and not matched.
    method: Option<String>,
}

impl Match {
    fn key(&self, dp: &str, host: &str) -> MatchKey {
        (
            dp.to_owned(),
            host.to_owned(),
            self.path.clone(),
            self.exact,
            self.regex.clone(),
            self.headers.clone(),
            self.query.clone(),
            self.method.clone(),
        )
    }
}

/// A whole port, as the statuses of routes name it.
fn port_place(dp: &str) -> String {
    format!("*:{}", dp.strip_prefix('p').unwrap_or(dp))
}

/// A match on a port without a host name: the port and a digest, which
/// nobody can make meet another's.
fn place(key: &MatchKey) -> String {
    let text = serde_json::to_vec(key).unwrap_or_default();
    format!("{}/{}", port_place(&key.0), digest(&text, 10))
}

/// An expression of a route as the gateway's `path_regex`: it has to match
/// the whole path here, as with Envoy and Istio (Gateway API leaves it to
/// the implementation). `parts` stand between slashes. Only read here:
/// [`Tables::look`] finds out whether it is too large.
fn whole(i: usize, parts: &[&str]) -> Result<String, String> {
    let mut out = String::from("^");
    for (n, p) in parts.iter().enumerate() {
        // On its own first: `a)|(b` would open the group it is put into.
        if n > 0 {
            out.push('/');
        }
        if !p.is_empty() {
            PathRegex::check_path(p)
                .map_err(|e| format!("rules[{i}]: path expression {p:?}: {e}"))?;
            out.push_str(&format!("(?:{p})"));
        }
    }
    out.push('$');
    PathRegex::check_path(&out).map_err(|e| format!("rules[{i}]: path expression {out:?}: {e}"))?;
    Ok(out)
}

fn http_rules(spec: &HttpRouteSpec) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    for (i, r) in spec.rules.iter().enumerate() {
        let mut matches = Vec::new();
        let mut prefix_only = true;
        for m in &r.matches {
            let mut regex = None;
            let (path, exact) = match &m.path {
                None => ("/".to_owned(), false),
                Some(p) => {
                    let value = p.value.clone().unwrap_or_else(|| "/".into());
                    match p.kind.as_deref().unwrap_or("PathPrefix") {
                        "PathPrefix" => {
                            let v = if value.len() > 1 {
                                value.trim_end_matches('/').to_owned()
                            } else {
                                value
                            };
                            (if v.is_empty() { "/".to_owned() } else { v }, false)
                        }
                        "Exact" => {
                            prefix_only = false;
                            (value, true)
                        }
                        "RegularExpression" => {
                            prefix_only = false;
                            regex = Some(whole(i, &[&value])?);
                            ("/".to_owned(), false)
                        }
                        other => {
                            return Err(format!(
                                "rules[{i}]: path match type {other} is not supported"
                            ));
                        }
                    }
                }
            };
            matches.push(Match {
                path,
                exact,
                regex,
                headers: header_matches(i, &m.headers)?,
                query: query_matches(i, &m.query_params)?,
                method: m.method.clone(),
            });
        }
        if matches.is_empty() {
            matches.push(Match {
                path: "/".into(),
                exact: false,
                regex: None,
                headers: Vec::new(),
                query: Vec::new(),
                method: None,
            });
        }
        let mut rule = Rule::new(matches, r.backend_refs.clone());
        rule.times = Times::of(i, r.timeouts.as_ref())?;
        if let Some(t) = &r.retry {
            rule.retry = backend::retry(i, t)?;
        }
        filters(i, &r.filters, &mut rule, prefix_only)?;
        out.push(rule);
    }
    Ok(out)
}

fn grpc_rules(spec: &GrpcRouteSpec) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    for (i, r) in spec.rules.iter().enumerate() {
        let mut matches = Vec::new();
        for m in &r.matches {
            let mut regex = None;
            let (path, exact) = match &m.method {
                None => ("/".to_owned(), false),
                Some(meth) if meth.kind.as_deref() == Some("RegularExpression") => {
                    let any = |x: &Option<String>| x.clone().unwrap_or_else(|| "[^/]+".into());
                    let (s, m) = (any(&meth.service), any(&meth.method));
                    regex = Some(whole(i, &["", &s, &m])?);
                    ("/".to_owned(), false)
                }
                Some(meth) => {
                    if meth.kind.as_deref().unwrap_or("Exact") != "Exact" {
                        return Err(format!("rules[{i}]: this method match is not supported"));
                    }
                    let ok = |s: &str| {
                        !s.is_empty()
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
                    };
                    match (meth.service.as_deref(), meth.method.as_deref()) {
                        (Some(s), Some(m)) if ok(s) && ok(m) => (format!("/{s}/{m}"), true),
                        (Some(s), None) if ok(s) => (format!("/{s}"), false),
                        (None, None) => ("/".to_owned(), false),
                        _ => return Err(format!("rules[{i}]: this method match is not supported")),
                    }
                }
            };
            matches.push(Match {
                path,
                exact,
                regex,
                headers: header_matches(i, &m.headers)?,
                query: Vec::new(),
                method: None,
            });
        }
        if matches.is_empty() {
            matches.push(Match {
                path: "/".into(),
                exact: false,
                regex: None,
                headers: Vec::new(),
                query: Vec::new(),
                method: None,
            });
        }
        let mut rule = Rule::new(matches, r.backend_refs.clone());
        for f in &r.filters {
            if !matches!(
                f.kind.as_str(),
                "RequestHeaderModifier" | "ResponseHeaderModifier"
            ) {
                return Err(format!(
                    "rules[{i}]: GRPCRoute filter {} is not supported",
                    f.kind
                ));
            }
        }
        filters(i, &r.filters, &mut rule, false)?;
        out.push(rule);
    }
    Ok(out)
}

fn header_matches(i: usize, list: &[ValueMatch]) -> Result<Vec<gc::HeaderMatch>, String> {
    let mut out: Vec<gc::HeaderMatch> = Vec::new();
    for h in list {
        let name = h.name.to_ascii_lowercase();
        // Gateway API: of entries with one name, the first counts.
        if out.iter().any(|o| o.name == name) {
            continue;
        }
        let (value, regex) = match h.kind.as_deref().unwrap_or("Exact") {
            "Exact" => (h.value.clone(), None),
            "RegularExpression" => {
                // On its own first, as for paths (`whole`).
                let whole = format!("^(?:{})$", h.value);
                PathRegex::check_value(&h.value)
                    .and_then(|()| PathRegex::check_value(&whole))
                    .map_err(|e| format!("rules[{i}]: expression for header '{name}': {e}"))?;
                (String::new(), Some(whole))
            }
            other => {
                return Err(format!(
                    "rules[{i}]: header match type {other} is not supported"
                ));
            }
        };
        out.push(gc::HeaderMatch { name, value, regex });
    }
    out.sort();
    Ok(out)
}

fn query_matches(i: usize, list: &[ValueMatch]) -> Result<Vec<gc::QueryMatch>, String> {
    let mut out: Vec<gc::QueryMatch> = Vec::new();
    for q in list {
        if q.kind.as_deref().unwrap_or("Exact") != "Exact" {
            return Err(format!(
                "rules[{i}]: regular expression query parameter matches are not supported"
            ));
        }
        // Gateway API: of entries with one name, the first counts.
        if out.iter().all(|o| o.name != q.name) {
            out.push(gc::QueryMatch {
                name: q.name.clone(),
                value: q.value.clone(),
            });
        }
    }
    out.sort();
    Ok(out)
}

fn filters(
    i: usize,
    list: &[HttpFilter],
    rule: &mut Rule,
    prefix_only: bool,
) -> Result<(), String> {
    let mut host = None;
    for f in list {
        match f.kind.as_str() {
            "RequestHeaderModifier" | "ResponseHeaderModifier" => {
                let (m, target) = if f.kind == "RequestHeaderModifier" {
                    (&f.request_header_modifier, &mut rule.request_headers)
                } else {
                    (&f.response_header_modifier, &mut rule.response_headers)
                };
                let Some(m) = m else {
                    return Err(format!("rules[{i}]: {} without its settings", f.kind));
                };
                let set = m.set.iter().map(|h| ("", h));
                for (how, h) in set.chain(m.add.iter().map(|h| ("+", h))) {
                    if h.value.is_empty() {
                        return Err(format!("rules[{i}]: empty header values are not supported"));
                    }
                    let name = format!("{how}{}", h.name.to_ascii_lowercase());
                    target.insert(name, h.value.clone());
                }
                for name in &m.remove {
                    target.insert(name.to_ascii_lowercase(), String::new());
                }
            }
            "RequestRedirect" => {
                let Some(r) = &f.request_redirect else {
                    return Err(format!("rules[{i}]: RequestRedirect without its settings"));
                };
                let status = r.status_code.unwrap_or(302);
                if !matches!(status, 301 | 302 | 307 | 308) {
                    return Err(format!(
                        "rules[{i}]: redirect status {status} is not supported"
                    ));
                }
                let scheme = r.scheme.as_deref().filter(|s| !s.is_empty());
                if let Some(s) = scheme.filter(|s| !matches!(*s, "http" | "https")) {
                    return Err(format!("rules[{i}]: redirect scheme {s} is not supported"));
                }
                let path = path_change(i, r.path.as_ref(), prefix_only)?;
                let host = r.hostname.as_deref().filter(|h| !h.is_empty());
                let plain = host.is_none() && r.port.is_none() && path.is_none();
                if plain && scheme.is_none() {
                    return Err(format!("rules[{i}]: this redirect changes nothing"));
                }
                rule.redirect = Some(if plain && scheme == Some("https") {
                    Redirect::Https(status)
                } else {
                    Redirect::Origin {
                        scheme: scheme.map(str::to_owned),
                        port: r.port,
                        host: host.unwrap_or(gc::REQUESTED_HOST).to_owned(),
                        status,
                        path,
                    }
                });
            }
            "URLRewrite" => {
                let Some(r) = &f.url_rewrite else {
                    return Err(format!("rules[{i}]: URLRewrite without its settings"));
                };
                if let Some(h) = r.hostname.as_deref().filter(|h| !h.is_empty()) {
                    host = Some(h.to_owned());
                }
                rule.rewrite = path_change(i, r.path.as_ref(), prefix_only)?;
            }
            "RequestMirror" => {
                let Some(m) = &f.request_mirror else {
                    return Err(format!("rules[{i}]: RequestMirror without its settings"));
                };
                if rule.mirror.is_some() {
                    return Err(format!("rules[{i}]: more than one RequestMirror"));
                }
                rule.mirror = Mirror::of(i, m)?;
            }
            "CORS" => {
                let Some(c) = &f.cors else {
                    return Err(format!("rules[{i}]: CORS without its settings"));
                };
                if rule.cors.is_some() {
                    return Err(format!("rules[{i}]: more than one CORS filter"));
                }
                rule.cors = Some(backend::cors(i, c)?);
            }
            other => return Err(format!("rules[{i}]: filter {other} is not supported")),
        }
    }
    if rule.redirect.is_some() && rule.rewrite.is_some() {
        return Err(format!(
            "rules[{i}]: RequestRedirect and URLRewrite cannot be combined"
        ));
    }
    if let Some(h) = host {
        rule.request_headers.insert("host".to_owned(), h);
    }
    Ok(())
}

/// The new path of a rewrite or redirect in rule `i`.
fn path_change(
    i: usize,
    path: Option<&PathModifier>,
    prefix_only: bool,
) -> Result<Option<gc::PathRewrite>, String> {
    let Some(p) = path else { return Ok(None) };
    let given = |v: &Option<String>| v.clone().unwrap_or_else(|| "/".into());
    Ok(Some(match p.kind.as_str() {
        "ReplaceFullPath" => gc::PathRewrite::Replace {
            path: given(&p.replace_full_path),
        },
        "ReplacePrefixMatch" if prefix_only => gc::PathRewrite::ReplacePrefix {
            with: given(&p.replace_prefix_match),
        },
        "ReplacePrefixMatch" => {
            return Err(format!(
                "rules[{i}]: ReplacePrefixMatch needs PathPrefix matches"
            ));
        }
        other => return Err(format!("rules[{i}]: path rewrite {other} is not supported")),
    }))
}

/// Validates one route with its upstreams, as the gateway would.
fn alone(
    route: &gc::Route,
    upstreams: &[Option<&gc::Upstream>],
    template: &gc::GatewayConfig,
) -> Result<(), String> {
    let mut doc = nothing_but(&route.listeners[0], gc::ListenerProtocol::Http, template);
    doc.upstreams = upstreams.iter().flatten().copied().cloned().collect();
    doc.routes = vec![route.clone()];
    judge(&doc)
}

/// The same for a TCP or TLS route.
fn alone_stream(
    route: &gc::TcpRoute,
    upstream: &gc::Upstream,
    template: &gc::GatewayConfig,
) -> Result<(), String> {
    let mut doc = nothing_but(&route.listeners[0], gc::ListenerProtocol::Tcp, template);
    doc.upstreams = vec![upstream.clone()];
    doc.tcp_routes = vec![route.clone()];
    judge(&doc)
}

fn nothing_but(
    listener: &str,
    protocol: gc::ListenerProtocol,
    template: &gc::GatewayConfig,
) -> gc::GatewayConfig {
    let mut doc = template.clone();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    doc.listeners = vec![gc::Listener::new(listener.to_owned(), addr, protocol)];
    doc.certificates.clear();
    doc.acme = None;
    doc.routes.clear();
    doc.tcp_routes.clear();
    doc
}

fn judge(doc: &gc::GatewayConfig) -> Result<(), String> {
    doc.validate().map_err(|e| {
        e.0.iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })
}

/// A configuration id from parts: lower case, `[a-z0-9._-]`, at most 128
/// characters (long ones end in a digest of the whole).
pub fn ident(parts: &[&str]) -> String {
    let joined: String = parts
        .join(".")
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9' | '.' | '_' | '-') => c,
            _ => '-',
        })
        .collect();
    if joined.len() <= gc::bounds::MAX_ID_LEN {
        return joined;
    }
    // Whoever names objects must not find two with one id: the document
    // would be refused, for everybody. No object's name has a `_`, so no
    // short id is one of these either.
    let end = format!("_{}", digest(joined.as_bytes(), 20));
    format!("{}{end}", &joined[..gc::bounds::MAX_ID_LEN - end.len()])
}

/// The first `bytes` of the SHA-256 of `data`, in hex.
pub(crate) fn digest(data: &[u8], bytes: usize) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let some = d.as_ref().iter().take(bytes);
    some.map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod room_tests {
    use super::*;
    use gc::bounds::{MAX_PLACES, MAX_ROUTES, MAX_TCP_ROUTES, MAX_UPSTREAMS};

    fn new(routes: usize, upstreams: usize, tcp_routes: usize) -> Filled {
        Filled {
            routes,
            upstreams,
            tcp_routes,
            places: routes,
        }
    }

    /// A wildcard takes no names of another namespace, whichever came first.
    #[test]
    fn wildcards_and_names_below_them_belong_together() {
        let mut o = Owners::default();
        for (host, ns) in [
            ("a.x.test", "one"),
            ("b.x.test", "two"),
            ("*.y.test", "one"),
        ] {
            o.insert(host.into(), ns.into());
        }
        for (host, ns, against) in [
            ("*.x.test", "one", Some("two")),
            ("*.x.test", "two", Some("one")),
            ("*.x.test", "three", Some("one")),
            ("*.y.test", "one", None),
            ("*.y.test", "two", Some("one")),
            ("a.y.test", "two", Some("one")),
            ("a.y.test", "one", None),
            ("a.b.y.test", "two", None),
            ("*.test", "two", None),
            ("x.test", "two", None),
            ("*.a.x.test", "two", None),
            ("c.x.test", "three", None),
        ] {
            assert_eq!(o.against(host, ns), against, "{host} {ns}");
        }
    }

    #[test]
    fn no_namespace_fills_the_document() {
        let most = new(
            MAX_ROUTES / NAMESPACE_SHARE,
            MAX_UPSTREAMS / NAMESPACE_SHARE,
            MAX_TCP_ROUTES / NAMESPACE_SHARE,
        );
        let mut wide = new(0, 0, 0);
        wide.places = MAX_PLACES / PLACES_SHARE + 1 - most.places;
        for more in [new(1, 0, 0), new(0, 1, 0), new(0, 0, 1), wide] {
            let mut room = Room::default();
            room.take("a", most).expect("its part");
            let e = room.take("a", more).expect_err("over its part");
            assert!(e.contains("namespace 'a'"), "{e}");
            room.take("b", more).expect("another's");
        }
    }

    #[test]
    fn all_namespaces_together_stay_within_the_document() {
        let mut room = Room::default();
        for ns in ["a", "b", "c"] {
            room.take(ns, new(MAX_ROUTES / 4, 0, 0)).expect("its part");
        }
        let mut wide = new(1, 0, 0);
        wide.places = MAX_PLACES / PLACES_SHARE;
        room.take("d", wide).expect("its part");
        room.take("e", wide).expect_err("no room for its hosts");
        room.take("e", new(MAX_ROUTES / 4 - 1, 0, 0)).expect("room");
        let e = room.take("f", new(1, 0, 0)).expect_err("full");
        assert!(e.contains("no room"), "{e}");
        assert!(room.total.routes <= MAX_ROUTES && room.total.places <= MAX_PLACES);
    }
}
