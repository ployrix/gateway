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
use crate::ingress::{self, ANY, Asked, Extras, PathTo, To};
use crate::model::*;
use ployrix_gateway_config as gc;
use ployrix_gateway_config::path_regex::{MAX_TABLES, PathRegex, Size, quoted};
use ployrix_gateway_config::path_replace::Replacement;
use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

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
    /// The memory the process may use, in bytes: the routes have to fit into
    /// it ([`room_in`]).
    pub memory: u64,
}

/// What a host of a route takes on one listener, or a target of an upstream,
/// in bytes. This and the next two are for a change, with its translation and
/// two documents side by side, and a quarter to a half above what was
/// measured (`docs/adr/G0024-kubernetes-ingress.md`).
const PLACE: usize = 2_560;
/// The same for a route without its hosts.
const ROUTE: usize = 12_288;
/// For an upstream without its targets.
const UPSTREAM: usize = 8_192;
/// For a byte of a path, a condition, an address list or another setting.
const TEXT: usize = 8;
/// What a host name takes that is only kept for its namespace, or shut.
const NAME: usize = 1_024;
/// What the gateway needs beside its routes.
const REST: u64 = 64 << 20;

/// The memory for routes in a process that may use `memory` bytes and holds
/// `objects` bytes of the cluster. With more nobody would be served: the
/// process is ended, and again after each start.
fn room_in(memory: u64, objects: usize) -> usize {
    let objects = u64::try_from(objects).unwrap_or(u64::MAX);
    let room = memory.saturating_sub(REST).saturating_sub(objects);
    usize::try_from(room.max(memory / 4)).unwrap_or(usize::MAX)
}

/// Ports one gateway serves for all Gateways together.
pub const MAX_PORTS: usize = 32;
/// Memory for the path expressions of one namespace: its part of what the
/// document may hold ([`MAX_TABLES`]), so none uses up what the
/// others need.
const NAMESPACE_TABLES: usize = MAX_TABLES / 8;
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
    /// `networking.k8s.io`, not a route of the Gateway API.
    Ingress,
}

impl RouteKind {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Http => "HTTPRoute",
            Self::Grpc => "GRPCRoute",
            Self::Tls => "TLSRoute",
            Self::Tcp => "TCPRoute",
            Self::Ingress => "Ingress",
        }
    }

    fn short(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Grpc => "grpc",
            Self::Tls => "tls",
            Self::Tcp => "tcp",
            Self::Ingress => "ing",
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
    /// Ingresses of this controller's classes.
    pub ingresses: BTreeMap<Key, IngressStatus>,
}

/// What became of an Ingress. Its own status has no place for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngressStatus {
    /// Some of it is served.
    pub served: bool,
    /// What is not, and why.
    pub problems: Vec<String>,
    /// The host names and places it has, now or kept for it.
    pub has: Vec<String>,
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
    pub told: BTreeMap<Key, Vec<String>>,
    /// There is no room for all host names that are served already, and so
    /// no route for every host.
    pub names_lost: bool,
    /// Host names a namespace asks for that are another's, with one that
    /// does.
    pub refused: BTreeMap<String, String>,
}

/// The routes for names that have none, and what they do not do.
#[derive(Default)]
struct Named {
    routes: Vec<gc::Route>,
    /// Host names, by namespace, that are not shut on every listener.
    open: BTreeSet<(String, String)>,
    /// Some have no route.
    short: bool,
    /// Some that are served already, or are a listener's, have no route:
    /// one for every host would get their visitors.
    lost: bool,
}

/// What the status says of routes there is no room for the names beside.
const NAMES_LOST: &str = "nothing is served for every host: the gateway has no room for all host names that are served, and their visitors would come here";
const NOT_FOR_EVERY_HOST: &str = "nothing is served for every host: the namespace has a route or Ingress for every host that is refused, or for so many that there is no room to close them one by one";
const OPEN_BELOW: &str = "for names below the wildcard that nobody else has, what the namespace serves for every host answers, without what is asked for here";
const SHUT_WIDER: &str =
    "to close its hosts, nothing of the namespace is served for every host or a wildcard over them";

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
    let translated = |room| {
        let mut t = Translator::new(c, o, left_out, room);
        t.classes();
        t.gateways();
        t.routes();
        t
    };
    let mut t = translated(Room::new(o.memory, c.size));
    if t.room.short.is_some() {
        let room = std::mem::replace(&mut t.room, Room::new(0, 0)).shared_out();
        // Both at once would not fit.
        drop(t);
        t = translated(room);
    }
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
    /// It has its host name: it is programmed, or waits for its certificate.
    holds: bool,
    /// It was served in an earlier round and cannot be now.
    had: bool,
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

/// How visitors reach a host name over HTTPS. There is one for each of
/// maybe hundreds of thousands, and few things in each.
#[derive(Default)]
struct Secured {
    /// The namespaces of its routes and of the Gateways they are attached to.
    of: Vec<Rc<str>>,
    /// The Secrets of the listeners it is served on: first that of the one
    /// with the very name (0), then a wildcard (1), then without a name (2).
    certs: Vec<(u8, Rc<Key>)>,
}

impl Secured {
    fn add(&mut self, of: [&Rc<str>; 2], rank: u8, key: &Rc<Key>) {
        for ns in of {
            if !self.of.contains(ns) {
                self.of.reserve_exact(1);
                self.of.push(ns.clone());
            }
        }
        let new = (rank, key.clone());
        if let Err(i) = self.certs.binary_search(&new) {
            self.certs.reserve_exact(1);
            self.certs.insert(i, new);
        }
    }
}

/// Host names and the namespaces that own them.
#[derive(Default)]
pub(crate) struct Owners {
    of: BTreeMap<String, Rc<str>>,
    /// Names without their first label, each with an owner of such names,
    /// those of wildcards left out: whom a wildcard would take requests from.
    below: BTreeSet<(Rc<str>, Rc<str>)>,
}

impl Owners {
    pub(crate) fn insert(&mut self, host: String, ns: &Rc<str>) {
        if let Some((first, parent)) = host.split_once('.')
            && first != "*"
        {
            self.below.insert((parent.into(), ns.clone()));
        }
        self.of.insert(host, ns.clone());
    }

    /// Who keeps `ns` from having `host`.
    pub(crate) fn against(&self, host: &str, ns: &str) -> Option<&str> {
        if let Some(owner) = self.of.get(host) {
            return (**owner != *ns).then_some(owner);
        }
        let (first, parent) = host.split_once('.')?;
        if first == "*" {
            let from = (parent.into(), "".into());
            let all = self.below.range(from..).take_while(|(p, _)| **p == *parent);
            return { all }.map(|(_, o)| &**o).find(|o| *o != ns);
        }
        let owner = self.of.get(&format!("*.{parent}"))?;
        (**owner != *ns).then_some(owner)
    }
}

/// Port → protocol and host names.
type Ports = BTreeMap<u16, (LKind, BTreeSet<String>)>;

/// Objects of a kind by namespace and name.
type ByName<'a, S> = HashMap<(&'a str, &'a str), &'a S>;

/// The routes and Services of a cluster, to look them up.
struct Specs<'a> {
    http: ByName<'a, HttpRouteSpec>,
    grpc: ByName<'a, GrpcRouteSpec>,
    tls: ByName<'a, StreamRouteSpec>,
    tcp: ByName<'a, StreamRouteSpec>,
    services: ByName<'a, Service>,
    endpoints: HashMap<(&'a str, &'a str), Vec<&'a EndpointSlice>>,
}

impl<'a> Specs<'a> {
    fn of(c: &'a Cluster) -> Self {
        fn by_name<S>(all: &[Object<S>]) -> ByName<'_, S> {
            all.iter()
                .map(|o| ((o.meta.namespace.as_str(), o.meta.name.as_str()), &o.spec))
                .collect()
        }
        let mut endpoints: HashMap<_, Vec<_>> = HashMap::new();
        for e in &c.endpoints {
            let of = (e.namespace.as_str(), e.service.as_str());
            endpoints.entry(of).or_default().push(e);
        }
        Self {
            endpoints,
            services: (c.services.iter())
                .map(|s| ((s.namespace.as_str(), s.name.as_str()), s))
                .collect(),
            http: by_name(&c.http_routes),
            grpc: by_name(&c.grpc_routes),
            tls: by_name(&c.tls_routes),
            tcp: by_name(&c.tcp_routes),
        }
    }

    /// The parents and host names a route asks for.
    fn asks(
        &self,
        kind: RouteKind,
        ns: &str,
        name: &str,
    ) -> Option<(&'a [ParentRef], &'a [String])> {
        let of = (ns, name);
        match kind {
            RouteKind::Http => (self.http.get(&of)).map(|r| (&*r.parent_refs, &*r.hostnames)),
            RouteKind::Grpc => (self.grpc.get(&of)).map(|r| (&*r.parent_refs, &*r.hostnames)),
            RouteKind::Tls => (self.tls.get(&of)).map(|r| (&*r.parent_refs, &*r.hostnames)),
            // (These have places only.)
            RouteKind::Tcp | RouteKind::Ingress => None,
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
    /// certificate for it asks for now, whether it is there or not; or the
    /// first that is waited for.
    kept_certs: BTreeMap<String, Key>,
    certs: Vec<gc::Certificate>,
    cert_names: BTreeMap<String, Key>,
    cert_by_secret: BTreeMap<Key, usize>,
    cert_hosts: BTreeMap<String, Rc<Key>>,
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
    /// The same for names of [`Serving::unsure`](crate::model::Serving).
    perhaps: Owners,
    /// The same for places without a host name: a whole port, or a match
    /// on it. They have a route each, not a namespace.
    places: BTreeSet<String>,
    /// These names and places by route.
    kept: BTreeMap<(&'static str, String, String), BTreeSet<String>>,
    /// Of the reserved names those a listener of a Gateway has, with the
    /// ports their namespace has them on: on others the listener comes first.
    only: BTreeMap<String, OnPorts>,
    /// The ports the route or Ingress that is placed now has its host names
    /// on.
    now_on: BTreeMap<String, OnPorts>,
    /// (listener, host, path, exact, headers): first route wins.
    match_keys: BTreeSet<MatchKey>,
    /// (listener, server name or "") of TCP routes.
    tcp_taken: BTreeSet<(String, String)>,
    policies: BTreeMap<Key, Used>,
    tables: Tables,
    room: Room,
    /// Ports listened on for Ingresses alone.
    ingress_ports: BTreeSet<u16>,
    /// The Secrets that `tls` of a namespace's Ingresses have for a host as
    /// it is written there, the oldest Ingress first.
    ingress_tls: BTreeMap<(&'a str, String), Vec<Option<&'a str>>>,
    /// The listeners of Gateways by host name ("" for those without).
    listeners_of: BTreeMap<String, Vec<(usize, usize)>>,
    /// Those a wildcard covers, by their names without the first label.
    listeners_below: BTreeMap<String, BTreeSet<String>>,
    /// Hosts of a namespace whose closed places had no room: nothing of the
    /// namespace is served there. With the route or Ingress it is for.
    shut: BTreeMap<(String, String), usize>,
    /// The first of its namespace to keep a host name.
    kept_by: BTreeMap<String, usize>,
    /// Hosts a namespace asks for that are another's, with what asks.
    denied: BTreeMap<(String, String), usize>,
    /// What asks for a wildcard that is over somebody else's name, and on
    /// which of `denied_ports`, a bit each.
    denied_wild: BTreeMap<usize, u64>,
    denied_ports: Vec<u16>,
    /// The wildcards that are denied, with a namespace that asks for them.
    denied_names: BTreeMap<String, String>,
    /// The other names that lost their routes ([`Translator::tidy`]).
    nameless: BTreeSet<(String, String)>,
    /// The routes and Ingresses in the order they are placed in.
    ranks: Vec<(RouteKind, &'a Meta)>,
    /// Those with a place for every host, and their namespaces.
    wide: BTreeMap<usize, Rc<str>>,
    /// Answers of [`Translator::taken_from`] by host, namespace, port and
    /// whether it is for a route of a listener.
    listeners_say: RefCell<BTreeMap<Wanted, Says>>,
    /// What those for the names below a wildcard say.
    below_say: RefCell<BTreeMap<Wanted, Rc<Below>>>,
    status: Status,
}

/// Secrets that a host name may choose from: `tls` of an Ingress, and of all
/// of its namespace.
const CHOICES: usize = 8;

/// Adds one that is not there yet; `None` is a `tls` without a Secret.
fn choose<'a>(all: &mut Vec<Option<&'a str>>, secret: Option<&'a str>) {
    if all.len() < CHOICES && !all.contains(&secret) {
        all.push(secret);
    }
}

/// What there is only so much of. A document over its bounds would be refused
/// whole, with everybody's changes, and the process has its memory.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct Filled {
    routes: usize,
    upstreams: usize,
    tcp_routes: usize,
    /// Hosts of routes, for each listener ([`gc::bounds::MAX_PLACES`]).
    places: usize,
    /// The tables of path expressions, in bytes, and the steps to make them.
    tables: usize,
    steps: usize,
    /// About all of it, in bytes.
    memory: usize,
}

/// The part of each that one namespace may fill: half of what hosts take, as
/// one may well have the domains of all customers.
const SHARES: [usize; 7] = [4, 4, 4, 2, MAX_TABLES / NAMESPACE_TABLES, 4, 2];

/// What is counted one by one in [`Filled::list`], and where the others are.
const COUNTED: [&str; 4] = [
    "routes",
    "upstreams",
    "TCP and TLS routes",
    "hosts of routes",
];
const TABLES: usize = 4;
const STEPS: usize = 5;
const MEMORY: usize = 6;

/// What a namespace may fill for closed places beyond its share: an eighth
/// more, so that they have room when there is none left for the rest.
fn share_of(max: usize, share: usize, closing: bool) -> usize {
    max / share + if closing { max / share / 8 } else { 0 }
}

impl Filled {
    fn list(self) -> [usize; 7] {
        [
            self.routes,
            self.upstreams,
            self.tcp_routes,
            self.places,
            self.tables,
            self.steps,
            self.memory,
        ]
    }

    fn with(self, o: Self, f: impl Fn(usize, usize) -> usize) -> Self {
        Self {
            routes: f(self.routes, o.routes),
            upstreams: f(self.upstreams, o.upstreams),
            tcp_routes: f(self.tcp_routes, o.tcp_routes),
            places: f(self.places, o.places),
            tables: f(self.tables, o.tables),
            steps: f(self.steps, o.steps),
            memory: f(self.memory, o.memory),
        }
    }

    fn plus(self, o: Self) -> Self {
        self.with(o, usize::saturating_add)
    }

    /// What is left without `o`, if anything.
    fn minus(self, o: Self) -> Self {
        self.with(o, usize::saturating_sub)
    }

    /// The first of which there is more than in `most`.
    fn over(self, most: Self) -> Option<usize> {
        let all = self.list().into_iter().zip(most.list());
        all.map(|(n, most)| n > most).position(|over| over)
    }

    /// The largest part of `most` it has of anything, in millionths.
    fn part(self, most: Self) -> u128 {
        let all = self.list().into_iter().zip(most.list());
        all.map(|(n, most)| n as u128 * 1_000_000 / most.max(1) as u128)
            .max()
            .unwrap_or(0)
    }

    fn route(r: &gc::Route) -> Self {
        Self {
            routes: 1,
            places: r.hosts.len(),
            memory: ROUTE + PLACE * r.hosts.len() + TEXT * weight(r),
            ..Self::default()
        }
    }

    fn upstream(u: &gc::Upstream) -> Self {
        let ca = u.tls.as_ref().and_then(|t| t.ca.as_ref());
        Self {
            upstreams: 1,
            memory: UPSTREAM + PLACE * u.targets.len() + TEXT * ca.map_or(0, String::len),
            ..Self::default()
        }
    }

    fn tcp_route(r: &gc::TcpRoute) -> Self {
        let places = r.sni.len().max(1);
        Self {
            tcp_routes: 1,
            places,
            memory: ROUTE + PLACE * places,
            ..Self::default()
        }
    }
}

/// How long the texts of a route are: each has its own copy of an address
/// list.
fn weight(r: &gc::Route) -> usize {
    let m = &r.middlewares;
    let text = |s: &String| s.len() + 40;
    let lists = [&m.ip_allowlist, &m.ip_denylist, &r.methods];
    let cors = (m.cors.iter()).flat_map(|c| {
        [
            &c.allow_origins,
            &c.allow_methods,
            &c.allow_headers,
            &c.expose_headers,
        ]
    });
    let maps = [&m.request_headers, &m.response_headers];
    let conditions = (r.headers.iter())
        .map(|h| text(&h.name) + text(&h.value) + h.regex.as_ref().map_or(0, text))
        .chain(r.query.iter().map(|q| text(&q.name) + text(&q.value)));
    (lists.into_iter().chain(cors).flatten().map(text))
        .chain((maps.into_iter().flatten()).map(|(name, value)| text(name) + text(value)))
        .chain(conditions)
        .chain(r.hosts.iter().map(String::len))
        .sum::<usize>()
        + r.path_prefix.len()
        + r.path_regex.as_ref().map_or(0, String::len)
}

/// A host, who asks for it, on which port, whether through the listener itself
/// ([`Translator::taken_from`]), and whose Gateways are asked if not all.
type Wanted = (String, String, u16, bool, Option<String>);

/// Host names of a namespace, and what it takes to keep them for it, or to
/// shut them: their part of routes with as many hosts as may be.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct Names {
    count: usize,
    text: usize,
}

impl Names {
    fn one(host: &str) -> Self {
        Self {
            count: 1,
            text: host.len(),
        }
    }

    fn plus(self, o: Self) -> Self {
        Self {
            count: self.count + o.count,
            text: self.text + o.text,
        }
    }

    fn minus(self, o: Self) -> Self {
        Self {
            count: self.count.saturating_sub(o.count),
            text: self.text.saturating_sub(o.text),
        }
    }

    fn filled(self) -> Filled {
        self.on(1)
    }

    /// The same on several listeners.
    fn on(self, listeners: usize) -> Filled {
        let routes = self.count.div_ceil(gc::bounds::MAX_HOSTS_PER_ROUTE);
        let places = self.count.saturating_mul(listeners);
        Filled {
            routes,
            places,
            memory: routes * ROUTE + places.saturating_mul(NAME) + TEXT * self.text,
            ..Filled::default()
        }
    }
}

/// A route or Ingress, to find out what it asks for.
struct Asker<'a> {
    kind: RouteKind,
    meta: &'a Meta,
    parents: &'a [ParentRef],
    hostnames: &'a [String],
    ingress: Option<(&'a Ingress, &'a Object<IngressClassSpec>)>,
}

/// Whether a namespace may have a host name on a port, for the listeners of
/// Gateways.
#[derive(Clone)]
enum Says {
    /// None has the name.
    Nothing,
    /// The Gateways of these namespaces let it.
    Yes(BTreeSet<String>),
    /// Why not.
    No(String),
}

/// What the listeners for the names below a wildcard say to a namespace.
#[derive(Default)]
struct Below {
    /// Why it may not have the wildcard: one of the names is not for it.
    no: Option<String>,
    /// The namespaces whose Gateways have one of the names, and those of them
    /// that let it have some.
    owners: BTreeSet<String>,
    lets: BTreeSet<String>,
    /// Those that have one on this very port and let it have that, and those
    /// that keep one from it there.
    here: BTreeSet<String>,
    keeps: BTreeSet<String>,
    /// One of the names is on other ports only: here the listener for all
    /// other names, if there is one, speaks for it.
    open: bool,
}

/// The ports a route or Ingress asks for its host names on.
enum AskedOn<'a> {
    /// What its `tls` has ([`tls_names`]).
    Ingress(BTreeMap<String, Vec<Option<&'a str>>>),
    Route(BTreeMap<String, BTreeSet<u16>>),
}

/// What a route or Ingress asks for.
struct Ask {
    ns: Rc<str>,
    /// Host names it is the first of its namespace to ask for: those that
    /// are served already, and the others.
    kept: Names,
    new: Names,
    /// Those of the kept that its routes have.
    placed: Names,
    /// What its routes take, or those that close its places.
    routes: Option<Filled>,
}

/// How much of the document and of the memory each namespace fills.
///
/// What each route or Ingress needs is found out in a first round, oldest
/// first. If all of it fits, that is the translation. If not, the second has
/// room for those [`Room::shared_out`] chose and what is refused has to do
/// with what they leave.
struct Room {
    /// All there is, and the part of it that is shared out: a sixteenth is
    /// for what was not foreseen.
    all: Filled,
    most: Filled,
    total: Filled,
    by_namespace: BTreeMap<String, Filled>,
    /// The number of the route or Ingress that is placed now.
    now: usize,
    asks: BTreeMap<usize, Ask>,
    /// Host names that only listeners of a namespace's Gateways have.
    held: BTreeMap<String, Names>,
    /// What there is not enough of for all.
    short: Option<usize>,
    /// In the second round what each of those chosen may take, and what is
    /// left for the others.
    chosen: Option<(BTreeMap<usize, Filled>, Filled)>,
}

impl Room {
    fn new(memory: u64, objects: usize) -> Self {
        let all = Filled {
            routes: gc::bounds::MAX_ROUTES,
            upstreams: gc::bounds::MAX_UPSTREAMS,
            tcp_routes: gc::bounds::MAX_TCP_ROUTES,
            places: gc::bounds::MAX_PLACES,
            tables: MAX_TABLES,
            steps: gc::path_regex::MAX_STEPS,
            memory: room_in(memory, objects),
        };
        let most = Filled {
            routes: all.routes - all.routes / 16,
            places: all.places - all.places / 16,
            memory: all.memory - all.memory / 16,
            ..all
        };
        Self {
            all,
            most,
            total: Filled::default(),
            by_namespace: BTreeMap::new(),
            now: 0,
            asks: BTreeMap::new(),
            held: BTreeMap::new(),
            short: None,
            chosen: None,
        }
    }

    /// Whether `new` of `ns` has room. `closing`: for places that answer an
    /// error ([`share_of`]).
    fn fits(&self, ns: &str, new: Filled, closing: bool) -> Result<(), String> {
        let own = (self.by_namespace.get(ns).copied().unwrap_or_default()).plus(new);
        let shares = self.all.list().into_iter().zip(SHARES);
        for (i, (n, (all, share))) in own.list().into_iter().zip(shares).enumerate() {
            let most = share_of(all, share, closing);
            if n > most {
                return Err(match i {
                    TABLES => over_namespace(ns),
                    STEPS => {
                        format!("the expressions of namespace '{ns}' take too long to prepare")
                    }
                    MEMORY => format!(
                        "the routes of namespace '{ns}' need more than {} MiB of the gateway's memory",
                        most >> 20
                    ),
                    _ => format!(
                        "namespace '{ns}' needs more than {most} gateway {}",
                        COUNTED[i]
                    ),
                });
            }
        }
        if let Some((chosen, left)) = &self.chosen {
            let may = chosen.get(&self.now).copied().unwrap_or_default();
            if new.minus(may).over(*left).is_some() {
                return Err(self.no_room());
            }
        }
        Ok(())
    }

    fn no_room(&self) -> String {
        let i = self.short.unwrap_or(MEMORY);
        let most = self.most.list()[i];
        let of = match i {
            TABLES => format!("{} MiB of expressions", most >> 20),
            STEPS => "the expressions, which would take too long to prepare".to_owned(),
            MEMORY => format!("{} MiB of routes in its memory", most >> 20),
            _ => format!("{most} {}", COUNTED[i]),
        };
        format!(
            "the gateway has no room for more than {of}: each namespace gets the same part, and what others leave"
        )
    }

    /// Whether there is room for `new`, too, in the first round. If not it
    /// is only counted from there on.
    fn stays(&self, new: Filled) -> bool {
        self.chosen.is_some()
            || self.short.is_none() && self.total.plus(new).over(self.most).is_none()
    }

    /// Takes the room for `new` of `ns`, all of it or none. While it was made
    /// it was `peak`.
    fn take(&mut self, ns: &str, new: Filled, peak: Filled, closing: bool) -> Result<(), String> {
        self.fits(ns, new, closing)?;
        self.total = self.total.plus(new);
        let own = self.by_namespace.entry(ns.to_owned()).or_default();
        *own = own.plus(new);
        match &mut self.chosen {
            Some((chosen, left)) => {
                let may = chosen.remove(&self.now).unwrap_or_default();
                *left = left.minus(new.minus(may)).plus(may.minus(new));
            }
            None => {
                let need = new.with(peak, usize::max);
                self.ask(self.now, &ns.into()).routes = Some(need);
                self.short = self.short.or(self.total.over(self.most));
            }
        }
        Ok(())
    }

    fn ask(&mut self, rank: usize, ns: &Rc<str>) -> &mut Ask {
        self.asks.entry(rank).or_insert_with(|| Ask {
            ns: ns.clone(),
            kept: Names::default(),
            new: Names::default(),
            placed: Names::default(),
            routes: None,
        })
    }

    /// The room for the second round. Whoever may create routes could else
    /// take the room of what others have served for long, with an old one
    /// that is changed, or with many. So it goes to the namespaces in equal
    /// parts, and what one does not need to the others: always next to the
    /// one that has the least with the next of its list.
    ///
    /// The host names come first there, those that are served already, and
    /// then each of its routes, the oldest first, with its other names. A
    /// name takes little, whether its route is served or not, and with it
    /// nobody else gets its visitors.
    fn shared_out(self) -> Self {
        enum Step {
            /// Names, and how many of them its routes have.
            Names(Names, Names),
            Routes(Filled),
        }
        /// For the names of listeners: these are no route's.
        const LISTENERS: usize = usize::MAX;
        #[derive(Default, Clone, Copy)]
        struct Has {
            names: Names,
            routes: Filled,
        }
        impl Has {
            fn all(self) -> Filled {
                self.names.filled().plus(self.routes)
            }
        }
        let mut queues: BTreeMap<&str, VecDeque<(usize, Step)>> = BTreeMap::new();
        for (ns, names) in &self.held {
            let queue = queues.entry(ns).or_default();
            queue.push_back((LISTENERS, Step::Names(*names, Names::default())));
        }
        for (n, ask) in self.asks.iter().filter(|(_, a)| a.kept.count > 0) {
            let queue = queues.entry(&ask.ns).or_default();
            queue.push_back((*n, Step::Names(ask.kept, ask.placed)));
        }
        for (n, ask) in &self.asks {
            let queue = queues.entry(&ask.ns).or_default();
            if ask.new.count > 0 {
                queue.push_back((*n, Step::Names(ask.new, ask.new)));
            }
            queue.extend(ask.routes.map(|r| (*n, Step::Routes(r))));
        }
        // The names that have room and that its routes have, by what asks for
        // them: with these they are there already.
        let mut named: BTreeMap<usize, Names> = BTreeMap::new();
        let then = |has: Has, named: &BTreeMap<usize, Names>, (n, step): &(usize, Step)| match step
        {
            Step::Names(names, _) => Has {
                names: has.names.plus(*names),
                ..has
            },
            Step::Routes(routes) => Has {
                names: has.names.minus(named.get(n).copied().unwrap_or_default()),
                routes: has.routes.plus(*routes),
            },
        };
        let mut has: BTreeMap<&str, Has> = BTreeMap::new();
        let mut next = BTreeSet::new();
        for (ns, queue) in &queues {
            let first = queue
                .front()
                .map(|f| (then(Has::default(), &named, f), f.0));
            next.extend(first.map(|(h, n)| (h.all().part(self.most), n, *ns)));
        }
        let (mut chosen, mut total) = (BTreeMap::new(), Filled::default());
        while let Some((_, n, ns)) = next.pop_first() {
            let Some(queue) = queues.get_mut(ns) else {
                continue;
            };
            let Some(first) = queue.pop_front() else {
                continue;
            };
            let has = has.entry(ns).or_default();
            let new = then(*has, &named, &first);
            let all = total.minus(has.all()).plus(new.all());
            if all.over(self.most).is_none() {
                (total, *has) = (all, new);
                match first.1 {
                    Step::Names(_, placed) => {
                        let of = named.entry(n).or_default();
                        *of = of.plus(placed);
                    }
                    Step::Routes(routes) => {
                        chosen.insert(n, routes);
                    }
                }
            }
            let first = queue.front().map(|f| (then(*has, &named, f), f.0));
            next.extend(first.map(|(h, n)| (h.all().part(self.most), n, ns)));
        }
        let left = self.most.minus(total);
        Self {
            total: Filled::default(),
            by_namespace: BTreeMap::new(),
            asks: BTreeMap::new(),
            held: BTreeMap::new(),
            chosen: Some((chosen, left)),
            ..self
        }
    }
}

/// The memory of the path expressions placed so far.
#[derive(Default)]
struct Tables {
    /// Steps spent for a namespace, whether its routes were taken or not.
    looked_at: BTreeMap<String, usize>,
    /// By expression.
    sizes: BTreeMap<String, Size>,
    /// Those of routes that were taken.
    placed: BTreeSet<String>,
}

impl Tables {
    /// Finds out the sizes of `rules`' expressions, and stops where they
    /// cannot fit any more: the namespace has `used` bytes already.
    fn look(&mut self, ns: &str, used: usize, rules: &[Rule], closing: bool) -> Result<(), String> {
        let most = share_of(NAMESPACE_TABLES, 1, closing);
        let looked_at = self.looked_at.entry(ns.to_owned()).or_default();
        let mut need = 0usize;
        for (i, r) in rules.iter().enumerate() {
            let expressions = r.matches.iter().flat_map(|m| {
                let of_headers = m.headers.iter().filter_map(|h| h.regex.as_deref());
                let found = m.regex.as_deref().into_iter().chain(of_headers);
                found.map(Expression::Found)
            });
            for x in expressions.chain(Expression::of(r.rewrite.as_ref())) {
                let size = match self.sizes.get(&*x.name()) {
                    Some(s) => *s,
                    None if *looked_at > share_of(LOOKED_AT, 1, closing) => {
                        return Err(format!(
                            "namespace '{ns}' has too many expressions that are refused or do not fit: this route's are not looked at"
                        ));
                    }
                    None => {
                        let size = x.size();
                        *looked_at += size.as_ref().map_or(REFUSED, |s| s.steps);
                        let size = size
                            .map_err(|e| format!("rules[{i}]: expression {:?}: {e}", x.text()))?;
                        self.sizes.insert(x.name().into_owned(), size);
                        size
                    }
                };
                need = need.saturating_add(size.memory);
                if used.saturating_add(need) > most {
                    return Err(over_namespace(ns));
                }
            }
        }
        Ok(())
    }

    /// What a route's expressions need. Those that nothing has yet go to
    /// `new`: they take steps.
    fn of(&mut self, r: &gc::Route, new: &mut BTreeSet<String>) -> Result<Filled, String> {
        let mut need = Filled::default();
        let of_headers = r.headers.iter().filter_map(|h| h.regex.as_deref());
        let found = r.path_regex.as_deref().into_iter().chain(of_headers);
        let rewrite = match &r.action {
            gc::RouteAction::Forward { rewrite, .. } => rewrite.as_ref(),
            _ => None,
        };
        for x in (found.map(Expression::Found)).chain(Expression::of(rewrite)) {
            let x_name = x.name().into_owned();
            let size = match self.sizes.get(&x_name) {
                Some(s) => *s,
                None => {
                    let s = x.size()?;
                    self.sizes.insert(x_name.clone(), s);
                    s
                }
            };
            need.tables = need.tables.saturating_add(size.memory);
            if !self.placed.contains(&x_name) && new.insert(x_name) {
                need.steps = need.steps.saturating_add(size.steps);
            }
        }
        need.memory = need.tables;
        Ok(need)
    }
}

/// An expression of a rule or route.
enum Expression<'a> {
    /// Looked for in a path or a header.
    Found(&'a str),
    /// What it is found as is replaced with the second.
    Replaced(&'a str, &'a str),
}

impl<'a> Expression<'a> {
    fn of(rewrite: Option<&'a gc::PathRewrite>) -> Option<Self> {
        match rewrite {
            Some(gc::PathRewrite::ReplaceRegex { regex, with }) => {
                Some(Self::Replaced(regex, with))
            }
            _ => None,
        }
    }

    fn text(&self) -> &'a str {
        match self {
            Self::Found(x) | Self::Replaced(x, _) => x,
        }
    }

    /// What it is remembered by: no expression has a line break.
    fn name(&self) -> Cow<'a, str> {
        match self {
            Self::Found(x) => Cow::Borrowed(x),
            Self::Replaced(x, with) => Cow::Owned(format!("{x}\n{with}")),
        }
    }

    fn size(&self) -> Result<Size, String> {
        match self {
            Self::Found(x) => PathRegex::value_size(x),
            Self::Replaced(x, with) => Replacement::check(x, with).map_err(|(_, why)| why),
        }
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
    fn new(c: &'a Cluster, o: &'a Options, left_out: &'a LeftOut, room: Room) -> Self {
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
            perhaps: Owners::default(),
            places: BTreeSet::new(),
            kept: BTreeMap::new(),
            only: BTreeMap::new(),
            now_on: BTreeMap::new(),
            match_keys: BTreeSet::new(),
            tcp_taken: BTreeSet::new(),
            policies: BTreeMap::new(),
            tables: Tables::default(),
            room,
            ingress_ports: BTreeSet::new(),
            ingress_tls: BTreeMap::new(),
            listeners_of: BTreeMap::new(),
            listeners_below: BTreeMap::new(),
            shut: BTreeMap::new(),
            kept_by: BTreeMap::new(),
            denied: BTreeMap::new(),
            denied_wild: BTreeMap::new(),
            denied_ports: Vec::new(),
            denied_names: BTreeMap::new(),
            nameless: BTreeSet::new(),
            ranks: Vec::new(),
            wide: BTreeMap::new(),
            listeners_say: RefCell::default(),
            below_say: RefCell::default(),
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
        // come first, and last those that wait for their first one.
        let mut certs: Vec<_> = (holders.iter())
            .filter_map(|(_, key, _, l)| {
                let host = l.hostname.clone().unwrap_or_default();
                let asks = secret_of(&key.0, l)?;
                let rank = match last_secret(self.c, key, l) {
                    Some(last) => u8::from(last != asks),
                    None if host.is_empty() => return None,
                    None => 2,
                };
                Some((rank, host, asks))
            })
            .collect();
        certs.sort_by_key(|c| c.0);
        for (_, host, secret) in certs {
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
        self.keep_ingress_ports();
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
                let new = |at: &mut Self| {
                    let mut gl = at.listener(g, l);
                    if gl.holds && !gl.programmed {
                        at.keep(&key, l, &mut gl);
                    }
                    gl
                };
                let mut gl = (held.remove(&(gw.key.clone(), i))).unwrap_or_else(|| new(self));
                if !names.insert(l.name.clone()) {
                    (gl.programmed, gl.holds) = (false, false);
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

    /// Keeps what a listener had, for when it can be served again, or what it
    /// asks for while it waits for its first Secret.
    fn keep(&mut self, gateway: &Key, l: &Listener, gl: &mut GwListener) {
        let host = gl.hostname.clone().unwrap_or_default();
        let taken = self.port_conflict(gl.port, gl.kind, &host);
        if kind_of(l).is_none() || taken.is_some() {
            return;
        }
        // Of its certificate the last Secret, unless the name has another's:
        // then it waits for that one to go.
        let asks = secret_of(&gateway.0, l);
        let last = last_secret(self.c, gateway, l);
        if let (None, Some(asks), false) = (&last, &asks, host.is_empty()) {
            let first = self.kept_certs.entry(host.clone());
            first.or_insert_with(|| asks.clone());
        }
        let secret = last.filter(|_| self.kept_certs.get(&host) == asks.as_ref());
        let of_port = self.kept_ports.entry(gl.port);
        let of_port = of_port.or_insert_with(|| (gl.kind, BTreeSet::new()));
        of_port.1.insert(host);
        gl.holds = true;
        gl.had = said(self.c, gateway, l).is_some_and(|had| had != FIRST);
        let claim = match gl.had {
            true => self.claim(with(l, secret), false),
            false => self.claim(serves(l) + FIRST, false),
        };
        gl.status.conditions.push(claim);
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

    /// Whether the gateway can listen on `port`, as it may do already.
    fn port_free(&mut self, port: u16) -> Result<(), String> {
        if self.o.reserved_ports.contains(&port) {
            return Err(format!("port {port} is used by the gateway itself"));
        }
        // One it cannot listen on has a place too: each is one more attempt.
        let used = |p: &u16| self.dp_listeners.contains_key(p) || self.no_listeners.contains(p);
        let kept = self.kept_ports.keys().filter(|p| !used(p)).count();
        let ports = self.dp_listeners.len() + self.no_listeners.len() + kept;
        let known = used(&port) || self.kept_ports.contains_key(&port);
        if !known && ports >= MAX_PORTS {
            return Err(format!("the gateway serves at most {MAX_PORTS} ports"));
        }
        if self.left_out.ports.contains(&port) {
            self.no_listeners.insert(port);
            return Err(format!(
                "the gateway cannot listen on port {port}: something else has it, or it may not"
            ));
        }
        Ok(())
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
        if let Err(why) = self.port_free(port) {
            refuse(&mut gl, "PortUnavailable", why);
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
        gl.holds = true;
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
                let now = self.cert_hosts.get(h).map(|k| &**k);
                if now.or(self.kept_certs.get(h)).is_some_and(|k| *k != key) {
                    return Err((
                        "InvalidCertificateRef",
                        format!(
                            "host '{h}' already has the certificate of another listener, or waits for it"
                        ),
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
                self.cert_hosts.insert(h.to_owned(), Rc::new(key.clone()));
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
            let of: [Rc<str>; 2] = [ns.into(), g.key.0.as_str().into()];
            let secret = Rc::new(secret.clone());
            for h in hosts.iter().filter(|h| built.hosts.contains(*h)) {
                let s = self.secured.entry(h.clone()).or_default();
                s.add([&of[0], &of[1]], rank, &secret);
            }
        }
    }

    /// Whether the certificate with `key`, in the document for `host`, is
    /// one the visitors of `s` may see: that of a listener they arrive at,
    /// or one from the same namespaces.
    fn own(&self, s: &Secured, host: &str, key: &Key) -> bool {
        let givers = self.cert_givers.get(host);
        s.certs.iter().any(|(_, k)| **k == *key)
            || givers.is_some_and(|g| s.of.iter().any(|ns| g.contains(&**ns)))
    }

    /// The gateway picks a certificate by name alone, for all ports: a
    /// listener with a closer host name, whosever it is, would have its
    /// certificate shown to the visitors of others. Each host name with a
    /// route gets that of its own listener. Returns what the document had
    /// to be told for it; the certificates must be valid for these names.
    fn own_certificates(&mut self) -> BTreeMap<Key, Vec<String>> {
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
                if strange.get(h).map(|k| &**k) != l.secret.as_ref() {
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
        let mut told: BTreeMap<Key, Vec<String>> = BTreeMap::new();
        // Wildcards come first, what they show counts for the names below.
        for (h, s) in &secured {
            let wild = wildcard_of(h).unwrap_or_default();
            let now = [h, &wild]
                .into_iter()
                .find_map(|h| Some((h.as_str(), &**self.cert_hosts.get(h)?)))
                .or_else(|| Some(("", self.default_cert.as_ref()?)));
            if now.is_some_and(|(of, key)| self.own(s, of, key)) {
                continue;
            }
            // One that is not valid for the name helps nobody.
            let out = &self.left_out.hosts;
            let fits = |k: &&(u8, Rc<Key>)| {
                out.is_empty() || !out.contains(&(Key::clone(&k.1), h.clone()))
            };
            let Some((_, key)) = s.certs.iter().find(fits) else {
                continue;
            };
            let mut i = self.cert_by_secret[&**key];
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
                self.cert_names.insert(more.name.clone(), Key::clone(key));
                i = self.certs.len();
                self.certs.push(more);
                self.cert_by_secret.insert(Key::clone(key), i);
            }
            self.certs[i].hosts.push(h.clone());
            self.cert_hosts.insert(h.clone(), key.clone());
            match told.get_mut(&**key) {
                Some(hosts) => hosts.push(h.clone()),
                None => drop(told.insert(Key::clone(key), vec![h.clone()])),
            }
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
        let mut ingresses = BTreeMap::new();
        let mut ours: Vec<_> = our_ingresses(c, &self.o.controller_name).collect();
        ours.sort_by_key(|(i, _)| age(&i.meta));
        for (gi, g) in self.gateways.iter().enumerate() {
            for (li, l) in g.listeners.iter().enumerate() {
                let name = l.hostname.clone().unwrap_or_default();
                if let Some((first, parent)) = name.split_once('.')
                    && first != "*"
                {
                    let below = self.listeners_below.entry(parent.to_owned());
                    below.or_default().insert(name.clone());
                }
                self.listeners_of.entry(name).or_default().push((gi, li));
            }
        }
        for (i, class) in ours {
            let ns = i.meta.namespace.as_str();
            for (host, secrets) in tls_names(i) {
                let of_host = self.ingress_tls.entry((ns, host)).or_default();
                secrets.into_iter().for_each(|s| choose(of_host, s));
            }
            all.push((RouteKind::Ingress, &i.meta, &[], &[]));
            ingresses.insert((&i.meta.namespace, &i.meta.name), (i, class));
        }
        // Oldest first: it wins host names and identical matches.
        all.sort_by(|a, b| age(a.1).cmp(&age(b.1)).then(a.0.cmp(&b.0)));
        // But not the host names routes of another namespace have already,
        // served or not for the moment.
        for (rank, (kind, meta, parents, hostnames)) in all.iter().enumerate() {
            self.ranks.push((*kind, *meta));
            let of = (kind.kind(), meta.namespace.clone(), meta.name.clone());
            if let Some(had) = c.serving.routes.get(&of) {
                let ingress = ingresses.get(&(&meta.namespace, &meta.name));
                let ask = self.ask_of(*kind, meta, parents, hostnames, ingress.copied());
                let places = had.iter().any(|h| h.starts_with("*:"));
                let asked = self.asks(&ask, had, places);
                let still = had.iter().filter(|h| asked.contains(host_in(h)));
                self.reserve(rank, &ask, still.map(String::as_str));
            }
        }
        // What one had that is gone, or does not ask for it any more, is for
        // the others of its namespace: a new name, or a host that moves to
        // another Ingress, is one change.
        let left = self.left_behind();
        if !left.is_empty() {
            for (rank, (kind, meta, parents, hostnames)) in all.iter().enumerate() {
                if let Some(had) = left.get(meta.namespace.as_str()) {
                    let ingress = ingresses.get(&(&meta.namespace, &meta.name));
                    let ask = self.ask_of(*kind, meta, parents, hostnames, ingress.copied());
                    let places = had.range(("*:", "")..("*;", "")).next().is_some();
                    let asked = self.asks(&ask, &[], places);
                    // (By what it asks for: there may be many of both.)
                    let now = asked.iter().flat_map(|h| {
                        let from = had.range((h.as_str(), "")..);
                        from.take_while(move |(of, _)| of == h).map(|(_, e)| *e)
                    });
                    self.reserve(rank, &ask, now);
                }
            }
        }
        // An Ingress of a namespace nobody could write down in full may have
        // had what it asks for, one of the others had not.
        let mut perhaps = Owners::default();
        for (kind, meta, ..) in &all {
            let ns = meta.namespace.as_str();
            if *kind != RouteKind::Ingress || !c.serving.unsure.contains(ns) {
                continue;
            }
            let Some((i, _)) = ingresses.get(&(&meta.namespace, &meta.name)) else {
                continue;
            };
            for h in ingress::names(i) {
                if gc::check_host_pattern(&h).is_ok()
                    && self.owner_conflict(&h, ns).is_none()
                    && perhaps.against(&h, ns).is_none()
                {
                    perhaps.insert(h, &ns.into());
                }
            }
        }
        self.perhaps = perhaps;
        for (rank, (kind, meta, parents, hostnames)) in all.into_iter().enumerate() {
            self.room.now = rank;
            if kind != RouteKind::Ingress {
                self.route(kind, rank, meta, parents, hostnames);
            } else if let Some((i, class)) = ingresses.remove(&(&meta.namespace, &meta.name)) {
                // Not before: all of them read take much memory.
                let read = self.read_ingress(i, class);
                self.ingress(rank, i, read);
            }
        }
        // The names of those that are not served need room, too.
        for (name, ns) in self.held_by_listeners() {
            let of = self.room.held.entry(ns).or_default();
            *of = of.plus(Names::one(&name));
        }
        let mut names = self.room.held.clone();
        let shut = self.shut.keys().map(|(ns, h)| (ns.as_str(), h.as_str()));
        for (ns, h) in self.waiting_names().chain(shut.filter(|(_, h)| *h != ANY)) {
            let of = names.entry(ns.to_owned()).or_default();
            *of = of.plus(Names::one(h));
        }
        let names = names.values().map(|n| n.filled());
        let all = names.fold(self.room.total, Filled::plus);
        self.room.short = self.room.short.or(all.over(self.room.most));
    }

    fn ask_of(
        &self,
        kind: RouteKind,
        meta: &'a Meta,
        parents: &'a [ParentRef],
        hostnames: &'a [String],
        ingress: Option<(&'a Ingress, &'a Object<IngressClassSpec>)>,
    ) -> Asker<'a> {
        Asker {
            kind,
            meta,
            parents,
            hostnames,
            ingress: ingress.filter(|_| kind == RouteKind::Ingress),
        }
    }

    /// The host names a route or Ingress asks for and, where they matter, the
    /// `places`. One that cannot be read keeps those it `had`.
    fn asks(&self, ask: &Asker, had: &[String], places: bool) -> BTreeSet<String> {
        if let Some((i, class)) = ask.ingress {
            return ingress_asks(i, &self.read_ingress(i, class), had);
        }
        let ns = ask.meta.namespace.as_str();
        let mut asked = self.asked(ask.kind, ns, ask.parents, ask.hostnames);
        if places {
            let had = had.iter().map(String::as_str);
            asked.extend(self.asked_matches(ask.kind, (ns, &ask.meta.name), &asked, had));
        }
        asked
    }

    /// Keeps for a route or Ingress what its namespace had, and it asks for.
    fn reserve<'h>(&mut self, rank: usize, ask: &Asker, had: impl Iterator<Item = &'h str>) {
        let ns = ask.meta.namespace.as_str();
        let owner: Rc<str> = ns.into();
        let mut kept = BTreeSet::new();
        let mut on = None;
        for entry in had {
            let h = host_in(entry);
            if h.starts_with("*:") {
                if self.places.insert(h.to_owned()) {
                    kept.insert(h.to_owned());
                }
                continue;
            }
            // Whoever may write a status can say `*.com` there.
            if self.owner_conflict(h, ns).is_some() || gc::check_host_pattern(h).is_err() {
                continue;
            }
            let mut had = ports_in(entry);
            if self.is_named(h) {
                let on = on.get_or_insert_with(|| self.asked_on(ask));
                let asked = self.ports_asked(on, ns, h);
                let attached = ask.ingress.is_none();
                had.retain(|p, by| asked.contains(p) && self.stands(h, ns, *p, attached, by));
                let may = |p: &u16| {
                    let says = || self.listener_says(h, ns, *p, attached, None);
                    had.contains_key(p) || !matches!(says(), Says::No(_))
                };
                // Not kept from the listener's owner by who may not have it.
                if !asked.iter().any(may) {
                    continue;
                }
                add_ports(self.only.entry(h.to_owned()).or_default(), &had);
            }
            if !self.reserved.of.contains_key(h) {
                let of = &mut self.room.ask(rank, &owner).kept;
                *of = of.plus(Names::one(h));
                self.kept_by.insert(h.to_owned(), rank);
            }
            self.reserved.insert(h.to_owned(), &owner);
            kept.insert(with_ports(h, &had));
        }
        let meta = ask.meta;
        let of = (ask.kind.kind(), meta.namespace.clone(), meta.name.clone());
        self.kept.entry(of).or_default().extend(kept);
    }

    /// Where a route or Ingress asks for its host names.
    fn asked_on<'i>(&self, ask: &Asker<'i>) -> AskedOn<'i> {
        if let Some((i, _)) = ask.ingress {
            return AskedOn::Ingress(tls_names(i));
        }
        let ns = ask.meta.namespace.as_str();
        let mut out: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
        for (port, hosts) in self.asked_listeners(ask.kind, ns, ask.parents, ask.hostnames) {
            for h in hosts {
                out.entry(h).or_default().insert(port);
            }
        }
        AskedOn::Route(out)
    }

    /// The ports of `host` there.
    fn ports_asked(&self, on: &AskedOn, ns: &str, host: &str) -> BTreeSet<u16> {
        match on {
            AskedOn::Ingress(tls) => {
                // Also while the Secret is missing.
                let tls = self.ingress_certificate(ns, tls, host, &BTreeSet::new());
                [HTTP].into_iter().chain(tls.map(|_| HTTPS)).collect()
            }
            AskedOn::Route(ports) => ports.get(host).cloned().unwrap_or_default(),
        }
    }

    /// By namespace, what was had and is nobody's yet, by name: also a port
    /// of a host that others of the namespace have on another.
    fn left_behind(&self) -> BTreeMap<&'a str, BTreeSet<(&'a str, &'a str)>> {
        let mut left: BTreeMap<&str, BTreeSet<(&str, &str)>> = BTreeMap::new();
        for ((_, ns, _), had) in &self.c.serving.routes {
            for entry in had {
                let h = host_in(entry);
                let there = match self.reserved.of.contains_key(h) {
                    false => self.places.contains(h),
                    true => {
                        let only = self.only.get(h).filter(|_| self.is_reserved(h, ns));
                        only.is_none_or(|on| ports_in(entry).keys().all(|p| on.contains_key(p)))
                    }
                };
                if !there {
                    left.entry(ns).or_default().insert((h, entry));
                }
            }
        }
        left
    }

    /// Gives `host` to `ns`, whose route or Ingress is placed now.
    fn give(&mut self, host: String, ns: &Rc<str>) {
        let there = |o: &Owners| o.of.contains_key(&host);
        if !there(&self.reserved) && !there(&self.host_owner) {
            let of = &mut self.room.ask(self.room.now, ns).new;
            *of = of.plus(Names::one(&host));
        }
        if self.kept_by.get(&host) == Some(&self.room.now) {
            self.kept_by.remove(&host);
            let of = &mut self.room.ask(self.room.now, ns).placed;
            *of = of.plus(Names::one(&host));
        }
        self.host_owner.insert(host, ns);
    }

    /// Remembers that `host` is not `ns`'s, for what asks for it with `rank`
    /// on `port`.
    fn deny(&mut self, ns: &str, host: &str, rank: usize, port: u16) {
        if !host.starts_with("*.") {
            let of = (ns.to_owned(), host.to_owned());
            self.denied.entry(of).or_insert(rank);
            return;
        }
        if !self.denied_names.contains_key(host) {
            self.denied_names.insert(host.to_owned(), ns.to_owned());
        }
        let mut owners = [&self.host_owner, &self.reserved].into_iter();
        if !owners.any(|o| o.of.get(host).is_some_and(|of| **of != *ns)) {
            if !self.denied_ports.contains(&port) {
                self.denied_ports.push(port);
            }
            *self.denied_wild.entry(rank).or_default() |= self.denied_on(port);
        }
    }

    /// The bit of `port` in [`Translator::denied_wild`], if it has one. (There
    /// are 32 ports at most.)
    fn denied_on(&self, port: u16) -> u64 {
        let at = self.denied_ports.iter().position(|p| *p == port);
        at.map_or(0, |at| 1 << at.min(63))
    }

    /// A host stays with its namespace as long as any Ingress or route there
    /// asks for it, also one that serves nothing of it: another has the same
    /// paths, or it is closed. (`left_behind` sees to that while the
    /// controller runs; a route takes its status along when it is deleted.
    /// Not a host that none of them has: each has a place in the document
    /// from then on, and there may be no room for it.)
    fn share_hosts(&mut self) {
        let mut more: Vec<(RouteKind, Key, BTreeSet<String>)> = Vec::new();
        let of_ingresses = (self.status.ingresses.iter())
            .flat_map(|((ns, _), st)| st.has.iter().map(move |h| (ns.as_str(), h.as_str())));
        let of_routes = self.status.routes.iter().flat_map(|((_, ns, _), all)| {
            let said = all.iter().flat_map(|p| served_by(&p.conditions));
            said.flat_map(named_in).map(move |h| (ns.as_str(), h))
        });
        let had: HashSet<(&str, &str)> = (of_ingresses.chain(of_routes))
            .map(|(ns, entry)| (ns, host_in(entry)))
            .filter(|(_, h)| !h.starts_with("*:"))
            .collect();
        let shared = |names: &mut BTreeSet<String>, ns: &str| {
            names.retain(|h| had.contains(&(ns, h.as_str())));
            !names.is_empty()
        };
        for (i, _) in our_ingresses(self.c, &self.o.controller_name) {
            let of = (i.meta.namespace.clone(), i.meta.name.clone());
            let Some(st) = self.status.ingresses.get(&of) else {
                continue;
            };
            let mut names = ingress::names(i);
            st.has.iter().for_each(|h| _ = names.remove(host_in(h)));
            if shared(&mut names, &of.0) {
                more.push((RouteKind::Ingress, of, names));
            }
        }
        for ((kind, ns, name), parents) in &self.status.routes {
            let Some((of, hostnames)) = self.specs.asks(*kind, ns, name) else {
                continue;
            };
            let mut names = self.asked(*kind, ns, of, hostnames);
            let has = parents.iter().flat_map(|p| served_by(&p.conditions));
            (has.flat_map(named_in)).for_each(|h| _ = names.remove(host_in(h)));
            if shared(&mut names, ns) {
                more.push((*kind, (ns.clone(), name.clone()), names));
            }
        }
        if more.is_empty() {
            return;
        }
        // On the ports the others have them on.
        let mut ports: BTreeMap<(String, String), OnPorts> = (more.iter())
            .flat_map(|(_, (ns, _), names)| names.iter().map(move |h| (ns.clone(), h.clone())))
            .map(|of| (of, OnPorts::new()))
            .collect();
        let of_ingresses = (self.status.ingresses.iter())
            .flat_map(|((ns, _), st)| st.has.iter().map(move |h| (ns, h.as_str())));
        let of_routes = self.status.routes.iter().flat_map(|((_, ns, _), all)| {
            let said = all.iter().flat_map(|p| served_by(&p.conditions));
            said.flat_map(named_in).map(move |h| (ns, h))
        });
        for (ns, entry) in of_ingresses.chain(of_routes) {
            if let Some(all) = ports.get_mut(&(ns.clone(), host_in(entry).to_owned())) {
                add_ports(all, &ports_in(entry));
            }
        }
        for (kind, (ns, name), names) in more {
            let names = names.into_iter().map(|h| {
                let of = (ns.clone(), h);
                with_ports(&of.1, ports.get(&of).unwrap_or(&OnPorts::new()))
            });
            let names: Vec<String> = names.collect();
            if kind == RouteKind::Ingress {
                if let Some(st) = self.status.ingresses.get_mut(&(ns, name)) {
                    st.has.extend(names);
                }
                continue;
            }
            let of = self.status.routes.get_mut(&(kind, ns, name));
            let Some(first) = of.and_then(|parents| parents.first_mut()) else {
                continue;
            };
            let mut all = first.conditions.iter_mut();
            if let Some(c) = all.find(|c| c.kind == SERVES) {
                let there: Vec<String> = named_in(&c.message).map(str::to_owned).collect();
                c.message = host_list(there.iter().chain(&names));
            } else {
                let list = host_list(&names);
                first.conditions.push(cond(SERVES, false, "Kept", list));
            }
        }
    }

    /// What a route or Ingress has, as it is written down: its host names,
    /// each with its ports, then its places; whether `served` now, or `kept`
    /// for it.
    fn has(&mut self, served: BTreeSet<String>, kept: &BTreeSet<String>) -> Vec<String> {
        let mut now_on = std::mem::take(&mut self.now_on);
        let mut hosts: BTreeMap<&str, OnPorts> = BTreeMap::new();
        let mut places: BTreeSet<&str> = BTreeSet::new();
        for h in &served {
            if h.starts_with("*:") {
                places.insert(h);
            } else {
                hosts.insert(h, now_on.remove(h).unwrap_or_default());
            }
        }
        for entry in kept {
            let h = host_in(entry);
            if h.starts_with("*:") {
                places.insert(h);
            } else if !served.contains(h) || self.is_named(h) {
                add_ports(hosts.entry(h).or_default(), &ports_in(entry));
            }
        }
        let hosts = hosts.iter().map(|(h, ports)| with_ports(h, ports));
        hosts.chain(places.into_iter().map(str::to_owned)).collect()
    }

    fn is_reserved(&self, host: &str, ns: &str) -> bool {
        let of = self.reserved.of.get(host);
        of.is_some_and(|of| **of == *ns)
    }

    /// Whether a listener of a Gateway has `host`, a wildcard over it or, if
    /// it is one, a name below it.
    fn is_named(&self, host: &str) -> bool {
        let below = |parent: &str| self.listeners_below.contains_key(parent);
        let wild = wildcard_of(host);
        host.strip_prefix("*.").is_some_and(below)
            || self.listeners_of.contains_key(host)
            || wild.is_some_and(|w| self.listeners_of.contains_key(&w))
    }

    /// The hosts that are kept for routes which have none for them.
    fn waiting_names(&self) -> impl Iterator<Item = (&str, &str)> {
        let there = &self.host_owner.of;
        (self.reserved.of.iter())
            .filter(|(h, _)| !there.contains_key(*h))
            .map(|(h, ns)| (&**ns, h.as_str()))
    }

    fn read_ingress(&self, i: &Ingress, class: &Object<IngressClassSpec>) -> Result<Asked, String> {
        if class.spec.parameters.is_some() {
            return Err(format!(
                "the parameters of IngressClass '{}' are another controller's settings and are not known here",
                class.meta.name
            ));
        }
        let ns = i.meta.namespace.as_str();
        ingress::read(i, &|name| self.specs.services.get(&(ns, name)).copied())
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
        name: (&str, &str),
        asked: &BTreeSet<String>,
        had: impl Iterator<Item = &'h str>,
    ) -> BTreeSet<String> {
        let ports: Vec<&str> = (asked.iter())
            .filter_map(|p| p.strip_prefix("*:"))
            .collect();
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
            RouteKind::Tls | RouteKind::Tcp | RouteKind::Ingress => return BTreeSet::new(),
        };
        match rules {
            Some(Ok(rules)) => {
                let matches = rules.iter().flat_map(|r| &r.matches);
                matches
                    .flat_map(|m| ports.iter().map(|p| m.place(&format!("p{p}"))))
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
        for (port, hosts) in self.asked_listeners(kind, ns, parents, hostnames) {
            let hosts = hosts.into_iter();
            out.extend(hosts.map(|h| if h == "*" { format!("*:{port}") } else { h }));
        }
        out
    }

    /// The same by port.
    fn asked_listeners<'s>(
        &'s self,
        kind: RouteKind,
        ns: &'s str,
        parents: &'s [ParentRef],
        hostnames: &'s [String],
    ) -> impl Iterator<Item = (u16, Vec<String>)> + 's {
        let of = |p: &'s ParentRef| Some((p, &self.gateways[self.parent(p, ns)?]));
        let all = parents.iter().filter_map(of).flat_map(|(p, g)| {
            let listeners = g.listeners.iter().filter(move |l| names(p, l));
            listeners.map(move |l| (g, l))
        });
        all.filter_map(move |(g, l)| {
            // Not on a listener that was never served.
            if !(l.programmed || l.had)
                || !l.kinds.contains(&kind)
                || !self.namespace_allowed(&l.allowed_from, &g.key.0, ns)
            {
                return None;
            }
            Some((l.port, intersect(hostnames, l.hostname.as_deref())?))
        })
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
        let of = (kind.kind(), meta.namespace.clone(), meta.name.clone());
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
        let kept = self.kept.remove(&of).unwrap_or_default();
        // From here on `places` are those of other routes.
        self.places.retain(|p| !kept.contains(p));
        self.now_on.clear();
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
        let places = kept.iter().filter(|p| p.starts_with("*:"));
        (self.places).extend(places.filter(|p| !served.contains(*p)).cloned());
        let (now, reason) = match served.is_empty() {
            false => (true, "Served"),
            true => (false, "Kept"),
        };
        // (Host names first: there is room for all of them.)
        let list = host_list(&self.has(served, &kept));
        if let (Some(first), false) = (out.first_mut(), list.is_empty()) {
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
        // namespace owns or has a listener for. Claims are made only once
        // the route is built.
        let mut per_listener: Listeners = BTreeMap::new();
        for (gi, li, hosts) in attach {
            let g = &self.gateways[*gi];
            let l = &g.listeners[*li];
            let port = l.port;
            let entry = per_listener.entry(l.dp.clone()).or_default();
            entry.1.push((g.key.clone(), l.name.clone()));
            for h in hosts {
                let why = self.taken_from(h, &ns, port, true);
                if why.is_some() {
                    self.deny(&ns, h, rank, port);
                }
                match why {
                    None => {
                        entry.0.insert(h.clone());
                    }
                    Some(why) => built.notes.push(why),
                }
            }
        }
        for (listener, (hosts, _)) in &mut per_listener {
            let port = port_of(listener);
            hosts.retain(|h| match self.owner_conflict(h, &ns) {
                None => {
                    self.note(h, &ns, port, true);
                    true
                }
                Some(_) => {
                    self.deny(&ns, h, rank, port);
                    built
                        .notes
                        .push(format!("host '{h}' belongs to routes in another namespace"));
                    false
                }
            });
        }
        match kind {
            RouteKind::Http => {
                let Some(spec) = self.specs.http.get(&name).copied() else {
                    return Ok(built);
                };
                let done = http_rules(spec)
                    .and_then(|r| self.emit_http(&mut built, kind, &base, &ns, &per_listener, r));
                if let Err(why) = done {
                    let open = self.close(kind, &base, &ns, &per_listener, &|rough| {
                        closed_http(spec, rough)
                    });
                    return Err(if open { why + LEFT_OPEN } else { why });
                }
                self.secure(&ns, &built, attach);
            }
            RouteKind::Grpc => {
                let Some(spec) = self.specs.grpc.get(&name).copied() else {
                    return Ok(built);
                };
                let done = grpc_rules(spec)
                    .and_then(|r| self.emit_http(&mut built, kind, &base, &ns, &per_listener, r));
                if let Err(why) = done {
                    let open = self.close(kind, &base, &ns, &per_listener, &|rough| {
                        closed_grpc(spec, rough)
                    });
                    return Err(if open { why + LEFT_OPEN } else { why });
                }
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
                            tls: None,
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
                let of_routes = routes.iter().map(Filled::tcp_route);
                let new = of_routes.fold(Filled::upstream(&gc_upstream), Filled::plus);
                let stays = self.room.stays(new);
                self.room.take(&ns, new, new, false)?;
                let owner: Rc<str> = ns.as_str().into();
                for (dp, free, owners) in served {
                    for n in free {
                        if !n.is_empty() {
                            self.give(n.clone(), &owner);
                            built.hosts.insert(n.clone());
                        } else {
                            built.hosts.insert(port_place(dp));
                        }
                        self.tcp_taken.insert((dp.clone(), n));
                    }
                    built.listeners.extend(owners.iter().cloned());
                }
                if !stays {
                    return Ok(built);
                }
                self.tcp_routes.extend(routes);
                self.upstreams.push(*gc_upstream);
                built.attached += 1;
            }
            RouteKind::Ingress => unreachable!("Ingresses have no parents"),
        }
        Ok(built)
    }

    /// The namespace that keeps `ns` from claiming `host`: one that owns
    /// it, or owns a wildcard covering it (or a name the wildcard covers).
    fn owner_conflict(&self, host: &str, ns: &str) -> Option<&str> {
        if host == "*" {
            return None;
        }
        let all = [&self.host_owner, &self.reserved, &self.perhaps];
        all.into_iter().find_map(|o| o.against(host, ns))
    }

    fn emit_http(
        &mut self,
        built: &mut Built,
        kind: RouteKind,
        base: &str,
        ns: &str,
        per_listener: &Listeners,
        rules: Vec<Rule>,
    ) -> Result<(), String> {
        let closing = rules.iter().all(|r| r.closed);
        let used = self.room.by_namespace.get(ns).map_or(0, |f| f.tables);
        self.tables.look(ns, used, &rules, closing)?;
        // What it needs, and whether it is to stay: in the first round that
        // ends when there is no more room.
        let (mut new, mut stays) = (Filled::default(), true);
        // Resolve every rule's target first: an unsupported backend refuses
        // the whole route before anything is added.
        let mut targets = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            let mut problems = Problems::new();
            let grpc = kind == RouteKind::Grpc || r.extras.grpc;
            let mut t = if r.redirect.is_some() {
                Target::Respond(500)
            } else {
                let id = format!("{base}.r{i}");
                self.backends(&mut problems, kind, ns, &r.backends, &id, grpc)
            };
            let mut mirror = None;
            if let Target::Upstream(u) = &mut t {
                r.times.apply(&mut u.timeouts);
                r.extras.apply(u);
                if r.extras.tls && u.tls.is_none() {
                    let service = r.backends.first().map_or("", |b| &b.name);
                    problems.unsupported.push(format!(
                        "backend-protocol asks for TLS to Service '{service}' and no BackendTLSPolicy says how its certificate is checked: add one"
                    ));
                }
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
            // A Service that is not there may well come: not an error of
            // the gateway's, as the Gateway API has it.
            if kind == RouteKind::Ingress && matches!(t, Target::Respond(500)) {
                t = Target::Respond(503);
            }
            // Counted ahead: a few rules may have a great many targets.
            let mut needs = Filled::default();
            let copies = mirror.as_mut().map(|(_, to)| to);
            let mut ups: Vec<&mut Box<gc::Upstream>> = copies.into_iter().collect();
            if let Target::Upstream(u) = &mut t {
                ups.push(u);
            }
            needs = (ups.iter()).fold(needs, |n, u| n.plus(Filled::upstream(u)));
            new = new.plus(needs);
            self.room.fits(ns, new, closing)?;
            stays &= self.room.stays(new);
            if !stays {
                ups.into_iter().for_each(|u| u.targets = Vec::new());
            }
            targets.push((t, mirror, needs));
        }
        let peak = std::mem::take(&mut new);
        // Build everything first; commit only if every piece is valid, so a
        // refused route leaves nothing behind.
        let mut routes = Vec::new();
        let mut upstreams = Vec::new();
        let mut keys = BTreeSet::new();
        let mut nameless = BTreeSet::new();
        let mut hosts_used = BTreeSet::new();
        let mut listeners_used = BTreeSet::new();
        let mut attached = 0;
        let mut taken = false;
        let mut expressions = BTreeSet::new();
        for (i, (rule, (target, mirror, needs))) in rules.into_iter().zip(targets).enumerate() {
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
                ..rule.extras.middlewares.clone()
            };
            let limits = rule.extras.max_body.map(|max| gc::RouteLimits {
                max_request_body_bytes: Some(max),
                ..gc::RouteLimits::default()
            });
            // Where a rule only leads to HTTPS another may do so, too.
            let leads =
                kind == RouteKind::Ingress && matches!(rule.redirect, Some(Redirect::Https(_)));
            let mut used = false;
            for (j, m) in rule.matches.iter().enumerate() {
                for (dp, (hosts, owners)) in rule.at.as_ref().unwrap_or(per_listener) {
                    let mut kept = Vec::new();
                    for h in hosts {
                        let key = m.key(dp, h);
                        // Identical matches: the older route (or rule) wins,
                        // but not over one that is served.
                        if self.match_keys.contains(&key)
                            || keys.contains(&key)
                            || h == "*" && self.places.contains(&place(dp, &key))
                        {
                            taken |= !leads;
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
                    // An Ingress may have more hosts than one route takes.
                    for (n, some) in kept.chunks(gc::bounds::MAX_HOSTS_PER_ROUTE).enumerate() {
                        let mut id = vec![base.to_owned(), format!("r{i}"), format!("m{j}")];
                        id.push(dp.clone());
                        if n > 0 {
                            id.push(format!("h{n}"));
                        }
                        let id: Vec<&str> = id.iter().map(String::as_str).collect();
                        let route = gc::Route {
                            id: ident(&id),
                            tenant: ns.to_owned(),
                            listeners: vec![dp.clone()],
                            hosts: some.iter().map(|(_, h)| h.clone()).collect(),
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
                            limits: limits.clone(),
                        };
                        // Anything the gateway would refuse is refused here,
                        // so one route never blocks the others.
                        let ups = [upstream.as_deref(), mirror_upstream.as_deref()];
                        if stays {
                            alone(&route, &ups, &self.o.template)?;
                        }
                        let tables = self.tables.of(&route, &mut expressions)?;
                        new = new.plus(Filled::route(&route)).plus(tables);
                        self.room.fits(ns, new.plus(needs), closing)?;
                        stays &= self.room.stays(new.plus(needs));
                        if stays {
                            routes.push(route);
                        } else {
                            routes = Vec::new();
                        }
                    }
                    for (key, h) in kept {
                        if h == ANY {
                            nameless.insert(place(dp, &key));
                        }
                        keys.insert(key);
                        hosts_used.insert(h);
                    }
                    used = true;
                    listeners_used.extend(owners.iter().cloned());
                }
            }
            if used {
                attached += 1;
                new = new.plus(needs);
                upstreams.extend(upstream);
                upstreams.extend(mirror_upstream);
            }
        }
        self.room.take(ns, new, peak, closing)?;
        self.tables.placed.extend(expressions);
        let owner: Rc<str> = ns.into();
        for h in hosts_used {
            if h == ANY {
                self.wide.insert(self.room.now, owner.clone());
            } else {
                built.hosts.insert(h.clone());
                self.give(h, &owner);
            }
        }
        if !stays {
            self.room.short = self.room.short.or(Some(MEMORY));
            return Ok(());
        }
        if taken {
            let note = "another route has an identical match";
            built.notes.push(note.to_owned());
        }
        built.hosts.extend(nameless);
        self.match_keys.extend(keys);
        self.routes.extend(routes);
        self.upstreams.extend(upstreams.into_iter().map(|u| *u));
        built.listeners.extend(listeners_used);
        built.attached += attached;
        Ok(())
    }

    /// Answers an error where a route that is refused would be served:
    /// what it was to protect is not to be reached through a route for more
    /// of the same host. `rules` gives its places, roughly if asked to; with
    /// no room for these either, the namespace serves nothing on the hosts.
    /// Whether a match of every request had to stay open is the answer.
    fn close(
        &mut self,
        kind: RouteKind,
        base: &str,
        ns: &str,
        per_listener: &Listeners,
        rules: &dyn Fn(bool) -> Vec<Rule>,
    ) -> bool {
        let mut hosts = BTreeSet::new();
        // As they are; then what cannot be written down as something wider;
        // then without the expressions, for which there may be no room.
        for (rough, wider) in [(false, false), (false, true), (true, true)] {
            let mut rules = rules(rough);
            for r in &mut rules {
                r.closed = true;
                let mut at = r.at.take().unwrap_or_else(|| per_listener.clone());
                for (all, _) in at.values_mut() {
                    all.retain(|h| h == ANY || gc::check_host_pattern(h).is_ok());
                    hosts.extend(all.iter().cloned());
                }
                r.at = Some(at);
                if wider {
                    for m in std::mem::take(&mut r.matches) {
                        let asked = m.regex.is_some() || m.path.starts_with('/');
                        match self.wider(m) {
                            Some(m) => r.matches.push(m),
                            None => r.open |= asked,
                        }
                    }
                }
            }
            let open = rules.iter().any(|r| r.open);
            let none = &mut Built::default();
            let done = self.emit_http(none, kind, base, ns, per_listener, rules);
            if done.is_ok() {
                return open;
            }
        }
        let owner: Rc<str> = ns.into();
        for h in hosts {
            if h != ANY {
                self.give(h.clone(), &owner);
            }
            let of = self.shut.entry((ns.to_owned(), h));
            of.or_insert(self.room.now);
        }
        false
    }

    /// A match the gateway takes for all that `m` is for, and for more where
    /// `m` cannot be written down. Nothing for one that would be left of its
    /// conditions alone: it would close everything.
    fn wider(&self, m: Match) -> Option<Match> {
        if self.possible(&m) {
            return Some(m);
        }
        if m.regex.is_none() && !m.path.starts_with('/') {
            // No request is like that.
            return None;
        }
        let (had, headers, query) = (m.has_conditions(), m.headers, m.query);
        let mut out = Match {
            path: m.path,
            exact: m.exact,
            regex: m.regex,
            ..Match::all()
        };
        if !self.possible(&out) {
            let starts = out.starts().map(|x| Match {
                regex: Some(x),
                ..Match::all()
            });
            let start = { starts }.find(|m| self.possible(m));
            out = start.unwrap_or_else(Match::all);
        }
        for h in headers {
            let there = is_there(h.name.clone());
            let one = [h, there].into_iter().map(|h| Match {
                headers: vec![h],
                ..Match::all()
            });
            let one = { one }.find(|m| self.possible(m));
            out.headers.extend(one.into_iter().flat_map(|m| m.headers));
        }
        for q in query {
            let one = Match {
                query: vec![q],
                ..Match::all()
            };
            if self.possible(&one) {
                out.query.extend(one.query);
            }
        }
        out.headers.truncate(gc::bounds::MAX_HEADER_MATCHES);
        out.query.truncate(gc::bounds::MAX_QUERY_MATCHES);
        out.method = m.method;
        if !self.possible(&out) {
            out.method = None;
        }
        out.unless_everything(had)
    }

    /// Whether the gateway takes a route with this match.
    fn possible(&self, m: &Match) -> bool {
        let route = gc::Route {
            path_prefix: m.path.clone(),
            path_exact: m.exact,
            path_regex: m.regex.clone(),
            headers: m.headers.clone(),
            query: m.query.clone(),
            methods: m.method.iter().cloned().collect(),
            ..answer("possible", "possible", "p80".into(), vec![ANY.into()], 500)
        };
        alone(&route, &[], &self.o.template).is_ok()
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
            let of = (svc_ns.as_str(), b.name.as_str());
            let svc = self.specs.services.get(&of).filter(|s| !s.external_name);
            let Some(svc) = svc else {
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
            let how = if !matches!(kind, RouteKind::Tls | RouteKind::Tcp) {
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
            for e in self.specs.endpoints.get(&of).into_iter().flatten() {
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

    /// The names of listeners no route is there for, each with the namespace
    /// of its Gateway, where routes for every host would take their visitors:
    /// some of a namespace the listener does not let in.
    fn held_by_listeners(&self) -> Vec<(String, String)> {
        let wide: BTreeSet<&str> = self.wide.values().map(|ns| &**ns).collect();
        let mut out = Vec::new();
        if wide.is_empty() {
            return out;
        }
        let mut held = Owners::default();
        for (name, all) in &self.listeners_of {
            let named = self.host_owner.of.contains_key(name)
                || self.reserved.of.contains_key(name)
                || gc::check_host_pattern(name).is_err();
            if named {
                continue;
            }
            let here = || {
                all.iter()
                    .map(|(gi, li)| (&self.gateways[*gi], &self.gateways[*gi].listeners[*li]))
                    .filter(|(_, l)| l.holds)
            };
            let Some((g, _)) = here().next() else {
                continue;
            };
            let let_in = |ns: &str| {
                here().any(|(g, l)| self.namespace_allowed(&l.allowed_from, &g.key.0, ns))
            };
            // A name and a wildcard over it are one namespace's.
            let ns = g.key.0.as_str();
            let free = held.against(name, ns).is_none() && self.owner_conflict(name, ns).is_none();
            if free && wide.iter().any(|ns| !let_in(ns)) {
                held.insert(name.clone(), &ns.into());
                out.push((name.clone(), ns.to_owned()));
            }
        }
        out
    }

    /// Names the hosts that are kept for routes which cannot be served for
    /// the moment: another namespace's catch-all route is not to get their
    /// visitors, cookies and all, meanwhile. The routes that name them take
    /// one path nobody asks for, so what the owner's others serve stays as
    /// it is. On hosts that are shut, `/` answers 503, before the namespace's
    /// own catch-all routes.
    ///
    /// There is room for the names that got some with [`Room::shared_out`].
    /// For the others as far as it goes: those that are served already come
    /// first, and namespaces with less before others.
    fn named(&self) -> Named {
        let ports: Vec<String> = (self.dp_listeners.iter())
            .filter(|(_, (kind, _))| matches!(kind, LKind::Http | LKind::Https))
            .map(|(port, _)| format!("p{port}"))
            .collect();
        let mut out = Named::default();
        if ports.is_empty() {
            return out;
        }
        let held = self.held_by_listeners();
        // By namespace, and whether they are shut: those that are kept (or a
        // listener's), and the others.
        let mut waiting: BTreeMap<(&str, bool), [Vec<&str>; 2]> = BTreeMap::new();
        let kept = held.iter().map(|(h, ns)| (ns.as_str(), h.as_str()));
        for (ns, h) in self.waiting_names().chain(kept) {
            waiting.entry((ns, false)).or_default()[0].push(h);
        }
        let nameless = self.shut.keys().chain(&self.nameless);
        for of in nameless.filter(|(_, h)| h != ANY) {
            let shut = self.shut.contains_key(of);
            let kept = (self.reserved.of.get(&of.1)).is_some_and(|ns| **ns == *of.0);
            waiting.entry((&of.0, shut)).or_default()[usize::from(!kept)].push(&of.1);
        }
        let names = |hosts: &[&str]| {
            let all = hosts.iter().map(|h| Names::one(h));
            all.fold(Names::default(), Names::plus)
        };
        let mut has = self.room.by_namespace.clone();
        for ((ns, _), lists) in &waiting {
            let has = has.entry((*ns).to_owned()).or_default();
            *has = lists.iter().fold(*has, |a, l| a.plus(names(l).filled()));
        }
        let mut all: Vec<_> = (waiting.iter())
            .flat_map(|(of, lists)| lists.iter().enumerate().map(move |(i, l)| (i, of, l)))
            .collect();
        all.sort_by_key(|(i, (ns, _), _)| (*i, has.get(*ns).map(|h| h.part(self.room.all))));
        let mut left = self.room.all.minus(self.room.total);
        let mut numbers: BTreeMap<_, usize> = BTreeMap::new();
        for (i, (owner, shut), hosts) in all {
            for hosts in hosts.chunks(gc::bounds::MAX_HOSTS_PER_ROUTE) {
                let n = numbers.entry((owner, shut)).or_default();
                *n += 1;
                let id = |what| ident(&[what, owner, &n.to_string()]);
                let (dp, all) = (ports[0].clone(), hosts.iter().map(|h| (*h).to_owned()));
                let mut route = if *shut {
                    answer(&id("shut"), owner, dp, all.collect(), 503)
                } else {
                    gc::Route {
                        path_prefix: "/.well-known/ployrix-kept".into(),
                        path_exact: true,
                        ..answer(&id("kept"), owner, dp, all.collect(), 404)
                    }
                };
                // One listener is enough to name them. What is shut is shut on
                // all; if there is no room for that, nothing else of the
                // namespace is there for them (`open`).
                let on = |ports: &[String]| names(hosts).on(ports.len());
                let ways: &[&[String]] = if *shut {
                    &[&ports, &ports[..1]]
                } else {
                    &[&ports[..1]]
                };
                let way = ways.iter().find(|p| on(p).over(left).is_none());
                // As for other routes: one never blocks the others.
                let way = way.filter(|_| alone(&route, &[], &self.o.template).is_ok());
                if *shut && way.is_none_or(|w| w.len() < ports.len()) {
                    let of = hosts.iter().map(|h| ((*owner).to_owned(), (*h).to_owned()));
                    out.open.extend(of);
                }
                let Some(way) = way else {
                    out.short = true;
                    out.lost |= i == 0;
                    continue;
                };
                left = left.minus(on(way));
                route.listeners = way.to_vec();
                out.routes.push(route);
            }
        }
        out
    }

    /// Leaves out what is on ports nobody opens (places that were closed
    /// ahead) and what is on hosts that had to be shut, and remembers the
    /// names no route has then.
    fn tidy(&mut self) {
        let there: BTreeSet<String> = (self.dp_listeners.iter())
            .filter(|(_, (kind, _))| matches!(kind, LKind::Http | LKind::Https))
            .map(|(p, _)| format!("p{p}"))
            .collect();
        let shut = &self.shut;
        let nameless = &mut self.nameless;
        let mut freed = Filled::default();
        for r in &mut self.routes {
            let had = r.hosts.len();
            if !there.contains(&r.listeners[0]) {
                let of = |h: String| (r.tenant.clone(), h);
                nameless.extend(std::mem::take(&mut r.hosts).into_iter().map(of));
            } else if !shut.is_empty() {
                r.hosts
                    .retain(|h| !shut.contains_key(&(r.tenant.clone(), h.clone())));
            }
            let gone = had - r.hosts.len();
            freed.places += gone;
            freed.memory += gone * PLACE;
            if r.hosts.is_empty() {
                freed.routes += 1;
                freed.memory += ROUTE;
            }
        }
        self.room.total = self.room.total.minus(freed);
        self.routes.retain(|r| !r.hosts.is_empty());
        nameless.retain(|of| of.1 != ANY && !shut.contains_key(of));
        if !nameless.is_empty() {
            for r in &self.routes {
                for h in &r.hosts {
                    nameless.remove(&(r.tenant.clone(), h.clone()));
                }
            }
        }
    }

    /// Shuts what a namespace has for more hosts than one where that would
    /// answer for one it is to be shut on. Returns for whose hosts, if there
    /// was any.
    ///
    /// A wildcard that is shut needs a place itself, which may be that of
    /// another host. So this is repeated, and after some `rounds` all a
    /// namespace has for more hosts goes at once, in the end that of each
    /// with hosts that are shut: then there is no more to do.
    fn shut_wider(&mut self, named: &Named, rounds: usize) -> BTreeSet<usize> {
        let every: BTreeSet<Rc<str>> = self.wide.values().cloned().collect();
        let mut found = BTreeSet::new();
        // What is not served as the host is another's, where that name has no
        // route either.
        if named.short {
            let there: BTreeSet<&str> = (self.routes.iter().chain(&named.routes))
                .flat_map(|r| r.hosts.iter().map(String::as_str))
                .collect();
            let denied = self.denied.iter();
            for ((ns, host), rank) in denied.filter(|((ns, _), _)| every.contains(ns.as_str())) {
                let wild = wildcard_of(host);
                let mut names = [Some(host.as_str()), wild.as_deref()].into_iter().flatten();
                let every = (ns.clone(), ANY.to_owned());
                if !names.any(|h| there.contains(h))
                    && let Entry::Vacant(e) = self.shut.entry(every)
                {
                    e.insert(*rank);
                    found.insert(*rank);
                }
            }
        }
        let open = &named.open;
        if rounds > 3 && !open.is_empty() {
            let mut of: BTreeMap<String, usize> = BTreeMap::new();
            for at in open {
                let rank = self.shut.get(at).copied();
                of.extend(rank.map(|rank| (at.0.clone(), rank)));
            }
            if rounds > 12 {
                let shut = self.shut.iter().map(|((ns, _), rank)| (ns.clone(), *rank));
                of.extend(shut);
            }
            let owners = self.host_owner.of.iter();
            let wild = owners.filter(|(h, _)| h.starts_with("*."));
            let mut wider: Vec<(String, String)> = wild
                .filter(|(_, ns)| of.contains_key(&***ns))
                .map(|(h, ns)| (ns.to_string(), h.clone()))
                .collect();
            let any = of.keys().filter(|ns| every.contains(ns.as_str()));
            wider.extend(any.map(|ns| (ns.clone(), ANY.to_owned())));
            for at in wider {
                let rank = of[&at.0];
                if let Entry::Vacant(e) = self.shut.entry(at) {
                    e.insert(rank);
                    found.insert(rank);
                }
            }
            return found;
        }
        for (ns, host) in open {
            let Some(rank) = self.shut.get(&(ns.clone(), host.clone())).copied() else {
                continue;
            };
            let wild = wildcard_of(host)
                .filter(|w| self.host_owner.of.get(w).is_some_and(|o| **o == **ns));
            let any = every.contains(ns.as_str()).then(|| ANY.to_owned());
            for wider in wild.into_iter().chain(any) {
                if let Entry::Vacant(e) = self.shut.entry((ns.clone(), wider)) {
                    e.insert(rank);
                    found.insert(rank);
                }
            }
        }
        found
    }

    /// Adds to what the status of a route or Ingress says.
    fn say(&mut self, rank: usize, what: &str) {
        let Some((kind, meta)) = self.ranks.get(rank) else {
            return;
        };
        let key = (meta.namespace.clone(), meta.name.clone());
        if *kind == RouteKind::Ingress {
            if let Some(s) = self.status.ingresses.get_mut(&key) {
                s.problems.push(what.to_owned());
            }
            return;
        }
        let all = self.status.routes.get_mut(&(*kind, key.0, key.1));
        for parent in all.into_iter().flatten() {
            let said = parent.conditions.iter_mut();
            for c in said.filter(|c| c.kind == "Accepted") {
                if !c.message.is_empty() {
                    c.message.push_str("; ");
                }
                c.message.push_str(what);
            }
        }
    }

    /// Gives the names without a route one, and closes what would answer in
    /// the place of those there is no room for. Whether there were any of
    /// these that are served already.
    fn name_the_rest(&mut self) -> bool {
        let mut rounds = 0;
        let mut said: BTreeSet<(usize, &str)> = BTreeSet::new();
        let mut named = loop {
            self.tidy();
            let named = self.named();
            rounds += 1;
            let found = self.shut_wider(&named, rounds);
            if found.is_empty() {
                break named;
            }
            said.extend(found.into_iter().map(|rank| (rank, SHUT_WIDER)));
        };
        let any = |ns: &str| (ns.to_owned(), ANY.to_owned());
        for (rank, ns) in &self.wide {
            if self.shut.get(&any(ns)).is_some_and(|by| by != rank) {
                said.insert((*rank, NOT_FOR_EVERY_HOST));
            }
        }
        if named.lost {
            for r in &mut self.routes {
                r.hosts.retain(|h| h != ANY);
            }
            self.routes.retain(|r| !r.hosts.is_empty());
            said.extend(self.wide.keys().map(|rank| (*rank, NAMES_LOST)));
        }
        // A wildcard over a name of another namespace cannot be shut either.
        let mut every: BTreeMap<&str, u64> = BTreeMap::new();
        for r in self
            .routes
            .iter()
            .filter(|r| r.hosts.iter().any(|h| h == ANY))
        {
            let on = r.listeners.iter().map(|l| self.denied_on(port_of(l)));
            *every.entry(&r.tenant).or_default() |= on.fold(0, |a, b| a | b);
        }
        for (rank, on) in &self.denied_wild {
            let of = self.ranks.get(*rank);
            let of = of.filter(|(kind, _)| !matches!(kind, RouteKind::Tls | RouteKind::Tcp));
            let there = of.and_then(|(_, m)| every.get(m.namespace.as_str()));
            if there.is_some_and(|there| there & on != 0) {
                said.insert((*rank, OPEN_BELOW));
            }
        }
        for (rank, what) in said {
            self.say(rank, what);
        }
        self.routes.append(&mut named.routes);
        named.lost
    }

    fn finish(mut self) -> Translation {
        self.share_hosts();
        let names_lost = self.name_the_rest();
        // Ports opened for Ingresses that then had nothing to serve there.
        let used: BTreeSet<&str> = (self.routes.iter())
            .flat_map(|r| &r.listeners)
            .map(String::as_str)
            .collect();
        let idle: Vec<u16> = (self.ingress_ports.iter().copied())
            .filter(|p| !used.contains(format!("p{p}").as_str()))
            .collect();
        for port in idle {
            self.dp_listeners.remove(&port);
        }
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
        let mut refused = self.denied_names;
        refused.extend(self.denied.into_keys().map(|(ns, host)| (host, ns)));
        Translation {
            config,
            status: self.status,
            cert_secrets: self.cert_names,
            told,
            names_lost,
            refused,
        }
    }
}

/// The port of a listener of the document: they are named `p80`.
fn port_of(listener: &str) -> u16 {
    let port = listener.strip_prefix('p').and_then(|p| p.parse().ok());
    port.unwrap_or_default()
}

/// The Ingresses of a controller's classes, with their class.
pub(crate) fn our_ingresses<'a>(
    c: &'a Cluster,
    controller: &str,
) -> impl Iterator<Item = (&'a Ingress, &'a Object<IngressClassSpec>)> {
    let ours: BTreeMap<&str, &Object<IngressClassSpec>> = (c.ingress_classes.iter())
        .filter(|k| k.spec.controller == controller)
        .map(|k| (k.meta.name.as_str(), k))
        .collect();
    (c.ingresses.iter()).filter_map(move |i| Some((i, *ours.get(ingress::class_of(i)?)?)))
}

/// The Secrets the `tls` of an Ingress have for each host as it is written
/// there. One that names no hosts is for all the Ingress has rules for.
fn tls_names(i: &Ingress) -> BTreeMap<String, Vec<Option<&str>>> {
    let mut out: BTreeMap<String, Vec<Option<&str>>> = BTreeMap::new();
    let mut rest = Vec::new();
    for t in &i.spec.tls {
        let secret = t.secret_name.as_deref().filter(|s| !s.is_empty());
        if t.hosts.is_empty() {
            choose(&mut rest, secret);
        }
        for h in &t.hosts {
            choose(out.entry(h.to_ascii_lowercase()).or_default(), secret);
        }
    }
    if !rest.is_empty() {
        for h in ingress::names(i).into_iter().chain([ANY.to_owned()]) {
            let of_host = out.entry(h).or_default();
            rest.iter().for_each(|s| choose(of_host, *s));
        }
    }
    out
}

/// Names below wildcards whose certificates are looked at before they are
/// needed. The rest is when one is chosen (`Translation::told`).
#[cfg(feature = "controller")]
const BELOW_WILDCARDS: usize = 100_000;

/// The Secrets that Ingresses of a controller's classes name for host names
/// their namespace has rules for: whether one of them is served already,
/// and these names.
#[cfg(feature = "controller")]
pub(crate) fn ingress_secrets(
    c: &Cluster,
    controller: &str,
) -> BTreeMap<Key, (bool, BTreeSet<String>)> {
    let ours: Vec<&Ingress> = our_ingresses(c, controller).map(|(i, _)| i).collect();
    // The names there are rules for, and those below each wildcard.
    let mut there: BTreeSet<(&str, String)> = BTreeSet::new();
    let mut below: BTreeMap<(&str, String), BTreeSet<String>> = BTreeMap::new();
    for i in &ours {
        let ns = i.meta.namespace.as_str();
        for h in ingress::names(i) {
            if let Some(wild) = wildcard_of(&h) {
                below.entry((ns, wild)).or_default().insert(h.clone());
            }
            there.insert((ns, h));
        }
    }
    let mut out: BTreeMap<Key, (bool, BTreeSet<String>)> = BTreeMap::new();
    let mut looked_at = 0;
    for i in &ours {
        let ns = i.meta.namespace.as_str();
        let of = (
            RouteKind::Ingress.kind(),
            ns.to_owned(),
            i.meta.name.clone(),
        );
        let served = c.serving.routes.contains_key(&of);
        for (h, secrets) in tls_names(i) {
            let at = (ns, h);
            let names = below.get(&at);
            if names.is_none() && !there.contains(&at) {
                continue;
            }
            for secret in secrets.into_iter().flatten() {
                let (was, all) = out.entry((ns.to_owned(), secret.to_owned())).or_default();
                *was |= served;
                if there.contains(&at) {
                    all.insert(at.1.clone());
                }
                for n in names.into_iter().flatten() {
                    if looked_at < BELOW_WILDCARDS && !all.contains(n) {
                        looked_at += 1;
                        all.insert(n.clone());
                    }
                }
            }
        }
    }
    out
}

/// The ports of Ingresses, and what is spoken there.
const HTTP: u16 = 80;
const HTTPS: u16 = 443;

/// The host names and places an Ingress would have if all it needs were
/// there. One that cannot be read keeps the places it `had`.
fn ingress_asks(i: &Ingress, read: &Result<Asked, String>, had: &[String]) -> BTreeSet<String> {
    let mut out = ingress::names(i);
    let places = had.iter().filter(|h| h.starts_with("*:"));
    match read {
        Err(_) => out.extend(places.cloned()),
        Ok(asked) => {
            for p in asked.hosts.get(ANY).into_iter().flatten() {
                let m = Match::of(p);
                out.extend([HTTP, HTTPS].map(|port| m.place(&format!("p{port}"))));
            }
        }
    }
    out
}

/// The Secrets that hosts of an Ingress are served with.
#[derive(Default)]
struct Certs {
    of: BTreeMap<String, Rc<Key>>,
    /// Those in `of`, each once.
    all: BTreeSet<Rc<Key>>,
    /// Those there is no certificate for yet.
    new: BTreeSet<Key>,
}

/// Host names by port.
type At = BTreeMap<u16, BTreeSet<String>>;

/// The paths of an Ingress with everywhere each is served, those that lead
/// to the same place together.
#[derive(Default)]
struct Served(BTreeMap<String, (PathTo, At)>);

impl Served {
    fn add(&mut self, p: &PathTo, port: u16, host: &str) {
        let (_, at) = (self.0.entry(format!("{p:?}"))).or_insert_with(|| (p.clone(), At::new()));
        at.entry(port).or_default().insert(host.to_owned());
    }

    /// One rule for each place to go to and set of hosts.
    fn rules(self, rule: impl Fn(&PathTo) -> Rule) -> Vec<Rule> {
        let mut out: BTreeMap<(At, String), Rule> = BTreeMap::new();
        for (p, at) in self.0.into_values() {
            let to = format!("{:?} {:?}", p.to, p.rewrite);
            let r = out.entry((at, to)).or_insert_with(|| rule(&p));
            r.matches.push(Match::of(&p));
        }
        out.into_iter()
            .map(|((at, _), mut rule)| {
                let at = at.into_iter();
                rule.at = Some(
                    at.map(|(port, hosts)| (format!("p{port}"), (hosts, Vec::new())))
                        .collect(),
                );
                rule
            })
            .collect()
    }
}

impl Translator<'_> {
    /// New Gateways do not take the ports of Ingresses that are served.
    fn keep_ingress_ports(&mut self) {
        let c = self.c;
        for (i, _) in our_ingresses(c, &self.o.controller_name) {
            let of = (
                RouteKind::Ingress.kind(),
                i.meta.namespace.clone(),
                i.meta.name.clone(),
            );
            if !c.serving.routes.contains_key(&of) {
                continue;
            }
            let https = (!i.spec.tls.is_empty()).then_some((HTTPS, LKind::Https));
            for (port, kind) in [(HTTP, LKind::Http)].into_iter().chain(https) {
                if !self.dp_listeners.contains_key(&port) {
                    let kept = self.kept_ports.entry(port);
                    kept.or_insert_with(|| (kind, BTreeSet::new()));
                }
            }
        }
    }

    /// Listens on a port for Ingresses, unless a Gateway does already.
    fn ingress_port(&mut self, port: u16, kind: LKind) -> Result<(), String> {
        for ports in [&self.dp_listeners, &self.kept_ports] {
            if ports.get(&port).is_some_and(|(k, _)| *k != kind) {
                return Err(format!(
                    "port {port} is not there for Ingresses: a Gateway uses it with another protocol"
                ));
            }
        }
        if self.dp_listeners.contains_key(&port) {
            return Ok(());
        }
        self.port_free(port)?;
        self.dp_listeners.insert(port, (kind, BTreeSet::new()));
        self.ingress_ports.insert(port);
        Ok(())
    }

    fn ingress(&mut self, rank: usize, i: &Ingress, read: Result<Asked, String>) {
        let key = (i.meta.namespace.clone(), i.meta.name.clone());
        let of = (RouteKind::Ingress.kind(), key.0.clone(), key.1.clone());
        let kept = self.kept.remove(&of).unwrap_or_default();
        // As for routes: `places` are those of others from here on.
        self.places.retain(|p| !kept.contains(p));
        self.now_on.clear();
        let mut built = Built::default();
        let refused = read.and_then(|asked| self.build_ingress(&mut built, rank, i, asked));
        if refused.is_err() {
            self.close_ingress(rank, i);
        }
        for (policy, chosen) in &built.policies {
            self.policies.entry(policy.clone()).or_default().chosen |= chosen;
        }
        let mut problems = match refused {
            Err(why) => vec![why],
            Ok(()) => {
                let refs = built.refs.into_iter().map(|(_, why)| why);
                refs.chain(built.notes).collect()
            }
        };
        problems.sort();
        problems.dedup();
        let places = kept.iter().filter(|p| p.starts_with("*:"));
        (self.places).extend(places.filter(|p| !built.hosts.contains(*p)).cloned());
        let has = self.has(built.hosts, &kept);
        let status = IngressStatus {
            served: built.attached > 0,
            problems,
            has,
        };
        self.status.ingresses.insert(key, status);
    }

    fn build_ingress(
        &mut self,
        built: &mut Built,
        rank: usize,
        i: &Ingress,
        asked: Asked,
    ) -> Result<(), String> {
        let ns = i.meta.namespace.as_str();
        let tls = tls_names(i);
        built.notes.extend(asked.notes);
        let http = self.ingress_port(HTTP, LKind::Http);
        if let Err(why) = &http {
            built.notes.push(why.clone());
        }
        let (mut serve, mut lead) = (Served::default(), Served::default());
        let mut certs = Certs::default();
        for (host, paths) in &asked.hosts {
            if self.owner_conflict(host, ns).is_some() {
                let note = format!("host '{host}' belongs to routes in another namespace");
                built.notes.push(note);
                self.deny(ns, host, rank, HTTP);
                let tls = self.ingress_certificate(ns, &tls, host, &certs.new);
                if tls.is_some() {
                    self.deny(ns, host, rank, HTTPS);
                }
                continue;
            }
            let tls = self.https_for(ns, &tls, host, &mut certs);
            if tls.is_none() && asked.force {
                built.notes.push(format!(
                    "force-ssl-redirect, and no tls for host '{host}': nothing answers there over HTTPS"
                ));
            }
            // Over HTTP only where the name has no TLS or is not to be led
            // there: never because its certificate is not there yet.
            let leads = asked.redirect && (tls.is_some() || asked.force);
            let https = match tls {
                None => false,
                Some(Ok(())) => true,
                Some(Err(why)) => {
                    built.notes.push(why);
                    false
                }
            };
            let http = match self.taken_from(host, ns, HTTP, false) {
                None => {
                    if http.is_ok() {
                        self.note(host, ns, HTTP, false);
                    }
                    http.is_ok()
                }
                Some(why) => {
                    self.deny(ns, host, rank, HTTP);
                    built.notes.push(why);
                    false
                }
            };
            let mut seen = BTreeSet::new();
            for p in paths {
                // Of two with one path the first counts.
                if !seen.insert((&p.path, p.exact, &p.regex)) {
                    let path = p.regex.as_ref().unwrap_or(&p.path);
                    built.notes.push(format!("path {path:?} is there twice"));
                    continue;
                }
                let leads = leads && !p.is_challenge();
                if https {
                    serve.add(p, HTTPS, host);
                }
                if http {
                    (if leads { &mut lead } else { &mut serve }).add(p, HTTP, host);
                }
            }
        }
        let mut rules = serve.rules(|p| {
            let mut rule = Rule::new(Vec::new(), Vec::new());
            rule.extras = asked.extras.clone();
            rule.cors.clone_from(&asked.extras.cors);
            match &p.to {
                To::Service(b) => {
                    rule.backends.push(b.clone());
                    rule.request_headers
                        .clone_from(&asked.extras.request_headers);
                }
                To::Nowhere => {}
                To::Path(path) => {
                    rule.redirect = Some(Redirect::Origin {
                        scheme: None,
                        port: None,
                        host: gc::REQUESTED_HOST.to_owned(),
                        status: 302,
                        path: Some(gc::PathRewrite::Replace { path: path.clone() }),
                    });
                }
            }
            rule.rewrite.clone_from(&p.rewrite);
            rule
        });
        rules.extend(lead.rules(|_| {
            let mut rule = Rule::new(Vec::new(), Vec::new());
            rule.redirect = Some(Redirect::Https(308));
            rule
        }));
        let base = format!("k8s.{}.{rank:06}", RouteKind::Ingress.short());
        self.emit_http(
            built,
            RouteKind::Ingress,
            &base,
            ns,
            &Listeners::new(),
            rules,
        )?;
        self.show(ns, certs, &built.hosts);
        Ok(())
    }

    /// Closes the places of an Ingress that is not served.
    fn close_ingress(&mut self, rank: usize, i: &Ingress) {
        let ns = i.meta.namespace.as_str();
        let closed = ingress::closed(i, false);
        if closed.is_empty() {
            return;
        }
        // On port 443 also where only others have it open: `tidy` leaves out
        // what is on a port nobody opens.
        let open = self.ingress_port(HTTP, LKind::Http).is_ok();
        let other = |(k, _): &(LKind, _)| *k != LKind::Https;
        let secure = !self.dp_listeners.get(&HTTPS).is_some_and(other);
        let (tls, mut certs) = (tls_names(i), Certs::default());
        let mut at: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        let ports = [(HTTP, open), (HTTPS, secure)];
        let ports: Vec<u16> = (ports.iter().filter(|(_, o)| *o).map(|(p, _)| *p)).collect();
        for host in closed.into_keys() {
            if self.owner_conflict(&host, ns).is_some() {
                ports.iter().for_each(|p| self.deny(ns, &host, rank, *p));
                continue;
            }
            // (Why there is none does not matter any more.)
            let _ = self.https_for(ns, &tls, &host, &mut certs);
            let mut free = Vec::new();
            for port in &ports {
                if self.taken_from(&host, ns, *port, false).is_none() {
                    free.push(*port);
                } else {
                    self.deny(ns, &host, rank, *port);
                }
            }
            at.insert(host, free);
        }
        let rules = |rough| {
            let mut out = Served::default();
            for (host, paths) in ingress::closed(i, rough) {
                for port in at.get(&host).into_iter().flatten() {
                    paths.iter().for_each(|p| out.add(p, *port, &host));
                }
            }
            out.rules(|_| Rule::new(Vec::new(), Vec::new()))
        };
        let base = format!("k8s.{}.{rank:06}", RouteKind::Ingress.short());
        let nowhere = Listeners::new();
        // (No match of an Ingress has conditions to leave out.)
        self.close(RouteKind::Ingress, &base, ns, &nowhere, &rules);
        self.show(ns, certs, &at.into_keys().collect());
    }

    /// Why Ingresses of `ns` may not have `host` on `port`: a Gateway has a
    /// listener for the name, and the one it has on that port takes no
    /// routes of `ns`. What the namespace has already it keeps, on the ports
    /// it has it on. The same for a route that is `attached` to a
    /// listener for more names; other ports do not matter then.
    fn taken_from(&self, host: &str, ns: &str, port: u16, attached: bool) -> Option<String> {
        if host == ANY || !self.is_named(host) {
            return None;
        }
        if self.kept_on(host, ns, port).is_some() {
            return None;
        }
        match self.listener_says(host, ns, port, attached, None) {
            Says::No(why) => Some(why),
            Says::Nothing | Says::Yes(_) => None,
        }
    }

    /// By whose leave `ns` has a host that a listener has on `port`, if it
    /// had it there before this round and keeps it.
    fn kept_on(&self, host: &str, ns: &str, port: u16) -> Option<&BTreeSet<String>> {
        let only = self.only.get(host).filter(|_| self.is_reserved(host, ns));
        only?.get(&port)
    }

    /// Whether what `ns` had on `port` by the leave of the Gateways in the
    /// namespaces `by` is still its own. Only these can take it back; a
    /// listener somebody else has for the name by now comes after it. What it
    /// has without anybody's leave nobody can.
    fn stands(
        &self,
        host: &str,
        ns: &str,
        port: u16,
        attached: bool,
        by: &mut BTreeSet<String>,
    ) -> bool {
        if by.is_empty() {
            return true;
        }
        let mut refused = false;
        by.retain(|by| {
            let says = self.listener_says(host, ns, port, attached, Some(by));
            refused |= matches!(says, Says::No(_));
            matches!(says, Says::Yes(_))
        });
        // Of a wildcard that was had because of names below it, these are gone
        // then, and nobody took anything back.
        let own = || {
            let all = self.listeners_of.get(host).into_iter().flatten();
            let mut all = all.map(|(gi, li)| &self.gateways[*gi].listeners[*li]);
            host.starts_with("*.") && !all.any(|l| l.holds && (!attached || l.port == port))
        };
        !refused && (!by.is_empty() || own())
    }

    /// Remembers that `ns` has `host` on `port`, and by whose leave.
    fn note(&mut self, host: &str, ns: &str, port: u16, attached: bool) {
        if host == ANY {
            return;
        }
        let by = if !self.is_named(host) {
            BTreeSet::new()
        } else if let Some(by) = self.kept_on(host, ns, port) {
            by.clone()
        } else {
            match self.listener_says(host, ns, port, attached, None) {
                Says::Nothing => BTreeSet::new(),
                Says::Yes(by) => by,
                Says::No(_) => return,
            }
        };
        let on = self.now_on.entry(host.to_owned()).or_default();
        on.insert(port, by);
    }

    /// What the listeners of all Gateways, or those of the one mark `by`
    /// ([`OnPorts`]), say to `host` on `port` for `ns`, whatever it has.
    fn listener_says(
        &self,
        host: &str,
        ns: &str,
        port: u16,
        attached: bool,
        by: Option<&str>,
    ) -> Says {
        // There may be many listeners to look at, and many routes that ask.
        let by = by.map(str::to_owned);
        let of = (host.to_owned(), ns.to_owned(), port, attached, by);
        if let Some(known) = self.listeners_say.borrow().get(&of) {
            return known.clone();
        }
        let found = self.ask_listeners(host, ns, port, attached, of.4.as_deref());
        self.listeners_say.borrow_mut().insert(of, found.clone());
        found
    }

    fn ask_listeners(
        &self,
        host: &str,
        ns: &str,
        port: u16,
        attached: bool,
        by: Option<&str>,
    ) -> Says {
        let rest = by.is_some_and(|by| by.starts_with(OTHERS));
        let by = by.map(|by| by.strip_prefix(OTHERS).unwrap_or(by));
        let of = |name: &str| {
            let all = self.listeners_of.get(name).into_iter().flatten();
            all.map(|(gi, li)| (&self.gateways[*gi], &self.gateways[*gi].listeners[*li]))
                .filter(|(_, l)| l.holds && (!attached || l.port == port))
                .filter(|(g, _)| by.is_none_or(|by| g.key.0 == by))
        };
        let lets_in = |(g, l): (&Gw, &GwListener)| {
            let lets = self.namespace_allowed(&l.allowed_from, &g.key.0, ns);
            lets.then(|| g.key.0.clone())
        };
        let here = |name| of(name).filter(|(_, l)| l.port == port);
        // A wildcard would take the visitors of the names it covers.
        let below = self.below_says(host, ns, port, attached);
        let no = match by {
            None => below.no.clone(),
            Some(by) => below.keeps.contains(by).then(String::new),
        };
        if let Some(why) = no {
            return Says::No(why);
        }
        let not_here = |g: &Gw| {
            Says::No(format!(
                "host '{host}' is on a listener of Gateway {}/{}, which takes no routes of this namespace (allowedRoutes): not on port {port}",
                g.key.0, g.key.1
            ))
        };
        let wild = wildcard_of(host);
        let names = || [Some(host), wild.as_deref()].into_iter().flatten();
        let closest = (names().chain([""])).find(|name| here(name).next().is_some());
        let for_rest = |ns: String| format!("{OTHERS}{ns}");
        if rest {
            // It let the port, so only what it has there counts.
            return match closest.map(|name| here(name).find_map(lets_in)) {
                Some(Some(ns)) => Says::Yes([for_rest(ns)].into()),
                Some(None) => Says::No(String::new()),
                None => Says::Nothing,
            };
        }
        let Some((g, _)) = names().flat_map(of).next() else {
            // Nobody has the name itself. A wildcard is then had by the leave
            // of all who have a name below it. For the names that are not on
            // this port, that is up to who has it for all other names, if
            // somebody does.
            if let Some(by) = by {
                // Names of others do not change what one says. Its own listener
                // for all other names counts if it has none of them here.
                let at_all = (!below.here.contains(by)).then(|| here("").next());
                let closed = at_all.flatten().is_some_and(|l| lets_in(l).is_none());
                return match below.lets.contains(by) && !closed {
                    true => Says::Yes([by.to_owned()].into()),
                    false if below.owners.contains(by) => Says::No(String::new()),
                    false => Says::Nothing,
                };
            }
            let there = here("").next().filter(|_| below.open);
            let lets = match there.map(|l| lets_in(l).ok_or(l.0)) {
                None if below.open => below.lets.clone(),
                None => below.here.clone(),
                Some(Ok(ns)) => {
                    let mut lets = below.here.clone();
                    lets.insert(for_rest(ns));
                    lets
                }
                Some(Err(g)) => return not_here(g),
            };
            return match lets.is_empty() {
                true => Says::Nothing,
                false => Says::Yes(lets),
            };
        };
        let let_by = match closest {
            Some("") if by.is_none() => here("").find_map(lets_in).map(for_rest),
            Some(name) => here(name).find_map(lets_in),
            None => names().flat_map(of).find_map(lets_in),
        };
        match let_by {
            Some(by) => Says::Yes([by].into()),
            None => not_here(g),
        }
    }

    /// What the listeners for the names below `host` say, if it is a wildcard.
    fn below_says(&self, host: &str, ns: &str, port: u16, attached: bool) -> Rc<Below> {
        let names = host.strip_prefix("*.");
        let Some(names) = names.and_then(|p| self.listeners_below.get(p)) else {
            return Rc::default();
        };
        let of = (host.to_owned(), ns.to_owned(), port, attached, None);
        if let Some(known) = self.below_say.borrow().get(&of) {
            return known.clone();
        }
        let mut found = Below::default();
        for name in names {
            // Whose Gateways have the name, and whether one of them lets `ns`:
            // at all, and on this port.
            let mut say: BTreeMap<&Key, bool> = BTreeMap::new();
            let mut here: BTreeMap<&Key, bool> = BTreeMap::new();
            for (gi, li) in self.listeners_of.get(name).into_iter().flatten() {
                let g = &self.gateways[*gi];
                let l = &g.listeners[*li];
                if l.holds && (!attached || l.port == port) {
                    let lets = self.namespace_allowed(&l.allowed_from, &g.key.0, ns);
                    *say.entry(&g.key).or_default() |= lets;
                    if l.port == port {
                        *here.entry(&g.key).or_default() |= lets;
                    }
                }
            }
            let owners = |of: &BTreeMap<&Key, bool>, lets: bool| -> BTreeSet<String> {
                let of = of.iter().filter(|s| *s.1 == lets);
                of.map(|(g, _)| g.0.clone()).collect()
            };
            let lets = owners(&say, true);
            let mut keeps = owners(&here, false);
            let let_here = owners(&here, true);
            keeps.retain(|g| !let_here.contains(g));
            let who = if lets.is_empty() { &say } else { &here };
            let kept = lets.is_empty() || (let_here.is_empty() && !keeps.is_empty());
            if let (None, true, Some(g)) = (&found.no, kept, who.keys().next()) {
                found.no = Some(format!(
                    "host '{host}' covers '{name}', a listener of Gateway {}/{}, which takes no routes of this namespace (allowedRoutes)",
                    g.0, g.1
                ));
            }
            found.open |= !say.is_empty() && here.is_empty();
            found.owners.extend(say.keys().map(|g| g.0.clone()));
            found.lets.extend(lets);
            found.here.extend(let_here);
            found.keeps.extend(keeps);
        }
        let found = Rc::new(found);
        self.below_say.borrow_mut().insert(of, found.clone());
        found
    }

    /// Opens port 443 for `host` with the certificate it has, which goes to
    /// `certs`, or says why there is none. Nothing when no `tls` names it.
    fn https_for(
        &mut self,
        ns: &str,
        own: &BTreeMap<String, Vec<Option<&str>>>,
        host: &str,
        certs: &mut Certs,
    ) -> Option<Result<(), String>> {
        let secret = self.ingress_certificate(ns, own, host, &certs.new)?;
        let secret = match self.taken_from(host, ns, HTTPS, false) {
            Some(why) => {
                self.deny(ns, host, self.room.now, HTTPS);
                Err(why)
            }
            None => secret,
        };
        let done = secret.and_then(|secret| {
            self.ingress_port(HTTPS, LKind::Https)?;
            if !self.cert_by_secret.contains_key(&secret) {
                certs.new.insert(secret.clone());
            }
            let secret = match certs.all.get(&secret) {
                Some(there) => there.clone(),
                None => {
                    let secret = Rc::new(secret);
                    certs.all.insert(secret.clone());
                    secret
                }
            };
            certs.of.insert(host.to_owned(), secret);
            self.note(host, ns, HTTPS, false);
            Ok(())
        });
        Some(done)
    }

    /// Uses the certificates an Ingress has for the names of `served`.
    fn show(&mut self, ns: &str, certs: Certs, served: &BTreeSet<String>) {
        let c = self.c;
        let ns: Rc<str> = ns.into();
        for (host, key) in certs.of {
            if let (true, Some(files)) = (served.contains(&host), c.secrets.get(&*key)) {
                self.cert_index(&key, files);
                let s = self.secured.entry(host).or_default();
                s.add([&ns, &ns], 0, &key);
            }
        }
    }

    /// The Secret a host of an Ingress is served over HTTPS with, or why it
    /// cannot be. Nothing when no `tls` names the host. `own` are those of
    /// the Ingress ([`tls_names`]).
    fn ingress_certificate(
        &self,
        ns: &str,
        own: &BTreeMap<String, Vec<Option<&str>>>,
        host: &str,
        new: &BTreeSet<Key>,
    ) -> Option<Result<Key, String>> {
        // Its own first, by the very name, then by a wildcard; then what
        // other Ingresses of the namespace have for the host: it is one
        // site, whichever of them serves a path.
        let wild = wildcard_of(host);
        let names = || [Some(host), wild.as_deref()].into_iter().flatten();
        let mut secrets: Vec<Option<&str>> = Vec::new();
        for name in names() {
            secrets.extend(own.get(name).into_iter().flatten());
        }
        if host != ANY {
            for name in names() {
                let all = self.ingress_tls.get(&(ns, name.to_owned()));
                secrets.extend(all.into_iter().flatten());
            }
        }
        let mut why = None;
        for secret in secrets {
            match self.ingress_secret(ns, host, secret, new) {
                Ok(secret) => return Some(Ok(secret)),
                Err(e) => {
                    why.get_or_insert(e);
                }
            }
        }
        why.map(|e| Err(format!("no HTTPS for host '{host}': {e}")))
    }

    fn ingress_secret(
        &self,
        ns: &str,
        host: &str,
        name: Option<&str>,
        new: &BTreeSet<Key>,
    ) -> Result<Key, String> {
        let Some(name) = name.filter(|_| host != ANY) else {
            // The certificate for every name is one for the whole gateway:
            // not one namespace's to give.
            return self.lent_certificate(ns, host).ok_or_else(|| {
                if host == ANY {
                    "requests that name no host of a rule need a default certificate, which only a Gateway's listener without a host name gives, to the namespaces it allows".to_owned()
                } else {
                    "tls names no Secret, and no Gateway that allows this namespace has a certificate for it".to_owned()
                }
            });
        };
        let key = (ns.to_owned(), name.to_owned());
        if !self.c.secrets.contains_key(&key) || self.left_out.secrets.contains(&key) {
            return Err(format!(
                "Secret {ns}/{name} is missing, too large or not a valid kubernetes.io/tls Secret"
            ));
        }
        if (self.left_out.hosts).contains(&(key.clone(), host.to_owned())) {
            return Err(format!(
                "the certificate in Secret {ns}/{name} is not valid for it"
            ));
        }
        let more = !self.cert_by_secret.contains_key(&key) && !new.contains(&key);
        if self.certs.len() + new.len() + usize::from(more) > gc::bounds::MAX_CERTIFICATES {
            return Err("the gateway has no room for more certificates".into());
        }
        Ok(key)
    }

    /// The certificate a Gateway's listener has for `host`, if routes of
    /// `ns` may use that listener: an Ingress is not to get by with less.
    fn lent_certificate(&self, ns: &str, host: &str) -> Option<Key> {
        let wild = wildcard_of(host);
        for name in [Some(host), wild.as_deref(), Some("")]
            .into_iter()
            .flatten()
        {
            let mut best: Option<&Key> = None;
            for (gi, li) in self.listeners_of.get(name).into_iter().flatten() {
                let g = &self.gateways[*gi];
                let l = &g.listeners[*li];
                let Some(secret) = l.secret.as_ref().filter(|_| l.programmed) else {
                    continue;
                };
                if (!name.is_empty() || self.default_cert.as_ref() == Some(secret))
                    && best.is_none_or(|b| secret < b)
                    && self.namespace_allowed(&l.allowed_from, &g.key.0, ns)
                {
                    best = Some(secret);
                }
            }
            if best.is_some() {
                return best.cloned();
            }
        }
        None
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
        holds: false,
        had: false,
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
pub(crate) fn parent_of(p: &ParentRef, ns: &str) -> Option<Key> {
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
/// The same of one that waits for its first Secret.
const FIRST: &str = ", not served yet";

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
    (rest.is_empty() || rest == FIRST || rest.starts_with(WITH)).then_some(rest)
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

/// As many host names as a message has room for: a condition has 32,768.
pub(crate) fn host_list<'a>(hosts: impl IntoIterator<Item = &'a String>) -> String {
    const MOST: usize = 32_000;
    let mut hosts: Vec<Cow<str>> = hosts.into_iter().map(|h| h.as_str().into()).collect();
    let mut size: usize = hosts.iter().map(|h| h.len() + 2).sum();
    if size > MOST {
        // The names count more than all their ports, and first go the ports
        // that are had by somebody's leave.
        let mut by_size: Vec<usize> = (0..hosts.len()).collect();
        by_size.sort_by_key(|at| Reverse(hosts[*at].len()));
        for at in by_size {
            if size <= MOST {
                break;
            }
            let (h, mut ports) = (host_in(&hosts[at]).to_owned(), ports_in(&hosts[at]));
            if h.starts_with("*:") {
                continue;
            }
            ports.retain(|_, by| by.is_empty());
            let short = with_ports(&h, &ports);
            size = size + short.len() - hosts[at].len();
            hosts[at] = short.into();
        }
    }
    let mut out = String::new();
    for h in &hosts {
        if out.len() + h.len() > MOST {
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
    named_in(message).map(str::to_owned)
}

/// Such messages of the parents of each route.
#[cfg(feature = "controller")]
pub(crate) fn served_lists(
    routes: BTreeMap<(RouteKind, String, String), Vec<RouteParentStatus>>,
) -> BTreeMap<(&'static str, String, String), Vec<String>> {
    let of = |((kind, ns, name), parents): ((RouteKind, _, _), Vec<RouteParentStatus>)| {
        let all = parents.into_iter().flat_map(|p| p.conditions);
        let lists: Vec<String> = all
            .filter(|c| c.kind == SERVES)
            .map(|c| c.message)
            .collect();
        (!lists.is_empty()).then(|| ((kind.kind(), ns, name), lists))
    };
    routes.into_iter().filter_map(of).collect()
}

/// The host name, or place, of an entry in what one has.
pub(crate) fn host_in(entry: &str) -> &str {
    if entry.starts_with("*:") {
        return entry;
    }
    entry.split_once(':').map_or(entry, |(host, _)| host)
}

/// Before a namespace whose Gateway lets a port with its listener for all
/// names that have none there: it is asked about that port, not about its
/// names on others.
const OTHERS: &str = "*";

/// The ports a namespace has a host on. Where a listener has the name, with
/// marks: the namespaces of the Gateways that let it, which can take it back
/// (`infra`, or `*infra`, see [`OTHERS`]). Without any it has the port by itself.
pub(crate) type OnPorts = BTreeMap<u16, BTreeSet<String>>;

/// The ports in such an entry: 80 if it names none.
pub(crate) fn ports_in(entry: &str) -> OnPorts {
    let ports = entry.split_once(':').map_or("80", |(_, ports)| ports);
    let of = |one: &str| {
        let mut parts = one.split('@');
        let port = parts.next()?.parse().ok()?;
        Some((port, parts.map(str::to_owned).collect()))
    };
    ports.split('+').filter_map(of).collect()
}

/// `host` with these ports: `shop.test` (80), `shop.test:80+443`,
/// `shop.test:80@*edge+443@infra`, or `shop.test:-` for none.
pub(crate) fn with_ports(host: &str, ports: &OnPorts) -> String {
    if ports.len() == 1 && ports.get(&HTTP).is_some_and(BTreeSet::is_empty) {
        return host.to_owned();
    }
    let mut out = format!("{host}:");
    for (n, (port, by)) in ports.iter().enumerate() {
        if n > 0 {
            out.push('+');
        }
        out.push_str(&port.to_string());
        for ns in by {
            out.extend(["@", ns]);
        }
    }
    if ports.is_empty() {
        out.push('-');
    }
    out
}

/// Adds what another of the same namespace has: a port one of them has by
/// itself the namespace has by itself.
pub(crate) fn add_ports(to: &mut OnPorts, more: &OnPorts) {
    for (port, by) in more {
        match to.get_mut(port) {
            None => _ = to.insert(*port, by.clone()),
            Some(there) if by.is_empty() => there.clear(),
            Some(_) => {}
        }
    }
}

/// What one route or Ingress has when two know something of it: all that one
/// of them knows, but a host only on the ports that both do, and by the leave
/// of all that one of them names.
#[cfg(feature = "controller")]
pub(crate) fn both_know(known: &mut Vec<String>, said: Vec<String>) {
    let mut ports: BTreeMap<&str, OnPorts> = BTreeMap::new();
    for entry in &said {
        add_ports(ports.entry(host_in(entry)).or_default(), &ports_in(entry));
    }
    let mut new: BTreeSet<&str> = ports.keys().copied().collect();
    for entry in known.iter_mut() {
        let h = host_in(entry);
        let Some(there) = ports.get(h) else {
            continue;
        };
        new.remove(h);
        if !h.starts_with("*:") {
            let mut both = ports_in(entry);
            both.retain(|port, by| {
                let of = there.get(port);
                by.extend(of.into_iter().flatten().cloned());
                of.is_some()
            });
            *entry = with_ports(h, &both);
        }
    }
    let new = said.iter().filter(|entry| new.contains(host_in(entry)));
    known.extend(new.cloned());
    known.sort_unstable();
    known.dedup();
}

fn named_in(message: &str) -> impl Iterator<Item = &str> {
    message.split(", ").filter(|n| !n.is_empty())
}

/// The message about what is served, or kept.
fn served_by(conditions: &[Condition]) -> impl Iterator<Item = &str> {
    let all = conditions.iter().filter(|c| c.kind == SERVES);
    all.map(|c| c.message.as_str())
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
    /// Where it is served, if that is not where the route is attached.
    at: Option<Listeners>,
    /// It is there only to answer an error ([`Translator::close`]).
    closed: bool,
    /// A match is left out of it as [`Match::unless_everything`] has it.
    open: bool,
    /// What an Ingress sets with its annotations.
    extras: Extras,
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
            at: None,
            closed: false,
            open: false,
            extras: Extras::default(),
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

/// A digest of listener, host, path, exact path, path expression, conditions
/// and method: two routes with the same key would match the same requests.
/// There is one for each place, and nobody can make two meet.
type MatchKey = [u8; 16];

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
    /// Every request.
    fn all() -> Self {
        Self {
            path: "/".into(),
            exact: false,
            regex: None,
            headers: Vec::new(),
            query: Vec::new(),
            method: None,
        }
    }

    fn of(p: &PathTo) -> Self {
        Self {
            path: p.path.clone(),
            exact: p.exact,
            regex: p.regex.clone(),
            headers: Vec::new(),
            query: Vec::new(),
            method: None,
        }
    }

    fn key(&self, dp: &str, host: &str) -> MatchKey {
        let text = serde_json::to_vec(&(
            dp,
            host,
            &self.path,
            self.exact,
            &self.regex,
            &self.headers,
            &self.query,
            &self.method,
        ));
        let d = ring::digest::digest(&ring::digest::SHA256, &text.unwrap_or_default());
        let mut key = MatchKey::default();
        key.iter_mut().zip(d.as_ref()).for_each(|(k, b)| *k = *b);
        key
    }

    /// Its place on a port without a host name.
    fn place(&self, dp: &str) -> String {
        place(dp, &self.key(dp, ANY))
    }

    /// For what begins like `path`; `regex`: an expression that cannot be
    /// used.
    fn begins(path: &str, regex: bool) -> Self {
        let start = match regex {
            true => quoted(ingress::literal(path)),
            false => quoted(writable(path)),
        };
        Self {
            regex: Some(format!("^{start}")),
            ..Self::all()
        }
    }

    /// Expressions for what begins like its path, each for more than the one
    /// before.
    fn starts(&self) -> impl Iterator<Item = String> + use<> {
        let (any_case, start) = match &self.regex {
            None => ("", writable(&self.path).to_owned()),
            Some(x) => match x.strip_prefix("(?i)") {
                Some(x) => ("(?i)", ingress::literal(x).to_owned()),
                None => ("", ingress::literal(x).to_owned()),
            },
        };
        [usize::MAX, 200].into_iter().map(move |most| {
            let start: String = start.chars().take(most).collect();
            format!("{any_case}^{}", quoted(&start))
        })
    }

    /// With those of the conditions that can be read; of a header whose
    /// value cannot, that it is there.
    fn roughly(mut self, headers: &[ValueMatch], query: &[ValueMatch]) -> Option<Self> {
        for h in headers {
            let name = h.name.to_ascii_lowercase();
            if self.headers.iter().all(|o| o.name != name) {
                let read = header_matches(0, std::slice::from_ref(h));
                (self.headers).extend(read.unwrap_or_else(|_| vec![is_there(name)]));
            }
        }
        for q in query {
            if self.query.iter().all(|o| o.name != q.name) {
                let read = query_matches(0, std::slice::from_ref(q));
                self.query.extend(read.unwrap_or_default());
            }
        }
        self.headers.sort();
        self.query.sort();
        self.unless_everything(!headers.is_empty() || !query.is_empty())
    }

    fn has_conditions(&self) -> bool {
        !self.headers.is_empty() || !self.query.is_empty()
    }

    /// Nothing for a match of every request that `had` conditions.
    fn unless_everything(self, had: bool) -> Option<Self> {
        let every_path = match &self.regex {
            None => self.path == "/" && !self.exact,
            Some(x) => matches!(x.as_str(), "^/" | "(?i)^/"),
        };
        (!every_path || self.has_conditions() || !had).then_some(self)
    }
}

/// A whole port, as the statuses of routes name it.
fn port_place(dp: &str) -> String {
    format!("*:{}", dp.strip_prefix('p').unwrap_or(dp))
}

/// A match on a port without a host name: the port and a digest.
fn place(dp: &str, key: &MatchKey) -> String {
    format!("{}/{}", port_place(dp), hex(&key[..10]))
}

/// As much of a path as an expression can be for: those of requests have
/// their escapes read, one slash between names and no `.` or `..`.
fn writable(path: &str) -> &str {
    let odd = |c: char| c.is_control() || matches!(c, '%' | ';' | '?' | '#' | '\\');
    let ends = [path.find(odd), path.find("//"), path.find("/.")];
    let end = ends.into_iter().flatten().min().unwrap_or(path.len());
    match &path[..end] {
        p if p.starts_with('/') => p,
        _ => "/",
    }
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
            matches.push(Match::all());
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

/// The matches of a route that is refused, to be closed. `roughly`: paths
/// that are expressions are those that begin like them.
fn closed_http(spec: &HttpRouteSpec, roughly: bool) -> Vec<Rule> {
    let (mut matches, mut open) = (Vec::new(), false);
    for r in &spec.rules {
        // Each alone: one that cannot be read leaves the others.
        for m in &r.matches {
            let read = |m: HttpMatch| {
                let one = HttpRouteSpec {
                    rules: vec![HttpRule {
                        matches: vec![m],
                        ..HttpRule::default()
                    }],
                    ..HttpRouteSpec::default()
                };
                let rules = http_rules(&one).ok()?;
                rules.into_iter().flat_map(|r| r.matches).next()
            };
            let path = m.path.as_ref();
            let regex = path.is_some_and(|p| p.kind.as_deref() == Some("RegularExpression"));
            let usable = |m: &Match| !roughly || m.regex.is_none();
            if let Some(m) = read(m.clone()).filter(usable) {
                matches.push(m);
                continue;
            }
            let path_alone = read(HttpMatch {
                headers: Vec::new(),
                query_params: Vec::new(),
                ..m.clone()
            });
            let path = path.and_then(|p| p.value.as_deref()).unwrap_or("/");
            let path = path_alone.filter(usable).unwrap_or_else(|| Match {
                method: m.method.clone(),
                ..Match::begins(path, regex)
            });
            let rough = path.roughly(&m.headers, &m.query_params);
            open |= rough.is_none();
            matches.extend(rough);
        }
        if r.matches.is_empty() {
            matches.push(Match::all());
        }
    }
    let mut rule = Rule::new(matches, Vec::new());
    rule.open = open;
    vec![rule]
}

/// The same for a GRPCRoute.
fn closed_grpc(spec: &GrpcRouteSpec, roughly: bool) -> Vec<Rule> {
    let (mut matches, mut open) = (Vec::new(), false);
    for r in &spec.rules {
        for m in &r.matches {
            let one = GrpcRouteSpec {
                rules: vec![GrpcRule {
                    matches: vec![m.clone()],
                    ..GrpcRule::default()
                }],
                ..GrpcRouteSpec::default()
            };
            let method = m.method.as_ref();
            let regex = method.is_some_and(|p| p.kind.as_deref() == Some("RegularExpression"));
            match grpc_rules(&one) {
                Ok(rules) if !roughly || !regex => {
                    matches.extend(rules.into_iter().flat_map(|r| r.matches));
                }
                _ => {
                    let service = method.and_then(|m| m.service.as_deref()).unwrap_or("");
                    let path = Match::begins(&format!("/{service}"), regex);
                    let rough = path.roughly(&m.headers, &[]);
                    open |= rough.is_none();
                    matches.extend(rough);
                }
            }
        }
        if r.matches.is_empty() {
            matches.push(Match::all());
        }
    }
    let mut rule = Rule::new(matches, Vec::new());
    rule.open = open;
    vec![rule]
}

/// What the status of a refused route adds when a match of it stays open.
const LEFT_OPEN: &str = "; a match of it is for every path, with conditions that cannot be read: what it was for is not answered with an error, other routes for the host get it";

/// A header that is there, whatever its value.
fn is_there(name: String) -> gc::HeaderMatch {
    gc::HeaderMatch {
        name,
        regex: Some("^".to_owned()),
        ..Default::default()
    }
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
            matches.push(Match::all());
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
        out.push(gc::HeaderMatch {
            name,
            value,
            regex,
            joined: false,
        });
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

/// A route of `ns` that answers `status` to all requests on a listener, if no
/// other takes them.
fn answer(id: &str, ns: &str, dp: String, hosts: Vec<String>, status: u16) -> gc::Route {
    gc::Route {
        id: id.to_owned(),
        tenant: ns.to_owned(),
        listeners: vec![dp],
        hosts,
        path_prefix: "/".into(),
        path_exact: false,
        path_regex: None,
        priority: i32::MIN,
        headers: Vec::new(),
        query: Vec::new(),
        methods: Vec::new(),
        middlewares: gc::Middlewares::default(),
        action: gc::RouteAction::Respond { status, body: None },
        waf: None,
        retry: None,
        mirror: None,
        limits: None,
    }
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
            .map(|e| match e.path.split_once("].") {
                Some((_, of)) => format!("{} ({of})", e.message),
                None => e.message.clone(),
            })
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
    hex(&d.as_ref()[..bytes])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod room_tests {
    use super::*;
    use gc::bounds::{MAX_PLACES, MAX_ROUTES, MAX_TCP_ROUTES, MAX_UPSTREAMS};

    const LARGE: u64 = 64 << 30;

    fn new(routes: usize, upstreams: usize, tcp_routes: usize) -> Filled {
        Filled {
            routes,
            upstreams,
            tcp_routes,
            places: routes,
            ..Filled::default()
        }
    }

    fn take(room: &mut Room, ns: &str, new: Filled) -> Result<(), String> {
        room.now += 1;
        room.take(ns, new, new, false)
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
            o.insert(host.into(), &ns.into());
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
        let most = new(MAX_ROUTES / 4, MAX_UPSTREAMS / 4, MAX_TCP_ROUTES / 4);
        let mut wide = new(0, 0, 0);
        wide.places = MAX_PLACES / 2 + 1 - most.places;
        let mut heavy = new(0, 0, 0);
        heavy.memory = room_in(LARGE, 0) / 2 + 1;
        for more in [new(1, 0, 0), new(0, 1, 0), new(0, 0, 1), wide, heavy] {
            let mut room = Room::new(LARGE, 0);
            take(&mut room, "a", most).expect("its part");
            let e = take(&mut room, "a", more).expect_err("over its part");
            assert!(e.contains("namespace 'a'"), "{e}");
        }
    }

    /// Everybody has room for the same part, whatever the others ask for and
    /// however old their routes are, and the oldest of each come first.
    #[test]
    fn room_is_shared_out_in_equal_parts() {
        let mut room = Room::new(LARGE, 0);
        let quarter = new(MAX_ROUTES / 4, 0, 0);
        for ns in ["a", "b", "c", "d"] {
            // One that is as large as may be, and small ones.
            take(&mut room, ns, new(MAX_ROUTES / 4 - 10, 0, 0)).expect("its part");
            take(&mut room, ns, new(10, 0, 0)).expect("its part");
        }
        for _ in 0..4 {
            take(&mut room, "e", new(MAX_ROUTES / 20, 0, 0)).expect("its part");
        }
        assert!(room.short.is_some());
        let mut room = room.shared_out();
        let (chosen, _) = room.chosen.as_ref().expect("shared out");
        // Nothing of `e`, the youngest, is left out: it needs the least. And
        // where a large one has no room a small one may.
        let all: Vec<usize> = chosen.keys().copied().collect();
        assert_eq!(all, [1, 2, 3, 4, 6, 8, 9, 10, 11, 12]);
        // In the second round nobody has more than that.
        room.now = 6;
        let e = take(&mut room, "d", quarter).expect_err("not chosen");
        assert!(e.contains("no room for more than 93750 routes"), "{e}");
        assert_eq!(room.now, 7);
        take(&mut room, "d", new(10, 0, 0)).expect("chosen");
    }

    /// `n` names of 24 letters.
    fn names(n: usize) -> Names {
        Names {
            count: n,
            text: 24 * n,
        }
    }

    /// The names come first, also those of routes that are not served any
    /// more, and count as their namespace's.
    #[test]
    fn names_have_room_before_routes_do() {
        let memory = REST + (32 << 20);
        let route = |n| new(1, 0, 0).plus(names(n).filled());
        let large = Filled {
            memory: 8 << 20,
            ..route(1)
        };
        let mut room = Room::new(memory, 0);
        // `a` has 10,000 names that are served, about 12 MiB of 30, and `b`
        // 8 MiB of routes; one of each comes, and three of `c`.
        room.ask(0, &"a".into()).kept = names(10_000);
        room.now = 0;
        take(&mut room, "a", large).expect("its part");
        take(&mut room, "b", large).expect("its part");
        for _ in 0..3 {
            let small = Filled {
                memory: 2 << 20,
                ..route(1)
            };
            take(&mut room, "c", small).expect("its part");
            let of = room.now;
            room.ask(of, &"c".into()).new = names(1);
        }
        assert!(room.short.is_none(), "{:?}", room.total);
        room.short = Some(MEMORY);
        let most = room.most;
        let room = room.shared_out();
        let (chosen, left) = room.chosen.as_ref().expect("shared out");
        // `a` has the most with its routes, and there is no room for these.
        assert_eq!(chosen.keys().copied().collect::<Vec<_>>(), [2, 3, 4, 5]);
        let used = most.memory - left.memory;
        let kept = names(10_000).filled().memory;
        assert_eq!(used, kept + (8 << 20) + 3 * (2 << 20));
    }

    /// What has room for its routes needs none for its names beside them.
    #[test]
    fn names_that_are_served_count_once() {
        let mut room = Room::new(LARGE, 0);
        let half = gc::bounds::MAX_PLACES / 2 - 1;
        let mut hosts = names(half).filled();
        hosts.routes = 4_000;
        room.ask(1, &"a".into()).new = names(half);
        take(&mut room, "a", hosts).expect("its part");
        let (chosen, left) = room.shared_out().chosen.expect("shared out");
        assert_eq!(chosen.len(), 1);
        assert_eq!(left.places, MAX_PLACES - MAX_PLACES / 16 - half);
    }

    /// A process with little memory takes fewer routes, not all of them
    /// until it is ended for it.
    #[test]
    fn there_are_as_many_routes_as_fit_into_memory() {
        assert_eq!(room_in(512 << 20, 0), 448 << 20);
        assert_eq!(room_in(32 << 20, 0), 8 << 20);
        // What the cluster has beside them takes memory too.
        assert_eq!(room_in(512 << 20, 100 << 20), 348 << 20);
        assert_eq!(room_in(512 << 20, usize::MAX), 128 << 20);
        let route = answer("r", "a", "p80".into(), vec!["a.test".into()], 503);
        let one = Filled::route(&route);
        assert_eq!((one.routes, one.places), (1, 1));
        let mut room = Room::new(512 << 20, 0);
        let mut n = 0;
        while take(&mut room, "a", one).is_ok() {
            n += 1;
        }
        assert!((15_000..16_500).contains(&n), "{n}");
        assert!(room.short.is_none());
    }
}
