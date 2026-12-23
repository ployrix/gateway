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
//! - `RequestHeaderModifier.add` replaces an existing value instead of
//!   appending;
//! - unsupported matches and filters (regular expressions,
//!   mirrors, extensions, timeouts) refuse the whole route
//!   rather than being ignored, so matching is never broader than asked.

use crate::model::*;
use ployrix_gateway_config as gc;
use std::collections::{BTreeMap, BTreeSet};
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
/// Host names in one fence route (the config allows 256 per route).
const FENCE_HOSTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub kind: &'static str,
    pub status: bool,
    pub reason: &'static str,
    pub message: String,
}

fn cond(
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
}

#[derive(Debug, Clone)]
pub struct Translation {
    pub config: gc::GatewayConfig,
    pub status: Status,
    /// The Secret behind each certificate name in `config`, so a
    /// certificate the gateway cannot load can be excluded with
    /// [`translate_without`].
    pub cert_secrets: BTreeMap<String, Key>,
}

/// Translates the cluster. Certificates that fail to load later can be
/// excluded with [`translate_without`].
pub fn translate(c: &Cluster, o: &Options) -> Translation {
    translate_without(c, o, &BTreeSet::new())
}

/// Like [`translate`], treating the Secrets in `bad` as invalid (the
/// gateway could not load them).
pub fn translate_without(c: &Cluster, o: &Options, bad: &BTreeSet<Key>) -> Translation {
    let mut t = Translator::new(c, o, bad);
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

struct Translator<'a> {
    c: &'a Cluster,
    o: &'a Options,
    bad_secrets: &'a BTreeSet<Key>,
    classes: BTreeSet<String>,
    gateways: Vec<Gw>,
    dp_listeners: BTreeMap<u16, (LKind, BTreeSet<String>)>,
    certs: Vec<gc::Certificate>,
    cert_by_secret: BTreeMap<Key, usize>,
    cert_hosts: BTreeMap<String, Key>,
    default_cert: Option<Key>,
    upstreams: Vec<gc::Upstream>,
    routes: Vec<gc::Route>,
    tcp_routes: Vec<gc::TcpRoute>,
    /// Host name → namespace that owns it.
    host_owner: BTreeMap<String, String>,
    /// (listener, host, path, exact, headers): first route wins.
    match_keys: BTreeSet<MatchKey>,
    /// (listener, server name or "") of TCP routes.
    tcp_taken: BTreeSet<(String, String)>,
    status: Status,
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
}

impl Problems {
    fn new() -> Self {
        Self {
            unsupported: Vec::new(),
            refs: Vec::new(),
        }
    }
}

impl<'a> Translator<'a> {
    fn new(c: &'a Cluster, o: &'a Options, bad: &'a BTreeSet<Key>) -> Self {
        Self {
            c,
            o,
            bad_secrets: bad,
            classes: BTreeSet::new(),
            gateways: Vec::new(),
            dp_listeners: BTreeMap::new(),
            certs: Vec::new(),
            cert_by_secret: BTreeMap::new(),
            cert_hosts: BTreeMap::new(),
            default_cert: None,
            upstreams: Vec::new(),
            routes: Vec::new(),
            tcp_routes: Vec::new(),
            host_owner: BTreeMap::new(),
            match_keys: BTreeSet::new(),
            tcp_taken: BTreeSet::new(),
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
            if !g.spec.addresses.is_empty() {
                gw.status.conditions = vec![
                    cond(
                        "Accepted",
                        false,
                        "UnsupportedAddress",
                        "spec.addresses is not supported: the gateway serves on its pods' addresses",
                    ),
                    cond(
                        "Programmed",
                        false,
                        "Invalid",
                        "the Gateway is not accepted",
                    ),
                ];
                self.status.gateways.insert(key, gw.status);
                continue;
            }
            let mut names = BTreeSet::new();
            for l in &g.spec.listeners {
                let mut gl = self.listener(&g.meta.namespace, l);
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
            gw.status.conditions = vec![
                cond("Accepted", true, "Accepted", ""),
                if any {
                    cond("Programmed", true, "Programmed", "")
                } else {
                    cond(
                        "Programmed",
                        false,
                        "Invalid",
                        "no listener could be programmed",
                    )
                },
            ];
            self.gateways.push(gw);
        }
    }

    fn listener(&mut self, ns: &str, l: &Listener) -> GwListener {
        let mut gl = GwListener {
            name: l.name.clone(),
            port: 0,
            hostname: l.hostname.clone().filter(|h| !h.is_empty()),
            kind: LKind::Http,
            dp: String::new(),
            programmed: false,
            allowed_from: AllowedFrom::Same,
            kinds: Vec::new(),
            status: ListenerStatus {
                name: l.name.clone(),
                attached_routes: 0,
                supported_kinds: Vec::new(),
                conditions: Vec::new(),
            },
        };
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
        let mode = l
            .tls
            .as_ref()
            .and_then(|t| t.mode.as_deref())
            .unwrap_or("Terminate");
        let kind = match (l.protocol.as_str(), mode) {
            ("HTTP", _) => LKind::Http,
            ("HTTPS", "Terminate") => LKind::Https,
            ("TLS", "Passthrough") => LKind::Passthrough,
            ("TCP", _) => LKind::Tcp,
            (p, m) => {
                let msg = if matches!(p, "HTTP" | "HTTPS" | "TLS" | "TCP") {
                    format!("protocol {p} with TLS mode {m} is not supported")
                } else {
                    format!(
                        "{p} listeners are not supported; use HTTP, HTTPS (TLS mode Terminate), TLS (TLS mode Passthrough) or TCP"
                    )
                };
                refuse(&mut gl, "UnsupportedProtocol", msg);
                return gl;
            }
        };
        gl.kind = kind;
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
        if !self.dp_listeners.contains_key(&port) && self.dp_listeners.len() >= MAX_PORTS {
            refuse(
                &mut gl,
                "PortUnavailable",
                format!("the gateway serves at most {MAX_PORTS} ports"),
            );
            return gl;
        }
        gl.port = port;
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
        // Route kinds.
        let defaults = kind.route_kinds();
        let mut invalid_kinds = false;
        match l.allowed_routes.as_ref().map(|a| &a.kinds) {
            Some(kinds) if !kinds.is_empty() => {
                for k in kinds {
                    let group = k.group.as_deref().unwrap_or(GROUP);
                    match defaults.iter().find(|d| d.kind() == k.kind) {
                        Some(d) if group == GROUP => gl.kinds.push(*d),
                        _ => invalid_kinds = true,
                    }
                }
            }
            _ => gl.kinds = defaults.to_vec(),
        }
        gl.status.supported_kinds = gl.kinds.iter().map(|k| k.kind()).collect();
        gl.allowed_from = match l
            .allowed_routes
            .as_ref()
            .and_then(|a| a.namespaces.as_ref())
        {
            None => AllowedFrom::Same,
            Some(n) => match n.from.as_deref().unwrap_or("Same") {
                "All" => AllowedFrom::All,
                "Selector" => AllowedFrom::Selector(n.selector.clone().unwrap_or_default()),
                _ => AllowedFrom::Same,
            },
        };
        // Port sharing: one data-plane listener per port, one protocol,
        // distinct host names. Checked first, recorded only once the
        // listener is known to be programmable.
        let host = gl.hostname.clone().unwrap_or_default();
        if let Some((k, hosts)) = self.dp_listeners.get(&port) {
            let conflict = if *k != kind {
                Some((
                    "ProtocolConflict",
                    "another listener uses this port with another protocol",
                ))
            } else if hosts.contains(&host) {
                Some((
                    "HostnameConflict",
                    "another listener on this port has the same host name",
                ))
            } else {
                None
            };
            if conflict.is_some() {
                gl.status.conditions = listener_conditions(false, conflict, None);
                return gl;
            }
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
        if kind == LKind::Https
            && let Err(p) = self.certificate(ns, l, gl.hostname.as_deref())
        {
            gl.status.conditions = listener_conditions(false, None, Some(p));
            return gl;
        }
        self.dp_listeners
            .entry(port)
            .or_insert_with(|| (kind, BTreeSet::new()))
            .1
            .insert(host);
        gl.programmed = true;
        gl.status.conditions = listener_conditions(true, None, refs_problem);
        gl
    }

    /// Loads the listener's certificate into the document.
    fn certificate(
        &mut self,
        ns: &str,
        l: &Listener,
        hostname: Option<&str>,
    ) -> Result<(), (&'static str, String)> {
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
        if secret_ns != ns && !self.granted(ns, "Gateway", "", "Secret", &secret_ns, &r.name) {
            return Err((
                "RefNotPermitted",
                format!(
                    "no ReferenceGrant in '{secret_ns}' lets Gateways in '{ns}' use Secret '{}'",
                    r.name
                ),
            ));
        }
        let key = (secret_ns, r.name.clone());
        let Some(files) = self
            .c
            .secrets
            .get(&key)
            .filter(|_| !self.bad_secrets.contains(&key))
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
                if let Some(other) = self.cert_hosts.get(h)
                    && *other != key
                {
                    return Err((
                        "InvalidCertificateRef",
                        format!("host '{h}' already has a certificate from another listener"),
                    ));
                }
                self.cert_hosts.insert(h.to_owned(), key.clone());
                let i = self.cert_index(&key, files);
                if !self.certs[i].hosts.iter().any(|x| x == h) {
                    self.certs[i].hosts.push(h.to_owned());
                }
            }
            None => {
                if let Some(other) = &self.default_cert
                    && *other != key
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
        Ok(())
    }

    fn cert_index(&mut self, key: &Key, files: &CertFiles) -> usize {
        if let Some(i) = self.cert_by_secret.get(key) {
            return *i;
        }
        self.certs.push(gc::Certificate {
            name: ident(&["secret", &key.0, &key.1]),
            hosts: Vec::new(),
            cert_path: files.cert_path.clone(),
            key_path: files.key_path.clone(),
            default: false,
        });
        self.cert_by_secret
            .insert(key.clone(), self.certs.len() - 1);
        self.certs.len() - 1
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
        for (rank, (kind, meta, parents, hostnames)) in all.into_iter().enumerate() {
            self.route(kind, rank, meta, parents, hostnames);
        }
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
            if p.group.as_deref().unwrap_or(GROUP) != GROUP
                || p.kind.as_deref().unwrap_or("Gateway") != "Gateway"
            {
                continue;
            }
            let gw_ns = p.namespace.clone().unwrap_or_else(|| ns.to_owned());
            let Some(gi) = self
                .gateways
                .iter()
                .position(|g| g.key == (gw_ns.clone(), p.name.clone()))
            else {
                // Not one of ours (or not accepted): no status from us.
                continue;
            };
            let mut reason = (
                "NoMatchingParent",
                "no listener matches sectionName and port".to_owned(),
            );
            let mut found = Vec::new();
            for (li, l) in self.gateways[gi].listeners.iter().enumerate() {
                if p.section_name.as_ref().is_some_and(|s| *s != l.name)
                    || p.port.is_some_and(|port| port != u32::from(l.port))
                {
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
        let built = self.build(kind, rank, meta, &attach);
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
                if let Some(g) = self.gateways.iter_mut().find(|g| g.key == gkey) {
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
                let spec = self
                    .c
                    .http_routes
                    .iter()
                    .find(|r| r.meta == *meta)
                    .map(|r| &r.spec);
                let Some(spec) = spec else { return Ok(built) };
                let rules = http_rules(spec)?;
                self.emit_http(&mut built, &base, &ns, &per_listener, rules, false)?;
            }
            RouteKind::Grpc => {
                let spec = self
                    .c
                    .grpc_routes
                    .iter()
                    .find(|r| r.meta == *meta)
                    .map(|r| &r.spec);
                let Some(spec) = spec else { return Ok(built) };
                let rules = grpc_rules(spec)?;
                self.emit_http(&mut built, &base, &ns, &per_listener, rules, true)?;
            }
            RouteKind::Tls | RouteKind::Tcp => {
                let list = if kind == RouteKind::Tls {
                    &self.c.tls_routes
                } else {
                    &self.c.tcp_routes
                };
                let spec = list.iter().find(|r| r.meta == *meta).map(|r| &r.spec);
                let Some(spec) = spec else { return Ok(built) };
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
                let mut listeners = Vec::new();
                let mut sni = BTreeSet::new();
                for (dp, (hosts, owners)) in &per_listener {
                    let names: Vec<String> = if kind == RouteKind::Tcp || hosts.contains("*") {
                        vec![String::new()]
                    } else {
                        hosts.iter().cloned().collect()
                    };
                    let free: Vec<String> = names
                        .into_iter()
                        .filter(|n| !self.tcp_taken.contains(&(dp.clone(), n.clone())))
                        .collect();
                    if free.is_empty() {
                        built
                            .notes
                            .push(format!("listener {dp} already routes these names"));
                        continue;
                    }
                    for n in &free {
                        self.tcp_taken.insert((dp.clone(), n.clone()));
                        if !n.is_empty() {
                            self.host_owner.insert(n.clone(), ns.clone());
                            sni.insert(n.clone());
                        }
                    }
                    listeners.push(dp.clone());
                    for o in owners {
                        built.listeners.insert(o.clone());
                    }
                }
                if listeners.is_empty() {
                    return Ok(built);
                }
                // One TCP route per data-plane listener set: names apply to
                // all of them alike.
                self.tcp_routes.push(gc::TcpRoute {
                    id: base.clone(),
                    tenant: ns.clone(),
                    listeners,
                    sni: sni.into_iter().collect(),
                    upstream: gc_upstream.id.clone(),
                    send_proxy_protocol: None,
                    idle_timeout_seconds: 3_600,
                });
                self.upstreams.push(*gc_upstream);
                built.attached += 1;
            }
        }
        Ok(built)
    }

    /// The namespace that keeps `ns` from claiming `host`: one that owns
    /// it, or owns a wildcard covering it (or a name the wildcard covers).
    fn owner_conflict(&self, host: &str, ns: &str) -> Option<String> {
        if host == "*" {
            return None;
        }
        if let Some(owner) = self.host_owner.get(host) {
            return (owner != ns).then(|| owner.clone());
        }
        if let Some(parent) = host.strip_prefix("*.") {
            let suffix = format!(".{parent}");
            for (h, owner) in &self.host_owner {
                if owner != ns
                    && !h.starts_with("*.")
                    && h.strip_suffix(&suffix).is_some_and(|l| !l.contains('.'))
                {
                    return Some(owner.clone());
                }
            }
        } else if let Some((_, parent)) = host.split_once('.')
            && let Some(owner) = self.host_owner.get(&format!("*.{parent}"))
            && owner != ns
        {
            return Some(owner.clone());
        }
        None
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
        // Resolve every rule's target first: an unsupported backend refuses
        // the whole route before anything is added.
        let mut targets = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            let mut problems = Problems::new();
            let t = if r.redirect.is_some() {
                Target::Respond(500)
            } else {
                let kind = if grpc {
                    RouteKind::Grpc
                } else {
                    RouteKind::Http
                };
                self.backends(
                    &mut problems,
                    kind,
                    ns,
                    &r.backends,
                    &format!("{base}.r{i}"),
                    grpc,
                )
            };
            if !problems.unsupported.is_empty() {
                return Err(problems.unsupported.join("; "));
            }
            built.refs.extend(problems.refs);
            targets.push(t);
        }
        // Build everything first; commit only if every piece is valid, so a
        // refused route leaves nothing behind.
        let mut routes = Vec::new();
        let mut upstreams = Vec::new();
        let mut keys = BTreeSet::new();
        let mut hosts_used = BTreeSet::new();
        let mut listeners_used = BTreeSet::new();
        let mut attached = 0;
        for (i, (rule, target)) in rules.into_iter().zip(targets).enumerate() {
            let (action, upstream) = match (&rule.redirect, target) {
                (Some(Redirect::Https(status)), _) => {
                    (gc::RouteAction::RedirectHttps { status: *status }, None)
                }
                (Some(Redirect::Origin(_)), _) => (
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
                ..Default::default()
            };
            if let Some(Redirect::Origin(r)) = &rule.redirect {
                middlewares.redirect = Some(r.clone());
            }
            let mut used = false;
            for (j, m) in rule.matches.iter().enumerate() {
                for (dp, (hosts, owners)) in per_listener {
                    let mut kept = Vec::new();
                    for h in hosts {
                        let key = (
                            dp.clone(),
                            h.clone(),
                            m.path.clone(),
                            m.exact,
                            m.headers.clone(),
                            m.query.clone(),
                            m.method.clone(),
                        );
                        // Identical matches: the older route (or rule) wins.
                        if self.match_keys.contains(&key) || keys.contains(&key) {
                            continue;
                        }
                        kept.push((key, h.clone()));
                    }
                    if kept.is_empty() {
                        continue;
                    }
                    let route = gc::Route {
                        id: ident(&[base, &format!("r{i}"), &format!("m{j}"), dp]),
                        tenant: ns.to_owned(),
                        listeners: vec![dp.clone()],
                        hosts: kept.iter().map(|(_, h)| h.clone()).collect(),
                        path_prefix: m.path.clone(),
                        path_exact: m.exact,
                        priority: 0,
                        headers: m.headers.clone(),
                        query: m.query.clone(),
                        methods: m.method.iter().cloned().collect(),
                        middlewares: middlewares.clone(),
                        action: action.clone(),
                        waf: None,
                        retry: None,
                        mirror: None,
                        limits: None,
                    };
                    // Anything the gateway would refuse is refused here, so
                    // one route never blocks the others.
                    alone(&route, upstream.as_deref(), &self.o.template)?;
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
            }
        }
        for h in hosts_used {
            if h != "*" {
                self.host_owner.insert(h, ns.to_owned());
            }
        }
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
        let mut h2c = grpc;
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
            any_valid = true;
            let weight = b.weight.unwrap_or(1);
            if weight == 0 {
                continue;
            }
            if sp.app_protocol.as_deref() == Some("kubernetes.io/h2c") {
                h2c = true;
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
        Target::Upstream(Box::new(gc::Upstream {
            id: id.to_owned(),
            tenant: ns.to_owned(),
            targets: targets
                .into_iter()
                .take(gc::bounds::MAX_TARGETS_PER_UPSTREAM)
                .map(|(a, weight)| gc::Target {
                    address: gc::TargetAddress::Ip(a),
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
            protocol: if h2c {
                gc::UpstreamProtocol::H2c
            } else {
                gc::UpstreamProtocol::Http1
            },
            tls: None,
            fallback: None,
            limits: None,
        }))
    }

    /// Keeps catch-all routes (no host name) of one namespace off hosts
    /// another namespace owns: an owned host that has no matching route
    /// answers 404 instead of falling through to them. Within a namespace
    /// the Gateway API fall-through is kept.
    fn fence(&mut self) {
        let mut catch_all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &self.routes {
            if r.hosts.iter().any(|h| h == "*") {
                for l in &r.listeners {
                    catch_all
                        .entry(l.clone())
                        .or_default()
                        .insert(r.tenant.clone());
                }
            }
        }
        let mut by_owner: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (h, ns) in &self.host_owner {
            by_owner.entry(ns).or_default().push(h);
        }
        let mut fences = Vec::new();
        for (dp, tenants) in &catch_all {
            for (owner, hosts) in &by_owner {
                if tenants.iter().all(|t| t == owner) {
                    continue;
                }
                for (i, chunk) in hosts.chunks(FENCE_HOSTS).enumerate() {
                    fences.push(gc::Route {
                        id: ident(&["fence", dp, owner, &i.to_string()]),
                        tenant: (*owner).to_owned(),
                        listeners: vec![dp.clone()],
                        hosts: chunk.iter().map(|h| (*h).to_owned()).collect(),
                        path_prefix: "/".into(),
                        path_exact: false,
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
                    });
                }
            }
        }
        self.routes.extend(fences);
    }

    fn finish(mut self) -> Translation {
        self.fence();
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
        let cert_secrets = self
            .cert_by_secret
            .iter()
            .map(|(k, i)| (self.certs[*i].name.clone(), k.clone()))
            .collect();
        let mut config = self.o.template.clone();
        config.listeners = listeners;
        config.certificates = self.certs;
        config.upstreams = self.upstreams;
        config.routes = self.routes;
        config.tcp_routes = self.tcp_routes;
        Translation {
            config,
            status: self.status,
            cert_secrets,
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
    /// (gateway, listener name) the route got onto.
    listeners: BTreeSet<(Key, String)>,
    refs: Vec<(&'static str, String)>,
    notes: Vec<String>,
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

/// Order of age: creation time, then namespace and name.
fn age(m: &Meta) -> (&str, &str, &str) {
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
}

#[derive(Clone)]
enum Redirect {
    Https(u16),
    Origin(gc::OriginRedirect),
}

/// Listener, host, path, exact path, header conditions and method: two
/// routes with the same key would match the same requests.
type MatchKey = (
    String,
    String,
    String,
    bool,
    Vec<gc::HeaderMatch>,
    Vec<gc::QueryMatch>,
    Option<String>,
);

struct Match {
    path: String,
    exact: bool,
    headers: Vec<gc::HeaderMatch>,
    query: Vec<gc::QueryMatch>,
    /// HTTPRoute `method` (Gateway API: one exact method); gRPC: POST is
    /// implied by the protocol and not matched.
    method: Option<String>,
}

fn http_rules(spec: &HttpRouteSpec) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    for (i, r) in spec.rules.iter().enumerate() {
        if r.timeouts.is_some() {
            return Err(format!("rules[{i}].timeouts are not supported"));
        }
        let mut matches = Vec::new();
        let mut prefix_only = true;
        for m in &r.matches {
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
                headers: header_matches(i, &m.headers)?,
                query: query_matches(i, &m.query_params)?,
                method: m.method.clone(),
            });
        }
        if matches.is_empty() {
            matches.push(Match {
                path: "/".into(),
                exact: false,
                headers: Vec::new(),
                query: Vec::new(),
                method: None,
            });
        }
        let mut rule = Rule {
            matches,
            backends: r.backend_refs.clone(),
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            redirect: None,
            rewrite: None,
        };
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
            let (path, exact) = match &m.method {
                None => ("/".to_owned(), false),
                Some(meth) => {
                    if meth.kind.as_deref().unwrap_or("Exact") != "Exact" {
                        return Err(format!(
                            "rules[{i}]: regular expression method matches are not supported"
                        ));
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
                headers: header_matches(i, &m.headers)?,
                query: Vec::new(),
                method: None,
            });
        }
        if matches.is_empty() {
            matches.push(Match {
                path: "/".into(),
                exact: false,
                headers: Vec::new(),
                query: Vec::new(),
                method: None,
            });
        }
        let mut rule = Rule {
            matches,
            backends: r.backend_refs.clone(),
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            redirect: None,
            rewrite: None,
        };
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
    let mut out = Vec::new();
    for h in list {
        if h.kind.as_deref().unwrap_or("Exact") != "Exact" {
            return Err(format!(
                "rules[{i}]: regular expression header matches are not supported"
            ));
        }
        out.push(gc::HeaderMatch {
            name: h.name.to_ascii_lowercase(),
            value: h.value.clone(),
        });
    }
    out.sort();
    out.dedup();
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
                for h in m.set.iter().chain(&m.add) {
                    if h.value.is_empty() {
                        return Err(format!("rules[{i}]: empty header values are not supported"));
                    }
                    target.insert(h.name.to_ascii_lowercase(), h.value.clone());
                }
                for name in &m.remove {
                    target.insert(name.to_ascii_lowercase(), String::new());
                }
            }
            "RequestRedirect" => {
                let Some(r) = &f.request_redirect else {
                    return Err(format!("rules[{i}]: RequestRedirect without its settings"));
                };
                if r.path.is_some() {
                    return Err(format!(
                        "rules[{i}]: redirect path changes are not supported"
                    ));
                }
                let status = r.status_code.unwrap_or(302);
                rule.redirect = Some(match (&r.scheme, &r.hostname, r.port) {
                    (Some(s), None, None) if s == "https" => {
                        if !matches!(status, 301 | 302) {
                            return Err(format!(
                                "rules[{i}]: redirect status {status} is not supported"
                            ));
                        }
                        Redirect::Https(status)
                    }
                    (scheme, Some(host), port) => {
                        if !matches!(status, 301 | 302) {
                            return Err(format!(
                                "rules[{i}]: redirect status {status} is not supported"
                            ));
                        }
                        let scheme = scheme.as_deref().unwrap_or("https");
                        if !matches!(scheme, "http" | "https") {
                            return Err(format!(
                                "rules[{i}]: redirect scheme {scheme} is not supported"
                            ));
                        }
                        let to = match port {
                            Some(p) => format!("{scheme}://{host}:{p}"),
                            None => format!("{scheme}://{host}"),
                        };
                        Redirect::Origin(gc::OriginRedirect {
                            to,
                            permanent: status == 301,
                            status: None,
                        })
                    }
                    _ => return Err(format!("rules[{i}]: this redirect needs a host name")),
                });
            }
            "URLRewrite" => {
                let Some(r) = &f.url_rewrite else {
                    return Err(format!("rules[{i}]: URLRewrite without its settings"));
                };
                if r.hostname.is_some() {
                    return Err(format!("rules[{i}]: host name rewrites are not supported"));
                }
                rule.rewrite = match &r.path {
                    None => None,
                    Some(p) => match p.kind.as_str() {
                        "ReplaceFullPath" => Some(gc::PathRewrite::Replace {
                            path: p.replace_full_path.clone().unwrap_or_else(|| "/".into()),
                        }),
                        "ReplacePrefixMatch" if prefix_only => {
                            Some(gc::PathRewrite::ReplacePrefix {
                                with: p.replace_prefix_match.clone().unwrap_or_else(|| "/".into()),
                            })
                        }
                        "ReplacePrefixMatch" => {
                            return Err(format!(
                                "rules[{i}]: ReplacePrefixMatch needs PathPrefix matches"
                            ));
                        }
                        other => {
                            return Err(format!(
                                "rules[{i}]: path rewrite {other} is not supported"
                            ));
                        }
                    },
                };
            }
            other => return Err(format!("rules[{i}]: filter {other} is not supported")),
        }
    }
    if rule.redirect.is_some() && rule.rewrite.is_some() {
        return Err(format!(
            "rules[{i}]: RequestRedirect and URLRewrite cannot be combined"
        ));
    }
    Ok(())
}

/// Validates one route with its upstream, as the gateway would.
fn alone(
    route: &gc::Route,
    upstream: Option<&gc::Upstream>,
    template: &gc::GatewayConfig,
) -> Result<(), String> {
    let mut doc = template.clone();
    doc.listeners = vec![gc::Listener::new(
        route.listeners[0].clone(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        gc::ListenerProtocol::Http,
    )];
    doc.certificates.clear();
    doc.acme = None;
    doc.upstreams = upstream.into_iter().cloned().collect();
    doc.routes = vec![route.clone()];
    doc.tcp_routes.clear();
    doc.validate().map_err(|e| {
        e.0.iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })
}

/// A configuration id from parts: lower case, `[a-z0-9._-]`, at most 128
/// characters (long ones end in a hash of the whole).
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
    // FNV-1a: stable across builds and platforms.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in joined.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{}-{h:016x}", &joined[..gc::bounds::MAX_ID_LEN - 17])
}
